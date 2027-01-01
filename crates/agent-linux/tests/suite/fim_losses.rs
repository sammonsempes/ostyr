use crate::support::{
    append, captured_logs, empty_all, fill_lane, fill_the_others, lines, nothing_there, poll_with, scoped_logging, setup, waiting_text, Setup, EXEC,
    LEN_TWO, LINE_LIMIT, TINY_LINE_LIMIT,
};
use crate::types::TestResult;
use agent_linux::cursor::read_cursor;
use agent_linux::dedup::DedupTable;
use agent_linux::fim::{plan_from_bytes, record_line, verdict_of, FIM_BLIND_SECONDS, FIM_WEAK_SPOOL_DIVISOR, LOSSES, MAX_WEAK_FIM_PER_PASS};
use agent_linux::follow::{export_share, first_names, kind_unknown, poll_stepped, process_line, stat_named, Pass, PassContext, MAX_EXPORT_ENTRIES};
use agent_linux::lanes::TETRAGON_LANE;
use agent_linux::model::{Cursor, FimOrigin, Follower, Paths, Report, SourceSettings, StateDir, Stop};
use agent_linux::run::run_source;
use agent_linux::types::StepFn;
use arc_swap::ArcSwap;
use ecs_normalise::error::NormaliseError;
use linux_fim::model::FimEvent;
use rustix::io::Errno;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};


const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../linux-fim/roles/linux.yaml");


const WRITE_PASSWD: &str = include_str!("../fixtures/fim/write-passwd.json");


const MIXED_LINES: &str = include_str!("../fixtures/fim/mixed-lines.jsonl");


const MIXED_WITHOUT_PLAN: &str = include_str!("../fixtures/fim/mixed-lines-without-plan.jsonl");


/// Two lines Tetragon v1.8.0 wrote for uid 1000 in a cgroup he named after a container and a mount namespace of his own, on his own tmpfs (R01FM5BS).
const USER_NAMESPACE: &str = include_str!("../fixtures/fim/user-namespace.jsonl");


const HOMELAB_LINES: &str = include_str!("../fixtures/fim/homelab.jsonl");


const HOST: &str = "lab-host";


const ENVELOPE_LIMIT: usize = 1_048_576;


const START: u64 = 1_000;


const INTERVAL: u64 = 60;


const SHARE: usize = 10;


const HALF_SHARE: usize = 5;


const USER: u32 = 1_000;


const FOREIGN_MOUNT: u32 = 4_026_532_282;


const DIVISOR: u64 = 16;


const FLOOD: usize = 5_000;


const ENTRY_BOUND: usize = 64;


const SHARE_DIVISOR: u64 = 4;


const ORDINARY_LINES: usize = 10_000;


const OTHER_BYTES: u64 = 1_000;


const TOO_LONG: &str = "fim_line_too_long";


const UNREADABLE: &str = "fim_line_unreadable";


const FULL: &str = "fim_spool_full";


const MISSED: &str = "fim_file_missed";


const CUT: &str = "fim_records_cut";


const CHANGE: &str = "fim_change";


const WEAK: &str = "fim_non_root";


const UNNAMED: &str = "fim_blind";


fn at_start() -> u64 {
    START
}


fn just_before_the_interval() -> u64 {
    START + INTERVAL - 1
}


fn at_the_interval() -> u64 {
    START + INTERVAL
}


fn watched() -> Result<SourceSettings, Box<dyn std::error::Error>> {
    Ok(SourceSettings {
        fim: Some(Arc::new(plan_from_bytes("server", &fs::read(TABLE)?, b"")?)),
        ..SourceSettings::default()
    })
}


/// A follower on `exports/export.json`, a directory of its own, on a clock that stands still.
fn fixture() -> Result<Setup, Box<dyn std::error::Error>> {
    let mut made = setup()?;
    let exports = made.dir.path().join("exports");
    fs::create_dir(&exports)?;
    made.paths.export = exports.join("export.json");
    made.paths.host = Some(HOST.to_owned());
    made.paths.monotonic = at_start;
    Ok(made)
}


fn restarted(state: &StateDir, paths: &Paths) -> Result<Follower, Box<dyn std::error::Error>> {
    Ok(Follower {
        cursor: read_cursor(state, &paths.cursor_file)?,
        ..Follower::default()
    })
}


fn spooled(paths: &Paths) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    if paths.spool.exists() {
        lines(&paths.spool)?.iter().map(|line| Ok(serde_json::from_str(line)?)).collect()
    } else {
        Ok(Vec::new())
    }
}


fn actions(paths: &Paths) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(spooled(paths)?
        .iter()
        .filter(|record| record.pointer("/event/kind").and_then(Value::as_str) == Some("agent.fim"))
        .filter_map(|record| record.pointer("/event/action").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn count(paths: &Paths, action: &str) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(actions(paths)?.iter().filter(|found| *found == action).count())
}


/// The real write event with its kprobe part changed, as one line.
fn kprobe_line(change: impl Fn(&mut serde_json::Map<String, Value>)) -> Result<String, Box<dyn std::error::Error>> {
    let mut value: Value = serde_json::from_str(WRITE_PASSWD)?;
    change(value.pointer_mut("/process_kprobe").and_then(Value::as_object_mut).ok_or("no kprobe")?);
    Ok(format!("{value}\n"))
}


fn with_process(member: &str, found: Value) -> Result<String, Box<dyn std::error::Error>> {
    kprobe_line(|kprobe| {
        if let Some(process) = kprobe.get_mut("process").and_then(Value::as_object_mut) {
            process.insert(member.to_owned(), found.clone());
        }
    })
}


fn change_line() -> String {
    WRITE_PASSWD.lines().map(|line| format!("{line}\n")).collect()
}


fn weak_line() -> Result<String, Box<dyn std::error::Error>> {
    with_process("uid", json!(USER))
}


fn unnamed_line() -> Result<String, Box<dyn std::error::Error>> {
    kprobe_line(|kprobe| {
        kprobe.insert("args".to_owned(), json!([{"int_arg": 1}]));
    })
}


/// Reads one text through a fresh follower and returns the actions it spooled.
fn told_for(text: &[u8], settings: &SourceSettings, line_limit: usize) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut made = fixture()?;
    fs::write(&made.paths.export, text)?;
    poll_with(&mut made, settings, line_limit)?;
    actions(&made.paths)
}


#[test]
fn the_bounds_and_the_words_are_the_ones_written_in_the_rules() -> TestResult {
    assert_eq!((FIM_BLIND_SECONDS, FIM_WEAK_SPOOL_DIVISOR), (INTERVAL, DIVISOR));
    assert_eq!((MAX_WEAK_FIM_PER_PASS as usize, MAX_EXPORT_ENTRIES), (SHARE, ENTRY_BOUND));
    assert_eq!(
        LOSSES,
        [
            (TOO_LONG, "line_too_long"),
            (UNREADABLE, "line_unreadable"),
            (FULL, "spool_full"),
            (MISSED, "file_missed"),
            (CUT, "records_cut"),
        ]
    );
    Ok(())
}


#[test]
fn a_line_one_byte_over_the_limit_is_told_with_a_plan_and_only_then() -> TestResult {
    let _log = scoped_logging();
    let limit = EXEC.len() as u64;
    let with_plan = SourceSettings {
        max_line_bytes: limit,
        ..watched()?
    };
    let without = SourceSettings {
        max_line_bytes: limit,
        ..SourceSettings::default()
    };
    let over = format!("{EXEC} \n");
    assert_eq!(told_for(over.as_bytes(), &with_plan, LINE_LIMIT)?, [TOO_LONG]);
    assert!(told_for(format!("{EXEC}\n").as_bytes(), &with_plan, LINE_LIMIT)?.is_empty());
    let mut made = fixture()?;
    append(&made.paths.export, &over)?;
    assert_eq!(poll_with(&mut made, &without, LINE_LIMIT)?.oversized, 1);
    assert!(!made.paths.spool.exists());
    Ok(())
}


#[test]
fn a_file_record_over_the_batch_limit_is_told_and_an_ordinary_event_is_not() -> TestResult {
    let _log = scoped_logging();
    let settings = watched()?;
    assert_eq!(told_for(change_line().as_bytes(), &settings, TINY_LINE_LIMIT)?, [TOO_LONG]);
    let mut made = fixture()?;
    append(&made.paths.export, &format!("{EXEC}\n"))?;
    assert_eq!(poll_with(&mut made, &settings, TINY_LINE_LIMIT)?.oversized, 1);
    assert!(!made.paths.spool.exists());
    Ok(())
}


#[test]
fn a_line_that_may_have_been_a_file_event_is_told() -> TestResult {
    let _log = scoped_logging();
    let settings = watched()?;
    let shapes = [
        "not json\n".to_owned(),
        kprobe_line(|kprobe| {
            kprobe.insert("args".to_owned(), json!("text"));
        })?,
        kprobe_line(|kprobe| {
            kprobe.insert("function_name".to_owned(), json!("security_unheard_of"));
        })?,
    ];
    for shape in shapes {
        assert_eq!(told_for(shape.as_bytes(), &settings, LINE_LIMIT)?, [UNREADABLE], "{shape}");
        assert!(told_for(shape.as_bytes(), &SourceSettings::default(), LINE_LIMIT)?.is_empty());
    }
    assert_eq!(told_for(b"\xff\xfe\n", &settings, LINE_LIMIT)?, [UNREADABLE]);
    Ok(())
}


#[test]
fn a_line_that_cannot_be_an_event_of_the_plan_owes_nothing() -> TestResult {
    let _log = scoped_logging();
    let settings = watched()?;
    let name = "\"policy_name\":\"ostyr-fim-server\"";
    let missing_field = r#"{"process_kprobe":{"process":{"pid":1,"binary":"/bin/x"},"function_name":"tcp_connect","args":[]},"node_name":"n","time":"2026-11-03T10:00:00Z"}"#;
    let bad_shape = r#"{"process_exec":{"process":"text"},"node_name":"n","time":"2026-11-03T10:00:00Z"}"#;
    let other_policy = kprobe_line(|kprobe| {
        kprobe.insert("policy_name".to_owned(), json!("other"));
        kprobe.insert("args".to_owned(), json!("text"));
    })?;
    let argument = json!({
        "process_exec": {"process": {"pid": 1, "binary": "/bin/x", "arguments": format!("\"process_kprobe\" {name}")}},
        "node_name": "n", "time": "2026-11-03T10:00:00Z",
    });
    let kprobe_argument: Value = serde_json::from_str(&other_policy)?;
    let mut quoted = kprobe_argument.clone();
    if let Some(process) = quoted.pointer_mut("/process_kprobe/process").and_then(Value::as_object_mut) {
        process.insert("arguments".to_owned(), json!(name));
    }
    let outside_a_kprobe = format!("{{\"process_exec\":{{\"process\":{{\"pid\":1}},{name}}},\"node_name\":\"n\",\"time\":\"2026-11-03T10:00:00Z\"}}");
    let quiet = [
        missing_field.to_owned(),
        bad_shape.to_owned(),
        other_policy.trim_end().to_owned(),
        argument.to_string(),
        quoted.to_string(),
        outside_a_kprobe,
    ];
    let mut made = fixture()?;
    append(&made.paths.export, &format!("{}\n", quiet.join("\n")))?;
    let report = poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert!(report.malformed >= 1, "{report:?}");
    assert!(actions(&made.paths)?.is_empty(), "{report:?}");
    Ok(())
}


#[test]
fn only_a_line_that_is_not_json_or_not_text_has_an_unknown_kind() -> TestResult {
    let syntax = || serde_json::from_str::<Value>("{").err().ok_or("parsed");
    let bytes = vec![u8::MAX];
    let text = String::from_utf8(bytes).err().ok_or("text")?.utf8_error();
    assert!(kind_unknown(&NormaliseError::Syntax(syntax()?)));
    assert!(kind_unknown(&NormaliseError::Utf8(text)));
    assert!(!kind_unknown(&NormaliseError::Schema(syntax()?)));
    assert!(!kind_unknown(&NormaliseError::MissingField("x")));
    assert!(!kind_unknown(&NormaliseError::Usage));
    Ok(())
}


#[test]
fn the_end_of_an_old_file_that_is_lost_at_a_rotation_is_told() -> TestResult {
    let _log = scoped_logging();
    let settings = watched()?;
    let mut torn = fixture()?;
    append(&torn.paths.export, "{\"process_exec\":")?;
    assert_eq!(poll_with(&mut torn, &settings, LINE_LIMIT)?.stop, Stop::Partial);
    assert!(actions(&torn.paths)?.is_empty());
    fs::rename(&torn.paths.export, backup(&torn, "a"))?;
    append(&torn.paths.export, "")?;
    assert!(poll_with(&mut torn, &settings, LINE_LIMIT)?.rotated);
    assert_eq!(actions(&torn.paths)?, [UNREADABLE]);
    let mut unread = fixture()?;
    append(&unread.paths.export, "")?;
    unread.follower.current = Some(File::open(unread.dir.path())?);
    assert!(poll_with(&mut unread, &settings, LINE_LIMIT)?.rotated);
    assert_eq!(actions(&unread.paths)?, [UNREADABLE]);
    Ok(())
}


#[test]
fn a_flood_of_weak_records_is_cut_and_told_and_the_change_is_kept() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    append(&made.paths.export, &format!("{}{}", weak_line()?.repeat(FLOOD), change_line()))?;
    let report = poll_with(&mut made, &watched()?, LINE_LIMIT)?;
    assert_eq!((report.stop, report.fim_cut as usize), (Stop::Eof, FLOOD - SHARE));
    assert_eq!(count(&made.paths, WEAK)?, SHARE);
    assert_eq!((count(&made.paths, CHANGE)?, count(&made.paths, CUT)?), (1, 1));
    assert_eq!(actions(&made.paths)?.len(), SHARE + LEN_TWO);
    Ok(())
}


#[test]
fn records_without_a_name_have_a_share_of_their_own() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let foreign = kprobe_line(|kprobe| {
        kprobe.insert("policy_name".to_owned(), json!("ostyr-fimof-server"));
        kprobe.insert("function_name".to_owned(), json!("security_file_open"));
    })?;
    let text = format!(
        "{}{}{}{}",
        unnamed_line()?.repeat(FLOOD),
        weak_line()?.repeat(HALF_SHARE),
        foreign.repeat(SHARE),
        change_line().repeat(SHARE + 1)
    );
    append(&made.paths.export, &text)?;
    let report = poll_with(&mut made, &watched()?, LINE_LIMIT)?;
    assert_eq!(count(&made.paths, UNNAMED)?, SHARE);
    assert_eq!(count(&made.paths, WEAK)?, HALF_SHARE);
    assert_eq!(count(&made.paths, "fim_uncertain")?, HALF_SHARE);
    assert_eq!((count(&made.paths, CHANGE)?, count(&made.paths, CUT)?), (SHARE + 1, 1));
    assert_eq!(report.fim_cut as usize, FLOOD - SHARE + HALF_SHARE);
    Ok(())
}


#[test]
fn a_container_record_shares_the_weak_bound_and_a_change_of_the_host_from_one_does_not() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let inside = |dentry: bool| {
        kprobe_line(|kprobe| {
            if let Some(process) = kprobe.get_mut("process").and_then(Value::as_object_mut) {
                process.insert("docker".to_owned(), json!("7a4964dee1f0088f134b57b8c8b8d12"));
                process.insert("ns".to_owned(), json!({"mnt": {"inum": FOREIGN_MOUNT}}));
            }
            if dentry {
                kprobe.insert("policy_name".to_owned(), json!("ostyr-fimv-server"));
                kprobe.insert("function_name".to_owned(), json!("security_path_unlink"));
                kprobe.insert(
                    "args".to_owned(),
                    json!([{"path_arg": {"path": "/etc/passwd"}}, {"path_arg": {"path": "/h/etc"}}]),
                );
            }
        })
    };
    append(
        &made.paths.export,
        &format!("{}{}", inside(false)?.repeat(SHARE + 1), inside(true)?.repeat(SHARE + 1)),
    )?;
    poll_with(&mut made, &watched()?, LINE_LIMIT)?;
    assert_eq!(count(&made.paths, "fim_container")?, SHARE);
    assert_eq!((count(&made.paths, "fim_container_host")?, count(&made.paths, CUT)?), (SHARE + 1, 1));
    Ok(())
}


#[test]
fn a_user_in_a_namespace_of_his_own_is_cut_and_never_a_container_on_the_host() -> TestResult {
    let _log = scoped_logging();
    let settings = SourceSettings {
        fim: Some(Arc::new(plan_from_bytes("homelab", &fs::read(TABLE)?, b"")?)),
        ..SourceSettings::default()
    };
    let change = HOMELAB_LINES.lines().next().ok_or("no line")?;
    let mut made = fixture()?;
    append(&made.paths.export, &format!("{}{change}\n", USER_NAMESPACE.repeat(FLOOD)))?;
    let report = poll_with(
        &mut made,
        &SourceSettings {
            max_lines_per_poll: (FLOOD * LEN_TWO + LEN_TWO) as u64,
            ..settings.clone()
        },
        LINE_LIMIT,
    )?;
    assert_eq!((report.stop, report.fim_cut as usize), (Stop::Eof, FLOOD * LEN_TWO - SHARE));
    assert_eq!(count(&made.paths, "fim_container")?, SHARE);
    assert_eq!((count(&made.paths, CHANGE)?, count(&made.paths, CUT)?), (1, 1));
    assert_eq!(actions(&made.paths)?.len(), SHARE + LEN_TWO);
    let nameless = USER_NAMESPACE.replace("\"uid\":1000, ", "").repeat(SHARE);
    assert_eq!(
        told_for(nameless.as_bytes(), &settings, LINE_LIMIT)?,
        vec!["fim_container_host"; SHARE * LEN_TWO]
    );
    Ok(())
}


#[test]
fn the_bytes_of_the_pass_itself_count_in_the_share_of_the_weak_records() -> TestResult {
    let _log = scoped_logging();
    let settings = SourceSettings {
        max_spool_bytes: OTHER_BYTES * DIVISOR,
        ..watched()?
    };
    let before = format!("{EXEC}\n").repeat(SHARE / LEN_TWO);
    assert_eq!(told_for(weak_line()?.as_bytes(), &settings, LINE_LIMIT)?, [WEAK]);
    assert_eq!(told_for(format!("{before}{}", weak_line()?).as_bytes(), &settings, LINE_LIMIT)?, [CUT]);
    Ok(())
}


#[test]
fn a_refused_line_of_any_policy_of_the_plan_is_told() -> TestResult {
    let _log = scoped_logging();
    let settings = watched()?;
    let policies = settings.fim.as_ref().ok_or("no plan")?.policies.clone();
    assert!(policies.len() > LEN_TWO);
    policies.iter().try_for_each(|policy| -> TestResult {
        let line = kprobe_line(|kprobe| {
            kprobe.insert("policy_name".to_owned(), json!(policy));
            kprobe.insert("args".to_owned(), json!("text"));
        })?;
        assert_eq!(told_for(line.as_bytes(), &settings, LINE_LIMIT)?, [UNREADABLE], "{policy}");
        Ok(())
    })
}


/// The clock stands still: the second poll of the running source meets the same cause and must remember the first record.
#[tokio::test]
async fn the_running_source_remembers_between_polls_what_it_told() -> TestResult {
    let _log = scoped_logging();
    let made = fixture()?;
    append(&made.paths.export, "not json\nnot json\n")?;
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings {
        max_lines_per_poll: 1,
        ..watched()?
    }));
    let totals = run_source(&shared, &made.paths, LINE_LIMIT, LEN_TWO as u64, &|_| Box::pin(async {})).await?;
    assert_eq!((totals.malformed as usize, totals.failures), (LEN_TWO, 0));
    assert_eq!(actions(&made.paths)?, [UNREADABLE]);
    Ok(())
}


#[test]
fn every_cause_has_an_action_of_its_own_and_a_valid_record() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let settings = SourceSettings {
        max_line_bytes: WRITE_PASSWD.len() as u64,
        ..watched()?
    };
    append(&made.paths.export, "")?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    let long = "x".repeat(WRITE_PASSWD.len() + 1);
    let shorter = |text: String| text.replace("\"in_init_tree\":false,", "");
    let text = format!("{long}\nnot json\n{}", shorter(unnamed_line()?).repeat(SHARE + 1));
    append(&made.paths.export, &text)?;
    fs::rename(&made.paths.export, backup(&made, "a"))?;
    set_time(&backup(&made, "a"), 1, 0)?;
    fs::write(backup(&made, "b"), "")?;
    append(&made.paths.export, "")?;
    made.follower
        .notes
        .losses
        .iter_mut()
        .skip(LEN_TWO)
        .take(1)
        .for_each(|state| state.owed = true);
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    let mut found = actions(&made.paths)?;
    found.sort();
    found.dedup();
    assert_eq!(found, [UNNAMED, MISSED, TOO_LONG, UNREADABLE, CUT, FULL]);
    let records = spooled(&made.paths)?;
    for (action, word) in LOSSES {
        let record = records
            .iter()
            .find(|record| record.pointer("/event/action").and_then(Value::as_str) == Some(action))
            .ok_or(action)?;
        assert!(siem_ingest::parse::check_message(record.to_string().as_bytes(), ENVELOPE_LIMIT).is_ok());
        assert_eq!(
            record.pointer("/agent/fim"),
            Some(&json!({"type": "oversized", "policy": word, "bytes": 0}))
        );
        assert_eq!(record.pointer("/host/name"), Some(&json!(HOST)));
        assert_eq!(record.pointer("/event/dataset"), Some(&json!("ostyr.fim")));
        assert!(["/file", "/process", "/user", "/container"]
            .iter()
            .all(|absent| record.pointer(absent).is_none()));
    }
    let event = FimEvent::Oversized {
        policy: "p".to_owned(),
        bytes: 0,
    };
    let sets = watched()?.fim.ok_or("no plan")?.sets.clone();
    let plain: Value = serde_json::from_str(&record_line(
        verdict_of(&event, &FimOrigin::default(), &sets),
        &event,
        &FimOrigin::default(),
        "2026-11-30T00:00:00Z",
        Some(HOST),
    ))?;
    assert_eq!(plain.pointer("/event/action"), Some(&json!(UNNAMED)));
    Ok(())
}


/// The lane already holds lines up to one byte below, then exactly at, a sixteenth of the bound.
#[test]
fn weak_records_are_written_only_while_the_lane_is_below_a_sixteenth() -> TestResult {
    let _log = scoped_logging();
    let settings = SourceSettings {
        max_spool_bytes: OTHER_BYTES * DIVISOR,
        ..watched()?
    };
    for (held, kept) in [(OTHER_BYTES - 1, 1), (OTHER_BYTES, 0), (OTHER_BYTES + 1, 0)] {
        for (line, action) in [(weak_line()?, WEAK), (unnamed_line()?, UNNAMED)] {
            let mut made = fixture()?;
            fill_lane(&made.paths.spool, &TETRAGON_LANE, held)?;
            append(&made.paths.export, &format!("{line}{}", change_line()))?;
            poll_with(&mut made, &settings, LINE_LIMIT)?;
            assert_eq!(count(&made.paths, action)?, kept, "{held}");
            assert_eq!((count(&made.paths, CHANGE)?, count(&made.paths, CUT)?), (1, 1 - kept));
        }
    }
    Ok(())
}


#[test]
fn one_cause_is_told_once_an_interval_and_two_causes_are_two_records() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let settings = watched()?;
    append(&made.paths.export, "not json\n")?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!(actions(&made.paths)?, [UNREADABLE]);
    made.paths.monotonic = just_before_the_interval;
    append(&made.paths.export, &format!("not json\n{}", weak_line()?.repeat(SHARE + 1)))?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!((count(&made.paths, UNREADABLE)?, count(&made.paths, CUT)?), (1, 1));
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.malformed, 0);
    made.paths.monotonic = at_the_interval;
    poll_with(&mut made, &SourceSettings::default(), LINE_LIMIT)?;
    assert_eq!(count(&made.paths, UNREADABLE)?, 1);
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!((count(&made.paths, UNREADABLE)?, count(&made.paths, CUT)?), (LEN_TWO, 1));
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!(count(&made.paths, UNREADABLE)?, LEN_TWO);
    Ok(())
}


#[test]
fn a_cause_met_with_a_full_spool_is_told_once_when_there_is_room() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let settings = SourceSettings {
        max_spool_bytes: OTHER_BYTES,
        ..watched()?
    };
    fs::write(&made.paths.sending, "x".repeat(OTHER_BYTES as usize))?;
    fill_lane(&made.paths.spool, &TETRAGON_LANE, OTHER_BYTES)?;
    append(&made.paths.export, &format!("{EXEC}\n"))?;
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.stop, Stop::Full);
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.stop, Stop::Full);
    assert!(!made.paths.spool.exists());
    fs::remove_file(&made.paths.sending)?;
    empty_all(&made.paths.spool)?;
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.spooled, 1);
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!(actions(&made.paths)?, [FULL]);
    fs::remove_file(&made.paths.spool)?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert!(!made.paths.spool.exists());
    Ok(())
}


#[test]
fn an_owed_word_reaches_the_spool_while_the_lane_of_the_export_is_at_its_share() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let settings = watched()?;
    fill_lane(&made.paths.spool, &TETRAGON_LANE, export_share(settings.max_spool_bytes))?;
    append(&made.paths.export, &format!("{EXEC}\n"))?;
    let report = poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!((report.stop, report.spooled), (Stop::Full, 0));
    assert_eq!(actions(&made.paths)?, [FULL]);
    Ok(())
}


#[test]
fn a_poll_stops_at_the_share_of_the_export_and_goes_on_from_there_with_nothing_lost() -> TestResult {
    let _log = scoped_logging();
    let mut probe = setup()?;
    append(&probe.paths.export, &format!("{EXEC}\n"))?;
    poll_with(&mut probe, &SourceSettings::default(), LINE_LIMIT)?;
    let width = fs::metadata(&probe.paths.spool)?.len();
    let settings = SourceSettings {
        max_spool_bytes: (LEN_TWO as u64 * width + 1) * SHARE_DIVISOR,
        ..SourceSettings::default()
    };
    let mut made = setup()?;
    fill_the_others(&made.paths.spool, &TETRAGON_LANE, settings.max_spool_bytes)?;
    append(&made.paths.export, &format!("{EXEC}\n").repeat(SHARE))?;
    fs::write(&made.paths.sending, "x".repeat(settings.max_spool_bytes as usize))?;
    let refused = |paths: &Paths| paths.lock.lock().lanes.get("tetragon").map(|state| state.refused);
    let first = poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!(
        (first.spooled, first.stop, refused(&made.paths)),
        (LEN_TWO as u64 + 1, Stop::Full, Some(1))
    );
    let stuck = poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!((stuck.spooled, stuck.stop, refused(&made.paths)), (0, Stop::Full, Some(LEN_TWO as u64)));
    let offset = made.follower.cursor.offset;
    assert_eq!(offset, (LEN_TWO as u64 + 1) * (EXEC.len() as u64 + 1));
    let mut seen = 0;
    for _ in 0..SHARE {
        seen += waiting_text(&made.paths.spool)?.lines().count();
        empty_all(&made.paths.spool)?;
        poll_with(&mut made, &settings, LINE_LIMIT)?;
    }
    assert_eq!(seen, SHARE);
    Ok(())
}


/// Each poll fills the spool again while the reader catches up: the record is written before the reading, or it would wait for the end of the backlog.
#[test]
fn a_backlog_that_fills_every_freed_spool_does_not_hold_the_record_back() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let mut probe = fixture()?;
    append(&probe.paths.export, &format!("{EXEC}\n"))?;
    poll_with(&mut probe, &watched()?, LINE_LIMIT)?;
    let settings = SourceSettings {
        max_spool_bytes: fs::metadata(&probe.paths.spool)?.len() + 1,
        ..watched()?
    };
    append(&made.paths.export, &format!("{EXEC}\n").repeat(ORDINARY_LINES))?;
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.stop, Stop::Full);
    assert!(actions(&made.paths)?.is_empty());
    fs::remove_file(&made.paths.spool)?;
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.stop, Stop::Full);
    assert_eq!(actions(&made.paths)?, [FULL]);
    Ok(())
}


#[test]
fn a_cause_without_room_neither_refuses_the_lines_nor_stops_the_cursor() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let settings = SourceSettings {
        max_spool_bytes: 1,
        ..watched()?
    };
    append(&made.paths.export, &format!("not json\n{EXEC}\n{EXEC}\n"))?;
    let first = poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!((first.spooled, first.stop), (1, Stop::Full));
    let offset = ("not json\n".len() + EXEC.len() + 1) as u64;
    assert_eq!(read_cursor(&made.state, &made.paths.cursor_file)?.offset, offset);
    assert!(actions(&made.paths)?.is_empty());
    fs::remove_file(&made.paths.spool)?;
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.spooled, 1);
    assert_eq!(
        read_cursor(&made.state, &made.paths.cursor_file)?.offset,
        fs::metadata(&made.paths.export)?.len()
    );
    Ok(())
}


#[test]
fn a_record_that_cannot_be_written_leaves_the_saved_cursor_and_is_told_later() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let settings = watched()?;
    append(&made.paths.export, &format!("{EXEC}\n"))?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    let before = read_cursor(&made.state, &made.paths.cursor_file)?;
    let good = made.paths.spool.clone();
    made.paths.spool = made.dir.path().join("absent").join("spool");
    append(&made.paths.export, "not json\n")?;
    assert!(poll_with(&mut made, &settings, LINE_LIMIT).is_err());
    assert_eq!(read_cursor(&made.state, &made.paths.cursor_file)?, before);
    made.paths.spool = good;
    let mut again = restarted(&made.state, &made.paths)?;
    std::mem::swap(&mut made.follower, &mut again);
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!(actions(&made.paths)?, [UNREADABLE]);
    std::mem::swap(&mut made.follower, &mut again);
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!(actions(&made.paths)?, [UNREADABLE, UNREADABLE]);
    Ok(())
}


#[test]
fn ten_thousand_ordinary_lines_owe_nothing() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    append(&made.paths.export, &format!("{EXEC}\n").repeat(ORDINARY_LINES + 1))?;
    assert_eq!(poll_with(&mut made, &watched()?, LINE_LIMIT)?.stop, Stop::Capped);
    assert_eq!(poll_with(&mut made, &watched()?, LINE_LIMIT)?.spooled, 1);
    assert!(actions(&made.paths)?.is_empty());
    Ok(())
}


/// The path of a rotated file beside the export file, named as the sensor names it.
fn backup(made: &Setup, stamp: &str) -> PathBuf {
    made.paths.export.with_file_name(format!("export-{stamp}.json"))
}


fn set_time(path: &Path, seconds: u64, nanos: u32) -> std::io::Result<()> {
    File::options()
        .write(true)
        .open(path)?
        .set_modified(SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos))
}


const LAST_WRITE: u64 = 1_000_000;


const LAST_NANOS: u32 = 500;


/// Follows a file, then rotates it once: its last write is at `LAST_WRITE` and `LAST_NANOS`.
fn rotated_once() -> Result<Setup, Box<dyn std::error::Error>> {
    let mut made = fixture()?;
    append(&made.paths.export, &format!("{EXEC}\n"))?;
    poll_with(&mut made, &watched()?, LINE_LIMIT)?;
    assert!(actions(&made.paths)?.is_empty());
    fs::rename(&made.paths.export, backup(&made, "a"))?;
    set_time(&backup(&made, "a"), LAST_WRITE, LAST_NANOS)?;
    append(&made.paths.export, &format!("{EXEC}\n"))?;
    Ok(made)
}


fn told_after_the_switch(mut made: Setup, step: StepFn) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let report = poll_stepped(&mut made.follower, &made.state, &made.paths, &watched()?, LINE_LIMIT, step)?;
    assert!(report.rotated);
    actions(&made.paths)
}


fn no_change(_paths: &Paths) {}


#[test]
fn one_rotation_owes_nothing_whatever_else_the_directory_holds() -> TestResult {
    let _log = scoped_logging();
    assert!(told_after_the_switch(rotated_once()?, no_change)?.is_empty());
    let made = rotated_once()?;
    fs::write(backup(&made, "old"), "")?;
    set_time(&backup(&made, "old"), LAST_WRITE, LAST_NANOS - 1)?;
    fs::write(backup(&made, "older"), "")?;
    set_time(&backup(&made, "older"), LAST_WRITE - 1, LAST_NANOS + 1)?;
    fs::write(made.paths.export.with_file_name("other-b.json"), "")?;
    fs::write(made.paths.export.with_file_name("exports.json"), "")?;
    symlink(made.paths.export.with_file_name("other-b.json"), backup(&made, "link"))?;
    assert!(Command::new("mkfifo").arg(backup(&made, "fifo")).status()?.success());
    fs::create_dir(backup(&made, "directory"))?;
    assert!(told_after_the_switch(made, no_change)?.is_empty());
    Ok(())
}


#[test]
fn a_rotated_file_never_opened_is_told() -> TestResult {
    let _log = scoped_logging();
    for (seconds, nanos) in [(LAST_WRITE + 1, 0), (LAST_WRITE, LAST_NANOS + 1), (LAST_WRITE, LAST_NANOS)] {
        let made = rotated_once()?;
        fs::write(backup(&made, "b"), "")?;
        set_time(&backup(&made, "b"), seconds, nanos)?;
        assert_eq!(told_after_the_switch(made, no_change)?, [MISSED], "{seconds} {nanos}");
    }
    let mut unwatched = rotated_once()?;
    fs::write(backup(&unwatched, "b"), "")?;
    assert!(poll_with(&mut unwatched, &SourceSettings::default(), LINE_LIMIT)?.rotated);
    assert!(actions(&unwatched.paths)?.is_empty());
    Ok(())
}


#[test]
fn a_missed_file_is_told_before_the_cursor_of_the_new_one_is_saved() -> TestResult {
    let _log = scoped_logging();
    let settings = watched()?;
    let mut made = rotated_once()?;
    fs::write(backup(&made, "b"), "")?;
    let old = read_cursor(&made.state, &made.paths.cursor_file)?;
    let good = made.paths.spool.clone();
    made.paths.spool = made.dir.path().join("absent").join("spool");
    assert!(poll_with(&mut made, &settings, LINE_LIMIT).is_err());
    assert_eq!(read_cursor(&made.state, &made.paths.cursor_file)?, old);
    made.paths.spool = good;
    made.follower = restarted(&made.state, &made.paths)?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!(actions(&made.paths)?, [MISSED]);
    Ok(())
}


fn rotate_again(paths: &Paths) {
    fs::rename(&paths.export, paths.export.with_file_name("export-late.json"))
        .and_then(|()| fs::write(&paths.export, ""))
        .inspect_err(|error| tracing::warn!(%error, "test step failed"))
        .ok();
}


#[test]
fn the_new_file_rotated_while_the_old_one_is_drained_is_not_missed() -> TestResult {
    let _log = scoped_logging();
    let mut made = rotated_once()?;
    let settings = watched()?;
    let report = poll_stepped(&mut made.follower, &made.state, &made.paths, &settings, LINE_LIMIT, rotate_again)?;
    assert!(report.rotated && made.paths.export.with_file_name("export-late.json").exists());
    assert!(actions(&made.paths)?.is_empty());
    let next = poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!((next.rotated, next.spooled), (true, 1));
    assert!(actions(&made.paths)?.is_empty());
    Ok(())
}


#[test]
fn a_directory_with_more_entries_than_the_bound_is_told() -> TestResult {
    let _log = scoped_logging();
    for (entries, told) in [(ENTRY_BOUND, 0), (ENTRY_BOUND + 1, 1)] {
        let made = rotated_once()?;
        let exports = made.paths.export.with_file_name("");
        (fs::read_dir(&exports)?.count()..entries).try_for_each(|index| fs::write(exports.join(format!("other-{index}")), ""))?;
        assert_eq!(told_after_the_switch(made, no_change)?, vec![MISSED; told], "{entries}");
    }
    Ok(())
}


fn hide_the_directory(paths: &Paths) {
    fs::rename(paths.export.with_file_name(""), paths.cursor_file.with_file_name("gone"))
        .inspect_err(|error| tracing::warn!(%error, "test step failed"))
        .ok();
}


#[test]
fn a_directory_that_cannot_be_listed_is_told_and_logged() -> TestResult {
    let made = rotated_once()?;
    let mut told = Vec::new();
    let text = captured_logs(|| {
        told = told_after_the_switch(made, hide_the_directory)
            .inspect_err(|error| tracing::error!(%error, "poll failed"))
            .unwrap_or_else(|_| Vec::new());
    })?;
    assert_eq!(told, [MISSED]);
    assert!(text.contains("WARN") && text.contains("export directory not listed"), "{text}");
    Ok(())
}


#[test]
fn a_file_replaced_while_the_agent_was_down_is_told_before_the_cursor_moves() -> TestResult {
    let _log = scoped_logging();
    let settings = watched()?;
    let mut made = rotated_once()?;
    let old = read_cursor(&made.state, &made.paths.cursor_file)?;
    made.follower = restarted(&made.state, &made.paths)?;
    let good = made.paths.spool.clone();
    fs::remove_file(&good)?;
    fs::write(&made.paths.export, "")?;
    made.paths.spool = made.dir.path().join("absent").join("spool");
    assert!(poll_with(&mut made, &settings, LINE_LIMIT).is_err());
    assert_eq!(read_cursor(&made.state, &made.paths.cursor_file)?, old);
    made.paths.spool = good;
    made.follower = restarted(&made.state, &made.paths)?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    assert_eq!(actions(&made.paths)?, [MISSED]);
    assert_eq!(
        read_cursor(&made.state, &made.paths.cursor_file)?.ino,
        fs::metadata(&made.paths.export)?.ino()
    );
    Ok(())
}


#[test]
fn a_first_start_or_a_restart_on_the_same_file_owes_nothing() -> TestResult {
    let _log = scoped_logging();
    let settings = watched()?;
    let mut made = fixture()?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    fs::write(backup(&made, "b"), "")?;
    append(&made.paths.export, &format!("{EXEC}\n"))?;
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.spooled, 1);
    made.follower = restarted(&made.state, &made.paths)?;
    assert_ne!(made.follower.cursor, Cursor::default());
    assert_eq!(poll_with(&mut made, &settings, LINE_LIMIT)?.spooled, 0);
    assert!(actions(&made.paths)?.is_empty());
    let mut unwatched = rotated_once()?;
    unwatched.follower = restarted(&unwatched.state, &unwatched.paths)?;
    poll_with(&mut unwatched, &SourceSettings::default(), LINE_LIMIT)?;
    poll_with(&mut unwatched, &settings, LINE_LIMIT)?;
    assert!(actions(&unwatched.paths)?.is_empty());
    Ok(())
}


#[test]
fn a_truncated_file_is_told() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    let settings = watched()?;
    append(&made.paths.export, &format!("{EXEC}\n{EXEC}\n"))?;
    poll_with(&mut made, &settings, LINE_LIMIT)?;
    fs::write(&made.paths.export, format!("{EXEC}\n"))?;
    assert!(poll_with(&mut made, &settings, LINE_LIMIT)?.truncated);
    assert_eq!(actions(&made.paths)?, [MISSED]);
    Ok(())
}


/// The expected lines were written by the `normalise` example of `ecs-normalise`, not by this crate.
#[test]
fn without_a_plan_the_spool_is_the_saved_one_byte_for_byte() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    append(&made.paths.export, MIXED_LINES)?;
    poll_with(&mut made, &SourceSettings::default(), LINE_LIMIT)?;
    assert_eq!(fs::read_to_string(&made.paths.spool)?, MIXED_WITHOUT_PLAN);
    let mut planned = fixture()?;
    append(&planned.paths.export, MIXED_LINES)?;
    poll_with(&mut planned, &watched()?, LINE_LIMIT)?;
    assert_ne!(fs::read_to_string(&planned.paths.spool)?, MIXED_WITHOUT_PLAN);
    Ok(())
}


/// An entry that cannot be read, or that is gone when it is looked at, is an error: `backup_missed` tells it as a possible loss.
#[test]
fn an_entry_that_cannot_be_read_or_looked_at_is_an_error() -> TestResult {
    let good = || Ok(c"tetragon-1.log".to_owned());
    assert_eq!(
        first_names([Ok(c".".to_owned()), good(), Ok(c"..".to_owned())].into_iter()),
        Ok(vec![c"tetragon-1.log".to_owned()])
    );
    assert_eq!(first_names([good(), Err(Errno::IO)].into_iter()), Err(Errno::IO));
    let place = tempfile::tempdir()?;
    let directory = File::open(place.path())?;
    fs::write(place.path().join("tetragon-1.log"), "x")?;
    let names = [c"tetragon-1.log".to_owned(), c"other".to_owned()];
    assert_eq!(stat_named(&directory, &names, b"tetragon-")?.len(), 1);
    assert_eq!(stat_named(&directory, &names, b"").err(), Some(Errno::NOENT));
    Ok(())
}


#[test]
fn a_cut_record_at_the_end_of_a_poll_is_not_read_again() -> TestResult {
    let _log = scoped_logging();
    let mut made = fixture()?;
    append(&made.paths.export, &weak_line()?.repeat(FLOOD))?;
    assert_eq!(poll_with(&mut made, &watched()?, LINE_LIMIT)?.fim_cut as usize, FLOOD - SHARE);
    assert_eq!(made.follower.cursor.offset, fs::metadata(&made.paths.export)?.len());
    let next = poll_with(&mut made, &watched()?, LINE_LIMIT)?;
    assert_eq!((next.fim, next.fim_cut), (0, 0));
    Ok(())
}


#[test]
fn each_line_of_a_pass_is_numbered() -> TestResult {
    let settings = watched()?;
    let context = PassContext {
        settings: &settings,
        line_limit: LINE_LIMIT,
        host: None,
        look: nothing_there,
    };
    let empty = Pass {
        lines: Vec::new(),
        offset: 0,
        pending: 0,
        line_number: 0,
        skipping: false,
        report: Report::default(),
        dedup: DedupTable::default(),
    };
    assert_eq!(process_line(empty, EXEC.as_bytes().to_vec(), 1, &context)?.line_number, 1);
    Ok(())
}
