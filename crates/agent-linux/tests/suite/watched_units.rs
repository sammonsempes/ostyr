use crate::run::write_files;
use crate::support::{captured_logs, lines, scoped_logging, unused_root, LEN_THREE, LEN_TWO};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::app::{production_injected, run_linux_with};
use agent_linux::error::SensorError;
use agent_linux::model::{LinuxFile, SourceSettings, UnitAnswer, UnitMemory, UnitState, UnitsEnv, WatchedUnit};
use agent_linux::settings::{add_units_subscriber, open_settings_engine, settings_loader, settings_state, validate_file};
use agent_linux::types::{RunFn, RunFuture, SharedSource, SharedUnits, SpoolLock};
use agent_linux::watched_units::{
    invalid_watched_units, is_unit_name, look_arguments, look_at, parse_answer, run_units, unit_line, units_of, MAX_UNIT_BYTES, MAX_WATCHED_UNITS,
};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadOutcome};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const MINUTE: u64 = 60;


const DAY: u64 = 86_400;


const DAYS: u64 = 3;


const MINUTES_IN_A_DAY: usize = 1_440;


const FIVE_ROUNDS: u64 = 5;


const LOOKS_OF_A_JOB: u64 = 10;


const HUGE_ANSWER: usize = 5_000;


const ENVELOPE_LIMIT: usize = 1_000_000;


const ONE_LINE_OF_SPOOL: u64 = 10;


const UPS_IN_FIFTEEN: usize = 10;


const SYSTEMS: usize = 8;


const SPENT_SECONDS: u64 = 7;


const STATE_WORDS: [(&str, bool); 8] = [
    ("active", true),
    ("reloading", true),
    ("refreshing", true),
    ("inactive", false),
    ("failed", false),
    ("deactivating", false),
    ("activating", false),
    ("maintenance", false),
];


fn said(name: &str, active: &str, kind: &str) -> RunFuture {
    let answer = if name.ends_with(".timer") {
        format!("LoadState=loaded\nActiveState={active}\n")
    } else {
        format!("Type={kind}\nLoadState=loaded\nActiveState={active}\n")
    };
    Box::pin(async move { Ok(answer) })
}


fn name_in(arguments: &[String]) -> String {
    arguments.last().map_or_else(String::new, String::clone)
}


fn up(_: PathBuf, arguments: Vec<String>) -> RunFuture {
    said(&name_in(&arguments), "active", "simple")
}


fn down(_: PathBuf, arguments: Vec<String>) -> RunFuture {
    said(&name_in(&arguments), "inactive", "simple")
}


fn ended(_: PathBuf, arguments: Vec<String>) -> RunFuture {
    said(&name_in(&arguments), "inactive", "oneshot")
}


fn broken(_: PathBuf, _: Vec<String>) -> RunFuture {
    Box::pin(async { Err(SensorError::Timeout) })
}


fn told(program: PathBuf, arguments: Vec<String>) -> RunFuture {
    tracing::info!(program = ?program, arguments = ?arguments, "asked");
    down(program, arguments)
}


struct Rig {
    dir: TempDir,
    env: UnitsEnv,
    unit: WatchedUnit,
}


fn unit(name: &str, suricata: bool) -> WatchedUnit {
    WatchedUnit {
        name: name.to_owned(),
        suricata,
    }
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let env = UnitsEnv {
        run: up,
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        lock: SpoolLock::default(),
        spawn: spawn_named,
        host: Some("pc-1".to_owned()),
    };
    Ok(Rig {
        dir,
        env,
        unit: unit("backup.service", false),
    })
}


fn runner_of(look: char) -> RunFn {
    match look {
        'u' => up,
        'd' => down,
        'o' => ended,
        _ => broken,
    }
}


/// One look a minute for each letter: up, down, ended job, or anything else for an answer that failed.
async fn looks(rig: &Rig, start: UnitMemory, script: &str, from: u64) -> Result<UnitMemory, Box<dyn std::error::Error>> {
    let mut memory = start;
    for (index, look) in script.chars().enumerate() {
        let env = Arc::new(UnitsEnv {
            run: runner_of(look),
            ..rig.env.clone()
        });
        let now = from + MINUTE * u64::try_from(index)?;
        memory = look_at(&env, &rig.unit, memory, SourceSettings::default().max_spool_bytes, now).await?;
    }
    Ok(memory)
}


fn words(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if rig.env.spool.exists() {
        lines(&rig.env.spool)?
            .iter()
            .map(|line| {
                let event: Value = serde_json::from_str(line)?;
                Ok(event.pointer("/event/action").and_then(Value::as_str).ok_or("no action")?.to_owned())
            })
            .collect()
    } else {
        Ok(Vec::new())
    }
}


/// The words told by a fresh watch after these looks, without what their dataset has in common.
async fn after(script: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let rig = rig()?;
    looks(&rig, UnitMemory::default(), script, 0).await?;
    Ok(words(&rig)?.iter().map(|word| word.replace("watched_unit_", "")).collect())
}


#[tokio::test]
async fn stopped_is_told_at_the_fifth_look_down_among_the_last_fifteen() -> TestResult {
    assert!(after("dddd").await?.is_empty());
    assert_eq!(after("ddddd").await?, ["stopped"]);
    assert_eq!(after("dddddddd").await?, ["stopped"]);
    assert_eq!(after("dduddud").await?, ["stopped"]);
    let spread = |ups: usize| format!("dddd{}d", "u".repeat(ups));
    assert_eq!(after(&spread(UPS_IN_FIFTEEN)).await?, ["stopped"]);
    assert!(after(&spread(UPS_IN_FIFTEEN + 1)).await?.is_empty());
    Ok(())
}


#[tokio::test]
async fn running_is_told_once_after_five_looks_up_in_a_row_and_only_after_another_word() -> TestResult {
    assert!(after("uuuuuuuuuuuuuuuu").await?.is_empty());
    assert_eq!(after("ddddduuuu").await?, ["stopped"]);
    assert_eq!(after("ddddduuuuu").await?, ["stopped", "running"]);
    assert_eq!(after("ddddduuuuuuuuuuuu").await?, ["stopped", "running"]);
    assert_eq!(after("ddddduuuuduuuu").await?, ["stopped"]);
    assert_eq!(after("ddddduuuuuuddddu").await?, ["stopped", "running"]);
    assert_eq!(after("ddddduuuuuddddd").await?, ["stopped", "running", "stopped"]);
    Ok(())
}


#[tokio::test]
async fn an_unknown_look_neither_adds_nor_clears_and_five_in_a_row_are_told() -> TestResult {
    assert!(after("dd?dd").await?.is_empty());
    assert_eq!(after("dd??d?dd").await?, ["stopped"]);
    assert_eq!(after("ddddduuu?uu").await?, ["stopped", "running"]);
    assert!(after("????u????d????").await?.is_empty());
    assert_eq!(after("?????").await?, ["unknown"]);
    assert_eq!(after("????????").await?, ["unknown"]);
    assert_eq!(after("?????uuuuu").await?, ["unknown", "running"]);
    assert_eq!(after("ddddd?????d").await?, ["stopped", "unknown", "stopped"]);
    assert_eq!(after("uuuuu?????").await?, ["unknown"]);
    Ok(())
}


#[tokio::test]
async fn a_unit_down_for_days_is_told_at_once_then_once_a_day() -> TestResult {
    for (look, word) in [("d", "watched_unit_stopped"), ("?", "watched_unit_unknown")] {
        let rig = rig()?;
        let mut memory = UnitMemory::default();
        for day in 0..DAYS {
            memory = looks(&rig, memory, &look.repeat(MINUTES_IN_A_DAY), day * DAY).await?;
        }
        memory = looks(&rig, memory, &look.repeat(LEN_THREE), DAYS * DAY).await?;
        assert_eq!(words(&rig)?, vec![word; LEN_THREE]);
        looks(&rig, memory, &look.repeat(LEN_TWO), DAYS * DAY + LEN_THREE as u64 * MINUTE).await?;
        assert_eq!(words(&rig)?, vec![word; LEN_THREE + 1]);
    }
    let back = rig()?;
    let memory = looks(&back, UnitMemory::default(), "ddddduuuuu", 0).await?;
    looks(&back, memory, "u", DAYS * DAY).await?;
    assert_eq!(words(&back)?.len(), LEN_TWO);
    Ok(())
}


#[tokio::test]
async fn a_line_the_spool_has_no_room_for_is_sent_at_the_next_look() -> TestResult {
    let rig = rig()?;
    let env = Arc::new(UnitsEnv {
        run: down,
        ..rig.env.clone()
    });
    let before = looks(&rig, UnitMemory::default(), "dddd", 0).await?;
    let refused = look_at(&env, &rig.unit, before, ONE_LINE_OF_SPOOL, 0).await?;
    assert_eq!(refused.told, None);
    assert!(words(&rig)?.is_empty());
    let sent = look_at(&env, &rig.unit, refused, SourceSettings::default().max_spool_bytes, MINUTE).await?;
    assert_eq!(sent.told, Some((UnitState::Stopped, MINUTE)));
    assert_eq!(words(&rig)?, ["watched_unit_stopped"]);
    Ok(())
}


#[tokio::test]
async fn a_refused_thread_keeps_the_line_owed_and_a_failing_spool_ends_the_watch() -> TestResult {
    let rig = rig()?;
    let refused = Arc::new(UnitsEnv {
        run: down,
        spawn: crate::spawn::refuse,
        ..rig.env.clone()
    });
    let before = looks(&rig, UnitMemory::default(), "dddd", 0).await?;
    assert_eq!(look_at(&refused, &rig.unit, before, u64::MAX, 0).await?.told, None);
    fs::create_dir(rig.dir.path().join("spool"))?;
    let failing = Arc::new(UnitsEnv {
        run: down,
        ..rig.env.clone()
    });
    assert!(look_at(&failing, &rig.unit, before, u64::MAX, 0).await.is_err());
    Ok(())
}


#[test]
fn a_job_that_runs_and_ends_gives_no_line_and_one_hint() -> TestResult {
    let watched: SharedUnits = Arc::new(ArcSwap::from_pointee(vec![unit("backup.service", false)]));
    let (told, logs) = rounds_logged(ended, &watched, LOOKS_OF_A_JOB)?;
    assert!(told.is_empty(), "{told:?}");
    assert_eq!(logs.matches("watch its timer instead").count(), 1, "{logs}");
    Ok(())
}


#[tokio::test]
async fn an_ended_job_neither_adds_to_the_looks_down_nor_clears_them() -> TestResult {
    assert!(after("ddoodd").await?.is_empty());
    assert_eq!(after("ddddod").await?, ["stopped"]);
    assert!(after("????o????").await?.is_empty());
    Ok(())
}


#[test]
fn each_state_word_runs_or_does_not_and_another_is_unknown() -> TestResult {
    for (word, running) in STATE_WORDS {
        let service = format!("Type=notify\nLoadState=loaded\nActiveState={word}\n");
        assert_eq!(
            parse_answer("a.service", &service),
            Some(UnitAnswer { running, oneshot: false }),
            "{word}"
        );
        let timer = format!("ActiveState={word}\nLoadState=loaded\n");
        assert_eq!(parse_answer("a.timer", &timer), Some(UnitAnswer { running, oneshot: false }), "{word}");
    }
    let oneshot = "Type=oneshot\nLoadState=loaded\nActiveState=inactive\n";
    assert_eq!(
        parse_answer("a.service", oneshot),
        Some(UnitAnswer {
            running: false,
            oneshot: true
        })
    );
    Ok(())
}


#[test]
fn an_answer_that_is_not_the_keys_asked_is_unknown() -> TestResult {
    let long = "a".repeat(HUGE_ANSWER);
    for text in [
        String::new(),
        "\n".to_owned(),
        "Type=simple\nLoadState=loaded\nActiveState=active".to_owned(),
        "LoadState=loaded\nActiveState=active\n".to_owned(),
        "Type=simple\nLoadState=loaded\nActiveState=active\nId=a\n".to_owned(),
        "Type=simple\nId=loaded\nActiveState=active\n".to_owned(),
        "Type=simple\nActiveState=active\nActiveState=active\n".to_owned(),
        "Type=simple\nLoadState=loaded\nActiveState=active\nActiveState=active\n".to_owned(),
        "Type=simple\nLoadState=loaded\nActiveState\n".to_owned(),
        "Type=simple\nLoadState=loaded\nActiveState=activated\n".to_owned(),
        "Type=simple\nLoadState=loaded\nActiveState=\n".to_owned(),
        "Type=simple\nLoadState=Loaded\nActiveState=active\n".to_owned(),
        "Type=a b\nLoadState=loaded\nActiveState=active\n".to_owned(),
        format!("Type=simple\nLoadState={long}\nActiveState=active\n"),
        format!("Type={long}\nLoadState=loaded\nActiveState=active\n"),
    ] {
        assert_eq!(parse_answer("a.service", &text), None, "{text}");
    }
    assert_eq!(parse_answer("a.timer", "Type=simple\nLoadState=loaded\nActiveState=active\n"), None);
    assert_eq!(parse_answer("a.timer", "ActiveState=active\nActiveState=active\n"), None);
    Ok(())
}


#[test]
fn the_answers_of_eight_systems_are_read() -> TestResult {
    let table = include_str!("../fixtures/units/systemctl-show.tsv");
    let mut systems = Vec::new();
    for row in table.lines() {
        let mut fields = row.split('\t');
        let (system, name, code) = (
            fields.next().ok_or("no system")?,
            fields.next().ok_or("no name")?,
            fields.next().ok_or("no code")?,
        );
        let answer = fields.map(|line| format!("{line}\n")).collect::<String>();
        let expected = UnitAnswer {
            running: matches!(name, "zz-run.service" | "zz-oneremain.service" | "zz-on.timer"),
            oneshot: matches!(name, "zz-one.service" | "zz-oneremain.service"),
        };
        assert_eq!((parse_answer(name, &answer), code), (Some(expected), "0"), "{system} {name}");
        systems.push(system);
    }
    systems.dedup();
    assert_eq!(systems.len(), SYSTEMS);
    Ok(())
}


#[test]
fn the_question_is_asked_byte_for_byte() -> TestResult {
    assert_eq!(
        look_arguments("a@b.timer"),
        [
            "show",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=Type",
            "--",
            "a@b.timer"
        ]
    );
    let watched: SharedUnits = Arc::new(ArcSwap::from_pointee(vec![unit("s.service", true), unit("b.timer", false)]));
    let logs = rounds_logged(told, &watched, 1)?.1;
    let asked: Vec<&str> = logs
        .lines()
        .filter_map(|line| line.split_once("asked program="))
        .map(|(_, rest)| rest)
        .collect();
    let question = |name: &str| {
        format!(
            "\"/usr/bin/systemctl\" arguments=[\"show\", \"--property=LoadState\", \"--property=ActiveState\", \"--property=Type\", \"--\", \"{name}\"]"
        )
    };
    assert_eq!(asked, [question("s.service"), question("b.timer")]);
    Ok(())
}


/// The production loop on a runtime of this thread, with a clock that moves with its pauses only; the lines spooled and what was logged.
fn rounds_logged(run: RunFn, watched: &SharedUnits, rounds: u64) -> Result<(Vec<String>, String), Box<dyn std::error::Error>> {
    let rig = rig()?;
    let env = Arc::new(UnitsEnv { run, ..rig.env.clone() });
    let source: SharedSource = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let clock = Arc::new(AtomicU64::new(0));
    let moved = Arc::clone(&clock);
    let pause = move |delay: Duration| -> PauseFuture {
        moved.fetch_add(delay.as_secs(), Ordering::SeqCst);
        Box::pin(async {})
    };
    let monotonic = move || clock.load(Ordering::SeqCst);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let mut outcome = Ok(());
    let logs = captured_logs(|| {
        outcome = runtime.block_on(run_units(watched, &source, &env, rounds, &pause, &monotonic));
    })?;
    outcome?;
    Ok((words(&rig)?, logs))
}


#[test]
fn a_unit_off_the_list_is_forgotten_and_the_others_keep_their_looks() -> TestResult {
    let rig = rig()?;
    let kept = unit("kept.service", false);
    let gone = unit("gone.service", false);
    let watched: SharedUnits = Arc::new(ArcSwap::from_pointee(vec![kept.clone(), gone.clone()]));
    let env = Arc::new(UnitsEnv {
        run: down,
        ..rig.env.clone()
    });
    let source: SharedSource = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let (round, shared) = (AtomicU64::new(0), Arc::clone(&watched));
    let pause = move |_: Duration| -> PauseFuture {
        let done = round.fetch_add(1, Ordering::SeqCst) + 1;
        if done == FIVE_ROUNDS - 1 {
            shared.store(Arc::new(vec![kept.clone()]));
        } else if done == FIVE_ROUNDS {
            shared.store(Arc::new(vec![gone.clone(), kept.clone()]));
        }
        Box::pin(async {})
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(run_units(&watched, &source, &env, FIVE_ROUNDS + FIVE_ROUNDS - 1, &pause, &|| 0))?;
    let spooled = lines(&rig.env.spool)?;
    assert_eq!(spooled.len(), 1, "{spooled:?}");
    assert!(spooled.iter().all(|line| line.contains("kept.service")));
    Ok(())
}


#[test]
fn a_round_starts_a_minute_after_the_one_before_or_at_once_when_it_was_longer() -> TestResult {
    let rig = rig()?;
    let watched: SharedUnits = Arc::new(ArcSwap::from_pointee(vec![unit("a.service", false)]));
    let source: SharedSource = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    for (step, expected) in [(0, MINUTE), (SPENT_SECONDS, MINUTE - LEN_TWO as u64 * SPENT_SECONDS), (DAY, 0)] {
        let paused = Arc::new(AtomicU64::new(DAY));
        let (seen, reads) = (Arc::clone(&paused), AtomicU64::new(0));
        let pause = move |delay: Duration| -> PauseFuture {
            seen.store(delay.as_secs(), Ordering::SeqCst);
            Box::pin(async {})
        };
        let clock = move || step * reads.fetch_add(1, Ordering::SeqCst);
        runtime.block_on(run_units(&watched, &source, &Arc::new(rig.env.clone()), 1, &pause, &clock))?;
        assert_eq!(paused.load(Ordering::SeqCst), expected);
    }
    Ok(())
}


/// The bounds the task gives, in figures of their own: a test that reads them from the code follows any change.
const UNITS_ALLOWED: usize = 16;


const NAME_BYTES_ALLOWED: usize = 128;


#[test]
fn the_bounds_of_the_list_are_those_of_the_guide() -> TestResult {
    assert_eq!((MAX_WATCHED_UNITS, MAX_UNIT_BYTES), (UNITS_ALLOWED, NAME_BYTES_ALLOWED));
    Ok(())
}


#[test]
fn a_name_is_a_short_list_of_bytes_and_a_service_or_a_timer() -> TestResult {
    let longest = format!("{}.service", "a".repeat(MAX_UNIT_BYTES - ".service".len()));
    for name in ["a.service", "home-backup.timer", "docker@1:x_y.service", "A9.timer", longest.as_str()] {
        assert!(is_unit_name(name), "{name}");
    }
    let too_long = format!("a{longest}");
    for name in [
        "",
        "-x.service",
        ".service",
        ".x.service",
        "a b.timer",
        "x.socket",
        "x.service ",
        "a/b.service",
        "../x.service",
        "x",
        "x.timer\n",
        "é.service",
        "a\\x2d.service",
        "$(id).timer",
        "x.Service",
        too_long.as_str(),
    ] {
        assert!(!is_unit_name(name), "{name}");
    }
    Ok(())
}


fn loaded(dir: &Path, text: &str) -> Result<LinuxFile, Box<dyn std::error::Error>> {
    let config = write_files(dir)?;
    let base = fs::read_to_string(&config)?;
    let path = dir.join("watched.yaml");
    fs::write(&path, format!("{base}{text}"))?;
    let file = settings_loader(path)()?;
    validate_file(&file)?;
    Ok(file)
}


#[test]
fn a_bad_list_is_refused_by_position_and_without_its_text() -> TestResult {
    let dir = tempdir()?;
    let list = |count: usize| (0..count).map(|index| format!("u{index}.timer")).collect::<Vec<_>>().join(", ");
    assert_eq!(
        loaded(dir.path(), &format!("watched_units: [{}]\n", list(MAX_WATCHED_UNITS)))?
            .watched_units
            .len(),
        MAX_WATCHED_UNITS
    );
    for (text, key, marker) in [
        (format!("watched_units: [{}]\n", list(MAX_WATCHED_UNITS + 1)), "watched_units", "u3"),
        ("watched_units: [a.timer, MARKER.socket]\n".to_owned(), "watched_units[1]", "MARKER"),
        ("watched_units: [a.timer, b.timer, a.timer]\n".to_owned(), "watched_units[2]", "a.timer"),
        ("watched_units: [suricata.service]\n".to_owned(), "watched_units[0]", "suricata.service"),
        ("suricata: {unit: MARKER.timer x}\n".to_owned(), "suricata.unit", "MARKER"),
        (
            "suricata: {unit: MARKER.service}\nwatched_units: [MARKER.service]\n".to_owned(),
            "watched_units[0]",
            "MARKER",
        ),
    ] {
        let error = loaded(dir.path(), &text).err().ok_or_else(|| format!("accepted: {text}"))?;
        let shown = error.to_string();
        assert!(shown.ends_with(key), "{shown}");
        assert!(!shown.contains(marker) && !format!("{error:?}").contains(marker), "{shown}");
    }
    assert!(loaded(dir.path(), "suricata: {unit: none}\nwatched_units: [suricata.service]\n").is_ok());
    let both = LinuxFile {
        watched_units: vec!["x".to_owned(); MAX_WATCHED_UNITS + 1],
        suricata: agent_linux::model::SuricataSettings {
            unit: String::new(),
            ..Default::default()
        },
        ..loaded(dir.path(), "")?
    };
    assert_eq!(invalid_watched_units(&both), ["suricata.unit", "watched_units"]);
    Ok(())
}


#[test]
fn suricata_is_watched_while_its_section_is_on_and_the_list_always() -> TestResult {
    let dir = tempdir()?;
    let units = |text: &str| loaded(dir.path(), text).map(|file| units_of(&file));
    assert_eq!(units("")?, []);
    assert_eq!(units("suricata: {enabled: true}\n")?, [unit("suricata.service", true)]);
    assert_eq!(
        units("suricata: {enabled: true, unit: none}\nwatched_units: [a.timer]\n")?,
        [unit("a.timer", false)]
    );
    assert_eq!(
        units("suricata: {enabled: true, unit: ids.service}\nwatched_units: [a.timer]\n")?,
        [unit("ids.service", true), unit("a.timer", false)]
    );
    assert_eq!(units("suricata: {unit: ids.service}\n")?, []);
    Ok(())
}


#[test]
fn the_list_is_live_reloaded_and_each_change_is_a_changed_setting() -> TestResult {
    let dir = tempdir()?;
    let base = fs::read_to_string(write_files(dir.path())?)?;
    let path = dir.path().join("watched.yaml");
    fs::write(&path, &base)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let (mut engine, ..) = open_settings_engine(
        path.clone(),
        shared_log_audit(&log),
        reload_context(&path, "agent_linux", "tenant", "reload"),
    )?;
    let watched = add_units_subscriber(&mut engine);
    assert_eq!(watched.load().as_ref(), &Vec::new());
    fs::write(&path, format!("{base}watched_units: [a.timer]\nsuricata: {{enabled: true}}\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let first = vec![unit("suricata.service", true), unit("a.timer", false)];
    assert_eq!(watched.load().as_ref(), &first);
    fs::write(&path, format!("{base}watched_units: [a.socket]\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(watched.load().as_ref(), &first);
    let state = settings_state(&loaded(dir.path(), "watched_units: [a.timer, b.timer]\nsuricata: {unit: none}\n")?);
    assert_eq!(state.get("agent_linux.watched_units").map(String::as_str), Some("a.timer,b.timer"));
    assert_eq!(state.get("agent_linux.suricata_unit").map(String::as_str), Some("none"));
    Ok(())
}


#[test]
fn each_of_the_six_lines_passes_the_check_of_the_store() -> TestResult {
    for (suricata, state, action) in [
        (true, UnitState::Stopped, "suricata_stopped"),
        (true, UnitState::Running, "suricata_running"),
        (true, UnitState::Unknown, "suricata_unknown"),
        (false, UnitState::Stopped, "watched_unit_stopped"),
        (false, UnitState::Running, "watched_unit_running"),
        (false, UnitState::Unknown, "watched_unit_unknown"),
    ] {
        let line = unit_line(&unit("a.service", suricata), state, "2026-12-27T10:00:00Z", Some("pc-1"));
        assert_eq!(
            serde_json::from_str::<Value>(&line)?,
            serde_json::json!({
                "@timestamp": "2026-12-27T10:00:00Z",
                "ecs": {"version": core_audit::ecs::ECS_VERSION},
                "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": "ostyr.watched_unit", "action": action},
                "service": {"name": "a.service"},
                "host": {"name": "pc-1", "hostname": "pc-1"},
            })
        );
        assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
    }
    Ok(())
}


#[tokio::test]
async fn the_running_agent_tells_a_stopped_suricata_and_a_stopped_unit() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let base = fs::read_to_string(&config)?;
    for (section, expected) in [
        (
            format!("suricata: {{enabled: false, eve_path: {}/absent}}\n", dir.path().display()),
            vec![],
        ),
        (
            format!(
                "suricata: {{enabled: true, eve_path: {}/absent}}\nwatched_units: [mine.timer]\n",
                dir.path().display()
            ),
            vec!["\"suricata_stopped\"", "\"watched_unit_stopped\""],
        ),
    ] {
        fs::write(&config, format!("{base}{section}"))?;
        run_linux_with(
            &config,
            FIVE_ROUNDS,
            &|_| Box::pin(async {}),
            down,
            std::future::pending(),
            production_injected(unused_root()),
        )
        .await?;
        let found = lines(&dir.path().join("spool"))?;
        let told: Vec<&String> = found.iter().filter(|line| line.contains("ostyr.watched_unit")).collect();
        assert_eq!(told.len(), expected.len(), "{told:?}");
        assert!(expected.iter().all(|word| told.iter().any(|line| line.contains(word))), "{told:?}");
    }
    Ok(())
}


#[tokio::test]
async fn the_watch_ends_with_the_agent() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let base = fs::read_to_string(&config)?;
    fs::write(&config, format!("{base}watched_units: [mine.timer]\n"))?;
    let looked = Arc::new(tokio::sync::Notify::new());
    let ended = Arc::clone(&looked);
    let pause = move |_: Duration| -> PauseFuture {
        looked.notify_one();
        Box::pin(std::future::pending())
    };
    let terminate = async move { ended.notified().await };
    let run = run_linux_with(&config, u64::MAX, &pause, up, terminate, production_injected(unused_root()));
    tokio::time::timeout(Duration::from_secs(MINUTE), run).await??;
    Ok(())
}
