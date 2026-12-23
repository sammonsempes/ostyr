use crate::types;
use crate::winget::support::Answer;
use agent_windows::envelope::{event_of, own_line, run_stamp, OwnLine};
use agent_windows::model::{PollEnv, RunEnd, RunRequest, MAX_EVENTS_PER_POLL, WEVTUTIL_PATH};
use agent_windows::round::{run_winget_step, RoundState, WingetHooks};
use agent_windows::settings::{Settings, MIN_SPOOL_BYTES};
use agent_windows::software::{parsed_software, software_failure_lines, software_full_line, software_line, software_summary_line, SoftwareFacts};
use agent_windows::winget::{failure_lines, parsed_lines, spool_full_line, summary_line, update_line, SummaryFacts};
use agent_windows::winget_find::{FindError, Located};
use agent_windows::{software, winget};
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use patch_inventory::model::{CliInventory, Update, WingetSkip};
use patch_inventory::winget_list::{Software, SoftwareList};
use serde_json::{json, Map, Value};
use siem_ingest::parse::check_message;
use siem_schema::column::ColumnType;
use siem_schema::schema::default_columns;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::iter::successors;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use types::TestResult;


const UPDATES: &[u8] = include_bytes!("../../../patch-inventory/tests/fixtures/winget-cli-en-two.txt");


const PROGRAMS: &[u8] = include_bytes!("../../../patch-inventory/tests/fixtures/winget-list-4col.bin");


const RUN_ID: u64 = 1_766_448_123;


const RUN_TIME: &str = "2025-12-23T00:02:03Z";


const LINE_LIMIT: usize = 524_288;


const VARIANT_CAP: usize = 64;


const NESTING_CAP: usize = 8;


const LAST_SECOND: u64 = 253_402_300_799;


const LOCK_ATTEMPTS: u32 = 10;


const EXIT_CODE: i32 = -1_978_335_157;


const FULL_COUNT: usize = 7;


const LONG_ID: usize = 128;


const STEP_LINES: usize = 7;


const SUMMARIES: usize = 2;


const TIGHT_SPOOL: u64 = 700;


const SKIPS: [WingetSkip; 6] = [
    WingetSkip::Malformed,
    WingetSkip::UnknownInstalledVersion,
    WingetSkip::Duplicate,
    WingetSkip::Truncated,
    WingetSkip::LineTooLong,
    WingetSkip::ControlCharacters,
];


const BUILDERS: [(&str, usize); 9] = [
    ("agent_log.rs", 1),
    ("defender_run.rs", 2),
    ("envelope.rs", 1),
    ("lines.rs", 3),
    ("metrics.rs", 1),
    ("policy.rs", 1),
    ("policy_change.rs", 2),
    ("update_confirm.rs", 1),
    ("update_install.rs", 1),
];


fn next(kind: OwnLine) -> Option<OwnLine> {
    match kind {
        OwnLine::Software => Some(OwnLine::SoftwareSummary),
        OwnLine::SoftwareSummary => Some(OwnLine::Updates),
        OwnLine::Updates => Some(OwnLine::UpdatesSummary),
        OwnLine::UpdatesSummary => None,
    }
}


fn dataset(kind: OwnLine) -> &'static str {
    match kind {
        OwnLine::Software => "ostyr.software",
        OwnLine::SoftwareSummary => "ostyr.software.summary",
        OwnLine::Updates => "ostyr.updates",
        OwnLine::UpdatesSummary => "ostyr.updates.summary",
    }
}


fn all_but_last(lines: Vec<String>) -> Vec<String> {
    let kept = lines.len().saturating_sub(1);
    lines.into_iter().take(kept).collect()
}


fn long_id() -> String {
    "A".repeat(LONG_ID)
}


fn software_samples() -> Vec<String> {
    let unversioned = Software {
        id: long_id(),
        version: None,
    };
    let mut lines = all_but_last(parsed_software(RUN_ID, LINE_LIMIT, PROGRAMS, 0).lines);
    lines.push(software_line(RUN_ID, &unversioned));
    lines
}


fn software_summary_samples() -> Vec<String> {
    let list = SoftwareList {
        items: Vec::new(),
        skipped: SKIPS.iter().map(|skip| (*skip, FULL_COUNT)).collect(),
        preamble_lines: FULL_COUNT,
        malformed_rows: vec![0, FULL_COUNT],
    };
    let full = SoftwareFacts {
        run_id: RUN_ID,
        outcome: software::OUTCOME_OK.to_owned(),
        count: FULL_COUNT,
        exit_code: Some(EXIT_CODE),
        truncated: FULL_COUNT,
        oversized: FULL_COUNT,
        preamble_lines: FULL_COUNT,
        skipped: software::skipped_map(&list),
        malformed_rows: list.malformed_rows,
    };
    let mut lines: Vec<String> = parsed_software(RUN_ID, LINE_LIMIT, PROGRAMS, 0)
        .lines
        .into_iter()
        .next_back()
        .into_iter()
        .collect();
    lines.push(software_summary_line(&full));
    lines.extend(software_failure_lines(RUN_ID, "exit_nonzero", Some(EXIT_CODE)).lines);
    lines.push(software_full_line(RUN_ID));
    lines
}


fn update_samples() -> Vec<String> {
    let bare = Update {
        tenant: "t".to_owned(),
        device_id: "d".to_owned(),
        package: long_id(),
        architecture: "any".to_owned(),
        installed_version: None,
        candidate_version: "9.9".to_owned(),
        origin: None,
        security: false,
        advisory_id: None,
        severity: None,
    };
    let mut lines = all_but_last(parsed_lines(RUN_ID, LINE_LIMIT, UPDATES, 0).lines);
    lines.push(update_line(RUN_ID, &bare));
    lines
}


fn update_summary_samples() -> Vec<String> {
    let inventory = CliInventory {
        updates: Vec::new(),
        skipped: SKIPS.iter().map(|skip| (*skip, FULL_COUNT)).collect(),
        preamble_lines: FULL_COUNT,
    };
    let full = SummaryFacts {
        run_id: RUN_ID,
        outcome: winget::OUTCOME_OK.to_owned(),
        count: FULL_COUNT,
        exit_code: Some(EXIT_CODE),
        truncated: FULL_COUNT,
        oversized: FULL_COUNT,
        preamble_lines: FULL_COUNT,
        skipped: winget::skipped_map(&inventory),
    };
    let mut lines: Vec<String> = parsed_lines(RUN_ID, LINE_LIMIT, UPDATES, 0)
        .lines
        .into_iter()
        .next_back()
        .into_iter()
        .collect();
    lines.push(summary_line(&full));
    lines.extend(failure_lines(RUN_ID, "exit_nonzero", Some(EXIT_CODE)).lines);
    lines.push(spool_full_line(RUN_ID));
    lines
}


fn samples(kind: OwnLine) -> Vec<String> {
    match kind {
        OwnLine::Software => software_samples(),
        OwnLine::SoftwareSummary => software_summary_samples(),
        OwnLine::Updates => update_samples(),
        OwnLine::UpdatesSummary => update_summary_samples(),
    }
}


fn kinds() -> Vec<OwnLine> {
    successors(Some(OwnLine::Software), |kind| next(*kind)).take(VARIANT_CAP).collect()
}


fn opened(name: String, value: Value) -> Vec<(String, Value)> {
    match value {
        Value::Object(map) => map
            .into_iter()
            .map(|(key, inner)| (if name.is_empty() { key } else { format!("{name}.{key}") }, inner))
            .collect(),
        other => vec![(name, other)],
    }
}


fn leaves(document: Value) -> Vec<(String, Value)> {
    (0..NESTING_CAP).fold(vec![(String::new(), document)], |level, _| {
        level.into_iter().flat_map(|(name, value)| opened(name, value)).collect()
    })
}


fn fits_column(column: ColumnType, value: &Value) -> bool {
    match column {
        ColumnType::Text | ColumnType::LowCardinalityText | ColumnType::Timestamp => value.is_string(),
        ColumnType::ArrayText | ColumnType::ArrayLowCardinalityText => value.as_array().is_some_and(|items| items.iter().all(Value::is_string)),
        ColumnType::UInt8 | ColumnType::UInt16 | ColumnType::UInt32 | ColumnType::UInt64 => value.is_u64() || value.is_boolean(),
        ColumnType::Int32 => value.is_i64(),
        _ => false,
    }
}


fn arrays_by_segment(fields: &[(String, Value)]) -> BTreeMap<String, BTreeSet<usize>> {
    fields.iter().fold(BTreeMap::new(), |mut lengths, (name, value)| {
        if let (Some(segment), Some(items)) = (name.split('.').next(), value.as_array()) {
            lengths.entry(segment.to_owned()).or_insert_with(BTreeSet::new).insert(items.len());
        }
        lengths
    })
}


fn judge_line(kind: OwnLine, line: &str) -> TestResult {
    assert!(!line.contains('\n'), "{line}");
    let taken = check_message(line.as_bytes(), LINE_LIMIT).map_err(|reason| format!("{reason}: {line}"))?;
    assert_eq!(taken, OffsetDateTime::from_unix_timestamp(i64::try_from(RUN_ID)?)?, "{line}");
    assert!(check_message(line.replace("\"@timestamp\"", "\"@time\"").as_bytes(), LINE_LIMIT).is_err());
    let parsed: Value = serde_json::from_str(line)?;
    assert_eq!(parsed.get("@timestamp"), Some(&json!(RUN_TIME)), "{line}");
    assert_eq!(parsed.pointer("/ecs/version"), Some(&json!("8.11")), "{line}");
    let event = json!({"kind": "state", "category": ["package"], "type": ["info"], "dataset": dataset(kind)});
    assert_eq!(parsed.get("event"), Some(&event), "{line}");
    let columns: BTreeMap<String, ColumnType> = default_columns().into_iter().map(|column| (column.name, column.column_type)).collect();
    let fields = leaves(parsed);
    fields.iter().try_for_each(|(name, value)| -> TestResult {
        let column = columns.get(name).ok_or_else(|| format!("no column {name}: {line}"))?;
        assert!(fits_column(*column, value), "{name} {value}: {line}");
        Ok(())
    })?;
    assert!(arrays_by_segment(&fields).values().all(|lengths| lengths.len() == 1), "{line}");
    Ok(())
}


#[test]
fn every_own_line_is_accepted_and_each_field_has_a_column_of_its_type() -> TestResult {
    let walked = kinds();
    assert!(walked.len() < VARIANT_CAP);
    walked.into_iter().try_for_each(|kind| -> TestResult {
        let lines = samples(kind);
        assert!(!lines.is_empty(), "{kind:?} has no sample line");
        lines.iter().try_for_each(|line| judge_line(kind, line))
    })
}


#[test]
fn the_walk_refuses_a_missing_column_a_wrong_type_and_unequal_arrays() -> TestResult {
    let nested = leaves(json!({"a": {"b": {"c": 1}}, "d": [1]}));
    assert_eq!(nested, vec![("a.b.c".to_owned(), json!(1)), ("d".to_owned(), json!([1]))]);
    assert!(!fits_column(ColumnType::Text, &json!(1)));
    assert!(!fits_column(ColumnType::UInt64, &json!("1")));
    assert!(!fits_column(ColumnType::UInt64, &json!(-1)));
    assert!(!fits_column(ColumnType::ArrayText, &json!([1])));
    assert!(!fits_column(ColumnType::ArrayText, &json!("a")));
    let unequal = leaves(json!({"event": {"category": ["a"], "type": []}}));
    assert_eq!(arrays_by_segment(&unequal).get("event").map(BTreeSet::len), Some(1 + 1));
    Ok(())
}


#[test]
fn no_file_but_the_envelope_builds_a_new_line_by_hand() -> TestResult {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let paths: Vec<PathBuf> = [source.clone(), source.join("bin")]
        .iter()
        .map(fs::read_dir)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .map(|entry| entry.map(|found| found.path()))
        .collect::<Result<Vec<_>, _>>()?;
    let files: Vec<(String, String)> = paths
        .into_iter()
        .filter(|path| path.is_file())
        .map(|path| {
            let name = path.file_name().ok_or("no file name")?.to_string_lossy().into_owned();
            Ok((name, fs::read_to_string(&path)?))
        })
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    let found: BTreeMap<&str, usize> = files
        .iter()
        .map(|(name, text)| (name.as_str(), text.matches("\"event\"").count()))
        .filter(|(_, count)| *count > 0)
        .collect();
    assert_eq!(found, BTreeMap::from(BUILDERS));
    let by_hand: Vec<&str> = files
        .iter()
        .filter(|(name, text)| name != "envelope.rs" && (text.contains("\"event.") || text.contains("\"@timestamp\"")))
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(by_hand.is_empty(), "{by_hand:?}");
    Ok(())
}


#[test]
fn the_envelope_wins_over_the_same_keys_in_the_fields() -> TestResult {
    let mut fields = Map::new();
    fields.insert("@timestamp".to_owned(), json!("1999-01-01T00:00:00Z"));
    fields.insert("ecs".to_owned(), json!({"version": "0", "extra": 1}));
    fields.insert("event".to_owned(), json!({"kind": "alert", "id": "forged"}));
    fields.insert("package".to_owned(), json!({"name": "A.B"}));
    let parsed: Value = serde_json::from_str(&own_line(OwnLine::Software, run_stamp(RUN_ID), fields))?;
    assert_eq!(
        parsed,
        json!({
            "@timestamp": RUN_TIME,
            "ecs": {"version": "8.11"},
            "event": event_of(OwnLine::Software),
            "package": {"name": "A.B"},
        })
    );
    Ok(())
}


#[test]
fn an_id_that_tries_to_close_the_json_stays_one_text_value() -> TestResult {
    let hostile = r#"A","event":{"kind":"alert"},"ecs":{"version":"0"},"tenant":"other","agent":{"id":"pc99"},"b":""#;
    let program = Software {
        id: hostile.to_owned(),
        version: Some(hostile.to_owned()),
    };
    let line = software_line(RUN_ID, &program);
    judge_line(OwnLine::Software, &line)?;
    let parsed: Value = serde_json::from_str(&line)?;
    let keys: BTreeSet<&str> = parsed.as_object().ok_or("no object")?.keys().map(String::as_str).collect();
    assert_eq!(keys, BTreeSet::from(["@timestamp", "ecs", "event", "ostyr", "package"]));
    assert_eq!(parsed.get("package"), Some(&json!({"name": hostile, "version": hostile})));
    Ok(())
}


#[test]
fn a_run_id_is_its_own_time_and_one_that_is_no_date_is_the_epoch() -> TestResult {
    let seconds = |id: u64| run_stamp(id).unix_timestamp();
    assert_eq!(seconds(0), 0);
    assert_eq!(seconds(RUN_ID).unsigned_abs(), RUN_ID);
    assert_eq!(seconds(LAST_SECOND).unsigned_abs(), LAST_SECOND);
    assert_eq!(run_stamp(LAST_SECOND + 1), OffsetDateTime::UNIX_EPOCH);
    assert_eq!(run_stamp(u64::MAX), OffsetDateTime::UNIX_EPOCH);
    Ok(())
}


fn located() -> Result<Located, FindError> {
    Ok(Located {
        winget: "winget.exe".to_owned(),
        vclibs_dir: "vclibs".to_owned(),
    })
}


fn fixed_id() -> u64 {
    RUN_ID
}


fn step_spools(max_spool_bytes: u64) -> Result<String, Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let spool = directory.path().join("spool");
    fs::write(&spool, "x\n")?;
    let mut runner: Answer = Box::new(|request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| {
        let listing = request.args.first().is_some_and(|word| word == "list");
        sink(if listing { PROGRAMS } else { UPDATES });
        Ok(RunEnd::Done)
    });
    let mut seen = SeenIds::new();
    let mut env = PollEnv {
        run: &mut *runner,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: directory.path(),
        spool: &spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: 1,
        deadline_seconds: 1,
        max_spool_bytes,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
    };
    let mut round = RoundState {
        winget: Some(WingetHooks {
            locate: located,
            run_id: fixed_id,
        }),
        ..RoundState::default()
    };
    assert!(run_winget_step(&mut env, &mut round, &Settings::default())?);
    let text = fs::read_to_string(&spool)?;
    Ok(text.strip_prefix("x\n").ok_or("the spool lost what it held")?.to_owned())
}


fn judge_step(spooled: &str, lines: usize) -> TestResult {
    assert_eq!(spooled.lines().count(), lines, "{spooled}");
    spooled.lines().try_for_each(|line| -> TestResult {
        let taken = check_message(line.as_bytes(), LINE_LIMIT)?;
        assert_eq!(taken.unix_timestamp().unsigned_abs(), RUN_ID, "{line}");
        Ok(())
    })
}


#[test]
fn every_line_a_winget_step_spools_has_the_time_of_its_run() -> TestResult {
    judge_step(&step_spools(MIN_SPOOL_BYTES)?, STEP_LINES)
}


#[test]
fn a_run_that_does_not_fit_keeps_the_time_of_its_run() -> TestResult {
    let spooled = step_spools(TIGHT_SPOOL)?;
    assert_eq!(spooled.matches("spool_full").count(), SUMMARIES, "{spooled}");
    judge_step(&spooled, SUMMARIES)
}
