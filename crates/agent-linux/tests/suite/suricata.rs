use crate::support::{captured_logs, captured_logs_at, scoped_logging};
use crate::types::TestResult;
use agent_channel::app::{reload_context, shared_log_audit};
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::cursor::open_state_dir;
use agent_linux::error::SourceError;
use agent_linux::model::{
    SourceSettings, SuricataCounts, SuricataEnv, SuricataHeld, SuricataSettings, DEFAULT_SURICATA_EVENTS_PER_ROUND, DEFAULT_SURICATA_EVE_PATH,
    DEFAULT_SURICATA_INTERVAL_SECONDS, MAX_SURICATA_EVENTS_PER_ROUND, MAX_SURICATA_INTERVAL_SECONDS, MIN_SURICATA_INTERVAL_SECONDS,
};
use agent_linux::settings::{add_suricata_subscriber, invalid_suricata_settings, open_settings_engine};
use agent_linux::suricata::{
    add_counts, check_owner, classify, commit, eve_limits, follow_counts, log_counts, note_skipped, open_owned_eve, owner_trusted, round_tick_lines,
    round_ticks, run_suricata, state_names, suricata_pause, suricata_round, suricata_spool_cap, tick_lines, SuricataProgress, ALERT_DATASET,
    SURICATA_DISABLED_RECHECK_SECONDS, SURICATA_LINE_BYTES, SURICATA_SPOOL_DIVISOR, SURICATA_TICK_LINES,
};
use agent_linux::types::{SharedSource, SharedSuricata};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::reload::{reload, ReloadOutcome};
use ndr::follow::{follow_tick_with, resume};
use ndr::model::FollowCounts;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const BIG_SPOOL: u64 = 100_000_000;


const LINE_LIMIT: usize = 100_000;


const SMALL_LINE_LIMIT: usize = 100;


const TWO: u64 = 2;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const SEVEN: u64 = 7;


const NINE: u64 = 9;


const HTTP_PORT: u64 = 80;


const NOBODY: u32 = 65_534;


const OTHER_EUID: u32 = 1_234;


const HUGE_LINE_BYTES: u64 = 104_857_600;


const DEEP_NESTING: usize = 30_000;


const TINY_CAP: u64 = 10;


const ELAPSED: u64 = 4;


const ONE_SECOND: Duration = Duration::from_secs(1);


const MARKER: &str = "SECRETMARK";


const CURSOR_NAME: &str = "cursor.suricata-cursor";


const OPEN_MODE: u32 = 0o600;


const WORLD_READABLE: u32 = 0o644;


const IMPOSSIBLE_CURSOR: &str = r#"{"inode":1,"device":1,"head_len":5,"head_sha256":"x","offset":0,"tail_len":0,"tail_sha256":"x"}"#;


struct Rig {
    dir: TempDir,
    env: SuricataEnv,
    eve: PathBuf,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let env = SuricataEnv {
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        cursor_file: dir.path().join(CURSOR_NAME),
        state: Arc::new(state),
        lock: Default::default(),
        line_limit: LINE_LIMIT,
        spawn: spawn_named,
        host: None,
    };
    let eve = dir.path().join("eve.json");
    Ok(Rig { dir, env, eve })
}


fn enabled(path: &Path) -> SuricataSettings {
    SuricataSettings {
        enabled: true,
        eve_path: path.to_path_buf(),
        ..SuricataSettings::default()
    }
}


fn alert_named(id: u64, signature: &str) -> String {
    format!(
        r#"{{"timestamp":"2026-12-18T10:00:00.123456+0000","flow_id":{id},"in_iface":"eth0","event_type":"alert","src_ip":"10.0.0.1","src_port":1234,"dest_ip":"10.0.0.2","dest_port":80,"proto":"TCP","alert":{{"action":"allowed","gid":1,"signature_id":{id},"rev":1,"signature":"{signature}","category":"Misc","severity":2}}}}"#
    )
}


fn alert(id: u64) -> String {
    alert_named(id, "ET TEST signature")
}


fn other(kind: &str, object: &str) -> String {
    format!(
        r#"{{"timestamp":"2026-12-18T10:00:00.123456+0000","event_type":"{kind}","src_ip":"10.0.0.1","src_port":1,"dest_ip":"10.0.0.2","dest_port":2,"proto":"UDP"{object}}}"#
    )
}


fn write_lines(path: &Path, lines: &[String]) -> io::Result<()> {
    fs::write(path, format!("{}\n", lines.join("\n")))
}


fn append_lines(path: &Path, lines: &[String]) -> io::Result<()> {
    let mut file = OpenOptions::new().append(true).open(path)?;
    file.write_all(format!("{}\n", lines.join("\n")).as_bytes())
}


fn spooled(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    match fs::read_to_string(&rig.env.spool) {
        Ok(text) => Ok(text.lines().map(serde_json::from_str).collect::<Result<Vec<Value>, _>>()?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}


fn rule_ids(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(spooled(rig)?
        .iter()
        .filter_map(|event| event.pointer("/rule/id").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn first_round(rig: &Rig, settings: &SuricataSettings) -> Result<(SuricataCounts, Option<SuricataHeld>), SourceError> {
    suricata_round(&rig.env, settings, BIG_SPOOL, None).map(|done| (done.counts, done.held))
}


fn next_round(rig: &Rig, settings: &SuricataSettings, held: Option<SuricataHeld>) -> Result<(SuricataCounts, Option<SuricataHeld>), SourceError> {
    suricata_round(&rig.env, settings, BIG_SPOOL, held).map(|done| (done.counts, done.held))
}


#[test]
fn alert_lines_are_spooled_with_their_ecs_fields() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    write_lines(&rig.eve, &[alert(1), alert(TWO)])?;
    let (counts, held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!(counts.spooled, TWO);
    assert!(held.is_some());
    let events = spooled(&rig)?;
    assert_eq!(events.len(), TWO as usize);
    let first = events.first().ok_or("no event")?;
    assert_eq!(first.pointer("/event/dataset").and_then(Value::as_str), Some(ALERT_DATASET));
    assert_eq!(first.pointer("/event/kind").and_then(Value::as_str), Some("alert"));
    assert_eq!(first.pointer("/rule/name").and_then(Value::as_str), Some("ET TEST signature"));
    assert_eq!(first.pointer("/rule/id").and_then(Value::as_str), Some("1"));
    assert_eq!(first.pointer("/source/ip").and_then(Value::as_str), Some("10.0.0.1"));
    assert_eq!(first.pointer("/destination/port").and_then(Value::as_u64), Some(HTTP_PORT));
    assert!(rig.dir.path().join(CURSOR_NAME).exists());
    Ok(())
}


#[test]
fn blocked_traffic_arrives_as_an_alert_with_its_action() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    write_lines(&rig.eve, &[alert(1).replace("allowed", "blocked")])?;
    first_round(&rig, &enabled(&rig.eve))?;
    let events = spooled(&rig)?;
    assert_eq!(
        events.first().and_then(|event| event.pointer("/event/action")).and_then(Value::as_str),
        Some("blocked")
    );
    Ok(())
}


#[test]
fn anomaly_and_drop_lines_are_counted_by_type_and_other_types_are_skipped() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    write_lines(
        &rig.eve,
        &[
            other("flow", r#","flow":{"pkts_toserver":1}"#),
            other("dns", r#","dns":{"type":"query","rrname":"a.example"}"#),
            other("anomaly", r#","anomaly":{"type":"applayer"}"#),
            other("drop", ""),
            other("stats", ""),
            alert(1),
        ],
    )?;
    let (counts, _held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!(
        (counts.spooled, counts.skipped_anomaly, counts.skipped_drop, counts.skipped_other),
        (1, 1, 1, THREE)
    );
    assert_eq!(rule_ids(&rig)?, vec!["1".to_owned()]);
    Ok(())
}


#[test]
fn an_oversized_line_is_counted_and_the_next_line_still_spooled() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let huge = alert_named(1, &"x".repeat(SURICATA_LINE_BYTES));
    write_lines(&rig.eve, &[huge, alert(TWO)])?;
    let (counts, _held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!((counts.spooled, counts.malformed), (1, 1));
    assert_eq!(rule_ids(&rig)?, vec!["2".to_owned()]);
    Ok(())
}


#[test]
fn a_line_of_one_hundred_mebibytes_is_refused_without_being_buffered() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let mut file = File::create(&rig.eve)?;
    file.write_all(b"{\"x\":\"")?;
    file.seek(SeekFrom::Start(HUGE_LINE_BYTES))?;
    file.write_all(b"\"}\n")?;
    drop(file);
    append_lines(&rig.eve, &[alert(1)])?;
    let (counts, _held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!((counts.spooled, counts.malformed), (1, 1));
    Ok(())
}


#[test]
fn malformed_json_and_deep_nesting_are_counted_and_processing_continues() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let deep = format!(r#"{{"event_type":"alert","a":{}{}}}"#, "[".repeat(DEEP_NESTING), "]".repeat(DEEP_NESTING));
    write_lines(
        &rig.eve,
        &["{not json".to_owned(), deep, r#"{"event_type":"alert"}"#.to_owned(), alert(1)],
    )?;
    let (counts, _held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!((counts.spooled, counts.unparsed), (1, THREE));
    Ok(())
}


#[test]
fn a_mapped_event_over_the_batch_limit_is_counted_oversized() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.line_limit = SMALL_LINE_LIMIT;
    write_lines(&rig.eve, &[alert(1)])?;
    let (counts, _held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!((counts.spooled, counts.oversized), (0, 1));
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn control_and_bidi_characters_in_a_signature_never_reach_the_spool() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    write_lines(&rig.eve, &[alert_named(1, "evil \\u001b[31m \\u202e gnp.exe")])?;
    first_round(&rig, &enabled(&rig.eve))?;
    let events = spooled(&rig)?;
    let name = events
        .first()
        .and_then(|event| event.pointer("/rule/name"))
        .and_then(Value::as_str)
        .ok_or("no name")?;
    assert!(!name.contains('\u{1b}') && !name.contains('\u{202e}'));
    assert!(name.contains('\u{fffd}'));
    Ok(())
}


#[test]
fn a_rotation_loses_and_duplicates_no_line() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    write_lines(&rig.eve, &[alert(1), alert(TWO)])?;
    let (_counts, held) = first_round(&rig, &settings)?;
    let rotated = rig.dir.path().join("eve.json.1");
    fs::rename(&rig.eve, &rotated)?;
    append_lines(&rotated, &[alert(THREE)])?;
    write_lines(&rig.eve, &[alert(FOUR), alert(FIVE)])?;
    let (counts, held_again) = next_round(&rig, &settings, held)?;
    assert_eq!((counts.spooled, counts.rotations), (THREE, 1));
    assert!(held_again.is_some());
    assert_eq!(
        rule_ids(&rig)?,
        ["1", "2", "3", "4", "5"].iter().map(|id| (*id).to_owned()).collect::<Vec<String>>()
    );
    Ok(())
}


#[test]
fn a_truncated_file_is_read_again_from_the_start() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    write_lines(&rig.eve, &[alert(1), alert(TWO), alert(THREE)])?;
    let (_counts, held) = first_round(&rig, &settings)?;
    write_lines(&rig.eve, &[alert(FOUR)])?;
    let (counts, _held) = next_round(&rig, &settings, held)?;
    assert_eq!((counts.spooled, counts.truncated), (1, 1));
    assert_eq!(
        rule_ids(&rig)?,
        ["1", "2", "3", "4"].iter().map(|id| (*id).to_owned()).collect::<Vec<String>>()
    );
    Ok(())
}


#[test]
fn a_symlink_at_the_eve_path_is_refused_by_name_and_never_read() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let real = rig.dir.path().join("real.json");
    write_lines(&real, &[alert(1)])?;
    symlink(&real, &rig.eve)?;
    let (counts, held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!((counts.spooled, counts.open_refused), (0, 1));
    assert!(held.is_none());
    assert!(spooled(&rig)?.is_empty());
    assert!(!rig.dir.path().join(CURSOR_NAME).exists());
    Ok(())
}


#[test]
fn a_rotation_to_a_symlink_is_refused_and_the_held_file_keeps_draining() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    write_lines(&rig.eve, &[alert(1)])?;
    let (_counts, held) = first_round(&rig, &settings)?;
    let target = rig.dir.path().join("target.json");
    write_lines(&target, &[alert(NINE)])?;
    let rotated = rig.dir.path().join("eve.json.1");
    fs::rename(&rig.eve, &rotated)?;
    append_lines(&rotated, &[alert(TWO)])?;
    symlink(&target, &rig.eve)?;
    let (counts, _held) = next_round(&rig, &settings, held)?;
    assert_eq!(counts.spooled, 1);
    assert!(counts.successors_refused >= 1);
    assert_eq!(rule_ids(&rig)?, vec!["1".to_owned(), "2".to_owned()]);
    Ok(())
}


#[test]
fn a_fifo_at_the_eve_path_is_refused_without_blocking() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &rig.eve,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(OPEN_MODE),
        0,
    )?;
    let (counts, held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!((counts.spooled, counts.open_refused), (0, 1));
    assert!(held.is_none());
    Ok(())
}


fn hand_over(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(WORLD_READABLE))?;
    chown(path, Some(NOBODY), Some(NOBODY))
}


#[test]
fn a_file_owned_by_another_user_is_refused_at_start() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    write_lines(&rig.eve, &[alert(1)])?;
    hand_over(&rig.eve)?;
    let (counts, held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!((counts.spooled, counts.open_refused), (0, 1));
    assert!(held.is_none());
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn a_successor_owned_by_another_user_is_refused_and_never_read() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    write_lines(&rig.eve, &[alert(1)])?;
    let (_counts, held) = first_round(&rig, &settings)?;
    fs::rename(&rig.eve, rig.dir.path().join("eve.json.1"))?;
    write_lines(&rig.eve, &[alert(NINE)])?;
    hand_over(&rig.eve)?;
    let (counts, _held) = next_round(&rig, &settings, held)?;
    assert_eq!((counts.spooled, counts.successors_refused), (0, 1));
    assert_eq!(rule_ids(&rig)?, vec!["1".to_owned()]);
    Ok(())
}


#[test]
fn the_owner_rule_admits_root_and_the_agents_own_user_only() -> TestResult {
    assert!(owner_trusted(0, OTHER_EUID));
    assert!(owner_trusted(OTHER_EUID, OTHER_EUID));
    assert!(!owner_trusted(NOBODY, OTHER_EUID));
    let rig = rig()?;
    write_lines(&rig.eve, &[alert(1)])?;
    let file = File::open(&rig.eve)?;
    assert!(check_owner(&file, OTHER_EUID).is_ok());
    hand_over(&rig.eve)?;
    assert!(check_owner(&file, OTHER_EUID).is_err());
    assert!(open_owned_eve(&rig.eve).is_err());
    assert!(open_owned_eve(&rig.dir.path().join("absent.json"))?.is_none());
    Ok(())
}


#[test]
fn a_missing_file_is_counted_and_found_when_it_appears() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    let (counts, held) = first_round(&rig, &settings)?;
    assert_eq!((counts.missing, counts.open_refused), (1, 0));
    assert!(held.is_none());
    write_lines(&rig.eve, &[alert(1)])?;
    let (found, _held) = next_round(&rig, &settings, held)?;
    assert_eq!(found.spooled, 1);
    Ok(())
}


#[test]
fn the_second_round_resumes_from_the_saved_cursor_without_a_held_file() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    write_lines(&rig.eve, &[alert(1), alert(TWO)])?;
    first_round(&rig, &settings)?;
    append_lines(&rig.eve, &[alert(THREE)])?;
    let (counts, _held) = first_round(&rig, &settings)?;
    assert_eq!(counts.spooled, 1);
    assert_eq!(rule_ids(&rig)?.len(), THREE as usize);
    Ok(())
}


#[test]
fn a_file_replaced_while_the_agent_was_down_is_read_from_its_start() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    write_lines(&rig.eve, &[alert(1)])?;
    first_round(&rig, &settings)?;
    fs::rename(&rig.eve, rig.dir.path().join("eve.json.1"))?;
    write_lines(&rig.eve, &[alert(TWO)])?;
    let (counts, _held) = first_round(&rig, &settings)?;
    assert_eq!((counts.spooled, counts.rotated_while_down), (1, 1));
    Ok(())
}


#[test]
fn a_garbage_or_impossible_cursor_is_counted_and_the_file_read_from_the_start() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    write_lines(&rig.eve, &[alert(1)])?;
    let cursor = rig.dir.path().join(CURSOR_NAME);
    fs::write(&cursor, "garbage")?;
    let (garbage, _held) = first_round(&rig, &settings)?;
    assert_eq!((garbage.spooled, garbage.cursor_invalid), (1, 1));
    fs::write(&cursor, IMPOSSIBLE_CURSOR)?;
    let (impossible, _held_again) = first_round(&rig, &settings)?;
    assert_eq!((impossible.spooled, impossible.cursor_invalid), (1, 1));
    assert_eq!(rule_ids(&rig)?.len(), TWO as usize);
    Ok(())
}


#[test]
fn a_full_spool_keeps_the_cursor_and_the_lines_are_read_once_there_is_room() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let settings = enabled(&rig.eve);
    write_lines(&rig.eve, &[alert(1), other("flow", r#","flow":{}"#), alert(TWO)])?;
    let full = suricata_round(&rig.env, &settings, TINY_CAP, None)?;
    assert_eq!((full.counts.spooled, full.counts.spool_full, full.counts.skipped_other), (0, 1, 0));
    assert!(!rig.dir.path().join(CURSOR_NAME).exists());
    let (later, _held) = next_round(&rig, &settings, full.held)?;
    assert_eq!((later.spooled, later.skipped_other), (TWO, 1));
    assert_eq!(rule_ids(&rig)?.len(), TWO as usize);
    Ok(())
}


#[test]
fn a_cursor_that_cannot_be_stored_is_counted_and_the_lines_are_still_spooled() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    fs::create_dir(rig.dir.path().join(format!("{CURSOR_NAME}.tmp")))?;
    write_lines(&rig.eve, &[alert(1)])?;
    let (counts, _held) = first_round(&rig, &enabled(&rig.eve))?;
    assert_eq!((counts.spooled, counts.cursor_failed), (1, 1));
    assert_eq!(rule_ids(&rig)?.len(), 1);
    Ok(())
}


#[test]
fn a_cursor_file_without_a_name_is_an_error() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.cursor_file = PathBuf::from("/");
    assert!(matches!(state_names(&rig.env), Err(SourceError::Cursor(_))));
    assert!(matches!(first_round(&rig, &enabled(&rig.eve)), Err(SourceError::Cursor(_))));
    Ok(())
}


#[test]
fn a_failing_spool_write_is_an_error() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    fs::create_dir(&rig.env.spool)?;
    write_lines(&rig.eve, &[alert(1)])?;
    assert!(first_round(&rig, &enabled(&rig.eve)).is_err());
    Ok(())
}


#[test]
fn a_read_failure_ends_the_round_counted_and_keeps_the_follower() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let follower = ndr::follow::follower_on(Arc::new(File::open(rig.dir.path())?))?;
    let held = SuricataHeld {
        path: rig.eve.clone(),
        follower,
    };
    let (counts, kept) = next_round(&rig, &enabled(&rig.eve), Some(held))?;
    assert_eq!((counts.read_failed, counts.spooled), (1, 0));
    assert!(kept.is_some());
    Ok(())
}


#[test]
fn classification_counts_each_type_and_never_keeps_text() -> TestResult {
    let lines = vec![
        alert(1),
        other("anomaly", ""),
        other("drop", ""),
        other("tls", r#","tls":{"sni":"a.example"}"#),
        "nope".to_owned(),
    ];
    let (kept, counts) = classify(&lines, LINE_LIMIT, None)?;
    assert_eq!(kept.len(), 1);
    assert_eq!(
        (counts.skipped_anomaly, counts.skipped_drop, counts.skipped_other, counts.unparsed),
        (1, 1, 1, 1)
    );
    let mut direct = SuricataCounts::default();
    note_skipped(&mut direct, "suricata:anomaly");
    note_skipped(&mut direct, "suricata:drop");
    note_skipped(&mut direct, "suricata:stats");
    assert_eq!((direct.skipped_anomaly, direct.skipped_drop, direct.skipped_other), (1, 1, 1));
    Ok(())
}


fn ones() -> SuricataCounts {
    SuricataCounts {
        spooled: 1,
        skipped_anomaly: 1,
        skipped_drop: 1,
        skipped_other: 1,
        unparsed: 1,
        malformed: 1,
        oversized: 1,
        spool_full: 1,
        open_refused: 1,
        missing: 1,
        cursor_invalid: 1,
        cursor_failed: 1,
        rotations: 1,
        truncated: 1,
        rotated_while_down: 1,
        successors_refused: 1,
        successors_missed: 1,
        rotated_unread_bytes: 1,
        missed_bytes: 1,
        read_failed: 1,
    }
}


#[test]
fn counts_add_field_by_field() -> TestResult {
    let sum = add_counts(ones(), ones());
    let twos = SuricataCounts {
        spooled: TWO,
        skipped_anomaly: TWO,
        skipped_drop: TWO,
        skipped_other: TWO,
        unparsed: TWO,
        malformed: TWO,
        oversized: TWO,
        spool_full: TWO,
        open_refused: TWO,
        missing: TWO,
        cursor_invalid: TWO,
        cursor_failed: TWO,
        rotations: TWO,
        truncated: TWO,
        rotated_while_down: TWO,
        successors_refused: TWO,
        successors_missed: TWO,
        rotated_unread_bytes: TWO,
        missed_bytes: TWO,
        read_failed: TWO,
    };
    assert_eq!(sum, twos);
    Ok(())
}


#[test]
fn the_bounds_pause_and_spool_share_follow_the_settings() -> TestResult {
    let limits = eve_limits(THREE as usize);
    assert_eq!((limits.max_lines_per_tick, limits.max_line_bytes), (THREE as usize, SURICATA_LINE_BYTES));
    assert_eq!(
        (
            tick_lines(BIG_SPOOL, LINE_LIMIT, usize::MAX),
            tick_lines(BIG_SPOOL, LINE_LIMIT, THREE as usize),
            tick_lines(1, LINE_LIMIT, usize::MAX),
            tick_lines(THREE * (LINE_LIMIT as u64 + 1), LINE_LIMIT, usize::MAX)
        ),
        (SURICATA_TICK_LINES, THREE as usize, 1, THREE as usize)
    );
    assert_eq!(tick_lines(THREE * LINE_LIMIT as u64 + TWO, LINE_LIMIT, usize::MAX), TWO as usize);
    let rig = rig()?;
    assert_eq!(
        round_tick_lines(&rig.env, &SuricataSettings::default(), THREE * (LINE_LIMIT as u64 + 1)),
        THREE as usize
    );
    assert_eq!(round_tick_lines(&rig.env, &SuricataSettings::default(), BIG_SPOOL), SURICATA_TICK_LINES);
    let defaults = SuricataSettings::default();
    assert!(!defaults.enabled);
    assert_eq!(defaults.eve_path, PathBuf::from(DEFAULT_SURICATA_EVE_PATH));
    assert_eq!(
        round_ticks(&defaults, SURICATA_TICK_LINES),
        DEFAULT_SURICATA_EVENTS_PER_ROUND.div_ceil(SURICATA_TICK_LINES as u64)
    );
    assert_eq!(
        round_ticks(
            &SuricataSettings {
                max_events_per_round: 1,
                ..defaults.clone()
            },
            SURICATA_TICK_LINES
        ),
        1
    );
    assert_eq!(
        suricata_pause(&enabled(Path::new("/x")), ELAPSED),
        DEFAULT_SURICATA_INTERVAL_SECONDS - ELAPSED
    );
    assert_eq!(suricata_pause(&enabled(Path::new("/x")), DEFAULT_SURICATA_INTERVAL_SECONDS + 1), 0);
    assert_eq!(suricata_pause(&defaults, 0), SURICATA_DISABLED_RECHECK_SECONDS);
    let source = SourceSettings::default();
    assert_eq!(suricata_spool_cap(&source), source.max_spool_bytes / SURICATA_SPOOL_DIVISOR);
    Ok(())
}


#[test]
fn the_settings_are_validated_and_refuse_unknown_keys() -> TestResult {
    let defaults = SuricataSettings::default();
    assert!(invalid_suricata_settings(&defaults).is_empty());
    let relative = SuricataSettings {
        eve_path: PathBuf::from("eve.json"),
        ..defaults.clone()
    };
    assert_eq!(invalid_suricata_settings(&relative), vec!["suricata.eve_path"]);
    let parent = SuricataSettings {
        eve_path: PathBuf::from("/var/log/../../etc/shadow"),
        ..defaults.clone()
    };
    assert_eq!(invalid_suricata_settings(&parent), vec!["suricata.eve_path"]);
    let low = SuricataSettings {
        interval_seconds: MIN_SURICATA_INTERVAL_SECONDS - 1,
        max_events_per_round: 0,
        ..defaults.clone()
    };
    assert_eq!(
        invalid_suricata_settings(&low),
        vec!["suricata.interval_seconds", "suricata.max_events_per_round"]
    );
    let high = SuricataSettings {
        interval_seconds: MAX_SURICATA_INTERVAL_SECONDS + 1,
        max_events_per_round: MAX_SURICATA_EVENTS_PER_ROUND + 1,
        ..defaults.clone()
    };
    assert_eq!(invalid_suricata_settings(&high).len(), TWO as usize);
    let ceilings = SuricataSettings {
        interval_seconds: MAX_SURICATA_INTERVAL_SECONDS,
        max_events_per_round: MAX_SURICATA_EVENTS_PER_ROUND,
        ..defaults
    };
    assert!(invalid_suricata_settings(&ceilings).is_empty());
    assert!(serde_json::from_str::<SuricataSettings>(r#"{"program":"/bin/sh"}"#).is_err());
    Ok(())
}


#[test]
fn a_reload_swaps_the_shared_suricata_settings_and_an_invalid_one_keeps_the_old() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("agent-linux.yaml");
    let base = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";
    fs::write(&path, base)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let context = reload_context(&path, "agent_linux", "tenant", "reload");
    let (mut engine, _shared, _sensor, _updates, _osquery, _metrics, _exec, _packages) =
        open_settings_engine(path.clone(), shared_log_audit(&log), context)?;
    let suricata = add_suricata_subscriber(&mut engine);
    assert!(!suricata.load().enabled);
    fs::write(
        &path,
        format!("{base}suricata:\n  enabled: true\n  eve_path: /srv/eve.json\n  max_events_per_round: 7\n"),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(
        (
            suricata.load().enabled,
            suricata.load().max_events_per_round,
            suricata.load().eve_path.clone()
        ),
        (true, SEVEN, PathBuf::from("/srv/eve.json"))
    );
    fs::write(&path, format!("{base}suricata:\n  enabled: true\n  eve_path: ../eve.json\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("suricata.eve_path")));
    assert_eq!(suricata.load().max_events_per_round, SEVEN);
    fs::write(&path, format!("{base}suricata:\n  enabled: true\n  program: /bin/sh\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    Ok(())
}


fn immediate(_delay: Duration) -> PauseFuture {
    Box::pin(async {})
}


fn clock_zero() -> u64 {
    0
}


fn shared(settings: SuricataSettings) -> (SharedSuricata, SharedSource) {
    (
        Arc::new(ArcSwap::from_pointee(settings)),
        Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
    )
}


#[tokio::test]
async fn a_disabled_source_opens_nothing_and_a_live_reload_turns_it_on_and_off() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    write_lines(&rig.eve, &[alert(1)])?;
    let (suricata, source) = shared(SuricataSettings {
        eve_path: rig.eve.clone(),
        ..SuricataSettings::default()
    });
    let none = run_suricata(&suricata, &source, &rig.env, TWO, &|_| immediate(ONE_SECOND), &clock_zero).await?;
    assert_eq!(none, 0);
    assert!(!rig.dir.path().join(CURSOR_NAME).exists());
    assert!(spooled(&rig)?.is_empty());
    let steps = Arc::new(AtomicU64::new(0));
    let flipped = Arc::clone(&suricata);
    let counter = Arc::clone(&steps);
    let eve = rig.eve.clone();
    let pause = move |_delay: Duration| -> PauseFuture {
        let step = counter.fetch_add(1, Ordering::SeqCst);
        flipped.store(Arc::new(SuricataSettings {
            enabled: step == 0 || step == TWO,
            eve_path: eve.clone(),
            ..SuricataSettings::default()
        }));
        Box::pin(async {})
    };
    suricata.store(Arc::new(enabled(&rig.eve)));
    let first = run_suricata(&suricata, &source, &rig.env, FOUR, &pause, &clock_zero).await?;
    assert_eq!(first, 1);
    append_lines(&rig.eve, &[alert(TWO)])?;
    steps.store(0, Ordering::SeqCst);
    suricata.store(Arc::new(enabled(&rig.eve)));
    let again = run_suricata(&suricata, &source, &rig.env, FOUR, &pause, &clock_zero).await?;
    assert_eq!(again, 1);
    assert_eq!(rule_ids(&rig)?.len(), TWO as usize);
    Ok(())
}


#[tokio::test]
async fn a_changed_path_opens_the_new_file_and_the_old_one_is_released() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    let second = rig.dir.path().join("second.json");
    write_lines(&rig.eve, &[alert(1)])?;
    write_lines(&second, &[alert(TWO)])?;
    let (suricata, source) = shared(enabled(&rig.eve));
    let flipped = Arc::clone(&suricata);
    let target = second.clone();
    let pause = move |_delay: Duration| -> PauseFuture {
        flipped.store(Arc::new(enabled(&target)));
        Box::pin(async {})
    };
    let total = run_suricata(&suricata, &source, &rig.env, TWO, &pause, &clock_zero).await?;
    assert_eq!(total, TWO);
    assert_eq!(rule_ids(&rig)?, vec!["1".to_owned(), "2".to_owned()]);
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::other("no threads"))
}


#[tokio::test]
async fn a_round_whose_thread_cannot_start_is_logged_and_the_next_round_runs() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.spawn = refuse_thread;
    write_lines(&rig.eve, &[alert(1)])?;
    let (suricata, source) = shared(enabled(&rig.eve));
    let total = run_suricata(&suricata, &source, &rig.env, THREE, &|_| immediate(ONE_SECOND), &clock_zero).await?;
    assert_eq!(total, 0);
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failing_spool_write_ends_the_loop_with_the_error() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    fs::create_dir(&rig.env.spool)?;
    write_lines(&rig.eve, &[alert(1)])?;
    let (suricata, source) = shared(enabled(&rig.eve));
    let ended = run_suricata(&suricata, &source, &rig.env, THREE, &|_| immediate(ONE_SECOND), &clock_zero).await;
    assert!(ended.is_err());
    Ok(())
}


#[test]
fn a_lossy_round_is_logged_with_numbers_only_and_eve_text_never_reaches_a_log() -> TestResult {
    let logs = captured_logs(|| {
        log_counts(&SuricataCounts {
            unparsed: 1,
            skipped_drop: 1,
            ..SuricataCounts::default()
        });
        log_counts(&SuricataCounts::default());
    })?;
    assert!(logs.contains("eve round lost lines") && logs.contains("eve round faults") && logs.contains("eve lines of other types skipped"));
    let rig = rig()?;
    let missing = rig.dir.path().join("absent.json");
    let mut outcome: Result<(), SourceError> = Ok(());
    let traced = captured_logs_at(tracing::Level::TRACE, || {
        outcome = (|| {
            write_lines(
                &rig.eve,
                &[
                    format!("{{{MARKER} not json"),
                    alert_named(1, MARKER),
                    other("flow", &format!(r#","x":"{MARKER}""#)),
                ],
            )?;
            let (counts, held) = first_round(&rig, &enabled(&rig.eve))?;
            let more = next_round(&rig, &enabled(&missing), held)?;
            log_counts(&counts);
            log_counts(&more.0);
            Ok(())
        })();
    })?;
    outcome?;
    assert!(!traced.contains(MARKER));
    Ok(())
}


const UNREAD_BYTES: u64 = 1_500_000_000;


const MISSED_BYTES: u64 = 700;


#[test]
fn bytes_lost_at_a_rotation_are_carried_into_the_counts_and_warned_by_name() -> TestResult {
    let lost = FollowCounts {
        rotated_unread_bytes: UNREAD_BYTES,
        missed_bytes: MISSED_BYTES,
        ..FollowCounts::default()
    };
    let mapped = follow_counts(&lost);
    assert_eq!((mapped.rotated_unread_bytes, mapped.missed_bytes), (UNREAD_BYTES, MISSED_BYTES));
    let logs = captured_logs(|| log_counts(&mapped))?;
    assert!(logs.contains("WARN") && logs.contains("eve alerts lost, bytes never read"));
    assert!(logs.contains(&format!("rotated_unread_bytes={UNREAD_BYTES}")) && logs.contains(&format!("missed_bytes={MISSED_BYTES}")));
    let only_missed = captured_logs(|| {
        log_counts(&SuricataCounts {
            missed_bytes: 1,
            ..SuricataCounts::default()
        })
    })?;
    assert!(only_missed.contains("eve alerts lost"));
    let quiet = captured_logs(|| log_counts(&SuricataCounts::default()))?;
    assert!(!quiet.contains("eve alerts lost"));
    Ok(())
}


#[test]
fn a_tick_carrying_lost_bytes_adds_them_to_the_round_counts() -> TestResult {
    let rig = rig()?;
    write_lines(&rig.eve, &[alert(1)])?;
    let names = state_names(&rig.env)?;
    let limits = eve_limits(SURICATA_TICK_LINES);
    let (follower, _) = resume(&rig.eve, None, &limits)?;
    let mut ticked = follow_tick_with(&rig.eve, &follower, &limits, open_owned_eve)?;
    ticked.counts.rotated_unread_bytes = UNREAD_BYTES;
    ticked.counts.missed_bytes = MISSED_BYTES;
    let start = SuricataProgress {
        follower,
        counts: SuricataCounts::default(),
        done: false,
    };
    let done = commit(&rig.env, &names, BIG_SPOOL, start, ticked)?;
    assert_eq!((done.counts.rotated_unread_bytes, done.counts.missed_bytes), (UNREAD_BYTES, MISSED_BYTES));
    Ok(())
}


#[test]
fn classification_stamps_the_host_name() -> TestResult {
    let (kept, _) = classify(&[alert(1)], LINE_LIMIT, Some("web-1"))?;
    let event: serde_json::Value = serde_json::from_str(kept.first().ok_or("no event")?)?;
    assert_eq!(event.pointer("/host/name").and_then(|name| name.as_str()), Some("web-1"));
    assert_eq!(event.pointer("/host/hostname").and_then(|name| name.as_str()), Some("web-1"));
    Ok(())
}


#[test]
fn classification_without_a_host_name_adds_none() -> TestResult {
    let (kept, _) = classify(&[alert(1)], LINE_LIMIT, None)?;
    let event: serde_json::Value = serde_json::from_str(kept.first().ok_or("no event")?)?;
    assert!(event.pointer("/host/name").is_none());
    Ok(())
}


const PAYLOAD_BYTES: usize = 10_240;


const ALERT_COUNT: u64 = 20;


const FIRST_ALERT: u64 = 10;


const ROUNDS: usize = 12;


fn heavy_alert(id: u64) -> String {
    let mut line = alert(id);
    line.pop();
    format!(r#"{line},"payload_printable":"{}"}}"#, "p".repeat(PAYLOAD_BYTES))
}


#[test]
fn ticks_of_large_alerts_that_exceed_the_share_arrive_whole_over_several_rounds() -> TestResult {
    let _log = scoped_logging();
    let probe = rig()?;
    write_lines(&probe.eve, &[heavy_alert(FIRST_ALERT)])?;
    first_round(&probe, &enabled(&probe.eve))?;
    let width = fs::read_to_string(&probe.env.spool)?.trim_end().len();
    let mut rig = rig()?;
    rig.env.line_limit = width;
    let cap = FOUR * (width as u64 + 1);
    let alerts: Vec<String> = (FIRST_ALERT..FIRST_ALERT + ALERT_COUNT).map(heavy_alert).collect();
    write_lines(&rig.eve, &alerts)?;
    let settings = enabled(&rig.eve);
    let first = suricata_round(&rig.env, &settings, cap, None)?;
    assert_eq!((first.counts.spooled, first.counts.spool_full), (FOUR, 1));
    let (mut seen, mut held) = (rule_ids(&rig)?, first.held);
    fs::remove_file(&rig.env.spool)?;
    for _ in 0..ROUNDS {
        let done = suricata_round(&rig.env, &settings, cap, held)?;
        assert!(done.counts.spooled <= FOUR);
        seen.extend(rule_ids(&rig)?);
        fs::remove_file(&rig.env.spool).or_else(|error| if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) })?;
        held = done.held;
    }
    let expected: Vec<String> = (FIRST_ALERT..FIRST_ALERT + ALERT_COUNT).map(|id| id.to_string()).collect();
    assert_eq!(seen, expected);
    Ok(())
}


#[test]
fn a_round_reads_exactly_the_round_budget_in_ticks_sized_to_the_share() -> TestResult {
    let _log = scoped_logging();
    let probe = rig()?;
    write_lines(&probe.eve, &[alert(FIRST_ALERT)])?;
    first_round(&probe, &enabled(&probe.eve))?;
    let width = fs::read_to_string(&probe.env.spool)?.trim_end().len();
    let mut rig = rig()?;
    rig.env.line_limit = width * FOUR as usize;
    let cap = THREE * (rig.env.line_limit as u64 + 1);
    let alerts: Vec<String> = (FIRST_ALERT..FIRST_ALERT + ALERT_COUNT).map(alert).collect();
    write_lines(&rig.eve, &alerts)?;
    let settings = SuricataSettings {
        max_events_per_round: NINE,
        ..enabled(&rig.eve)
    };
    let done = suricata_round(&rig.env, &settings, cap, None)?;
    assert_eq!(done.counts.spooled, NINE);
    assert_eq!(rule_ids(&rig)?.len(), NINE as usize);
    Ok(())
}
