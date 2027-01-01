use crate::support::{captured_logs_at, policy_env_with, scoped_logging, ticking_hooks};
use crate::types::TestResult;
use agent_channel::app::shared_log_audit;
use agent_command::model::KeyClass;
use agent_linux::cursor::open_state_dir;
use agent_linux::model::{OutcomeSink, SourceSettings, StateDir};
use agent_linux::policy::{POLICY_FILE, POLICY_NEW_FILE, POLICY_PREV_FILE};
use agent_linux::policy_change::{
    change_policy, confirm, monotonic_millis, parse_version, policy_applied_event, policy_dir_created, policy_dir_if_present, production_policy_env,
    read_version, run_policy_order, settled_entry, spool_result, started_entry, write_version, Applied, PolicyHooks, PolicyOrder, CONFIRM_MILLIS,
    POLICY_STATE_DIR, POLICY_VERSION_FILE,
};
use agent_linux::types::SpoolLock;
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::types::SharedAuditFn;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;


const PATHS: &str = "agent_file: /a\nexport_path: /e\ncursor_file: /c\naudit_file: /l\n";


const GOOD: &str = "settings:\n  poll_millis: 7\n";


const SECOND_GOOD: &str = "settings:\n  poll_millis: 8\n";


const MARKER: &str = "MARKERXYZ";


const SEQUENCE: u64 = 7;


const FIRST_POLL: u64 = 7;


const SECOND_POLL: u64 = 8;


const LINE_PAIR: usize = 2;


const SECOND_VERSION: u64 = 2;


const TWELVE: u64 = 12;


const ISSUED_AT: u64 = 5;


const FIVE: u64 = 5;


const THREE: u64 = 3;


const SIX: u64 = 6;


const ENVELOPE_LIMIT: usize = 1_048_576;


const OVERSIZED: usize = 16_385;


const LONG_VERSION_BYTES: usize = 40;


const GROUP_WRITABLE: u32 = 0o775;


const OWNER_ONLY: u32 = 0o700;


const SMALL_SPOOL: u64 = 10;


const EXPECTED_POLLS: u64 = 300;


struct Rig {
    dir: TempDir,
    state: StateDir,
    settings: PathBuf,
    spool: PathBuf,
    audit_file: PathBuf,
    ticks: Arc<AtomicU64>,
    env: agent_linux::policy_change::PolicyEnv,
    _logging: tracing::subscriber::DefaultGuard,
}


fn build(overlay: Option<&str>, frozen: bool) -> Result<Rig, Box<dyn std::error::Error>> {
    let logging = scoped_logging();
    let dir = tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir(&state_dir)?;
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(OWNER_ONLY))?;
    let settings = dir.path().join("agent-linux.yaml");
    fs::write(&settings, PATHS)?;
    overlay.iter().try_for_each(|text| fs::write(dir.path().join(POLICY_FILE), text))?;
    let state = open_state_dir(&state_dir.join("cursor"))?;
    let audit_file = dir.path().join("audit");
    let log = Arc::new(open_file_log(&audit_file)?);
    let audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let spool = dir.path().join("events");
    let sink = OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: SpoolLock::default(),
        spool: spool.clone(),
        sending: dir.path().join("events.sending"),
        now: OffsetDateTime::now_utc,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    };
    let ticks = Arc::new(AtomicU64::new(0));
    let env = policy_env_with(&settings, &state, Arc::new(sink), &audit, frozen, Some(ticking_hooks(&ticks)))?;
    Ok(Rig {
        dir,
        state,
        settings,
        spool,
        audit_file,
        ticks,
        env,
        _logging: logging,
    })
}


fn order(version: u64) -> PolicyOrder {
    PolicyOrder {
        sequence: SEQUENCE,
        key_class: KeyClass::Sensitive,
        issued_at: ISSUED_AT,
        version,
    }
}


fn pointer<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    value.pointer(path)
}


fn digest_of(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}


fn live_digest(rig: &Rig) -> Option<String> {
    core_config::reload::current_config(&rig.env.engine).policy_sha256.clone()
}


fn live_poll(rig: &Rig) -> u64 {
    core_config::reload::current_config(&rig.env.engine).settings.poll_millis
}


fn overlay_text(rig: &Rig) -> Option<String> {
    fs::read_to_string(rig.dir.path().join(POLICY_FILE)).ok()
}


fn present(rig: &Rig, name: &str) -> bool {
    rig.dir.path().join(name).symlink_metadata().is_ok()
}


fn stored_version(rig: &Rig) -> Option<String> {
    fs::read_to_string(rig.dir.path().join("state").join(POLICY_STATE_DIR).join(POLICY_VERSION_FILE)).ok()
}


fn spooled(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    match fs::read_to_string(&rig.spool) {
        Ok(text) => text.lines().map(|line| Ok(serde_json::from_str(line)?)).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}


fn refusal_of(rig: &Rig) -> Result<(String, String), Box<dyn std::error::Error>> {
    let lines = spooled(rig)?;
    let outcome = lines.first().ok_or("no outcome line")?;
    let event = lines.get(1).ok_or("no policy event")?;
    assert_eq!(pointer(outcome, "/agent/command/kind"), Some(&json!("change_policy")));
    assert_eq!(pointer(outcome, "/event/outcome"), Some(&json!("failure")));
    assert_eq!(pointer(event, "/agent/policy/state"), Some(&json!("policy_refused")));
    let reason = pointer(outcome, "/agent/command/reason")
        .and_then(Value::as_str)
        .ok_or("reason")?
        .to_owned();
    Ok((
        reason,
        pointer(event, "/agent/policy/reason")
            .and_then(Value::as_str)
            .ok_or("event reason")?
            .to_owned(),
    ))
}


fn assert_refused(rig: &Rig, word: &str) -> TestResult {
    assert_eq!(refusal_of(rig)?, (word.to_owned(), word.to_owned()));
    assert!(!present(rig, POLICY_NEW_FILE));
    Ok(())
}


#[test]
fn a_good_policy_changes_the_live_value_and_raises_the_version_after_the_confirmation() -> TestResult {
    let rig = build(None, false)?;
    assert_eq!(stored_version(&rig), None);
    run_policy_order(&rig.env, &order(1), GOOD);
    assert_eq!(live_poll(&rig), FIRST_POLL);
    assert_eq!(live_digest(&rig), Some(digest_of(GOOD)));
    assert_eq!(overlay_text(&rig).as_deref(), Some(GOOD));
    assert_eq!(stored_version(&rig).as_deref(), Some("1\n"));
    assert!(!present(&rig, POLICY_NEW_FILE) && !present(&rig, POLICY_PREV_FILE));
    let lines = spooled(&rig)?;
    assert_eq!(lines.len(), LINE_PAIR);
    let outcome = lines.first().ok_or("outcome")?;
    assert_eq!(pointer(outcome, "/event/outcome"), Some(&json!("success")));
    assert_eq!(pointer(outcome, "/agent/command/kind"), Some(&json!("change_policy")));
    assert_eq!(pointer(outcome, "/agent/command/key_class"), Some(&json!("sensitive")));
    assert_eq!(pointer(outcome, "/agent/command/sequence"), Some(&json!(SEQUENCE)));
    let event = lines.get(1).ok_or("event")?;
    assert_eq!(pointer(event, "/agent/policy/state"), Some(&json!("policy_applied")));
    assert_eq!(pointer(event, "/agent/policy/version"), Some(&json!(1)));
    assert_eq!(pointer(event, "/agent/policy/sha256"), Some(&json!(digest_of(GOOD))));
    assert_eq!(rig.ticks.load(Ordering::SeqCst), 0);
    Ok(())
}


/// The order is obeyed for all it says but the probe: the file of `build` does not turn it on, and says so.
#[test]
fn a_policy_that_turns_the_probe_on_is_applied_and_the_probe_stays_off() -> TestResult {
    let rig = build(None, false)?;
    let text = format!("{GOOD}exec_probe:\n  enabled: true\n");
    run_policy_order(&rig.env, &order(1), &text);
    let live = core_config::reload::current_config(&rig.env.engine);
    assert_eq!((live.exec_probe.enabled, live.probe_kept_off_by_file), (false, true));
    assert_eq!((live_poll(&rig), live_digest(&rig)), (FIRST_POLL, Some(digest_of(&text))));
    assert_eq!(stored_version(&rig).as_deref(), Some("1\n"));
    let lines = spooled(&rig)?;
    assert_eq!(
        lines.get(1).and_then(|event| pointer(event, "/agent/policy/state")),
        Some(&json!("policy_applied"))
    );
    Ok(())
}


/// The check of an order starts from the live settings, where the last policy turned the probe off: its result must reach nothing.
#[test]
fn an_order_that_turns_the_probe_back_on_is_read_from_the_file() -> TestResult {
    let rig = build(None, false)?;
    fs::write(&rig.settings, format!("{PATHS}exec_probe:\n  enabled: true\n"))?;
    run_policy_order(&rig.env, &order(1), "exec_probe: {enabled: false}\n");
    assert!(!core_config::reload::current_config(&rig.env.engine).exec_probe.enabled);
    run_policy_order(&rig.env, &order(SECOND_VERSION), "exec_probe: {enabled: true}\n");
    let live = core_config::reload::current_config(&rig.env.engine);
    assert_eq!((live.exec_probe.enabled, live.probe_kept_off_by_file), (true, false));
    assert_eq!(stored_version(&rig).as_deref(), Some("2\n"));
    Ok(())
}


#[test]
fn the_applied_event_is_a_valid_ingest_message() -> TestResult {
    let line = policy_applied_event(SECOND_VERSION, &digest_of(GOOD), "2026-12-13T00:00:00Z");
    assert!(line.len() < ENVELOPE_LIMIT);
    let parsed: Value = serde_json::from_str(&line)?;
    assert_eq!(pointer(&parsed, "/event/kind"), Some(&json!("agent.policy")));
    assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
    Ok(())
}


#[test]
fn a_second_change_keeps_the_first_as_the_previous_file() -> TestResult {
    let rig = build(None, false)?;
    run_policy_order(&rig.env, &order(1), GOOD);
    run_policy_order(&rig.env, &order(SECOND_VERSION), SECOND_GOOD);
    assert_eq!(overlay_text(&rig).as_deref(), Some(SECOND_GOOD));
    assert_eq!(fs::read_to_string(rig.dir.path().join(POLICY_PREV_FILE))?, GOOD);
    assert_eq!(live_poll(&rig), SECOND_POLL);
    assert_eq!(stored_version(&rig).as_deref(), Some("2\n"));
    Ok(())
}


#[test]
fn a_stale_prev_and_a_stale_new_are_replaced_by_the_next_change() -> TestResult {
    let rig = build(Some(GOOD), false)?;
    fs::write(rig.dir.path().join(POLICY_PREV_FILE), "old\n")?;
    fs::write(rig.dir.path().join(POLICY_NEW_FILE), "stale\n")?;
    let applied = change_policy(&rig.env, &order(1), SECOND_GOOD)?;
    assert_eq!(applied.sha256, digest_of(SECOND_GOOD));
    assert_eq!(fs::read_to_string(rig.dir.path().join(POLICY_PREV_FILE))?, GOOD);
    assert!(!present(&rig, POLICY_NEW_FILE));
    Ok(())
}


fn refused_cases() -> Vec<(String, &'static str)> {
    let mut cases: Vec<(String, &'static str)> = vec![
        ("a".repeat(OVERSIZED), "too_large"),
        ("settings:\n  poll_millis: 7\n---\n".to_owned(), "charset"),
        ("settings:\n  poll_millis: 7\n...\n".to_owned(), "charset"),
        ("settings:\n  <<: {poll_millis: 7}\n".to_owned(), "charset"),
        ("settings:\r\n  poll_millis: 7\r\n".to_owned(), "charset"),
        ("settings:\n\tpoll_millis: 7\n".to_owned(), "charset"),
        ("settings:\n  poll_millis: 7 # \u{e9}\n".to_owned(), "charset"),
        ("- settings\n".to_owned(), "not_mapping"),
        ("hello\n".to_owned(), "not_mapping"),
        ("credentials_path: /etc/x\n".to_owned(), "section_not_allowed"),
        ("isolation:\n  dns: []\n".to_owned(), "section_not_allowed"),
        ("metrics:\n  mounts: [/tmp]\n".to_owned(), "section_not_allowed"),
        ("settings:\n  poll_millis: 0\n".to_owned(), "invalid"),
        ("sensor:\n  speed: 5\n".to_owned(), "invalid"),
    ];
    cases.extend(
        b"!&*|>\\"
            .iter()
            .map(|byte| (format!("settings:\n  dedup: x{}\n", char::from(*byte)), "charset")),
    );
    cases
}


#[test]
fn each_closed_word_is_spooled_and_nothing_is_written_nor_raised() -> TestResult {
    for (text, word) in refused_cases() {
        let rig = build(Some(GOOD), false)?;
        let before = live_digest(&rig);
        run_policy_order(&rig.env, &order(1), &text);
        assert_refused(&rig, word)?;
        assert_eq!(overlay_text(&rig).as_deref(), Some(GOOD), "{word}");
        assert_eq!(live_digest(&rig), before);
        assert_eq!(stored_version(&rig), None);
        assert!(!present(&rig, POLICY_PREV_FILE));
        assert_eq!(rig.ticks.load(Ordering::SeqCst), 0);
    }
    Ok(())
}


#[test]
fn a_refused_policy_with_no_old_overlay_creates_no_file() -> TestResult {
    let rig = build(None, false)?;
    run_policy_order(&rig.env, &order(1), "settings:\n  poll_millis: 0\n");
    assert_refused(&rig, "invalid")?;
    assert!(!present(&rig, POLICY_FILE));
    Ok(())
}


#[test]
fn an_equal_or_lower_version_is_stale_and_a_higher_one_is_applied() -> TestResult {
    let rig = build(None, false)?;
    write_version(&rig.state, FIVE)?;
    run_policy_order(&rig.env, &order(FIVE), GOOD);
    assert_refused(&rig, "stale_version")?;
    fs::remove_file(&rig.spool)?;
    run_policy_order(&rig.env, &order(THREE), GOOD);
    assert_refused(&rig, "stale_version")?;
    run_policy_order(&rig.env, &order(0), GOOD);
    assert!(!present(&rig, POLICY_FILE));
    assert_eq!(stored_version(&rig).as_deref(), Some("5\n"));
    fs::remove_file(&rig.spool)?;
    run_policy_order(&rig.env, &order(SIX), GOOD);
    assert_eq!(stored_version(&rig).as_deref(), Some("6\n"));
    assert_eq!(live_poll(&rig), FIRST_POLL);
    Ok(())
}


#[test]
fn two_orders_with_the_same_version_apply_once() -> TestResult {
    let rig = build(None, false)?;
    run_policy_order(&rig.env, &order(1), GOOD);
    fs::remove_file(&rig.spool)?;
    run_policy_order(&rig.env, &order(1), SECOND_GOOD);
    assert_refused(&rig, "stale_version")?;
    assert_eq!(overlay_text(&rig).as_deref(), Some(GOOD));
    Ok(())
}


fn corrupt_version(rig: &Rig, content: &[u8]) -> TestResult {
    let directory = rig.dir.path().join("state").join(POLICY_STATE_DIR);
    fs::create_dir_all(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(directory.join(POLICY_VERSION_FILE), content)?;
    Ok(())
}


#[test]
fn a_corrupt_or_oversized_version_is_state_unreadable_never_zero() -> TestResult {
    let long = "1".repeat(LONG_VERSION_BYTES);
    for content in [
        b"abc\n".as_slice(),
        b"5".as_slice(),
        b"\n".as_slice(),
        b"-1\n".as_slice(),
        long.as_bytes(),
    ] {
        let rig = build(None, false)?;
        corrupt_version(&rig, content)?;
        assert_eq!(read_version(&rig.state), Err("state_unreadable"));
        run_policy_order(&rig.env, &order(1), GOOD);
        assert_refused(&rig, "state_unreadable")?;
        assert!(!present(&rig, POLICY_FILE));
    }
    Ok(())
}


#[test]
fn a_linked_or_foreign_version_state_is_state_unreadable() -> TestResult {
    let rig = build(None, false)?;
    let directory = rig.dir.path().join("state").join(POLICY_STATE_DIR);
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(rig.dir.path().join("decoy"), "5\n")?;
    symlink(rig.dir.path().join("decoy"), directory.join(POLICY_VERSION_FILE))?;
    assert_eq!(read_version(&rig.state), Err("state_unreadable"));
    fs::remove_file(directory.join(POLICY_VERSION_FILE))?;
    fs::create_dir(directory.join(POLICY_VERSION_FILE))?;
    assert_eq!(read_version(&rig.state), Err("state_unreadable"));
    fs::remove_dir(directory.join(POLICY_VERSION_FILE))?;
    assert_eq!(read_version(&rig.state), Ok(0));
    fs::set_permissions(&directory, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert_eq!(read_version(&rig.state), Err("state_unreadable"));
    fs::set_permissions(&directory, fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::remove_dir(&directory)?;
    symlink(rig.dir.path().join("decoy"), &directory)?;
    assert_eq!(read_version(&rig.state), Err("state_unreadable"));
    assert!(policy_dir_if_present(&rig.state).is_err());
    assert!(policy_dir_created(&rig.state).is_err());
    Ok(())
}


#[test]
fn the_version_state_is_absent_then_written_then_read_back() -> TestResult {
    let rig = build(None, false)?;
    assert_eq!(read_version(&rig.state), Ok(0));
    assert!(policy_dir_if_present(&rig.state)?.is_none());
    write_version(&rig.state, FIVE)?;
    assert_eq!(read_version(&rig.state), Ok(FIVE));
    write_version(&rig.state, SIX)?;
    assert_eq!(read_version(&rig.state), Ok(SIX));
    assert!(policy_dir_if_present(&rig.state)?.is_some());
    Ok(())
}


#[test]
fn only_digits_and_one_newline_are_a_version() -> TestResult {
    assert_eq!(parse_version("12\n"), Some(TWELVE));
    assert_eq!(parse_version("0\n"), Some(0));
    ["", "\n", "12", "12\n\n", " 12\n", "+1\n", "1 \n", "x\n", "99999999999999999999999\n"]
        .iter()
        .for_each(|text| assert_eq!(parse_version(text), None, "{text}"));
    Ok(())
}


#[test]
fn an_unconfirmed_reload_restores_the_previous_overlay_and_keeps_the_version() -> TestResult {
    let rig = build(Some(GOOD), true)?;
    let before = live_digest(&rig);
    run_policy_order(&rig.env, &order(1), SECOND_GOOD);
    assert_refused(&rig, "unconfirmed")?;
    assert_eq!(overlay_text(&rig).as_deref(), Some(GOOD));
    assert!(!present(&rig, POLICY_PREV_FILE));
    assert_eq!(stored_version(&rig), None);
    assert_eq!(live_digest(&rig), before);
    assert_eq!(rig.ticks.load(Ordering::SeqCst), CONFIRM_MILLIS);
    assert_eq!(
        rig.ticks.load(Ordering::SeqCst) / agent_linux::policy_change::POLICY_POLL_MILLIS,
        EXPECTED_POLLS
    );
    Ok(())
}


#[test]
fn an_unconfirmed_reload_with_no_previous_overlay_removes_the_new_one() -> TestResult {
    let rig = build(None, true)?;
    run_policy_order(&rig.env, &order(1), GOOD);
    assert_refused(&rig, "unconfirmed")?;
    assert!(!present(&rig, POLICY_FILE));
    assert_eq!(stored_version(&rig), None);
    Ok(())
}


#[test]
fn a_failed_restore_is_logged_and_the_word_stays() -> TestResult {
    let mut rig = build(Some(GOOD), true)?;
    let base = ticking_hooks(&rig.ticks);
    let failing_restore = PolicyHooks {
        rename: Box::new(|handle, from, to| {
            if from == POLICY_PREV_FILE {
                Err(std::io::Error::other("restore refused"))
            } else {
                agent_linux::policy_change::rename_in(handle, from, to)
            }
        }),
        ..base
    };
    rig.env.hooks = failing_restore;
    let logs = captured_logs_at(tracing::Level::INFO, || run_policy_order(&rig.env, &order(1), SECOND_GOOD))?;
    assert!(logs.contains("previous policy overlay not restored"));
    assert_refused(&rig, "unconfirmed")?;
    Ok(())
}


#[test]
fn a_failed_rename_is_apply_failed_and_leaves_the_old_overlay() -> TestResult {
    let mut rig = build(Some(GOOD), false)?;
    let base = ticking_hooks(&rig.ticks);
    rig.env.hooks = PolicyHooks {
        rename: Box::new(|_handle, _from, _to| Err(std::io::Error::other("rename refused"))),
        ..base
    };
    run_policy_order(&rig.env, &order(1), SECOND_GOOD);
    assert_refused(&rig, "apply_failed")?;
    assert_eq!(overlay_text(&rig).as_deref(), Some(GOOD));
    assert!(!present(&rig, POLICY_PREV_FILE));
    assert_eq!(stored_version(&rig), None);
    assert_eq!(live_poll(&rig), FIRST_POLL);
    Ok(())
}


#[test]
fn a_staging_name_that_cannot_be_replaced_is_apply_failed() -> TestResult {
    let rig = build(Some(GOOD), false)?;
    fs::create_dir(rig.dir.path().join(POLICY_NEW_FILE))?;
    run_policy_order(&rig.env, &order(1), SECOND_GOOD);
    assert_eq!(refusal_of(&rig)?.0, "apply_failed");
    assert_eq!(overlay_text(&rig).as_deref(), Some(GOOD));
    Ok(())
}


#[test]
fn a_kept_copy_name_that_cannot_be_replaced_is_apply_failed() -> TestResult {
    let rig = build(Some(GOOD), false)?;
    fs::create_dir(rig.dir.path().join(POLICY_PREV_FILE))?;
    run_policy_order(&rig.env, &order(1), SECOND_GOOD);
    assert_eq!(refusal_of(&rig)?.0, "apply_failed");
    assert_eq!(overlay_text(&rig).as_deref(), Some(GOOD));
    assert!(!present(&rig, POLICY_NEW_FILE));
    Ok(())
}


#[test]
fn an_overlay_that_cannot_be_linked_is_apply_failed() -> TestResult {
    let rig = build(None, false)?;
    fs::create_dir(rig.dir.path().join(POLICY_FILE))?;
    run_policy_order(&rig.env, &order(1), GOOD);
    assert_eq!(refusal_of(&rig)?.0, "apply_failed");
    assert!(!present(&rig, POLICY_NEW_FILE));
    Ok(())
}


#[test]
fn an_untrusted_settings_directory_is_apply_failed_before_any_write() -> TestResult {
    let rig = build(None, false)?;
    fs::set_permissions(rig.dir.path(), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    run_policy_order(&rig.env, &order(1), GOOD);
    assert_eq!(refusal_of(&rig)?.0, "apply_failed");
    assert!(!present(&rig, POLICY_NEW_FILE) && !present(&rig, POLICY_FILE));
    Ok(())
}


#[test]
fn a_version_that_cannot_be_written_reverts_the_overlay() -> TestResult {
    let rig = build(Some(GOOD), false)?;
    let directory = rig.dir.path().join("state").join(POLICY_STATE_DIR);
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::create_dir(directory.join("version.tmp"))?;
    run_policy_order(&rig.env, &order(1), SECOND_GOOD);
    assert_eq!(refusal_of(&rig)?.0, "apply_failed");
    assert_eq!(overlay_text(&rig).as_deref(), Some(GOOD));
    assert_eq!(live_poll(&rig), FIRST_POLL);
    assert_eq!(stored_version(&rig), None);
    Ok(())
}


#[test]
fn a_swap_of_the_overlay_name_during_the_order_never_writes_through_the_link() -> TestResult {
    let mut rig = build(Some(GOOD), false)?;
    let decoy = rig.dir.path().join("decoy.yaml");
    fs::write(&decoy, "decoy\n")?;
    let base = ticking_hooks(&rig.ticks);
    let directory = rig.dir.path().to_path_buf();
    let target = decoy.clone();
    rig.env.hooks = PolicyHooks {
        staged: Box::new(move |_settings| {
            fs::remove_file(directory.join(POLICY_FILE))
                .inspect_err(|error| tracing::warn!(%error, "swap step failed"))
                .ok();
            symlink(&target, directory.join(POLICY_FILE))
                .inspect_err(|error| tracing::warn!(%error, "swap step failed"))
                .ok();
        }),
        ..base
    };
    run_policy_order(&rig.env, &order(1), SECOND_GOOD);
    assert_eq!(fs::read_to_string(&decoy)?, "decoy\n");
    assert!(!fs::symlink_metadata(rig.dir.path().join(POLICY_FILE))?.file_type().is_symlink());
    assert_eq!(overlay_text(&rig).as_deref(), Some(SECOND_GOOD));
    assert_eq!(live_digest(&rig), Some(digest_of(SECOND_GOOD)));
    Ok(())
}


#[test]
fn no_policy_text_reaches_the_audit_the_lines_or_any_log() -> TestResult {
    let texts = [
        format!("sensor:\n  {MARKER}: 1\n"),
        format!("sensor: [{MARKER}\n"),
        format!("settings:\n  poll_millis: {MARKER}\n"),
        format!("{MARKER}: 1\n"),
        format!("settings:\n  poll_millis: 0 # {MARKER}\n"),
        format!("settings:\n  poll_millis: 9 # {MARKER}\n"),
    ];
    let rig = build(None, false)?;
    let logs = captured_logs_at(tracing::Level::TRACE, || {
        texts
            .iter()
            .zip(1..)
            .for_each(|(text, version)| run_policy_order(&rig.env, &order(version), text));
        run_policy_order(&rig.env, &order(1), &texts.concat());
    })?;
    assert!(!logs.contains(MARKER), "{logs}");
    assert!(!fs::read_to_string(&rig.audit_file)?.contains(MARKER));
    assert!(!fs::read_to_string(&rig.spool)?.contains(MARKER));
    assert!(fs::read_to_string(&rig.audit_file)?.contains("policy.change_started"));
    assert!(fs::read_to_string(&rig.audit_file)?.contains("command.change_policy"));
    Ok(())
}


#[test]
fn the_audit_records_the_intent_and_the_settled_result_with_words_only() -> TestResult {
    let rig = build(None, false)?;
    let started = started_entry(&rig.env, &order(THREE));
    assert_eq!(started.action, "policy.change_started");
    assert_eq!(started.parameters.get("version").map(String::as_str), Some("3"));
    assert_eq!(started.parameters.len(), 1);
    let applied = settled_entry(
        &rig.env,
        &order(THREE),
        &Ok(Applied {
            version: THREE,
            sha256: "d".to_owned(),
        }),
    );
    assert_eq!(applied.action, "command.change_policy");
    assert_eq!(applied.parameters.get("result").map(String::as_str), Some("ok"));
    assert_eq!(applied.parameters.get("sha256").map(String::as_str), Some("d"));
    let refused = settled_entry(&rig.env, &order(THREE), &Err("invalid"));
    assert_eq!(refused.parameters.get("reason").map(String::as_str), Some("invalid"));
    assert_eq!(refused.parameters.get("result").map(String::as_str), Some("failed"));
    assert_eq!(refused.parameters.get("version").map(String::as_str), Some("3"));
    Ok(())
}


#[test]
fn a_failing_audit_is_logged_and_never_undoes_the_change() -> TestResult {
    let mut rig = build(None, false)?;
    rig.env.audit = Arc::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    let logs = captured_logs_at(tracing::Level::INFO, || run_policy_order(&rig.env, &order(1), GOOD))?;
    assert!(logs.contains("policy audit failed"));
    assert_eq!(live_poll(&rig), FIRST_POLL);
    assert_eq!(stored_version(&rig).as_deref(), Some("1\n"));
    Ok(())
}


#[test]
fn a_full_spool_and_a_failed_append_are_counted_and_the_change_stands() -> TestResult {
    let mut rig = build(None, false)?;
    rig.env.sink = Arc::new(OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes: SMALL_SPOOL,
            ..SourceSettings::default()
        })),
        ..crate::support::same_sink(&rig.env.sink)
    });
    spool_result(
        &rig.env,
        &order(1),
        &Ok(Applied {
            version: 1,
            sha256: "d".to_owned(),
        }),
    );
    assert_eq!(rig.env.sink.failed.load(Ordering::SeqCst), 1);
    assert!(!rig.spool.exists());
    rig.env.sink = Arc::new(crate::support::same_sink(&rig.env.sink));
    fs::create_dir(&rig.spool)?;
    spool_result(&rig.env, &order(1), &Err("invalid"));
    assert_eq!(rig.env.sink.failed.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn the_production_environment_changes_a_policy_with_the_real_clock_and_rename() -> TestResult {
    let rig = build(None, false)?;
    let production = production_policy_env(
        Arc::clone(&rig.env.engine),
        rig.settings.clone(),
        Arc::clone(&rig.env.state),
        "t1".to_owned(),
        Arc::clone(&rig.env.audit),
        Arc::clone(&rig.env.sink),
    );
    let first = monotonic_millis();
    assert!(monotonic_millis() >= first);
    assert!(first > 0);
    let applied = change_policy(&production, &order(1), GOOD)?;
    assert_eq!(
        applied,
        Applied {
            version: 1,
            sha256: digest_of(GOOD)
        }
    );
    assert!(!production.slot.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn the_confirmation_answers_with_the_live_digest_or_none_at_the_deadline() -> TestResult {
    let rig = build(Some(GOOD), false)?;
    assert_eq!(confirm(&rig.env, &digest_of(GOOD)), Some(digest_of(GOOD)));
    assert_eq!(rig.ticks.load(Ordering::SeqCst), 0);
    assert_eq!(confirm(&rig.env, &digest_of(SECOND_GOOD)), None);
    assert!(rig.ticks.load(Ordering::SeqCst) >= CONFIRM_MILLIS);
    Ok(())
}


#[test]
fn a_clock_that_never_moves_still_ends_the_wait_at_the_poll_cap() -> TestResult {
    let mut rig = build(Some(GOOD), false)?;
    let pauses = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&pauses);
    let base = ticking_hooks(&rig.ticks);
    rig.env.hooks = PolicyHooks {
        sleep: Box::new(move |_pause| {
            counter.fetch_add(1, Ordering::SeqCst);
        }),
        ..base
    };
    assert_eq!(confirm(&rig.env, &digest_of(SECOND_GOOD)), None);
    assert_eq!(pauses.load(Ordering::SeqCst), agent_linux::policy_change::MAX_CONFIRM_POLLS);
    Ok(())
}


#[test]
fn both_spooled_lines_are_valid_ingest_messages() -> TestResult {
    let rig = build(None, false)?;
    spool_result(
        &rig.env,
        &order(1),
        &Ok(Applied {
            version: 1,
            sha256: digest_of(GOOD),
        }),
    );
    spool_result(&rig.env, &order(1), &Err("invalid"));
    let text = fs::read_to_string(&rig.spool)?;
    assert_eq!(text.lines().count(), LINE_PAIR * LINE_PAIR);
    for line in text.lines() {
        assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
    }
    Ok(())
}
