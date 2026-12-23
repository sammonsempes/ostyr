#![cfg(unix)]


use crate::isolation_common as isolation;
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_channel::model::ExecuteRefusal;
use agent_command::model::{Command, KeyClass};
use agent_windows::dispatch::{
    admin_queue, command_entry, finish_policy, run_admin_worker, run_order, settle_order, AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE,
    COMMAND_MODULE, MAX_ORDER_POLLS,
};
use agent_windows::install::hex_text;
use agent_windows::outcome::OutcomeSink;
use agent_windows::policy::{
    MAX_POLICY_BYTES, WORD_CHARSET, WORD_INVALID, WORD_NOT_MAPPING, WORD_SECTION_NOT_ALLOWED, WORD_STATE_UNREADABLE, WORD_TOO_LARGE,
};
use agent_windows::policy::{POLICY_FILE, POLICY_NEW_FILE, POLICY_PREV_FILE};
use agent_windows::policy_change::{
    change_policy, check_target, confirmed, install, keep_request, make_directory, parse_version, policy_execute_fn, policy_fields, read_base,
    read_version, replace_write_through, restore, stage_file, store_version, take_request, validated, version_path, Applied, PolicyEnv,
    PolicyRequest, MAX_CONFIRM_POLLS, MAX_VERSION_BYTES, POLICY_DIR, POLICY_POLL_MILLIS, POLICY_THREAD, VERSION_FILE, VERSION_NEW_FILE,
    WORD_APPLY_FAILED, WORD_BUSY, WORD_STALE_VERSION, WORD_UNCONFIRMED,
};
use agent_windows::round::reload_once_per_refusal;
use agent_windows::serve::{monotonic_millis, pause_policy_poll};
use agent_windows::settings::{open_settings, Settings};
use agent_windows::types::{OpenFn, SharedObserved};
use core_audit::log::{append, genesis_log};
use core_config::reload::{current_config, ReloadContext, ReloadEngine};
use serde_json::json;
use siem_ingest::parse::check_message;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use sys_windows::service_plan::executable_digest;
use sys_windows::types::DirAclError;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;


const GOOD: &str = "audit_file: audit-log\n";


const SEVEN: &str = "poll_interval_seconds: 7\n";


const NINE: &str = "poll_interval_seconds: 9\n";


const SEVEN_SECONDS: u64 = 7;


const NINE_SECONDS: u64 = 9;


const FIRST_VERSION: u64 = 3;


const SINK_SECOND: i64 = 1_766_448_123;


const SINK_TIME: &str = "2025-12-23T00:02:03Z";


const LINE_LIMIT: usize = 524_288;


const SECOND_VERSION: u64 = 5;


const SEQUENCE: u64 = 11;


const OTHER_SEQUENCE: u64 = 12;


const THIRD_SEQUENCE: u64 = 13;


const ISSUED_AT: u64 = 1;


const EXPIRES_AT: u64 = 2;


const NONCE_BYTES: usize = 16;


const LINE_POLLS: u32 = 2_000;


const LINE_POLL: Duration = Duration::from_millis(5);


const HOLD_SECONDS: u64 = 60;


const VERSION_DIGITS_OVER: usize = 33;


const OVER_THE_SETTINGS_CAP: usize = 5_000;


const FILL_BYTE: u8 = b'a';


const ENDLESS_CLOCK_STEP: u64 = 0;


const THREE_SETTLED: u64 = 3;


const CASE_COUNT: usize = 12;


const TWELVE: u64 = 12;


const BAD_BYTE: u8 = 0xff;


const PAIR: usize = 2;


pub fn open_plain(path: &Path) -> Result<File, DirAclError> {
    File::open(path).map_err(|source| DirAclError::Open {
        path: path.to_path_buf(),
        kind: source.kind(),
    })
}


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: COMMAND_MODULE.to_owned(),
        tenant: "lab".to_owned(),
        module: COMMAND_MODULE.to_owned(),
        target: "settings.yaml".to_owned(),
        origin: "reload".to_owned(),
    }
}


fn digest_of(text: &str) -> String {
    hex_text(&executable_digest(text.as_bytes()))
}


struct Live {
    engine: Arc<ReloadEngine<Settings>>,
    observed: SharedObserved,
}


fn live(state: &Path) -> Result<Live, Box<dyn std::error::Error>> {
    isolation::force_logging()?;
    fs::write(state.join("settings.yaml"), GOOD)?;
    let observed = SharedObserved::default();
    let log = genesis_log(std::io::sink());
    let engine = open_settings(
        state.join("settings.yaml"),
        Box::new(move |entry| append(&log, entry)),
        context(),
        Arc::clone(&observed),
    )?;
    Ok(Live {
        engine: Arc::new(engine),
        observed,
    })
}


struct Counters {
    ticks: Arc<AtomicU64>,
    pauses: Arc<AtomicU64>,
    reloads: Arc<AtomicU64>,
}


fn counted(step: u64) -> Counters {
    Counters {
        ticks: Arc::new(AtomicU64::new(0)),
        pauses: Arc::new(AtomicU64::new(0)),
        reloads: Arc::new(AtomicU64::new(step)),
    }
}


fn bare_env(state: &Path, counters: &Counters, step: u64) -> PolicyEnv {
    let ticks = Arc::clone(&counters.ticks);
    let pauses = Arc::clone(&counters.pauses);
    let reloads = Arc::clone(&counters.reloads);
    PolicyEnv {
        state_dir: state.to_path_buf(),
        open: open_plain,
        replace: replace_write_through,
        reload: Arc::new(move || {
            reloads.fetch_add(1, Ordering::SeqCst);
        }),
        in_force: Arc::new(|| None),
        clock: Arc::new(move || ticks.fetch_add(step, Ordering::SeqCst)),
        pause: Arc::new(move || {
            pauses.fetch_add(1, Ordering::SeqCst);
        }),
        stop: Arc::new(AtomicBool::new(false)),
        busy: AtomicBool::new(false),
        pending: Mutex::new(VecDeque::new()),
    }
}


fn live_env(state: &Path, engine: &Live, counters: &Counters) -> PolicyEnv {
    let reloading = Arc::clone(&engine.engine);
    let observed = Arc::clone(&engine.observed);
    let observing = Arc::clone(&engine.engine);
    PolicyEnv {
        reload: Arc::new(move || reload_once_per_refusal(&reloading, &observed)),
        in_force: Arc::new(move || current_config(&observing).policy_sha256.clone()),
        ..bare_env(state, counters, POLICY_POLL_MILLIS)
    }
}


fn request(version: u64, policy: &str) -> PolicyRequest {
    PolicyRequest {
        sequence: SEQUENCE,
        version,
        policy: policy.to_owned(),
    }
}


struct Rig {
    root: TempDir,
    live: Live,
    env: PolicyEnv,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let engine = live(root.path())?;
    let env = live_env(root.path(), &engine, &counted(0));
    Ok(Rig { root, live: engine, env })
}


fn poll_seconds(rig: &Rig) -> u64 {
    current_config(&rig.live.engine).poll_interval_seconds
}


fn file_text(rig: &Rig, name: &str) -> Result<String, std::io::Error> {
    fs::read_to_string(rig.root.path().join(name))
}


#[test]
fn a_good_policy_is_applied_confirmed_and_its_version_raised() -> TestResult {
    let made = rig()?;
    let done = change_policy(&made.env, &request(FIRST_VERSION, SEVEN))?;
    assert_eq!(
        done,
        Applied {
            version: FIRST_VERSION,
            sha256: digest_of(SEVEN)
        }
    );
    assert_eq!(poll_seconds(&made), SEVEN_SECONDS);
    assert_eq!(file_text(&made, POLICY_FILE)?, SEVEN);
    assert_eq!(fs::read_to_string(version_path(made.root.path()))?, format!("{FIRST_VERSION}\n"));
    assert!(!made.root.path().join(POLICY_PREV_FILE).exists() && !made.root.path().join(POLICY_NEW_FILE).exists());
    Ok(())
}


#[test]
fn a_second_change_keeps_the_first_overlay_as_prev_and_replaces_the_live_value() -> TestResult {
    let made = rig()?;
    change_policy(&made.env, &request(FIRST_VERSION, SEVEN))?;
    let done = change_policy(&made.env, &request(SECOND_VERSION, NINE))?;
    assert_eq!(done.version, SECOND_VERSION);
    assert_eq!(poll_seconds(&made), NINE_SECONDS);
    assert_eq!(file_text(&made, POLICY_PREV_FILE)?, SEVEN);
    assert_eq!(file_text(&made, POLICY_FILE)?, NINE);
    Ok(())
}


fn refused_word(made: &Rig, version: u64, policy: &str) -> Result<&'static str, Box<dyn std::error::Error>> {
    change_policy(&made.env, &request(version, policy))
        .err()
        .ok_or_else(|| "the policy was applied".into())
}


fn untouched(made: &Rig, overlay: &str, version: u64) -> TestResult {
    assert_eq!(file_text(made, POLICY_FILE)?, overlay);
    assert_eq!(read_version(made.root.path()), Ok(version));
    assert_eq!(poll_seconds(made), SEVEN_SECONDS);
    assert!(!made.root.path().join(POLICY_NEW_FILE).exists());
    Ok(())
}


#[test]
fn every_refusal_spools_its_closed_word_and_keeps_the_old_overlay() -> TestResult {
    let made = rig()?;
    change_policy(&made.env, &request(FIRST_VERSION, SEVEN))?;
    let large = "a".repeat(usize::try_from(MAX_POLICY_BYTES)? + 1);
    let cases: [(&str, &str, u64); CASE_COUNT] = [
        (WORD_TOO_LARGE, &large, SECOND_VERSION),
        (WORD_CHARSET, "poll_interval_seconds:\t7\n", SECOND_VERSION),
        (WORD_CHARSET, "poll_interval_seconds: 7\n---\n", SECOND_VERSION),
        (WORD_CHARSET, "poll_interval_seconds: 07\n", SECOND_VERSION),
        (WORD_NOT_MAPPING, "- a\n", SECOND_VERSION),
        (WORD_NOT_MAPPING, "abc\n", SECOND_VERSION),
        (WORD_SECTION_NOT_ALLOWED, "audit_file: other\n", SECOND_VERSION),
        (WORD_SECTION_NOT_ALLOWED, "isolation: x\n", SECOND_VERSION),
        (WORD_INVALID, "poll_interval_seconds: 0\n", SECOND_VERSION),
        (WORD_INVALID, "batch: 1\nbatch: 2\n", SECOND_VERSION),
        (WORD_STALE_VERSION, NINE, FIRST_VERSION),
        (WORD_STALE_VERSION, NINE, FIRST_VERSION - 1),
    ];
    cases.iter().try_for_each(|(word, policy, version)| -> TestResult {
        assert_eq!(refused_word(&made, *version, policy)?, *word, "{policy:?}");
        untouched(&made, SEVEN, FIRST_VERSION)
    })
}


#[test]
fn an_unreadable_state_is_refused_never_read_as_zero() -> TestResult {
    let made = rig()?;
    let directory = made.root.path().join(POLICY_DIR);
    fs::create_dir(&directory)?;
    let version = version_path(made.root.path());
    ["abc", "007", "", "1\n\n", "-1"].iter().try_for_each(|text| -> TestResult {
        fs::write(&version, text)?;
        assert_eq!(refused_word(&made, SECOND_VERSION, SEVEN)?, WORD_STATE_UNREADABLE, "{text:?}");
        assert!(!made.root.path().join(POLICY_FILE).exists());
        Ok(())
    })?;
    fs::write(&version, vec![b'1'; VERSION_DIGITS_OVER])?;
    assert_eq!(read_version(made.root.path()), Err(WORD_STATE_UNREADABLE));
    fs::remove_file(&version)?;
    fs::create_dir(&version)?;
    assert_eq!(read_version(made.root.path()), Err(WORD_STATE_UNREADABLE));
    fs::remove_dir(&version)?;
    fs::remove_dir(&directory)?;
    fs::write(&directory, "x")?;
    assert_eq!(read_version(made.root.path()), Err(WORD_STATE_UNREADABLE));
    assert_eq!(MAX_VERSION_BYTES, u64::try_from(VERSION_DIGITS_OVER)? - 1);
    Ok(())
}


#[test]
fn the_version_grammar_is_plain_decimal_with_one_optional_line_feed() -> TestResult {
    assert_eq!(parse_version(b"0"), Ok(0));
    assert_eq!(parse_version(b"12\n"), Ok(TWELVE));
    assert_eq!(parse_version(&[BAD_BYTE]), Err(WORD_STATE_UNREADABLE));
    assert_eq!(parse_version(b"18446744073709551616"), Err(WORD_STATE_UNREADABLE));
    Ok(())
}


#[test]
fn an_unreadable_settings_file_is_state_unreadable() -> TestResult {
    let made = rig()?;
    let cases: [(&str, OpenFn); PAIR] = [("refused", refusing_open), ("directory", directory_open)];
    cases.iter().try_for_each(|(name, open)| -> TestResult {
        let env = PolicyEnv {
            open: *open,
            ..bare_env(made.root.path(), &counted(0), POLICY_POLL_MILLIS)
        };
        assert_eq!(read_base(&env).err(), Some(WORD_STATE_UNREADABLE), "{name}");
        assert_eq!(
            validated(&env, &request(FIRST_VERSION, SEVEN)).err(),
            Some(WORD_STATE_UNREADABLE),
            "{name}"
        );
        Ok(())
    })?;
    fs::write(made.root.path().join("settings.yaml"), vec![FILL_BYTE; OVER_THE_SETTINGS_CAP])?;
    assert_eq!(read_base(&made.env).err(), Some(WORD_STATE_UNREADABLE));
    fs::write(made.root.path().join("settings.yaml"), "poll_interval_seconds:\t1\n")?;
    assert_eq!(read_base(&made.env).err(), Some(WORD_STATE_UNREADABLE));
    Ok(())
}


fn refusing_open(path: &Path) -> Result<File, DirAclError> {
    Err(DirAclError::Open {
        path: path.to_path_buf(),
        kind: std::io::ErrorKind::PermissionDenied,
    })
}


fn directory_open(path: &Path) -> Result<File, DirAclError> {
    open_plain(path.parent().unwrap_or(path))
}


fn failing_replace(_directory: &Path, _from: &str, _to: &str) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
}


fn failing_version_replace(directory: &Path, from: &str, to: &str) -> std::io::Result<()> {
    if from == VERSION_NEW_FILE {
        failing_replace(directory, from, to)
    } else {
        replace_write_through(directory, from, to)
    }
}


fn failing_restore(directory: &Path, from: &str, to: &str) -> std::io::Result<()> {
    if from == POLICY_PREV_FILE {
        failing_replace(directory, from, to)
    } else {
        replace_write_through(directory, from, to)
    }
}


#[test]
fn a_failed_replace_is_apply_failed_and_leaves_nothing_behind() -> TestResult {
    let made = rig()?;
    change_policy(&made.env, &request(FIRST_VERSION, SEVEN))?;
    let env = PolicyEnv {
        replace: failing_replace,
        ..live_env(made.root.path(), &made.live, &counted(0))
    };
    assert_eq!(change_policy(&env, &request(SECOND_VERSION, NINE)).err(), Some(WORD_APPLY_FAILED));
    untouched(&made, SEVEN, FIRST_VERSION)
}


#[test]
fn a_staging_or_link_failure_is_apply_failed() -> TestResult {
    let made = rig()?;
    change_policy(&made.env, &request(FIRST_VERSION, SEVEN))?;
    let staged = made.root.path().join(POLICY_NEW_FILE);
    fs::create_dir(&staged)?;
    assert_eq!(install(&made.env, &request(SECOND_VERSION, NINE)).err(), Some(WORD_APPLY_FAILED));
    fs::remove_dir(&staged)?;
    let previous = made.root.path().join(POLICY_PREV_FILE);
    fs::create_dir(&previous)?;
    fs::write(previous.join("held"), "x")?;
    assert_eq!(install(&made.env, &request(SECOND_VERSION, NINE)).err(), Some(WORD_APPLY_FAILED));
    assert!(!staged.exists());
    assert_eq!(file_text(&made, POLICY_FILE)?, SEVEN);
    Ok(())
}


#[test]
fn an_overlay_that_is_a_link_or_a_directory_is_refused_and_never_replaced_through() -> TestResult {
    let made = rig()?;
    let target = made.root.path().join("elsewhere");
    fs::write(&target, "kept")?;
    let policy = made.root.path().join(POLICY_FILE);
    std::os::unix::fs::symlink(&target, &policy)?;
    assert_eq!(refused_word(&made, FIRST_VERSION, SEVEN)?, WORD_STATE_UNREADABLE);
    assert_eq!(fs::read_to_string(&target)?, "kept");
    fs::remove_file(&policy)?;
    fs::create_dir(&policy)?;
    assert_eq!(check_target(&policy), Err(WORD_STATE_UNREADABLE));
    assert_eq!(
        check_target(&made.root.path().join("settings.yaml").join("x")),
        Err(WORD_STATE_UNREADABLE)
    );
    assert_eq!(check_target(&made.root.path().join("absent")), Ok(()));
    Ok(())
}


#[test]
fn a_change_the_live_settings_never_show_is_unconfirmed_and_the_previous_overlay_returns() -> TestResult {
    let made = rig()?;
    change_policy(&made.env, &request(FIRST_VERSION, SEVEN))?;
    let counters = counted(0);
    let env = bare_env(made.root.path(), &counters, POLICY_POLL_MILLIS);
    assert_eq!(change_policy(&env, &request(SECOND_VERSION, NINE)).err(), Some(WORD_UNCONFIRMED));
    assert_eq!(file_text(&made, POLICY_FILE)?, SEVEN);
    assert_eq!(read_version(made.root.path()), Ok(FIRST_VERSION));
    assert!(counters.reloads.load(Ordering::SeqCst) > 1);
    assert!(counters.pauses.load(Ordering::SeqCst) > 0);
    assert!(!made.root.path().join(POLICY_PREV_FILE).exists());
    Ok(())
}


#[test]
fn an_unconfirmed_first_change_removes_the_file() -> TestResult {
    let made = rig()?;
    let env = bare_env(made.root.path(), &counted(0), POLICY_POLL_MILLIS);
    assert_eq!(change_policy(&env, &request(FIRST_VERSION, SEVEN)).err(), Some(WORD_UNCONFIRMED));
    assert!(!made.root.path().join(POLICY_FILE).exists());
    assert!(!version_path(made.root.path()).exists());
    Ok(())
}


#[test]
fn the_confirmation_ends_at_the_deadline_of_the_injected_clock_or_the_poll_cap() -> TestResult {
    let made = rig()?;
    let stepping = counted(0);
    let env = bare_env(made.root.path(), &stepping, POLICY_POLL_MILLIS);
    assert!(!confirmed(&env, "digest"));
    let steps = stepping.reloads.load(Ordering::SeqCst);
    assert!(steps > 1 && steps <= MAX_CONFIRM_POLLS, "{steps}");
    let frozen = counted(0);
    let capped = bare_env(made.root.path(), &frozen, ENDLESS_CLOCK_STEP);
    assert!(!confirmed(&capped, "digest"));
    assert_eq!(frozen.reloads.load(Ordering::SeqCst), MAX_CONFIRM_POLLS);
    assert_eq!(frozen.pauses.load(Ordering::SeqCst), MAX_CONFIRM_POLLS);
    Ok(())
}


#[test]
fn a_stop_ends_the_confirmation_at_once_as_unconfirmed() -> TestResult {
    let made = rig()?;
    let counters = counted(0);
    let env = bare_env(made.root.path(), &counters, ENDLESS_CLOCK_STEP);
    env.stop.store(true, Ordering::SeqCst);
    assert_eq!(change_policy(&env, &request(FIRST_VERSION, SEVEN)).err(), Some(WORD_UNCONFIRMED));
    assert_eq!(counters.pauses.load(Ordering::SeqCst), 0);
    assert!(!made.root.path().join(POLICY_FILE).exists());
    Ok(())
}


#[test]
fn the_version_is_raised_after_the_confirmation_only() -> TestResult {
    let made = rig()?;
    let seen = Arc::new(Mutex::new(Vec::<bool>::new()));
    let version = version_path(made.root.path());
    let recording = Arc::clone(&seen);
    let observing = Arc::clone(&made.live.engine);
    let env = PolicyEnv {
        in_force: Arc::new(move || {
            if let Ok(mut found) = recording.lock() {
                found.push(version.exists());
            }
            current_config(&observing).policy_sha256.clone()
        }),
        ..live_env(made.root.path(), &made.live, &counted(0))
    };
    change_policy(&env, &request(FIRST_VERSION, SEVEN))?;
    let flags = seen.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(flags.first(), Some(&false), "{flags:?}");
    assert_eq!(flags.last(), Some(&true), "{flags:?}");
    Ok(())
}


#[test]
fn the_applied_digest_is_the_one_read_back_from_the_live_settings() -> TestResult {
    let made = rig()?;
    let reads = Arc::new(AtomicU64::new(0));
    let counting = Arc::clone(&reads);
    let expected = digest_of(SEVEN);
    let answer = expected.clone();
    let env = PolicyEnv {
        reload: Arc::new(|| ()),
        in_force: Arc::new(move || {
            Some(if counting.fetch_add(1, Ordering::SeqCst) == 0 {
                answer.clone()
            } else {
                "later".to_owned()
            })
        }),
        ..bare_env(made.root.path(), &counted(0), POLICY_POLL_MILLIS)
    };
    let done = change_policy(&env, &request(FIRST_VERSION, SEVEN))?;
    assert_eq!(done.sha256, "later");
    assert_ne!(done.sha256, expected);
    let vanishing = Arc::new(AtomicU64::new(0));
    let flipping = Arc::clone(&vanishing);
    let digest = digest_of(NINE);
    let vanished = PolicyEnv {
        in_force: Arc::new(move || (flipping.fetch_add(1, Ordering::SeqCst) == 0).then(|| digest.clone())),
        ..bare_env(made.root.path(), &counted(0), POLICY_POLL_MILLIS)
    };
    assert_eq!(change_policy(&vanished, &request(SECOND_VERSION, NINE))?.sha256, "none");
    Ok(())
}


#[test]
fn a_version_that_cannot_be_raised_restores_the_overlay_and_is_apply_failed() -> TestResult {
    let made = rig()?;
    change_policy(&made.env, &request(FIRST_VERSION, SEVEN))?;
    let env = PolicyEnv {
        replace: failing_version_replace,
        ..live_env(made.root.path(), &made.live, &counted(0))
    };
    assert_eq!(change_policy(&env, &request(SECOND_VERSION, NINE)).err(), Some(WORD_APPLY_FAILED));
    assert_eq!(file_text(&made, POLICY_FILE)?, SEVEN);
    assert_eq!(poll_seconds(&made), SEVEN_SECONDS);
    assert_eq!(read_version(made.root.path()), Ok(FIRST_VERSION));
    assert!(!made.root.path().join(POLICY_DIR).join(VERSION_NEW_FILE).exists());
    Ok(())
}


#[test]
fn a_previous_overlay_that_cannot_be_put_back_is_logged_and_the_word_stays_unconfirmed() -> TestResult {
    let made = rig()?;
    change_policy(&made.env, &request(FIRST_VERSION, SEVEN))?;
    let env = PolicyEnv {
        replace: failing_restore,
        ..bare_env(made.root.path(), &counted(0), POLICY_POLL_MILLIS)
    };
    assert_eq!(change_policy(&env, &request(SECOND_VERSION, NINE)).err(), Some(WORD_UNCONFIRMED));
    assert_eq!(file_text(&made, POLICY_FILE)?, NINE);
    Ok(())
}


#[test]
fn restore_names_each_failure() -> TestResult {
    let made = rig()?;
    let state = made.root.path();
    assert!(restore(&made.env).is_ok());
    let policy = state.join(POLICY_FILE);
    fs::create_dir(&policy)?;
    assert!(restore(&made.env).is_err());
    fs::remove_dir(&policy)?;
    let beside = tempdir()?;
    let file_as_directory = beside.path().join("plain");
    fs::write(&file_as_directory, "x")?;
    let broken = bare_env(&file_as_directory, &counted(0), POLICY_POLL_MILLIS);
    assert!(restore(&broken).is_err());
    Ok(())
}


#[test]
fn the_version_helpers_name_their_failures() -> TestResult {
    let made = rig()?;
    let state = made.root.path();
    assert!(make_directory(&state.join(POLICY_DIR)).is_ok());
    assert!(make_directory(&state.join(POLICY_DIR)).is_ok());
    assert!(make_directory(&state.join("missing").join("deeper")).is_err());
    let staged = state.join("staged");
    stage_file(&staged, b"a")?;
    assert!(stage_file(&staged, b"b").is_err());
    assert_eq!(fs::read_to_string(&staged)?, "a");
    let directory = state.join(POLICY_DIR);
    fs::create_dir(directory.join(VERSION_NEW_FILE))?;
    assert!(store_version(&made.env, FIRST_VERSION).is_err());
    fs::remove_dir(directory.join(VERSION_NEW_FILE))?;
    assert_eq!(store_version(&made.env, FIRST_VERSION)?, FIRST_VERSION);
    let guarded = PolicyEnv {
        replace: failing_replace,
        ..bare_env(state, &counted(0), POLICY_POLL_MILLIS)
    };
    assert!(store_version(&guarded, SECOND_VERSION).is_err());
    assert!(!directory.join(VERSION_NEW_FILE).exists());
    let missing = bare_env(&state.join("missing").join("deeper"), &counted(0), POLICY_POLL_MILLIS);
    assert!(store_version(&missing, FIRST_VERSION).is_err());
    assert_eq!(VERSION_FILE, "version");
    Ok(())
}


#[test]
fn the_production_clock_and_pause_work() -> TestResult {
    let first = monotonic_millis();
    pause_policy_poll();
    assert!(monotonic_millis() >= first);
    Ok(())
}


#[test]
fn the_off_windows_replace_is_a_rename_inside_the_directory() -> TestResult {
    let root = tempdir()?;
    fs::write(root.path().join("a"), "x")?;
    replace_write_through(root.path(), "a", "b")?;
    assert_eq!(fs::read_to_string(root.path().join("b"))?, "x");
    assert!(replace_write_through(root.path(), "a", "b").is_err());
    Ok(())
}


fn command(sequence: u64, action: serde_json::Value) -> Result<Command, serde_json::Error> {
    serde_json::from_value(json!({
        "key_id": "k", "key_class": "sensitive", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": sequence, "nonce": vec![isolation::ZERO_BYTE; NONCE_BYTES], "action": action,
    }))
}


fn change_command(sequence: u64, version: u64, policy: &str) -> Result<Command, serde_json::Error> {
    command(sequence, json!({ "ChangePolicy": { "version": version, "policy": policy } }))
}


#[test]
fn the_executor_keeps_the_text_and_queues_kind_and_sequence_only() -> TestResult {
    let made = rig()?;
    let env = Arc::new(made.env);
    let (queue, mut orders) = admin_queue();
    let execute = policy_execute_fn(queue, Arc::clone(&env));
    execute(change_command(SEQUENCE, FIRST_VERSION, SEVEN)?).map_err(|refused| refused.to_string())?;
    assert_eq!(
        orders.try_recv()?,
        AdminOrder {
            kind: AdminKind::ChangePolicy,
            key_class: KeyClass::Sensitive,
            sequence: SEQUENCE,
            issued_at: ISSUED_AT,
        }
    );
    assert_eq!(take_request(&env, SEQUENCE), Some(request(FIRST_VERSION, SEVEN)));
    assert_eq!(take_request(&env, SEQUENCE), None);
    Ok(())
}


#[test]
fn the_executor_refuses_another_action_a_closed_queue_and_too_many_waiting() -> TestResult {
    let made = rig()?;
    let env = Arc::new(made.env);
    let (queue, orders) = admin_queue();
    let execute = policy_execute_fn(queue.clone(), Arc::clone(&env));
    assert_eq!(execute(command(SEQUENCE, json!("Ping"))?).err(), Some(ExecuteRefusal::Invalid));
    drop(orders);
    assert_eq!(execute(change_command(SEQUENCE, FIRST_VERSION, SEVEN)?).err(), Some(ExecuteRefusal::Busy));
    assert_eq!(take_request(&env, SEQUENCE), None);
    (0..ADMIN_QUEUE).try_for_each(|index| -> TestResult {
        let sequence = u64::try_from(index)?;
        keep_request(
            &env,
            PolicyRequest {
                sequence,
                ..request(1, SEVEN)
            },
        )
        .map_err(|refused| refused.to_string())?;
        Ok(())
    })?;
    assert_eq!(execute(change_command(SEQUENCE, FIRST_VERSION, SEVEN)?).err(), Some(ExecuteRefusal::Busy));
    assert_eq!(env.pending.lock().map_err(|_| "poisoned")?.len(), ADMIN_QUEUE);
    Ok(())
}


#[test]
fn the_spool_line_names_the_applied_version_and_digest_or_the_closed_word() -> TestResult {
    let order = AdminOrder {
        kind: AdminKind::ChangePolicy,
        key_class: KeyClass::Sensitive,
        sequence: SEQUENCE,
        issued_at: ISSUED_AT,
    };
    let applied = policy_fields(&(
        order,
        FIRST_VERSION,
        Ok(Applied {
            version: SECOND_VERSION,
            sha256: "abc".to_owned(),
        }),
    ));
    assert_eq!(
        serde_json::Value::Object(applied),
        json!({"agent": {"policy": {"state": "policy_applied", "version": SECOND_VERSION, "sha256": "abc"}}})
    );
    let refused = policy_fields(&(order, FIRST_VERSION, Err(WORD_BUSY)));
    assert_eq!(
        serde_json::Value::Object(refused),
        json!({"agent": {"policy": {"state": "policy_refused", "reason": "busy", "version": FIRST_VERSION}}})
    );
    Ok(())
}


fn sink_clock() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(SINK_SECOND).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}


fn sink_dated(spool: &Path, now: fn() -> OffsetDateTime) -> Arc<OutcomeSink> {
    Arc::new(OutcomeSink {
        spool: spool.to_path_buf(),
        limit: Arc::new(|| isolation::SINK_LIMIT),
        lock_attempts: isolation::SINK_ATTEMPTS,
        pause: Arc::new(isolation::no_pause),
        now,
        failed: AtomicU64::new(0),
    })
}


#[tokio::test]
async fn a_finished_policy_change_is_one_line_with_the_time_of_the_sinks_clock() -> TestResult {
    let mut made = site()?;
    made.env.outcomes = sink_dated(&made.spool, sink_clock);
    let done = (change_order(SEQUENCE), FIRST_VERSION, Err(WORD_STALE_VERSION));
    finish_policy(&made.env, done).await;
    assert_eq!(
        policy_lines(&made),
        vec![json!({
            "@timestamp": SINK_TIME,
            "ecs": {"version": "8.11"},
            "event": {"kind": "state", "dataset": "ostyr.agent.policy"},
            "agent": {"policy": {"state": "policy_refused", "reason": WORD_STALE_VERSION, "version": FIRST_VERSION}},
        })]
    );
    assert_eq!(outcome_lines(&made).len(), 1);
    Ok(())
}


const DATED_SPOOL: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/dated-after-the-outcome.spool");


/// One second later for each line already in `DATED_SPOOL`.
fn written_lines_clock() -> OffsetDateTime {
    let second = SINK_SECOND + read_or_empty(Path::new(DATED_SPOOL)).lines().count() as i64;
    OffsetDateTime::from_unix_timestamp(second).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}


#[tokio::test]
async fn a_policy_line_is_dated_after_the_outcome_line_it_follows() -> TestResult {
    let mut made = site()?;
    made.spool = PathBuf::from(DATED_SPOOL);
    if made.spool.exists() {
        fs::remove_file(&made.spool)?;
    }
    made.env.outcomes = sink_dated(&made.spool, written_lines_clock);
    finish_policy(&made.env, (change_order(SEQUENCE), FIRST_VERSION, Err(WORD_BUSY))).await;
    let times: Vec<OffsetDateTime> = read_or_empty(&made.spool)
        .lines()
        .map(|line| check_message(line.as_bytes(), LINE_LIMIT))
        .collect::<Result<_, _>>()?;
    let lines = lines_of(&made);
    let datasets: Vec<_> = lines.iter().filter_map(|line| line.pointer("/event/dataset")).collect();
    assert_eq!(datasets, vec![&json!("ostyr.agent.command"), &json!("ostyr.agent.policy")]);
    assert!(times.is_sorted() && times.first() != times.last(), "{times:?}");
    Ok(())
}


struct Site {
    root: TempDir,
    live: Live,
    env: AdminEnv,
    log_path: PathBuf,
    spool: PathBuf,
}


fn site_with(env_of: impl FnOnce(&Path, &Live) -> PolicyEnv) -> Result<Site, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let engine = live(root.path())?;
    let log_path = root.path().join("channel.log");
    let writer = OpenOptions::new().create(true).append(true).open(&log_path)?;
    let spool = root.path().join("spool");
    let policy = Arc::new(env_of(root.path(), &engine));
    Ok(Site {
        env: AdminEnv {
            state_dir: root.path().to_path_buf(),
            status: agent_windows::dispatch::STATUS_FN,
            audit: Arc::new(genesis_log(writer)),
            context: context(),
            isolation: isolation::isolation_env(root.path())?,
            restart: Arc::new(tokio::sync::Notify::new()),
            last_isolate: tokio::sync::Mutex::new(None),
            outcomes: isolation::sink_at(&spool),
            terminate: agent_windows::dispatch::TERMINATE_FN,
            policy,
            update: isolation::update_env(root.path())?,
            deploy: isolation::deploy_env(root.path()),
        },
        root,
        live: engine,
        log_path,
        spool,
    })
}


fn site() -> Result<Site, Box<dyn std::error::Error>> {
    site_with(|state, engine| live_env(state, engine, &counted(0)))
}


fn change_order(sequence: u64) -> AdminOrder {
    AdminOrder {
        kind: AdminKind::ChangePolicy,
        key_class: KeyClass::Sensitive,
        sequence,
        issued_at: ISSUED_AT,
    }
}


fn ping_order(sequence: u64) -> AdminOrder {
    AdminOrder {
        kind: AdminKind::Ping,
        key_class: KeyClass::Routine,
        sequence,
        issued_at: ISSUED_AT,
    }
}


fn hold(site: &Site, sequence: u64, version: u64, policy: &str) -> TestResult {
    site.env.policy.pending.lock().map_err(|_| "poisoned")?.push_back(PolicyRequest {
        sequence,
        version,
        policy: policy.to_owned(),
    });
    Ok(())
}


async fn drain(site: &Site, orders: Vec<AdminOrder>) -> Result<u64, Box<dyn std::error::Error>> {
    let (queue, receiver) = admin_queue();
    orders.into_iter().try_for_each(|order| queue.try_send(order))?;
    drop(queue);
    Ok(run_admin_worker(receiver, &site.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await)
}


fn read_or_empty(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            tracing::debug!(%error, "file not there yet");
            String::new()
        }
    }
}


fn lines_of(site: &Site) -> Vec<serde_json::Value> {
    read_or_empty(&site.spool)
        .lines()
        .filter_map(|text| serde_json::from_str(text).ok())
        .collect()
}


fn policy_lines(site: &Site) -> Vec<serde_json::Value> {
    lines_of(site)
        .into_iter()
        .filter(|line| line.pointer("/event/dataset") == Some(&json!("ostyr.agent.policy")))
        .collect()
}


fn outcome_lines(site: &Site) -> Vec<serde_json::Value> {
    lines_of(site)
        .into_iter()
        .filter(|line| line.pointer("/event/dataset") == Some(&json!("ostyr.agent.command")))
        .collect()
}


#[tokio::test]
async fn a_policy_order_is_audited_twice_and_spools_its_outcome_and_its_applied_line() -> TestResult {
    let made = site()?;
    hold(&made, SEQUENCE, FIRST_VERSION, SEVEN)?;
    assert_eq!(drain(&made, vec![change_order(SEQUENCE)]).await?, 1);
    let audit = fs::read_to_string(&made.log_path)?;
    assert!(audit.contains("policy.change_started") && audit.contains("version 3"), "{audit}");
    assert!(audit.contains("command.change_policy") && audit.contains(&digest_of(SEVEN)), "{audit}");
    assert!(!audit.contains("poll_interval_seconds"), "{audit}");
    let outcome = outcome_lines(&made);
    assert_eq!(
        outcome.first().and_then(|line| line.pointer("/agent/command/kind")),
        Some(&json!("change_policy"))
    );
    assert_eq!(outcome.first().and_then(|line| line.pointer("/agent/command/reason")), Some(&json!("ok")));
    let applied = policy_lines(&made);
    assert_eq!(
        applied.first().and_then(|line| line.pointer("/agent/policy/state")),
        Some(&json!("policy_applied"))
    );
    assert_eq!(
        applied.first().and_then(|line| line.pointer("/agent/policy/version")),
        Some(&json!(FIRST_VERSION))
    );
    assert_eq!(
        applied.first().and_then(|line| line.pointer("/agent/policy/sha256")),
        Some(&json!(digest_of(SEVEN)))
    );
    assert_eq!(current_config(&made.live.engine).poll_interval_seconds, SEVEN_SECONDS);
    assert!(made.root.path().join(POLICY_FILE).exists());
    Ok(())
}


#[tokio::test]
async fn a_refused_order_spools_policy_refused_with_the_word_and_an_outcome_failure() -> TestResult {
    let made = site()?;
    hold(&made, SEQUENCE, FIRST_VERSION, "marker_zz: other\n")?;
    drain(&made, vec![change_order(SEQUENCE)]).await?;
    let refused = policy_lines(&made);
    assert_eq!(
        refused.first().and_then(|line| line.pointer("/agent/policy/state")),
        Some(&json!("policy_refused"))
    );
    assert_eq!(
        refused.first().and_then(|line| line.pointer("/agent/policy/reason")),
        Some(&json!(WORD_SECTION_NOT_ALLOWED))
    );
    let outcome = outcome_lines(&made);
    assert_eq!(
        outcome.first().and_then(|line| line.pointer("/agent/command/reason")),
        Some(&json!(WORD_SECTION_NOT_ALLOWED))
    );
    let audit = fs::read_to_string(&made.log_path)?;
    assert!(
        !audit.contains("marker_zz") && !read_or_empty(&made.spool).contains("marker_zz"),
        "{audit}"
    );
    assert!(!made.root.path().join(POLICY_FILE).exists());
    Ok(())
}


#[tokio::test]
async fn an_order_whose_text_is_gone_is_state_unreadable() -> TestResult {
    let mut made = site()?;
    made.env.isolation.spawn = isolation::forbidden_spawn;
    drain(&made, vec![change_order(SEQUENCE)]).await?;
    let refused = policy_lines(&made);
    assert_eq!(
        refused.first().and_then(|line| line.pointer("/agent/policy/reason")),
        Some(&json!(WORD_STATE_UNREADABLE))
    );
    assert_eq!(refused.first().and_then(|line| line.pointer("/agent/policy/version")), Some(&json!(0)));
    Ok(())
}


#[tokio::test]
async fn an_intent_record_that_cannot_be_written_touches_nothing_and_frees_the_slot() -> TestResult {
    let made = site()?;
    let broken = AdminEnv {
        audit: Arc::new(genesis_log(File::open("/dev/null")?)),
        ..made.env
    };
    let rebuilt = Site { env: broken, ..made };
    hold(&rebuilt, SEQUENCE, FIRST_VERSION, SEVEN)?;
    hold(&rebuilt, OTHER_SEQUENCE, FIRST_VERSION, SEVEN)?;
    drain(&rebuilt, vec![change_order(SEQUENCE), change_order(OTHER_SEQUENCE)]).await?;
    let words: Vec<_> = policy_lines(&rebuilt)
        .iter()
        .filter_map(|line| line.pointer("/agent/policy/reason").cloned())
        .collect();
    assert_eq!(words, vec![json!(WORD_APPLY_FAILED), json!(WORD_APPLY_FAILED)]);
    assert!(!rebuilt.root.path().join(POLICY_FILE).exists());
    assert!(!rebuilt.env.policy.busy.load(Ordering::SeqCst));
    Ok(())
}


fn lost_policy_spawn(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == POLICY_THREAD {
        isolation::dropping_spawn(name, job)
    } else {
        spawn_named(name, job)
    }
}


fn refused_policy_spawn(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == POLICY_THREAD {
        isolation::refusing_spawn(name, job)
    } else {
        spawn_named(name, job)
    }
}


#[tokio::test]
async fn a_policy_thread_that_cannot_start_or_is_lost_is_apply_failed_and_frees_the_slot() -> TestResult {
    let cases: [agent_channel::types::SpawnFn; PAIR] = [refused_policy_spawn, lost_policy_spawn];
    for spawn in cases {
        let mut made = site()?;
        made.env.isolation.spawn = spawn;
        hold(&made, SEQUENCE, FIRST_VERSION, SEVEN)?;
        drain(&made, vec![change_order(SEQUENCE)]).await?;
        hold(&made, OTHER_SEQUENCE, FIRST_VERSION, SEVEN)?;
        drain(&made, vec![change_order(OTHER_SEQUENCE)]).await?;
        let words: Vec<_> = policy_lines(&made)
            .iter()
            .filter_map(|line| line.pointer("/agent/policy/reason").cloned())
            .collect();
        assert_eq!(words, vec![json!(WORD_APPLY_FAILED), json!(WORD_APPLY_FAILED)]);
        assert!(!made.env.policy.busy.load(Ordering::SeqCst));
        assert!(!made.root.path().join(POLICY_FILE).exists());
    }
    Ok(())
}


struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}


fn gate_wait(gate: &Gate) {
    if let Ok(guard) = gate.open.lock() {
        if let Err(error) = gate.changed.wait_timeout_while(guard, Duration::from_secs(HOLD_SECONDS), |open| !*open) {
            tracing::debug!(%error, "gate poisoned");
        }
    }
}


fn gate_release(gate: &Gate) {
    if let Ok(mut open) = gate.open.lock() {
        *open = true;
    }
    gate.changed.notify_all();
}


async fn wait_until(check: impl Fn() -> bool) {
    let mut polls = 0;
    while polls < LINE_POLLS && !check() {
        tokio::time::sleep(LINE_POLL).await;
        polls += 1;
    }
}


#[tokio::test]
async fn a_policy_change_waits_off_the_worker_a_second_one_is_busy_and_a_ping_is_not_delayed() -> TestResult {
    let gate = Arc::new(Gate {
        open: Mutex::new(false),
        changed: Condvar::new(),
    });
    let holding = Arc::clone(&gate);
    let made = site_with(|state, engine| {
        let reloading = Arc::clone(&engine.engine);
        let observed = Arc::clone(&engine.observed);
        let observing = Arc::clone(&engine.engine);
        PolicyEnv {
            reload: Arc::new(move || {
                gate_wait(&holding);
                reload_once_per_refusal(&reloading, &observed);
            }),
            in_force: Arc::new(move || current_config(&observing).policy_sha256.clone()),
            ..bare_env(state, &counted(0), POLICY_POLL_MILLIS)
        }
    })?;
    hold(&made, SEQUENCE, FIRST_VERSION, SEVEN)?;
    hold(&made, OTHER_SEQUENCE, SECOND_VERSION, NINE)?;
    let (queue, receiver) = admin_queue();
    queue.try_send(change_order(SEQUENCE))?;
    queue.try_send(change_order(OTHER_SEQUENCE))?;
    queue.try_send(ping_order(THIRD_SEQUENCE))?;
    let stopping = AtomicBool::new(false);
    let worker = run_admin_worker(receiver, &made.env, &stopping, MAX_ORDER_POLLS);
    let driver = async {
        wait_until(|| {
            fs::read_to_string(&made.log_path).is_ok_and(|text| text.contains("command.ping"))
                && policy_lines(&made).len() == 1
                && made.root.path().join(POLICY_FILE).exists()
        })
        .await;
        let early = (
            read_or_empty(&made.log_path),
            policy_lines(&made),
            made.root.path().join(POLICY_FILE).exists(),
        );
        gate_release(&gate);
        wait_until(|| policy_lines(&made).len() == PAIR).await;
        drop(queue);
        early
    };
    let (settled, early) = tokio::join!(worker, driver);
    let (audit, held_lines, existed) = early;
    assert!(audit.contains("command.ping") && !audit.contains("sequence 11"), "{audit}");
    assert_eq!(held_lines.len(), 1);
    assert_eq!(
        held_lines.first().and_then(|line| line.pointer("/agent/policy/reason")),
        Some(&json!(WORD_BUSY))
    );
    assert!(existed, "the first change was already installed while it waited");
    let finished = policy_lines(&made);
    assert_eq!(
        finished.get(1).and_then(|line| line.pointer("/agent/policy/state")),
        Some(&json!("policy_applied"))
    );
    assert_eq!(settled, THREE_SETTLED);
    assert_eq!(file_text_of(&made, POLICY_FILE)?, SEVEN);
    Ok(())
}


fn file_text_of(site: &Site, name: &str) -> Result<String, std::io::Error> {
    fs::read_to_string(site.root.path().join(name))
}


#[tokio::test]
async fn a_policy_change_in_flight_when_the_queue_closes_is_still_settled() -> TestResult {
    let made = site()?;
    hold(&made, SEQUENCE, FIRST_VERSION, SEVEN)?;
    let settled = drain(&made, vec![change_order(SEQUENCE)]).await?;
    assert_eq!(settled, 1);
    assert_eq!(policy_lines(&made).len(), 1);
    Ok(())
}


#[tokio::test]
async fn an_order_queued_at_stop_is_lost_and_the_text_stays_unused() -> TestResult {
    let made = site()?;
    hold(&made, SEQUENCE, FIRST_VERSION, SEVEN)?;
    let (queue, receiver) = admin_queue();
    queue.try_send(change_order(SEQUENCE))?;
    drop(queue);
    let settled = run_admin_worker(receiver, &made.env, &AtomicBool::new(true), MAX_ORDER_POLLS).await;
    assert_eq!(settled, 0);
    assert!(policy_lines(&made).is_empty());
    assert!(!made.root.path().join(POLICY_FILE).exists());
    Ok(())
}


#[tokio::test]
async fn the_unaudited_runner_and_settle_order_run_a_policy_change_inline() -> TestResult {
    let made = site()?;
    hold(&made, SEQUENCE, FIRST_VERSION, SEVEN)?;
    let status = run_order(&made.env, change_order(SEQUENCE)).await?;
    assert_eq!(status, format!("version={FIRST_VERSION} sha256={}", digest_of(SEVEN)));
    hold(&made, OTHER_SEQUENCE, SECOND_VERSION, NINE)?;
    settle_order(&made.env, change_order(OTHER_SEQUENCE)).await;
    let audit = fs::read_to_string(&made.log_path)?;
    assert!(audit.contains("command.change_policy") && audit.contains(&digest_of(NINE)), "{audit}");
    assert!(policy_lines(&made).is_empty());
    Ok(())
}


#[test]
fn the_audit_entry_of_a_policy_order_carries_the_status_text_and_never_the_policy() -> TestResult {
    let order = change_order(SEQUENCE);
    let entry = command_entry(&context(), order, &Ok("version=3 sha256=abc".to_owned()), None);
    assert_eq!(entry.action, "command.change_policy");
    assert_eq!(entry.justification.as_deref(), Some("version=3 sha256=abc"));
    let refused = command_entry(&context(), order, &Err(WORD_STALE_VERSION), None);
    assert_eq!(refused.justification, None);
    assert_eq!(refused.parameters.get("reason").map(String::as_str), Some(WORD_STALE_VERSION));
    Ok(())
}


#[tokio::test]
async fn spawn_doubles_that_only_touch_the_isolation_thread_leave_the_policy_thread_alone() -> TestResult {
    let cases: [agent_channel::types::SpawnFn; PAIR] = [isolation::apply_refusing_spawn, isolation::apply_dropping_spawn];
    for spawn in cases {
        let mut made = site()?;
        made.env.isolation.spawn = spawn;
        hold(&made, SEQUENCE, FIRST_VERSION, SEVEN)?;
        drain(&made, vec![change_order(SEQUENCE)]).await?;
        let applied = policy_lines(&made);
        assert_eq!(
            applied.first().and_then(|line| line.pointer("/agent/policy/state")),
            Some(&json!("policy_applied"))
        );
    }
    Ok(())
}


#[tokio::test]
async fn an_environment_with_no_engine_behind_it_ends_unconfirmed_through_the_worker() -> TestResult {
    let mut made = site()?;
    made.env.policy = isolation::policy_env(made.root.path());
    hold(&made, SEQUENCE, FIRST_VERSION, SEVEN)?;
    drain(&made, vec![change_order(SEQUENCE)]).await?;
    let refused = policy_lines(&made);
    assert_eq!(
        refused.first().and_then(|line| line.pointer("/agent/policy/reason")),
        Some(&json!(WORD_UNCONFIRMED))
    );
    assert!(!made.root.path().join(POLICY_FILE).exists());
    Ok(())
}
