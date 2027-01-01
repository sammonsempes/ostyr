use crate::stage_support::{
    absent, connect, counting, digest_left_behind, directory_reported_staged, directory_then_connect, exists, foreign_owned, good, linked, lying,
    no_space, oversize, refusing_fetch, short_file, short_left_behind, stage_env, stage_keys_text, stage_order, stage_sha256, staging_missing,
    write_keys, OTHER_SEED, STAGE_CONTENT, STAGE_FAR, STAGE_NOW, STAGE_SEED,
};
use crate::support::{scoped_logging, wait_for_update_lock};
use crate::types::{Behaviour, TestResult};
use agent_channel::app::shared_log_audit;
use agent_channel::error::FetchError;
use agent_command::release::ReleaseError;
use agent_linux::cursor::open_state_dir;
use agent_linux::model::{OutcomeSink, SourceSettings, StateDir};
use agent_linux::update_install::{render_pending, PendingMarker};
use agent_linux::update_rollback::{roll_back_update, RollbackOutcome, RollbackReason};
use agent_linux::update_stage::{
    check_version, entry_exists, entry_names, fetch_word, open_sub, read_floor, read_highest, read_rolled_back, reap_stage, release_version_key,
    remove_in, run_update_order, settled_entry, signature_word, stage_update, started_entry, sub_created, sub_if_present, wall_seconds, StageEnv,
    UpdateOrder, HIGHEST_FILE, MAX_ROLLED_BACK, PENDING_FILE, ROLLED_BACK_FILE, STAGE_DIR, UPDATE_DIR,
};
use agent_linux::update_swap::{production_hooks, EXE_NAME, PREVIOUS_NAME};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::types::SharedAuditFn;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::runtime::Handle;


const FIRST: u64 = 1;


const LONG_NAME: usize = 300;


const TWO_FILES: usize = 2;


const NEWER: &str = "0.2.0";


const FOREIGN_UID: u32 = 65_534;


const GROUP_WRITABLE: u32 = 0o770;


const DIR_MODE: u32 = 0o700;


const OPEN_MODE: u32 = 0o666;


const MODE_MASK: u32 = 0o777;


const EXECUTABLE_MODE: u32 = 0o755;


const KEY_PARTS: (u64, u64, u64) = (1, 2, 3);


const OVERSIZED_BYTES: usize = 600;


const FIXED_SECONDS: i64 = 1_700_000_000;


struct Rig {
    dir: TempDir,
    state: StateDir,
    env: StageEnv,
    calls: Arc<AtomicUsize>,
}


fn fixed_now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(FIXED_SECONDS).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}


fn sink_in(dir: &TempDir) -> Arc<OutcomeSink> {
    sink_at(dir, dir.path().join("events"))
}


fn quiet_audit() -> Arc<SharedAuditFn> {
    Arc::new(|_entry| Err(core_audit::error::AuditError::LogPoisoned))
}


fn sink_at(dir: &TempDir, spool: PathBuf) -> Arc<OutcomeSink> {
    Arc::new(OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: Arc::default(),
        spool,
        sending: dir.path().join("events.sending"),
        now: fixed_now,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    })
}


fn rig(behaviour: Behaviour) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit"))?);
    let audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let calls = Arc::new(AtomicUsize::new(0));
    let env = stage_env(dir.path(), &state, sink_in(&dir), &audit, counting(&calls, behaviour))?;
    Ok(Rig { dir, state, env, calls })
}


fn update_path(rig: &Rig) -> PathBuf {
    rig.dir.path().join(UPDATE_DIR)
}


fn stage_path(rig: &Rig) -> PathBuf {
    update_path(rig).join(STAGE_DIR)
}


fn make_state(rig: &Rig) -> TestResult {
    fs::create_dir_all(stage_path(rig))?;
    fs::set_permissions(update_path(rig), fs::Permissions::from_mode(DIR_MODE))?;
    fs::set_permissions(stage_path(rig), fs::Permissions::from_mode(DIR_MODE))?;
    Ok(())
}


fn state_file(rig: &Rig, name: &str, text: &str) -> TestResult {
    make_state(rig)?;
    fs::write(update_path(rig).join(name), text)?;
    Ok(())
}


fn staged_names(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    match fs::read_dir(stage_path(rig)) {
        Ok(entries) => Ok(entries
            .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}


fn spooled(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    fs::read_to_string(rig.dir.path().join("events"))?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}


fn reasons(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(spooled(rig)?
        .iter()
        .filter_map(|line| line.pointer("/agent/command/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


#[tokio::test]
async fn a_good_order_installs_the_exact_file_and_spools_the_event_and_a_success() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    run_update_order(&rig.env, &order, &Handle::current());
    let installed = rig.dir.path().join("root/usr/local/bin/ostyr-agent-linux");
    assert_eq!(fs::read(&installed)?, STAGE_CONTENT);
    assert_eq!(fs::metadata(&installed)?.mode() & MODE_MASK, EXECUTABLE_MODE);
    assert!(staged_names(&rig)?.is_empty());
    let lines = spooled(&rig)?;
    assert_eq!(lines.len(), TWO_FILES);
    assert_eq!(
        lines.get(1).and_then(|line| line.pointer("/agent/command/kind")).and_then(Value::as_str),
        Some("update")
    );
    assert_eq!(
        lines.get(1).and_then(|line| line.pointer("/event/outcome")).and_then(Value::as_str),
        Some("success")
    );
    assert_eq!(rig.calls.load(Ordering::SeqCst), 1);
    let audit = fs::read_to_string(rig.dir.path().join("audit"))?;
    assert!(audit.contains("update.stage_started") && audit.contains("installing"), "{audit}");
    assert_eq!(fs::read_to_string(update_path(&rig).join("highest"))?, format!("{NEWER}\n"));
    Ok(())
}


#[tokio::test]
async fn every_fetch_refusal_spools_its_word_and_leaves_no_file() -> TestResult {
    let _logging = scoped_logging();
    let cases: Vec<(Behaviour, &str)> = vec![
        (short_left_behind, "size_mismatch"),
        (oversize, "size_mismatch"),
        (digest_left_behind, "digest_mismatch"),
        (no_space, "no_space"),
        (connect, "fetch_failed"),
        (staging_missing, "state_unreadable"),
        (lying, "digest_mismatch"),
        (short_file, "digest_mismatch"),
        (linked, "digest_mismatch"),
        (foreign_owned, "digest_mismatch"),
        (absent, "fetch_failed"),
    ];
    for (behaviour, word) in cases {
        let rig = rig(behaviour)?;
        let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
        run_update_order(&rig.env, &order, &Handle::current());
        assert_eq!(reasons(&rig)?, vec![word.to_owned()], "{word}");
        let left: Vec<String> = staged_names(&rig)?.into_iter().filter(|name| name != "second-name").collect();
        assert!(left.is_empty(), "{word}: {left:?}");
        assert_eq!(rig.calls.load(Ordering::SeqCst), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_fetch_that_reports_staged_but_wrote_other_bytes_is_hashed_again() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(lying)?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("digest_mismatch"));
    assert!(staged_names(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_existing_name_is_busy_and_is_left_alone() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(exists)?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("busy"));
    assert_eq!(rig.calls.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn a_staged_file_or_a_pending_marker_makes_the_next_order_busy_without_a_fetch() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Ok(()));
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("busy"));
    assert_eq!(rig.calls.load(Ordering::SeqCst), 1);
    fs::remove_file(stage_path(&rig).join(&order.sha256))?;
    fs::write(update_path(&rig).join(PENDING_FILE), b"1")?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("busy"));
    assert_eq!(rig.calls.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn the_signature_is_checked_before_any_fetch_and_before_any_state_read() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    let order = stage_order(NEWER, OTHER_SEED, FIRST)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("bad_signature"));
    assert_eq!(rig.calls.load(Ordering::SeqCst), 0);
    assert!(!fs::exists(update_path(&rig))?);
    state_file(&rig, HIGHEST_FILE, "garbage")?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("bad_signature"));
    assert_eq!(rig.calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_signature_for_another_field_is_refused() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    let good_order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let swapped: Vec<UpdateOrder> = vec![
        UpdateOrder {
            version: "0.2.1".to_owned(),
            ..good_order.clone()
        },
        UpdateOrder {
            size: good_order.size + 1,
            ..good_order.clone()
        },
        UpdateOrder {
            sha256: stage_sha256(b"other"),
            ..good_order.clone()
        },
        UpdateOrder {
            signature: agent_command::release::sign_release(
                &[STAGE_SEED; crate::stage_support::SEED_BYTES],
                "windows",
                NEWER,
                &good_order.sha256,
                good_order.size,
            )?,
            ..good_order.clone()
        },
    ];
    for order in swapped {
        assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("bad_signature"));
    }
    assert_eq!(rig.calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_revoked_or_expired_key_and_a_bad_keys_file_have_their_own_words() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    write_keys(&rig.env.keys_path, &stage_keys_text(true, STAGE_FAR))?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("key_revoked"));
    write_keys(&rig.env.keys_path, &stage_keys_text(false, STAGE_NOW - 1))?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("key_not_live"));
    write_keys(&rig.env.keys_path, "keys: []\n")?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("release_keys_invalid"));
    write_keys(&rig.env.keys_path, &stage_keys_text(false, STAGE_FAR))?;
    fs::set_permissions(&rig.env.keys_path, fs::Permissions::from_mode(OPEN_MODE))?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("release_keys_invalid"));
    fs::remove_file(&rig.env.keys_path)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("release_keys_invalid"));
    assert_eq!(rig.calls.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn every_release_error_has_a_closed_word() -> TestResult {
    let config = core_config::error::ConfigError::TooLarge {
        file: "f".to_owned(),
        max: 1,
    };
    let secret = core_config::secret_file::SecretFileError::Mode { file: "f".to_owned() };
    let words: Vec<(ReleaseError, &str)> = vec![
        (ReleaseError::BadSignature, "bad_signature"),
        (ReleaseError::KeyRevoked, "key_revoked"),
        (ReleaseError::KeyNotLive, "key_not_live"),
        (ReleaseError::KeyUnknown, "release_keys_invalid"),
        (ReleaseError::KeysInvalid, "release_keys_invalid"),
        (ReleaseError::KeysFile(config), "release_keys_invalid"),
        (ReleaseError::BadField, "bad_signature"),
        (ReleaseError::SeedInvalid, "bad_signature"),
        (ReleaseError::SeedFile(secret), "bad_signature"),
        (ReleaseError::SeedRead(std::io::Error::other("x")), "bad_signature"),
        (ReleaseError::Usage("u"), "bad_signature"),
        (ReleaseError::Number, "bad_signature"),
        (ReleaseError::Hex, "bad_signature"),
        (ReleaseError::Io(std::io::Error::other("x")), "bad_signature"),
    ];
    words.iter().for_each(|(error, word)| assert_eq!(signature_word(error), *word));
    Ok(())
}


#[test]
fn every_fetch_error_has_a_closed_word() -> TestResult {
    let words: Vec<(FetchError, &str)> = vec![
        (FetchError::FreeSpace { available: 0, needed: 1 }, "no_space"),
        (FetchError::Short { received: 0 }, "size_mismatch"),
        (FetchError::Oversize, "size_mismatch"),
        (FetchError::TooLarge, "size_mismatch"),
        (FetchError::DigestMismatch, "digest_mismatch"),
        (FetchError::StagingDir(agent_channel::model::StagingFault::TooOpen), "state_unreadable"),
        (FetchError::Exists, "busy"),
        (FetchError::BadDigest, "fetch_failed"),
        (FetchError::Connect, "fetch_failed"),
        (FetchError::FrameTooLarge, "fetch_failed"),
        (FetchError::EmptyFrame, "fetch_failed"),
        (FetchError::Idle, "fetch_failed"),
        (FetchError::Deadline, "fetch_failed"),
        (FetchError::Io(std::io::Error::other("x")), "fetch_failed"),
    ];
    words.iter().for_each(|(error, word)| assert_eq!(fetch_word(error), *word));
    Ok(())
}


#[test]
fn versions_compare_as_numbers_and_only_the_release_grammar_has_a_key() -> TestResult {
    assert!(release_version_key("0.10.0") > release_version_key("0.9.0"));
    assert_eq!(release_version_key("1.2.3"), Some(KEY_PARTS));
    ["01.0.0", "1.2", "1.2.x", "", "1.2.3.4", "+1.0.0"]
        .iter()
        .for_each(|text| assert_eq!(release_version_key(text), None, "{text}"));
    Ok(())
}


#[tokio::test]
async fn equal_lower_and_higher_versions_against_the_running_version() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    for (version, word) in [("0.1.0", Some("not_newer")), ("0.0.9", Some("not_newer")), ("0.1.1", None)] {
        let order = stage_order(version, STAGE_SEED, FIRST)?;
        let verdict = check_version(&rig.env, &order, None);
        assert_eq!(verdict.err(), word, "{version}");
    }
    let high = StageEnv {
        version: "0.10.0",
        ..stage_env(rig.dir.path(), &rig.state, sink_in(&rig.dir), &quiet_audit(), refusing_fetch())?
    };
    assert_eq!(check_version(&high, &stage_order("0.9.0", STAGE_SEED, FIRST)?, None), Err("not_newer"));
    assert_eq!(check_version(&rig.env, &stage_order("0.10.0", STAGE_SEED, FIRST)?, None), Ok(()));
    let broken = StageEnv {
        version: "x",
        ..stage_env(rig.dir.path(), &rig.state, sink_in(&rig.dir), &quiet_audit(), refusing_fetch())?
    };
    assert_eq!(
        check_version(&broken, &stage_order(NEWER, STAGE_SEED, FIRST)?, None),
        Err("state_unreadable")
    );
    let bad = UpdateOrder {
        version: "x".to_owned(),
        ..stage_order(NEWER, STAGE_SEED, FIRST)?
    };
    assert_eq!(check_version(&rig.env, &bad, None), Err("bad_signature"));
    Ok(())
}


#[tokio::test]
async fn the_highest_version_raises_the_floor_and_a_corrupt_one_is_never_zero() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    state_file(&rig, HIGHEST_FILE, "1.0.0\n")?;
    assert_eq!(
        stage_update(&rig.env, &stage_order("0.5.0", STAGE_SEED, FIRST)?, &Handle::current()),
        Err("not_newer")
    );
    wait_for_update_lock(&open_sub(&rig.state, UPDATE_DIR)?)?;
    assert_eq!(
        stage_update(&rig.env, &stage_order("1.0.0", STAGE_SEED, FIRST)?, &Handle::current()),
        Err("not_newer")
    );
    wait_for_update_lock(&open_sub(&rig.state, UPDATE_DIR)?)?;
    assert_eq!(
        stage_update(&rig.env, &stage_order("1.0.1", STAGE_SEED, FIRST)?, &Handle::current()),
        Ok(())
    );
    let long = format!("{}\n", "9".repeat(OVERSIZED_BYTES));
    for corrupt in ["garbage\n", "1.0.0", "1.0\n", "01.0.0\n", "", long.as_str()] {
        let case = rig_with_highest(corrupt)?;
        assert_eq!(
            stage_update(&case.env, &stage_order("9.0.0", STAGE_SEED, FIRST)?, &Handle::current()),
            Err("state_unreadable"),
            "{corrupt:?}"
        );
        assert_eq!(case.calls.load(Ordering::SeqCst), 0);
    }
    Ok(())
}


fn rig_with_highest(text: &str) -> Result<Rig, Box<dyn std::error::Error>> {
    let case = rig(good)?;
    state_file(&case, HIGHEST_FILE, text)?;
    Ok(case)
}


#[tokio::test]
async fn a_linked_foreign_or_non_regular_state_file_is_unreadable() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    make_state(&rig)?;
    let target = rig.dir.path().join("target");
    fs::write(&target, "9.0.0\n")?;
    symlink(&target, update_path(&rig).join(HIGHEST_FILE))?;
    assert_eq!(read_highest(Some(&open_sub(&rig.state, UPDATE_DIR)?)), Err("state_unreadable"));
    fs::remove_file(update_path(&rig).join(HIGHEST_FILE))?;
    fs::create_dir(update_path(&rig).join(HIGHEST_FILE))?;
    assert_eq!(read_highest(Some(&open_sub(&rig.state, UPDATE_DIR)?)), Err("state_unreadable"));
    fs::remove_dir(update_path(&rig).join(HIGHEST_FILE))?;
    fs::write(update_path(&rig).join(HIGHEST_FILE), "9.0.0\n")?;
    chown(update_path(&rig).join(HIGHEST_FILE), Some(FOREIGN_UID), None)?;
    assert_eq!(read_highest(Some(&open_sub(&rig.state, UPDATE_DIR)?)), Err("state_unreadable"));
    assert_eq!(read_floor(None, HIGHEST_FILE, 1)?, None);
    assert_eq!(read_highest(None)?, None);
    Ok(())
}


#[tokio::test]
async fn a_rolled_back_version_is_refused_and_wins_over_not_newer() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    state_file(&rig, ROLLED_BACK_FILE, "0.2.0\n0.3.0\n")?;
    assert_eq!(
        stage_update(&rig.env, &stage_order("0.3.0", STAGE_SEED, FIRST)?, &Handle::current()),
        Err("rolled_back_before")
    );
    wait_for_update_lock(&open_sub(&rig.state, UPDATE_DIR)?)?;
    assert_eq!(
        stage_update(&rig.env, &stage_order("0.3.1", STAGE_SEED, FIRST)?, &Handle::current()),
        Ok(())
    );
    let both = rig_with_rolled_back("0.0.5\n")?;
    assert_eq!(
        stage_update(&both.env, &stage_order("0.0.5", STAGE_SEED, FIRST)?, &Handle::current()),
        Err("rolled_back_before")
    );
    assert_eq!(both.calls.load(Ordering::SeqCst), 0);
    Ok(())
}


fn rig_with_rolled_back(text: &str) -> Result<Rig, Box<dyn std::error::Error>> {
    let case = rig(good)?;
    state_file(&case, ROLLED_BACK_FILE, text)?;
    Ok(case)
}


#[tokio::test]
async fn a_corrupt_rolled_back_list_is_unreadable_and_an_empty_or_absent_one_is_fine() -> TestResult {
    let _logging = scoped_logging();
    let many = "0.2.0\n".repeat(MAX_ROLLED_BACK + 1);
    let huge = "0.2.0\n".repeat(OVERSIZED_BYTES);
    for corrupt in ["0.2.0", "x\n", "0.2.0\n\n", many.as_str(), huge.as_str()] {
        let case = rig_with_rolled_back(corrupt)?;
        assert_eq!(
            stage_update(&case.env, &stage_order("9.0.0", STAGE_SEED, FIRST)?, &Handle::current()),
            Err("state_unreadable"),
            "{corrupt:?}"
        );
        assert_eq!(case.calls.load(Ordering::SeqCst), 0);
    }
    let empty = rig_with_rolled_back("")?;
    assert_eq!(read_rolled_back(Some(&open_sub(&empty.state, UPDATE_DIR)?)), Ok(Vec::new()));
    assert_eq!(read_rolled_back(None), Ok(Vec::new()));
    let exactly = rig_with_rolled_back(&"0.2.0\n".repeat(MAX_ROLLED_BACK))?;
    assert_eq!(
        read_rolled_back(Some(&open_sub(&exactly.state, UPDATE_DIR)?)).map(|list| list.len()),
        Ok(MAX_ROLLED_BACK)
    );
    Ok(())
}


#[tokio::test]
async fn a_linked_or_open_stage_directory_is_unreadable_and_nothing_is_fetched() -> TestResult {
    let _logging = scoped_logging();
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let linked_stage = rig(good)?;
    make_state(&linked_stage)?;
    fs::remove_dir(stage_path(&linked_stage))?;
    fs::create_dir(linked_stage.dir.path().join("elsewhere"))?;
    symlink(linked_stage.dir.path().join("elsewhere"), stage_path(&linked_stage))?;
    assert_eq!(stage_update(&linked_stage.env, &order, &Handle::current()), Err("state_unreadable"));
    let open_stage = rig(good)?;
    make_state(&open_stage)?;
    fs::set_permissions(stage_path(&open_stage), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert_eq!(stage_update(&open_stage.env, &order, &Handle::current()), Err("state_unreadable"));
    let linked_update = rig(good)?;
    fs::create_dir(linked_update.dir.path().join("elsewhere"))?;
    symlink(linked_update.dir.path().join("elsewhere"), update_path(&linked_update))?;
    assert_eq!(stage_update(&linked_update.env, &order, &Handle::current()), Err("state_unreadable"));
    [&linked_stage, &open_stage, &linked_update]
        .iter()
        .for_each(|case| assert_eq!(case.calls.load(Ordering::SeqCst), 0));
    Ok(())
}


#[tokio::test]
async fn the_start_reaper_empties_a_stale_stage_unless_a_marker_exists() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    assert_eq!(reap_stage(&rig.state)?, 0);
    make_state(&rig)?;
    assert_eq!(reap_stage(&rig.state)?, 0);
    fs::write(stage_path(&rig).join("a"), b"1")?;
    fs::write(stage_path(&rig).join("b"), b"2")?;
    fs::write(update_path(&rig).join(PENDING_FILE), b"1")?;
    assert_eq!(reap_stage(&rig.state)?, 0);
    assert_eq!(staged_names(&rig)?.len(), TWO_FILES);
    fs::remove_file(update_path(&rig).join(PENDING_FILE))?;
    assert_eq!(reap_stage(&rig.state)?, TWO_FILES);
    assert!(staged_names(&rig)?.is_empty());
    fs::create_dir(stage_path(&rig).join("sub"))?;
    assert!(reap_stage(&rig.state).is_err());
    fs::remove_dir(stage_path(&rig).join("sub"))?;
    fs::remove_dir(stage_path(&rig))?;
    assert_eq!(reap_stage(&rig.state)?, 0);
    Ok(())
}


#[tokio::test]
async fn the_directory_helpers_refuse_links_and_report_names() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    let update = sub_created(&rig.state, UPDATE_DIR)?;
    assert!(sub_created(&rig.state, UPDATE_DIR).is_ok());
    assert!(sub_if_present(&update, STAGE_DIR)?.is_none());
    let stage = sub_created(&update, STAGE_DIR)?;
    assert!(entry_names(&stage)?.is_empty());
    fs::write(stage_path(&rig).join("x"), b"1")?;
    assert_eq!(entry_names(&stage)?.len(), 1);
    assert!(entry_exists(&stage, "x")?);
    remove_in(&stage, "x")?;
    remove_in(&stage, "x")?;
    assert!(!entry_exists(&stage, "x")?);
    fs::write(stage_path(&rig).join("plain"), b"1")?;
    assert!(sub_if_present(&stage, "plain").is_err());
    assert!(remove_in(&update, STAGE_DIR).is_err());
    Ok(())
}


#[tokio::test]
async fn the_audit_records_carry_the_public_tuple_and_words_only() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(connect)?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let started = started_entry(&rig.env, &order);
    assert_eq!(started.action, "update.stage_started");
    assert!(started.parameters.iter().any(|(key, value)| key == "sha256" && value == &order.sha256));
    let failed = settled_entry(&rig.env, &order, &Err("fetch_failed"));
    assert!(failed.parameters.iter().any(|(key, value)| key == "reason" && value == "fetch_failed"));
    let staged = settled_entry(&rig.env, &order, &Ok(()));
    assert!(staged.parameters.iter().any(|(key, value)| key == "result" && value == "installing"));
    assert!(wall_seconds() > STAGE_NOW);
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_and_a_failing_spool_do_not_stop_the_order() -> TestResult {
    let _logging = scoped_logging();
    let case = rig(good)?;
    let failing: Arc<SharedAuditFn> = Arc::new(|_entry| Err(core_audit::error::AuditError::LogPoisoned));
    let sink = sink_at(&case.dir, case.dir.path().join("missing").join("events"));
    let env = stage_env(case.dir.path(), &case.state, sink, &failing, counting(&case.calls, good))?;
    run_update_order(&env, &stage_order(NEWER, STAGE_SEED, FIRST)?, &Handle::current());
    assert_eq!(env.sink.failed.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(case.dir.path().join("root/usr/local/bin/ostyr-agent-linux"))?, STAGE_CONTENT);
    Ok(())
}


#[tokio::test]
async fn a_staged_name_that_cannot_be_removed_is_still_the_refusal_word() -> TestResult {
    let _logging = scoped_logging();
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let reported = rig(directory_reported_staged)?;
    assert_eq!(stage_update(&reported.env, &order, &Handle::current()), Err("digest_mismatch"));
    let failed = rig(directory_then_connect)?;
    assert_eq!(stage_update(&failed.env, &order, &Handle::current()), Err("fetch_failed"));
    Ok(())
}


#[tokio::test]
async fn a_full_spool_is_counted_and_a_name_too_long_to_stat_is_an_error() -> TestResult {
    let _logging = scoped_logging();
    let case = rig(good)?;
    let tiny = Arc::new(OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes: 1,
            ..SourceSettings::default()
        })),
        lock: Arc::default(),
        spool: case.dir.path().join("events"),
        sending: case.dir.path().join("events.sending"),
        now: fixed_now,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    });
    let audit: Arc<SharedAuditFn> = quiet_audit();
    let env = stage_env(case.dir.path(), &case.state, tiny, &audit, counting(&case.calls, good))?;
    run_update_order(&env, &stage_order(NEWER, STAGE_SEED, FIRST)?, &Handle::current());
    assert_eq!(env.sink.failed.load(Ordering::SeqCst), 1);
    let stage = sub_created(&sub_created(&case.state, UPDATE_DIR)?, STAGE_DIR)?;
    assert!(entry_exists(&stage, &"a".repeat(LONG_NAME)).is_err());
    Ok(())
}


#[tokio::test]
async fn a_rolled_back_version_is_refused_as_rolled_back_before_even_when_it_is_also_not_newer() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(good)?;
    let root = rig.dir.path().join("root");
    let previous = b"the-previous-executable";
    fs::write(root.join("usr/local/lib/ostyr").join(PREVIOUS_NAME), previous)?;
    let update = sub_created(&rig.state, UPDATE_DIR)?;
    let marker = PendingMarker {
        version: NEWER.to_owned(),
        previous_sha256: stage_sha256(previous),
        new_sha256: stage_sha256(&fs::read(root.join("usr/local/bin").join(EXE_NAME))?),
        starts: 1,
        created: 1,
        prior_highest: Some("0.1.0".to_owned()),
    };
    fs::write(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE), render_pending(&marker))?;
    fs::write(rig.dir.path().join(UPDATE_DIR).join(HIGHEST_FILE), format!("{NEWER}\n"))?;
    assert_eq!(
        roll_back_update(&production_hooks(), &root, &update, &marker, RollbackReason::Starts { booted: false }),
        RollbackOutcome::RolledBack
    );
    let running = StageEnv {
        version: "0.3.0",
        ..stage_env(rig.dir.path(), &rig.state, sink_in(&rig.dir), &quiet_audit(), refusing_fetch())?
    };
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(check_version(&running, &order, Some(&update)), Err("rolled_back_before"));
    assert_eq!(
        check_version(&running, &stage_order("0.2.5", STAGE_SEED, FIRST)?, Some(&update)),
        Err("not_newer")
    );
    Ok(())
}
