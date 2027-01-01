use crate::support::{scoped_logging, CaptureWriter, ANCHOR};
use crate::types::TestResult;
use agent_linux::cursor::{open_state_dir, open_state_directory};
use agent_linux::error::{SensorError, ServeError, SourceError, StateDirReason};
use agent_linux::model::{StateDir, AGENT_UNIT_NAME, HEALTH_DEADLINE_SECONDS, MAX_PENDING_STARTS, RESTART_MARGIN_SECONDS, SYSTEMCTL_PATH};
use agent_linux::serve::{main_exit_with, parse_invocation, Invocation};
use agent_linux::types::CheckRunFn;
use agent_linux::update_check::{
    check_main, check_reason, kill_service, needs_kill, production_check_env, report_line, rollback_check, run_check, CheckEnv, CheckMode,
    CheckOutcome, CheckReport, KillState, KILL_DEADLINE_SECONDS, LINE_PREFIX,
};
use agent_linux::update_confirm::count_start;
use agent_linux::update_install::{render_pending, take_update_lock, PendingMarker};
use agent_linux::update_rollback::{RollbackReason, REASON_AGE, REASON_STARTS};
use agent_linux::update_stage::{open_sub, HIGHEST_FILE, PENDING_FILE, ROLLED_BACK_FILE, UPDATE_DIR};
use agent_linux::update_swap::{production_hooks, InstallHooks, EXE_NAME, PREVIOUS_NAME};
use parking_lot::Mutex;
use rustix::fs::Mode;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const NEW: &[u8] = b"the-new-and-hung-binary";


const PREVIOUS: &[u8] = b"the-previous-binary";


const VERSION: &str = "0.2.0";


const PRIOR: &str = "0.1.0";


const CREATED: u64 = 1_700_000_000;


const PRIVATE: u32 = 0o700;


const GROUP_WRITABLE: u32 = 0o775;


const STATE_UNREADABLE: &str = "state_unreadable";


const OVER_THRESHOLD: u64 = HEALTH_DEADLINE_SECONDS + RESTART_MARGIN_SECONDS + 1;


const AT_THRESHOLD: u64 = HEALTH_DEADLINE_SECONDS + RESTART_MARGIN_SECONDS;


const BEFORE_CAP: u32 = MAX_PENDING_STARTS - 2;


const AT_CAP_MINUS_ONE: u32 = MAX_PENDING_STARTS - 1;


const FIRST_STARTS: u32 = 1;


const FIVE: u64 = 5;


struct Rig {
    dir: TempDir,
    root: PathBuf,
}


struct KillCall {
    program: PathBuf,
    arguments: Vec<OsString>,
    deadline: Duration,
    lock_handles: usize,
}


struct Failing;


impl Write for Failing {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


const FIFO_MODE: u32 = 0o600;


const SHORT_BASE: &str = "/tmp";


fn sha_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}


fn marker(starts: u32, created: u64) -> PendingMarker {
    PendingMarker {
        version: VERSION.to_owned(),
        previous_sha256: sha_hex(PREVIOUS),
        new_sha256: sha_hex(NEW),
        starts,
        created,
        prior_highest: Some(PRIOR.to_owned()),
    }
}


fn rig_without_marker(previous: Option<&[u8]>) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_without_marker_in(tempdir()?, previous)
}


fn rig_without_marker_in(dir: TempDir, previous: Option<&[u8]>) -> Result<Rig, Box<dyn std::error::Error>> {
    let root = dir.path().join("root");
    fs::create_dir_all(root.join("usr/local/bin"))?;
    fs::create_dir_all(root.join("usr/local/lib/ostyr"))?;
    fs::write(root.join("usr/local/bin").join(EXE_NAME), NEW)?;
    previous
        .iter()
        .try_for_each(|bytes| fs::write(root.join("usr/local/lib/ostyr").join(PREVIOUS_NAME), bytes))?;
    fs::create_dir(dir.path().join(UPDATE_DIR))?;
    fs::set_permissions(dir.path().join(UPDATE_DIR), fs::Permissions::from_mode(PRIVATE))?;
    fs::write(dir.path().join(UPDATE_DIR).join(HIGHEST_FILE), format!("{VERSION}\n"))?;
    Ok(Rig { dir, root })
}


fn rig(previous: Option<&[u8]>, starts: u32, created: u64) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_marked(rig_without_marker(previous)?, starts, created)
}


fn short_rig(previous: Option<&[u8]>, starts: u32, created: u64) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_marked(
        rig_without_marker_in(tempfile::Builder::new().tempdir_in(SHORT_BASE)?, previous)?,
        starts,
        created,
    )
}


fn rig_marked(made: Rig, starts: u32, created: u64) -> Result<Rig, Box<dyn std::error::Error>> {
    fs::write(
        made.dir.path().join(UPDATE_DIR).join(PENDING_FILE),
        render_pending(&marker(starts, created)),
    )?;
    Ok(made)
}


fn state_file(rig: &Rig, name: &str) -> Option<String> {
    fs::read_to_string(rig.dir.path().join(UPDATE_DIR).join(name)).ok()
}


fn executable(rig: &Rig) -> Result<Vec<u8>, io::Error> {
    fs::read(rig.root.join("usr/local/bin").join(EXE_NAME))
}


fn stored_starts(rig: &Rig) -> Result<Option<u32>, Box<dyn std::error::Error>> {
    state_file(rig, PENDING_FILE)
        .and_then(|text| text.lines().find_map(|line| line.strip_prefix("starts ").map(str::to_owned)))
        .map(|value| value.parse::<u32>())
        .transpose()
        .map_err(Into::into)
}


fn run(rig: &Rig, mode: CheckMode, now: u64, hooks: &InstallHooks) -> Result<CheckOutcome, Box<dyn std::error::Error>> {
    let state = open_state_directory(rig.dir.path())?;
    Ok(rollback_check(&state, &rig.root, hooks, mode, now))
}


fn at(created_offset: u64) -> u64 {
    CREATED + created_offset
}


fn fail_rename(_from: &StateDir, _from_name: &str, _to: &StateDir, _to_name: &str) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::EACCES))
}


fn fail_write(_state: &StateDir, _path: &Path, _text: &str) -> Result<(), SourceError> {
    Err(SourceError::Io(io::Error::other("injected write failure")))
}


fn fail_lock(_file: &OwnedFd) -> Result<(), rustix::io::Errno> {
    Err(rustix::io::Errno::IO)
}


fn fixed_now() -> u64 {
    at(OVER_THRESHOLD)
}


fn lock_handles(directory: &Path) -> usize {
    let lock = fs::metadata(directory.join(UPDATE_DIR).join("lock")).ok();
    fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| fs::metadata(entry.path()).ok())
        .filter(|metadata| {
            lock.as_ref()
                .is_some_and(|known| known.dev() == metadata.dev() && known.ino() == metadata.ino())
        })
        .count()
}


fn recording(calls: Arc<Mutex<Vec<KillCall>>>, directory: PathBuf, fails: bool) -> CheckRunFn {
    Box::new(move |spec, deadline| {
        calls.lock().push(KillCall {
            program: spec.program,
            arguments: spec.arguments,
            deadline,
            lock_handles: lock_handles(&directory),
        });
        Box::pin(async move {
            if fails {
                Err(SensorError::Timeout)
            } else {
                Ok(Vec::new())
            }
        })
    })
}


fn env_for(rig: &Rig, calls: &Arc<Mutex<Vec<KillCall>>>, fails: bool) -> CheckEnv {
    CheckEnv {
        root: rig.root.clone(),
        hooks: production_hooks(),
        now: fixed_now,
        run: recording(Arc::clone(calls), rig.dir.path().to_path_buf(), fails),
    }
}


fn new_calls() -> Arc<Mutex<Vec<KillCall>>> {
    Arc::new(Mutex::new(Vec::new()))
}


#[test]
fn no_update_directory_and_no_marker_do_nothing_in_both_forms() -> TestResult {
    let _logging = scoped_logging();
    let bare = tempdir()?;
    let state = open_state_directory(bare.path())?;
    let hooks = production_hooks();
    assert_eq!(
        rollback_check(&state, bare.path(), &hooks, CheckMode::Start, CREATED),
        CheckOutcome::NoMarker
    );
    assert_eq!(
        rollback_check(&state, bare.path(), &hooks, CheckMode::Timer, CREATED),
        CheckOutcome::NoMarker
    );
    let empty = rig_without_marker(Some(PREVIOUS))?;
    assert_eq!(run(&empty, CheckMode::Start, at(OVER_THRESHOLD), &hooks)?, CheckOutcome::NoMarker);
    assert_eq!(run(&empty, CheckMode::Timer, at(OVER_THRESHOLD), &hooks)?, CheckOutcome::NoMarker);
    assert_eq!(executable(&empty)?, NEW);
    Ok(())
}


#[test]
fn an_update_directory_that_is_a_link_is_refused_by_word() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    fs::rename(rig.dir.path().join(UPDATE_DIR), rig.dir.path().join("elsewhere"))?;
    symlink(rig.dir.path().join("elsewhere"), rig.dir.path().join(UPDATE_DIR))?;
    assert_eq!(
        run(&rig, CheckMode::Start, at(OVER_THRESHOLD), &production_hooks())?,
        CheckOutcome::Refused(STATE_UNREADABLE)
    );
    assert_eq!(executable(&rig)?, NEW);
    Ok(())
}


#[test]
fn an_install_that_never_completed_is_left_alone_and_not_counted() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), AT_CAP_MINUS_ONE, CREATED)?;
    fs::write(rig.root.join("usr/local/bin").join(EXE_NAME), b"the-old-binary-still-installed")?;
    assert_eq!(run(&rig, CheckMode::Start, at(OVER_THRESHOLD), &hooks)?, CheckOutcome::Incomplete);
    assert_eq!(run(&rig, CheckMode::Timer, at(OVER_THRESHOLD), &hooks)?, CheckOutcome::Incomplete);
    assert_eq!(stored_starts(&rig)?, Some(AT_CAP_MINUS_ONE));
    assert_eq!(executable(&rig)?, b"the-old-binary-still-installed");
    Ok(())
}


#[test]
fn the_start_form_counts_before_it_decides_and_rolls_back_at_the_cap_only() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let first = rig(Some(PREVIOUS), 0, CREATED)?;
    assert_eq!(run(&first, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Waiting);
    assert_eq!(stored_starts(&first)?, Some(FIRST_STARTS));
    let below = rig(Some(PREVIOUS), BEFORE_CAP, CREATED)?;
    assert_eq!(run(&below, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Waiting);
    assert_eq!(stored_starts(&below)?, Some(AT_CAP_MINUS_ONE));
    assert_eq!(executable(&below)?, NEW);
    let at_cap = rig(Some(PREVIOUS), AT_CAP_MINUS_ONE, CREATED)?;
    assert_eq!(
        run(&at_cap, CheckMode::Start, at(1), &hooks)?,
        CheckOutcome::RolledBack {
            reason: REASON_STARTS,
            kill: false
        }
    );
    assert_eq!(executable(&at_cap)?, PREVIOUS);
    assert_eq!(state_file(&at_cap, PENDING_FILE), None);
    assert_eq!(state_file(&at_cap, ROLLED_BACK_FILE), Some(format!("{VERSION}\n")));
    assert_eq!(state_file(&at_cap, HIGHEST_FILE), Some(format!("{PRIOR}\n")));
    Ok(())
}


#[test]
fn a_start_of_the_new_binary_counts_too_so_one_full_start_plus_one_rolls_back() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    assert_eq!(run(&rig, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Waiting);
    let state = open_state_directory(rig.dir.path())?;
    let update = open_sub(&state, UPDATE_DIR)?;
    let counted = count_start(&update, &marker(FIRST_STARTS, CREATED), &hooks)?;
    assert_eq!(counted.starts, AT_CAP_MINUS_ONE);
    assert_eq!(stored_starts(&rig)?, Some(AT_CAP_MINUS_ONE));
    assert_eq!(
        run(&rig, CheckMode::Start, at(1), &hooks)?,
        CheckOutcome::RolledBack {
            reason: REASON_STARTS,
            kill: false
        }
    );
    assert_eq!(executable(&rig)?, PREVIOUS);
    Ok(())
}


#[test]
fn a_binary_that_dies_before_it_counts_gets_three_attempts() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    assert_eq!(run(&rig, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Waiting);
    assert_eq!(run(&rig, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Waiting);
    assert!(matches!(
        run(&rig, CheckMode::Start, at(1), &hooks)?,
        CheckOutcome::RolledBack { reason: REASON_STARTS, .. }
    ));
    Ok(())
}


#[test]
fn a_finished_run_leaves_no_lock_handle_and_the_lock_is_free_again() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    assert_eq!(run(&rig, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Waiting);
    assert_eq!(lock_handles(rig.dir.path()), 0);
    let update = open_state_directory(rig.dir.path())?;
    assert!(take_update_lock(&update).is_ok());
    Ok(())
}


#[test]
fn the_age_decides_at_the_threshold_in_both_forms() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    [CheckMode::Start, CheckMode::Timer].iter().try_for_each(|mode| -> TestResult {
        let under = rig(Some(PREVIOUS), 0, CREATED)?;
        assert_eq!(run(&under, *mode, at(AT_THRESHOLD), &hooks)?, CheckOutcome::Waiting);
        assert_eq!(executable(&under)?, NEW);
        let over = rig(Some(PREVIOUS), 0, CREATED)?;
        assert_eq!(
            run(&over, *mode, at(OVER_THRESHOLD), &hooks)?,
            CheckOutcome::RolledBack {
                reason: REASON_AGE,
                kill: *mode == CheckMode::Timer
            }
        );
        assert_eq!(executable(&over)?, PREVIOUS);
        let set_back = rig(Some(PREVIOUS), 0, at(OVER_THRESHOLD))?;
        assert_eq!(run(&set_back, *mode, CREATED, &hooks)?, CheckOutcome::Waiting);
        Ok(())
    })
}


#[test]
fn the_timer_form_never_counts_and_ignores_the_cap() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), MAX_PENDING_STARTS, CREATED)?;
    assert_eq!(run(&rig, CheckMode::Timer, at(AT_THRESHOLD), &hooks)?, CheckOutcome::Waiting);
    assert_eq!(stored_starts(&rig)?, Some(MAX_PENDING_STARTS));
    assert_eq!(executable(&rig)?, NEW);
    let fresh = self::rig(Some(PREVIOUS), BEFORE_CAP, CREATED)?;
    assert_eq!(run(&fresh, CheckMode::Timer, at(1), &hooks)?, CheckOutcome::Waiting);
    assert_eq!(stored_starts(&fresh)?, Some(BEFORE_CAP));
    Ok(())
}


#[test]
fn the_reason_is_the_cap_for_the_start_form_only_and_the_age_for_both() -> TestResult {
    let capped = marker(MAX_PENDING_STARTS, CREATED);
    let late = at(OVER_THRESHOLD);
    let crashes = |booted| Some(RollbackReason::Starts { booted });
    assert_eq!(check_reason(&capped, CheckMode::Start, CREATED, Some(0)), crashes(false));
    assert_eq!(check_reason(&capped, CheckMode::Timer, CREATED, Some(0)), None);
    assert_eq!(check_reason(&capped, CheckMode::Start, late, None), crashes(false));
    assert_eq!(check_reason(&capped, CheckMode::Start, late, Some(OVER_THRESHOLD)), crashes(false));
    assert_eq!(check_reason(&capped, CheckMode::Start, late, Some(1)), crashes(true));
    assert_eq!(check_reason(&capped, CheckMode::Timer, late, Some(1)), Some(RollbackReason::Age));
    assert_eq!(
        check_reason(&marker(0, CREATED), CheckMode::Start, late, Some(1)),
        Some(RollbackReason::Age)
    );
    Ok(())
}


#[test]
fn a_corrupt_marker_is_refused_by_word_and_nothing_is_touched() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    fs::write(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE), "garbage\n")?;
    assert_eq!(
        run(&rig, CheckMode::Start, at(OVER_THRESHOLD), &hooks)?,
        CheckOutcome::Refused(STATE_UNREADABLE)
    );
    assert_eq!(
        run(&rig, CheckMode::Timer, at(OVER_THRESHOLD), &hooks)?,
        CheckOutcome::Refused(STATE_UNREADABLE)
    );
    assert_eq!(state_file(&rig, PENDING_FILE), Some("garbage\n".to_owned()));
    assert_eq!(executable(&rig)?, NEW);
    Ok(())
}


#[test]
fn a_missing_or_changed_previous_clears_the_marker_alone() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let missing = rig(None, AT_CAP_MINUS_ONE, CREATED)?;
    assert_eq!(run(&missing, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Impossible("no_previous"));
    assert_eq!(state_file(&missing, PENDING_FILE), None);
    assert_eq!(executable(&missing)?, NEW);
    let changed = rig(Some(b"tampered"), AT_CAP_MINUS_ONE, CREATED)?;
    assert_eq!(
        run(&changed, CheckMode::Timer, at(OVER_THRESHOLD), &hooks)?,
        CheckOutcome::Impossible("previous_changed")
    );
    assert_eq!(state_file(&changed, PENDING_FILE), None);
    assert_eq!(executable(&changed)?, NEW);
    let no_directory = rig(Some(PREVIOUS), AT_CAP_MINUS_ONE, CREATED)?;
    fs::remove_dir_all(no_directory.root.join("usr/local/lib/ostyr"))?;
    assert_eq!(
        run(&no_directory, CheckMode::Start, at(1), &hooks)?,
        CheckOutcome::Impossible("no_previous")
    );
    Ok(())
}


#[test]
fn a_failing_rename_keeps_the_marker_and_the_new_binary() -> TestResult {
    let _logging = scoped_logging();
    let hooks = InstallHooks {
        rename: fail_rename,
        ..production_hooks()
    };
    let rig = rig(Some(PREVIOUS), AT_CAP_MINUS_ONE, CREATED)?;
    assert_eq!(run(&rig, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Failed("permission"));
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(stored_starts(&rig)?, Some(MAX_PENDING_STARTS));
    Ok(())
}


#[test]
fn a_failing_count_and_a_failing_lock_are_refused_by_word() -> TestResult {
    let _logging = scoped_logging();
    let counting = InstallHooks {
        write: fail_write,
        ..production_hooks()
    };
    let rig = rig(Some(PREVIOUS), AT_CAP_MINUS_ONE, CREATED)?;
    assert_eq!(run(&rig, CheckMode::Start, at(1), &counting)?, CheckOutcome::Refused(STATE_UNREADABLE));
    assert_eq!(executable(&rig)?, NEW);
    let locking = InstallHooks {
        lock: fail_lock,
        ..production_hooks()
    };
    assert_eq!(
        run(&rig, CheckMode::Timer, at(OVER_THRESHOLD), &locking)?,
        CheckOutcome::Refused(STATE_UNREADABLE)
    );
    assert_eq!(executable(&rig)?, NEW);
    Ok(())
}


#[test]
fn the_installed_executable_is_judged_by_name_in_its_trusted_directory() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let absent = rig(Some(PREVIOUS), 0, CREATED)?;
    fs::remove_file(absent.root.join("usr/local/bin").join(EXE_NAME))?;
    assert_eq!(run(&absent, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Refused("install_failed"));
    let linked = rig(Some(PREVIOUS), 0, CREATED)?;
    let target = linked.dir.path().join("target");
    fs::write(&target, NEW)?;
    fs::remove_file(linked.root.join("usr/local/bin").join(EXE_NAME))?;
    symlink(&target, linked.root.join("usr/local/bin").join(EXE_NAME))?;
    assert_eq!(run(&linked, CheckMode::Timer, at(1), &hooks)?, CheckOutcome::Refused("install_failed"));
    let directory = rig(Some(PREVIOUS), 0, CREATED)?;
    fs::remove_file(directory.root.join("usr/local/bin").join(EXE_NAME))?;
    fs::create_dir(directory.root.join("usr/local/bin").join(EXE_NAME))?;
    assert_eq!(run(&directory, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Refused("install_failed"));
    let fifo = rig(Some(PREVIOUS), 0, CREATED)?;
    let fifo_path = fifo.root.join("usr/local/bin").join(EXE_NAME);
    fs::remove_file(&fifo_path)?;
    rustix::fs::mknodat(rustix::fs::CWD, &fifo_path, rustix::fs::FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    assert_eq!(run(&fifo, CheckMode::Start, at(1), &hooks)?, CheckOutcome::Refused("install_failed"));
    let socket = short_rig(Some(PREVIOUS), 0, CREATED)?;
    let socket_path = socket.root.join("usr/local/bin").join(EXE_NAME);
    fs::remove_file(&socket_path)?;
    let _listener = std::os::unix::net::UnixListener::bind(&socket_path)?;
    assert_eq!(run(&socket, CheckMode::Timer, at(1), &hooks)?, CheckOutcome::Refused("install_failed"));
    let no_bin = rig(Some(PREVIOUS), 0, CREATED)?;
    fs::remove_dir_all(no_bin.root.join("usr/local/bin"))?;
    assert_eq!(
        run(&no_bin, CheckMode::Start, at(1), &hooks)?,
        CheckOutcome::Refused("unexpected_location")
    );
    Ok(())
}


#[test]
fn a_run_that_finds_the_lock_held_counts_nothing_in_the_start_form_and_never_rolls_back() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), AT_CAP_MINUS_ONE, CREATED)?;
    let state = open_state_directory(rig.dir.path())?;
    let update = open_sub(&state, UPDATE_DIR)?;
    let _held = take_update_lock(&update)?;
    assert_eq!(
        rollback_check(&state, &rig.root, &hooks, CheckMode::Start, at(OVER_THRESHOLD)),
        CheckOutcome::Busy
    );
    assert_eq!(stored_starts(&rig)?, Some(AT_CAP_MINUS_ONE));
    assert_eq!(executable(&rig)?, NEW);
    Ok(())
}


#[test]
fn the_timer_form_on_a_held_lock_only_sends_the_kill_and_only_over_the_age() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), MAX_PENDING_STARTS, CREATED)?;
    let state = open_state_directory(rig.dir.path())?;
    let update = open_sub(&state, UPDATE_DIR)?;
    let _held = take_update_lock(&update)?;
    assert_eq!(
        rollback_check(&state, &rig.root, &hooks, CheckMode::Timer, at(AT_THRESHOLD)),
        CheckOutcome::Waiting
    );
    assert_eq!(
        rollback_check(&state, &rig.root, &hooks, CheckMode::Timer, at(OVER_THRESHOLD)),
        CheckOutcome::KillOnly
    );
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(stored_starts(&rig)?, Some(MAX_PENDING_STARTS));
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), None);
    assert!(state_file(&rig, PENDING_FILE).is_some());
    Ok(())
}


#[test]
fn the_timer_form_on_a_held_lock_reads_the_marker_without_trusting_it() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    let state = open_state_directory(rig.dir.path())?;
    let update = open_sub(&state, UPDATE_DIR)?;
    let _held = take_update_lock(&update)?;
    fs::write(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE), "garbage\n")?;
    assert_eq!(
        rollback_check(&state, &rig.root, &hooks, CheckMode::Timer, at(OVER_THRESHOLD)),
        CheckOutcome::Refused(STATE_UNREADABLE)
    );
    fs::remove_file(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE))?;
    assert_eq!(
        rollback_check(&state, &rig.root, &hooks, CheckMode::Timer, at(OVER_THRESHOLD)),
        CheckOutcome::NoMarker
    );
    fs::write(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE), render_pending(&marker(0, CREATED)))?;
    fs::write(rig.root.join("usr/local/bin").join(EXE_NAME), b"another")?;
    assert_eq!(
        rollback_check(&state, &rig.root, &hooks, CheckMode::Timer, at(OVER_THRESHOLD)),
        CheckOutcome::Incomplete
    );
    Ok(())
}


#[test]
fn only_a_finished_rollback_of_the_timer_form_and_an_over_age_busy_run_ask_for_the_kill() -> TestResult {
    assert!(needs_kill(&CheckOutcome::KillOnly));
    assert!(needs_kill(&CheckOutcome::RolledBack {
        reason: REASON_AGE,
        kill: true
    }));
    assert!(!needs_kill(&CheckOutcome::RolledBack {
        reason: REASON_STARTS,
        kill: false
    }));
    [
        CheckOutcome::NoMarker,
        CheckOutcome::Incomplete,
        CheckOutcome::Busy,
        CheckOutcome::Waiting,
        CheckOutcome::Impossible("no_previous"),
        CheckOutcome::Failed("permission"),
        CheckOutcome::Refused(STATE_UNREADABLE),
    ]
    .iter()
    .for_each(|outcome| assert!(!needs_kill(outcome)));
    Ok(())
}


#[tokio::test]
async fn the_kill_is_the_const_systemctl_with_separate_arguments_under_five_seconds() -> TestResult {
    let _logging = scoped_logging();
    let calls = new_calls();
    let run = recording(Arc::clone(&calls), PathBuf::from("/nonexistent"), false);
    assert_eq!(kill_service(&run).await, KillState::Sent);
    {
        let seen = calls.lock();
        let call = seen.first().ok_or("no call")?;
        assert_eq!(call.program, PathBuf::from(SYSTEMCTL_PATH));
        assert_eq!(
            call.arguments,
            vec![
                OsString::from("kill"),
                OsString::from("--signal=SIGKILL"),
                OsString::from(AGENT_UNIT_NAME)
            ]
        );
        assert_eq!(call.deadline, Duration::from_secs(FIVE));
        assert_eq!(KILL_DEADLINE_SECONDS, FIVE);
    }
    let (_guard, buffer) = capturing();
    let failing = recording(new_calls(), PathBuf::from("/nonexistent"), true);
    assert_eq!(kill_service(&failing).await, KillState::Failed);
    assert!(captured(&buffer)?.contains("service kill failed"));
    Ok(())
}


#[tokio::test]
async fn a_timer_rollback_kills_once_after_the_lock_is_gone() -> TestResult {
    let _logging = scoped_logging();
    let calls = new_calls();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    let env = env_for(&rig, &calls, false);
    let state = open_state_directory(rig.dir.path())?;
    let report = run_check(&state, &env, CheckMode::Timer).await;
    assert_eq!(
        report,
        CheckReport {
            outcome: CheckOutcome::RolledBack {
                reason: REASON_AGE,
                kill: true
            },
            kill: KillState::Sent
        }
    );
    assert_eq!(executable(&rig)?, PREVIOUS);
    let seen = calls.lock();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen.first().map(|call| call.lock_handles), Some(0));
    Ok(())
}


#[tokio::test]
async fn no_kill_follows_a_start_rollback_a_wait_a_failure_or_an_impossible_rollback() -> TestResult {
    let _logging = scoped_logging();
    let calls = new_calls();
    let started = rig(Some(PREVIOUS), AT_CAP_MINUS_ONE, CREATED)?;
    let state = open_state_directory(started.dir.path())?;
    let report = run_check(&state, &env_for(&started, &calls, false), CheckMode::Start).await;
    assert!(matches!(report.outcome, CheckOutcome::RolledBack { kill: false, .. }));
    assert_eq!(report.kill, KillState::NotNeeded);
    let impossible = rig(None, 0, CREATED)?;
    let impossible_state = open_state_directory(impossible.dir.path())?;
    let second = run_check(&impossible_state, &env_for(&impossible, &calls, false), CheckMode::Timer).await;
    assert!(matches!(second.outcome, CheckOutcome::Impossible(_)));
    assert_eq!(second.kill, KillState::NotNeeded);
    let failing = rig(Some(PREVIOUS), 0, CREATED)?;
    let failing_state = open_state_directory(failing.dir.path())?;
    let broken = CheckEnv {
        hooks: InstallHooks {
            rename: fail_rename,
            ..production_hooks()
        },
        ..env_for(&failing, &calls, false)
    };
    let third = run_check(&failing_state, &broken, CheckMode::Timer).await;
    assert_eq!(third.outcome, CheckOutcome::Failed("permission"));
    assert_eq!(third.kill, KillState::NotNeeded);
    let waiting = rig(Some(PREVIOUS), 0, fixed_now())?;
    let waiting_state = open_state_directory(waiting.dir.path())?;
    let fourth = run_check(&waiting_state, &env_for(&waiting, &calls, false), CheckMode::Timer).await;
    assert_eq!(fourth.outcome, CheckOutcome::Waiting);
    assert!(calls.lock().is_empty());
    Ok(())
}


#[tokio::test]
async fn an_over_age_run_on_a_held_lock_kills_without_touching_the_state() -> TestResult {
    let _logging = scoped_logging();
    let calls = new_calls();
    let rig = rig(Some(PREVIOUS), MAX_PENDING_STARTS, CREATED)?;
    let state = open_state_directory(rig.dir.path())?;
    let update = open_sub(&state, UPDATE_DIR)?;
    let _held = take_update_lock(&update)?;
    let before = fs::read(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE))?;
    let report = run_check(&state, &env_for(&rig, &calls, false), CheckMode::Timer).await;
    assert_eq!(report.outcome, CheckOutcome::KillOnly);
    assert_eq!(report.kill, KillState::Sent);
    assert_eq!(calls.lock().len(), 1);
    assert_eq!(fs::read(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE))?, before);
    assert_eq!(executable(&rig)?, NEW);
    let under = self::rig(Some(PREVIOUS), 0, fixed_now())?;
    let under_state = open_state_directory(under.dir.path())?;
    let under_update = open_sub(&under_state, UPDATE_DIR)?;
    let _under_held = take_update_lock(&under_update)?;
    let quiet = run_check(&under_state, &env_for(&under, &calls, false), CheckMode::Timer).await;
    assert_eq!(quiet.outcome, CheckOutcome::Waiting);
    assert_eq!(calls.lock().len(), 1);
    Ok(())
}


#[test]
fn every_line_is_closed_words_and_a_quiet_run_has_none() -> TestResult {
    let quiet = [
        CheckOutcome::NoMarker,
        CheckOutcome::Incomplete,
        CheckOutcome::Busy,
        CheckOutcome::Waiting,
    ];
    quiet.iter().for_each(|outcome| {
        assert_eq!(
            report_line(&CheckReport {
                outcome: outcome.clone(),
                kill: KillState::NotNeeded
            }),
            None
        )
    });
    let line = |outcome, kill| report_line(&CheckReport { outcome, kill });
    assert_eq!(
        line(
            CheckOutcome::RolledBack {
                reason: REASON_AGE,
                kill: true
            },
            KillState::Sent
        ),
        Some(format!("{LINE_PREFIX}: rolled back (age), service killed"))
    );
    assert_eq!(
        line(
            CheckOutcome::RolledBack {
                reason: REASON_STARTS,
                kill: false
            },
            KillState::NotNeeded
        ),
        Some(format!("{LINE_PREFIX}: rolled back (starts)"))
    );
    assert_eq!(
        line(CheckOutcome::KillOnly, KillState::Failed),
        Some(format!(
            "{LINE_PREFIX}: over age with the update lock held elsewhere, service kill failed"
        ))
    );
    assert_eq!(
        line(CheckOutcome::Impossible("no_previous"), KillState::NotNeeded),
        Some(format!("{LINE_PREFIX}: rollback impossible (no_previous)"))
    );
    assert_eq!(
        line(CheckOutcome::Failed("permission"), KillState::NotNeeded),
        Some(format!("{LINE_PREFIX}: rollback failed (permission)"))
    );
    assert_eq!(
        line(CheckOutcome::Refused(STATE_UNREADABLE), KillState::NotNeeded),
        Some(format!("{LINE_PREFIX}: refused (state_unreadable)"))
    );
    Ok(())
}


#[tokio::test]
async fn a_hostile_state_directory_is_refused_before_any_read_and_still_exits_zero() -> TestResult {
    let _logging = scoped_logging();
    let calls = new_calls();
    let rig = rig(Some(PREVIOUS), MAX_PENDING_STARTS, CREATED)?;
    let env = env_for(&rig, &calls, false);
    let linked = rig.dir.path().join("link");
    symlink(rig.dir.path(), &linked)?;
    let mut err = Vec::new();
    assert_eq!(check_main(&linked, CheckMode::Timer, &env, &mut err).await, ExitCode::SUCCESS);
    let text = String::from_utf8(err)?;
    assert!(text.starts_with(&format!("{LINE_PREFIX}: state directory refused: ")));
    assert_eq!(text.lines().count(), 1);
    assert!(matches!(
        open_state_directory(&linked),
        Err(SourceError::StateDir(_, StateDirReason::NotDirectory))
    ));
    fs::set_permissions(rig.dir.path(), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(
        open_state_directory(rig.dir.path()),
        Err(SourceError::StateDir(_, StateDirReason::Writable))
    ));
    let mut second = Vec::new();
    assert_eq!(check_main(rig.dir.path(), CheckMode::Start, &env, &mut second).await, ExitCode::SUCCESS);
    assert!(String::from_utf8(second)?.contains("the directory is writable by group or others"));
    assert_eq!(executable(&rig)?, NEW);
    assert!(calls.lock().is_empty());
    fs::set_permissions(rig.dir.path(), fs::Permissions::from_mode(PRIVATE))?;
    assert!(matches!(
        open_state_directory(&rig.dir.path().join("absent")),
        Err(SourceError::StateDir(_, StateDirReason::Missing))
    ));
    assert!(open_state_directory(&rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE)).is_err());
    assert!(open_state_dir(&rig.dir.path().join("cursor")).is_ok());
    Ok(())
}


#[tokio::test]
async fn the_mode_exits_zero_with_one_line_whatever_fails_and_when_the_line_cannot_be_written() -> TestResult {
    let _logging = scoped_logging();
    let calls = new_calls();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    fs::write(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE), "garbage\n")?;
    let env = env_for(&rig, &calls, true);
    let mut err = Vec::new();
    assert_eq!(check_main(rig.dir.path(), CheckMode::Start, &env, &mut err).await, ExitCode::SUCCESS);
    assert_eq!(String::from_utf8(err)?, format!("{LINE_PREFIX}: refused (state_unreadable)\n"));
    let (_guard, buffer) = capturing();
    assert_eq!(check_main(rig.dir.path(), CheckMode::Timer, &env, &mut Failing).await, ExitCode::SUCCESS);
    assert!(captured(&buffer)?.contains("rollback-check line not written"));
    let hung = self::rig(Some(PREVIOUS), 0, CREATED)?;
    let hung_env = env_for(&hung, &calls, true);
    let mut text = Vec::new();
    assert_eq!(
        check_main(hung.dir.path(), CheckMode::Timer, &hung_env, &mut text).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        String::from_utf8(text)?,
        format!("{LINE_PREFIX}: rolled back (age), service kill failed\n")
    );
    Ok(())
}


fn capturing() -> (tracing::subscriber::DefaultGuard, Arc<std::sync::Mutex<Vec<u8>>>) {
    std::sync::LazyLock::force(&ANCHOR);
    let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || CaptureWriter(Arc::clone(&writer)))
        .finish();
    (tracing::subscriber::set_default(subscriber), buffer)
}


fn captured(buffer: &Arc<std::sync::Mutex<Vec<u8>>>) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = buffer.lock().map_err(|_poisoned| "capture poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}


#[test]
fn the_arguments_are_one_service_path_or_exactly_the_three_word_mode() -> TestResult {
    assert_eq!(
        parse_invocation(&strings(&["linux.yaml"]))?,
        Invocation::Service(PathBuf::from("linux.yaml"))
    );
    assert_eq!(
        parse_invocation(&strings(&["rollback-check", "/var/lib/ostyr", "start"]))?,
        Invocation::Check {
            state_dir: PathBuf::from("/var/lib/ostyr"),
            mode: CheckMode::Start
        }
    );
    assert_eq!(
        parse_invocation(&strings(&["rollback-check", "/var/lib/ostyr", "timer"]))?,
        Invocation::Check {
            state_dir: PathBuf::from("/var/lib/ostyr"),
            mode: CheckMode::Timer
        }
    );
    [
        &[][..],
        &["rollback-check"],
        &["rollback-check", "/var/lib/ostyr"],
        &["rollback-check", "relative", "start"],
        &["rollback-check", "/var/lib/ostyr", "Start"],
        &["rollback-check", "/var/lib/ostyr", "START"],
        &["rollback-check", "/var/lib/ostyr", "stop"],
        &["rollback-check", "/var/lib/ostyr", ""],
        &["rollback-check", "/var/lib/ostyr", "start", "extra"],
        &["rollback-check", "/var/lib/ostyr/", "start"],
        &["rollback-check", "/var/lib/ostyr/.", "start"],
        &["rollback-check", "/var/lib/ostyr/.", "timer"],
        &["rollback-check", "/var/lib/ostyr//", "timer"],
        &["rollback-check", "/var//lib/ostyr", "timer"],
        &["rollback-check", "/var/lib/./ostyr", "start"],
        &["rollback-check", "/var/lib/../ostyr", "timer"],
        &["rollback-check", "/", "start"],
        &["rollback-check", "/..", "start"],
        &["other", "/var/lib/ostyr", "start"],
        &["a", "b"],
        &["a", "b", "c", "d"],
    ]
    .iter()
    .for_each(|shape| assert!(matches!(parse_invocation(&strings(shape)), Err(ServeError::Usage)), "{shape:?}"));
    Ok(())
}


#[tokio::test]
async fn the_entry_point_main_calls_runs_the_mode_with_the_unit_words() -> TestResult {
    let _logging = scoped_logging();
    let calls = new_calls();
    let rig = rig(Some(PREVIOUS), 0, CREATED)?;
    let env = env_for(&rig, &calls, false);
    let directory = rig.dir.path().display().to_string();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = main_exit_with(strings(&["rollback-check", &directory, "timer"]), &mut out, &mut err, &env).await;
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.is_empty());
    assert_eq!(String::from_utf8(err)?, format!("{LINE_PREFIX}: rolled back (age), service killed\n"));
    assert_eq!(executable(&rig)?, PREVIOUS);
    assert_eq!(calls.lock().len(), 1);
    let counted = self::rig(Some(PREVIOUS), 0, CREATED)?;
    let counted_env = env_for(&counted, &calls, false);
    let counted_directory = counted.dir.path().display().to_string();
    let quiet_code = main_exit_with(
        strings(&["rollback-check", &counted_directory, "start"]),
        &mut Vec::new(),
        &mut Vec::new(),
        &CheckEnv {
            now: || CREATED,
            ..counted_env
        },
    )
    .await;
    assert_eq!(quiet_code, ExitCode::SUCCESS);
    assert_eq!(stored_starts(&counted)?, Some(FIRST_STARTS));
    let usage = main_exit_with(strings(&["rollback-check", &directory, "bogus"]), &mut Vec::new(), &mut Vec::new(), &env).await;
    assert_eq!(usage, ExitCode::FAILURE);
    Ok(())
}


#[test]
fn the_production_environment_is_the_real_root_the_wall_clock_and_the_production_hooks() -> TestResult {
    let env = production_check_env();
    let hooks = production_hooks();
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let read = (env.now)();
    let after = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    assert_eq!(env.root, PathBuf::from("/"));
    assert!(before <= read && read <= after, "{before} {read} {after}");
    assert!(std::ptr::fn_addr_eq(env.hooks.lock, hooks.lock));
    assert!(std::ptr::fn_addr_eq(env.hooks.write, hooks.write));
    assert!(std::ptr::fn_addr_eq(env.hooks.rename, hooks.rename));
    assert!(std::ptr::fn_addr_eq(env.hooks.sync_dir, hooks.sync_dir));
    assert!(std::ptr::fn_addr_eq(env.hooks.uptime, hooks.uptime));
    Ok(())
}
