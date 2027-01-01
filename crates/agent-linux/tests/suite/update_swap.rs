use crate::stage_support::{
    fake_hooks, good, stage_env, stage_order, stage_sha256, FILE_MODE, RUNNING_CONTENT, STAGE_CONTENT, STAGE_NOW, STAGE_SEED,
};
use crate::support::{captured_logs, scoped_logging, wait_for_update_lock};
use crate::types::{Behaviour, TestResult};
use agent_channel::app::shared_log_audit;
use agent_channel::outcome::valid_reason;
use agent_linux::cursor::{open_state_dir, write_state_text};
use agent_linux::error::SourceError;
use agent_linux::model::{EndReason, OutcomeSink, SourceSettings, StateDir};
use agent_linux::stop::end_reason_of;
use agent_linux::update_install::{parse_pending, read_pending, take_update_lock, BIN_DIR, INSTALL_TEMP_NAME, PREVIOUS_DIR, PREVIOUS_TEMP_NAME};
use agent_linux::update_stage::{
    open_sub, run_update_order, spool_result, stage_and_install, stage_update, update_installing_line, StageEnv, UpdateOrder, HIGHEST_FILE,
    PENDING_FILE, STAGE_DIR, UPDATE_DIR,
};
use agent_linux::update_swap::{
    available_bytes, back_up, check_location, check_space, clear_leftover, copy_hashing, copy_new, create_temp, discard, install_locked,
    install_word, open_install_directory, open_self_exe, prior_highest, production_hooks, rename_in, seal, sync_directory, write_chunk, InstallHooks,
    EXE_NAME, FREE_SPACE_MARGIN_BYTES, PREVIOUS_NAME, WORD_INSTALLING, WORD_INSTALL_FAILED, WORD_PERMISSION, WORD_PREVIOUS_DIR_MISSING,
    WORD_UNEXPECTED_LOCATION,
};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::types::SharedAuditFn;
use rustix::fs::{mknodat, FileType, Mode, CWD};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::runtime::Handle;


const FIRST: u64 = 1;


const NEWER: &str = "0.2.0";


const HANG_GUARD: Duration = Duration::from_secs(30);


const WINDOW: Duration = Duration::from_secs(1);


const EXECUTABLE: u32 = 0o755;


const DIRECTORY_MODE: u32 = 0o700;


const MODE_MASK: u32 = 0o777;


const OPEN_MODE: u32 = 0o777;


const LONG_NAME: usize = 300;


const CLOCK: u64 = 1_700_000_000;


const FIXED_SECONDS: i64 = 1_700_000_000;


const ENVELOPE_LIMIT: usize = 1_048_576;


const ANCESTORS_TO_ROOT: usize = 4;


const TWO_LINES: usize = 2;


const TWO_BYTES: u64 = 2;


const PARENTS_TO_LOCAL: usize = 2;


const OTHER_BYTES: &[u8] = b"someone-else-replaced-the-path";


struct Rig {
    dir: TempDir,
    state: StateDir,
    env: StageEnv,
}


fn fixed_now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(FIXED_SECONDS).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}


fn sink_in(dir: &TempDir) -> Arc<OutcomeSink> {
    Arc::new(OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: Arc::default(),
        spool: dir.path().join("events"),
        sending: dir.path().join("events.sending"),
        now: fixed_now,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    })
}


fn rig_with(behaviour: Behaviour, hooks: InstallHooks) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit"))?);
    let audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let calls = Arc::new(AtomicUsize::new(0));
    let env = stage_env(
        dir.path(),
        &state,
        sink_in(&dir),
        &audit,
        crate::stage_support::counting(&calls, behaviour),
    )?;
    Ok(Rig {
        dir,
        state,
        env: StageEnv { hooks, ..env },
    })
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    rig_with(good, fake_hooks())
}


fn root_path(rig: &Rig) -> PathBuf {
    rig.dir.path().join("root")
}


fn bin_path(rig: &Rig) -> PathBuf {
    root_path(rig).join(BIN_DIR.trim_start_matches('/'))
}


fn previous_path(rig: &Rig) -> PathBuf {
    root_path(rig).join(PREVIOUS_DIR.trim_start_matches('/'))
}


fn exe_path(rig: &Rig) -> PathBuf {
    bin_path(rig).join(EXE_NAME)
}


fn update_path(rig: &Rig) -> PathBuf {
    rig.dir.path().join(UPDATE_DIR)
}


fn update_of(rig: &Rig) -> Result<StateDir, Box<dyn std::error::Error>> {
    Ok(open_sub(&rig.state, UPDATE_DIR)?)
}


fn fd_path(handle: &impl AsRawFd) -> PathBuf {
    fs::read_link(format!("/proc/self/fd/{}", handle.as_raw_fd())).unwrap_or_else(|error| {
        tracing::warn!(%error, "descriptor path unreadable");
        PathBuf::new()
    })
}


fn io_error(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}


fn temp_names(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut found = Vec::new();
    for directory in [bin_path(rig), previous_path(rig)] {
        for entry in fs::read_dir(directory)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name == INSTALL_TEMP_NAME || name == PREVIOUS_TEMP_NAME {
                found.push(name);
            }
        }
    }
    Ok(found)
}


fn assert_untouched(rig: &Rig) -> TestResult {
    assert_eq!(fs::read(exe_path(rig))?, RUNNING_CONTENT);
    assert!(!fs::exists(update_path(rig).join(PENDING_FILE))?);
    assert!(!fs::exists(update_path(rig).join(HIGHEST_FILE))?);
    assert!(temp_names(rig)?.is_empty(), "{:?}", temp_names(rig)?);
    Ok(())
}


fn install_of(rig: &Rig, order: &UpdateOrder) -> Result<(), &'static str> {
    stage_and_install(&rig.env, order, &Handle::current())
}


fn fail_previous_chunk(file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
    if fd_path(file).ends_with(PREVIOUS_TEMP_NAME) {
        Err(io_error(libc::ENOSPC))
    } else {
        write_chunk(file, bytes)
    }
}


fn fail_new_chunk(file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
    if fd_path(file).ends_with(INSTALL_TEMP_NAME) {
        Err(io_error(libc::EACCES))
    } else {
        write_chunk(file, bytes)
    }
}


fn fail_first_chunk(_file: &mut fs::File, _bytes: &[u8]) -> io::Result<()> {
    Err(io_error(libc::EIO))
}


fn discard_chunk(_file: &mut fs::File, _bytes: &[u8]) -> io::Result<()> {
    Ok(())
}


fn fail_previous_rename(from: &StateDir, from_name: &str, to: &StateDir, to_name: &str) -> io::Result<()> {
    if to_name == PREVIOUS_NAME {
        Err(io_error(libc::EIO))
    } else {
        rename_in(from, from_name, to, to_name)
    }
}


fn fail_final_rename(from: &StateDir, from_name: &str, to: &StateDir, to_name: &str) -> io::Result<()> {
    if to_name == EXE_NAME {
        Err(io_error(libc::EIO))
    } else {
        rename_in(from, from_name, to, to_name)
    }
}


fn same_directory_rename(from: &StateDir, from_name: &str, to: &StateDir, to_name: &str) -> io::Result<()> {
    let from_meta = from.handle.metadata()?;
    let to_meta = to.handle.metadata()?;
    if (from_meta.dev(), from_meta.ino()) == (to_meta.dev(), to_meta.ino()) {
        rename_in(from, from_name, to, to_name)
    } else {
        Err(io_error(libc::EXDEV))
    }
}


fn rename_after_record(from: &StateDir, from_name: &str, to: &StateDir, to_name: &str) -> io::Result<()> {
    let base = fd_path(&from.handle)
        .ancestors()
        .nth(ANCESTORS_TO_ROOT)
        .map_or_else(PathBuf::new, Path::to_path_buf);
    let update = base.join(UPDATE_DIR);
    if to_name == EXE_NAME && !(update.join(PENDING_FILE).exists() && update.join(HIGHEST_FILE).exists()) {
        Err(io_error(libc::ENOENT))
    } else {
        rename_in(from, from_name, to, to_name)
    }
}


fn fail_sync(directory: &StateDir) -> io::Result<()> {
    if fd_path(&directory.handle).ends_with(BIN_DIR.trim_start_matches('/')) {
        Err(io_error(libc::EIO))
    } else {
        Ok(())
    }
}


fn fail_update_sync(directory: &StateDir) -> io::Result<()> {
    if fd_path(&directory.handle).ends_with(UPDATE_DIR) {
        Err(io_error(libc::EIO))
    } else {
        Ok(())
    }
}


fn fail_previous_sync(directory: &StateDir) -> io::Result<()> {
    if fd_path(&directory.handle).ends_with(PREVIOUS_DIR.trim_start_matches('/')) {
        Err(io_error(libc::EIO))
    } else {
        Ok(())
    }
}


fn no_room(_directory: &StateDir) -> io::Result<u64> {
    Ok(0)
}


fn room_for_bin_only(directory: &StateDir) -> io::Result<u64> {
    if fd_path(&directory.handle).ends_with("lib/ostyr") {
        Ok(0)
    } else {
        Ok(u64::MAX)
    }
}


fn unbounded_room(_directory: &StateDir) -> io::Result<u64> {
    Ok(u64::MAX)
}


fn failing_space(_directory: &StateDir) -> io::Result<u64> {
    Err(io_error(libc::EIO))
}


fn replace_path_then_room(directory: &StateDir) -> io::Result<u64> {
    let base = fd_path(&directory.handle);
    let bin = if base.ends_with("lib/ostyr") {
        base.ancestors()
            .nth(PARENTS_TO_LOCAL)
            .map_or_else(PathBuf::new, |local| local.join("bin"))
    } else {
        base
    };
    let other = bin.join("other.tmp");
    fs::write(&other, OTHER_BYTES)?;
    fs::rename(&other, bin.join(EXE_NAME))?;
    Ok(u64::MAX)
}


fn fail_marker_write(state: &StateDir, path: &Path, text: &str) -> Result<(), SourceError> {
    if path == Path::new(PENDING_FILE) {
        Err(SourceError::Io(io::Error::other("injected marker failure")))
    } else {
        write_state_text(state, path, text)
    }
}


fn fail_highest_write(state: &StateDir, path: &Path, text: &str) -> Result<(), SourceError> {
    if path == Path::new(HIGHEST_FILE) {
        Err(SourceError::Io(io::Error::other("injected highest failure")))
    } else {
        write_state_text(state, path, text)
    }
}


fn open_other_exe(_root: &Path) -> io::Result<fs::File> {
    fs::File::open("/proc/self/exe")
}


fn open_missing_exe(root: &Path) -> io::Result<fs::File> {
    fs::File::open(root.join("absent"))
}


fn hooks_with(change: impl FnOnce(&mut InstallHooks)) -> InstallHooks {
    let mut hooks = fake_hooks();
    change(&mut hooks);
    hooks
}


#[tokio::test]
async fn a_good_order_swaps_the_executable_keeps_the_previous_and_records_the_marker() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let old_inode = fs::metadata(exe_path(&rig))?.ino();
    assert_eq!(install_of(&rig, &order), Ok(()));
    assert_eq!(fs::read(exe_path(&rig))?, STAGE_CONTENT);
    assert_eq!(fs::metadata(exe_path(&rig))?.permissions().mode() & MODE_MASK, EXECUTABLE);
    assert_ne!(fs::metadata(exe_path(&rig))?.ino(), old_inode);
    let previous = previous_path(&rig).join(PREVIOUS_NAME);
    assert_eq!(fs::read(&previous)?, RUNNING_CONTENT);
    assert_eq!(fs::metadata(&previous)?.permissions().mode() & MODE_MASK, EXECUTABLE);
    let marker = read_pending(Some(&update_of(&rig)?))?.ok_or("no marker")?;
    assert_eq!(marker.version, NEWER);
    assert_eq!(marker.previous_sha256, stage_sha256(RUNNING_CONTENT));
    assert_eq!(marker.new_sha256, stage_sha256(STAGE_CONTENT));
    assert_eq!((marker.starts, marker.created, marker.prior_highest), (0, STAGE_NOW, None));
    assert_eq!(fs::read_to_string(update_path(&rig).join(HIGHEST_FILE))?, format!("{NEWER}\n"));
    assert_eq!(
        fs::metadata(update_path(&rig).join(PENDING_FILE))?.permissions().mode() & MODE_MASK,
        FILE_MODE
    );
    assert!(!fs::exists(update_path(&rig).join(STAGE_DIR).join(&order.sha256))?);
    assert!(temp_names(&rig)?.is_empty());
    assert_eq!(take_update_lock(&update_of(&rig)?).err(), Some("busy"));
    assert_eq!(
        parse_pending(&fs::read_to_string(update_path(&rig).join(PENDING_FILE))?).map(|found| found.version),
        Some(NEWER.to_owned())
    );
    Ok(())
}


#[tokio::test]
async fn the_order_runs_the_event_and_the_outcome_to_disk_and_ends_with_the_update_reason() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(end_reason_of(&rig.env.end.reason), EndReason::None);
    run_update_order(&rig.env, &order, &Handle::current());
    assert_eq!(end_reason_of(&rig.env.end.reason), EndReason::Update);
    let text = fs::read_to_string(rig.dir.path().join("events"))?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), TWO_LINES);
    let event: serde_json::Value = serde_json::from_str(lines.first().ok_or("no event line")?)?;
    assert_eq!(event.pointer("/event/kind").and_then(|kind| kind.as_str()), Some("agent.update"));
    assert_eq!(
        event.pointer("/agent/update/state").and_then(|state| state.as_str()),
        Some(WORD_INSTALLING)
    );
    assert_eq!(event.pointer("/agent/update/version").and_then(|version| version.as_str()), Some(NEWER));
    let outcome: serde_json::Value = serde_json::from_str(lines.get(1).ok_or("no outcome line")?)?;
    assert_eq!(outcome.pointer("/event/outcome").and_then(|kind| kind.as_str()), Some("success"));
    assert_eq!(outcome.pointer("/agent/command/kind").and_then(|kind| kind.as_str()), Some("update"));
    let audit = fs::read_to_string(rig.dir.path().join("audit"))?;
    assert!(audit.contains("update.stage_started") && audit.contains(WORD_INSTALLING), "{audit}");
    assert_eq!(fs::read(exe_path(&rig))?, STAGE_CONTENT);
    Ok(())
}


#[tokio::test]
async fn the_end_is_requested_only_after_the_lines_are_on_disk() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let env = Arc::new(rig.env);
    let (held_sender, held_receiver) = std::sync::mpsc::channel::<()>();
    let (release_sender, release_receiver) = std::sync::mpsc::channel::<()>();
    let spool_lock = Arc::clone(&env.sink.lock);
    let holder = std::thread::spawn(move || {
        let _writer = spool_lock.lock();
        held_sender.send(()).inspect_err(|error| tracing::warn!(%error, "held signal lost")).ok();
        release_receiver
            .recv_timeout(HANG_GUARD)
            .inspect_err(|error| tracing::warn!(%error, "never released"))
            .ok();
    });
    held_receiver.recv_timeout(HANG_GUARD)?;
    let requested = Arc::clone(&env.end.requested);
    let worker = Arc::clone(&env);
    let order_copy = order.clone();
    let runtime = Handle::current();
    let thread = tokio::task::spawn_blocking(move || run_update_order(&worker, &order_copy, &runtime));
    let early = tokio::time::timeout(WINDOW, requested.notified()).await;
    assert!(early.is_err(), "the end was requested while the spool was still held");
    assert_eq!(end_reason_of(&env.end.reason), EndReason::None);
    release_sender.send(())?;
    tokio::time::timeout(HANG_GUARD, thread).await??;
    holder.join().map_err(|_panic| "holder panicked")?;
    assert_eq!(end_reason_of(&env.end.reason), EndReason::Update);
    assert_eq!(fs::read_to_string(rig.dir.path().join("events"))?.lines().count(), TWO_LINES);
    Ok(())
}


#[tokio::test]
async fn a_held_lock_is_busy_and_touches_nothing() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let update = update_dir_created(&rig)?;
    let held = take_update_lock(&update)?;
    assert_eq!(install_of(&rig, &order), Err("busy"));
    assert_eq!(fs::read(exe_path(&rig))?, RUNNING_CONTENT);
    assert!(!fs::exists(update_path(&rig).join(STAGE_DIR).join(&order.sha256))?);
    drop(held);
    wait_for_update_lock(&update)?;
    assert_eq!(install_of(&rig, &order), Ok(()));
    Ok(())
}


fn update_dir_created(rig: &Rig) -> Result<StateDir, Box<dyn std::error::Error>> {
    Ok(agent_linux::update_stage::sub_created(&rig.state, UPDATE_DIR)?)
}


#[tokio::test]
async fn the_lock_is_taken_before_the_version_checks() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let update = update_dir_created(&rig)?;
    fs::write(update_path(&rig).join("rolled_back"), format!("{NEWER}\n"))?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let held = take_update_lock(&update)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("busy"));
    drop(held);
    wait_for_update_lock(&update)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Err("rolled_back_before"));
    Ok(())
}


#[tokio::test]
async fn every_failing_step_leaves_the_old_executable_and_no_marker() -> TestResult {
    let _logging = scoped_logging();
    let cases: Vec<(&str, InstallHooks, &str)> = vec![
        ("previous copy", hooks_with(|hooks| hooks.chunk = fail_previous_chunk), "no_space"),
        ("previous copy io", hooks_with(|hooks| hooks.chunk = fail_first_chunk), "install_failed"),
        (
            "previous rename",
            hooks_with(|hooks| hooks.rename = fail_previous_rename),
            "install_failed",
        ),
        ("new copy", hooks_with(|hooks| hooks.chunk = fail_new_chunk), "permission"),
        ("marker write", hooks_with(|hooks| hooks.write = fail_marker_write), "state_unreadable"),
        ("highest write", hooks_with(|hooks| hooks.write = fail_highest_write), "state_unreadable"),
        ("final rename", hooks_with(|hooks| hooks.rename = fail_final_rename), "install_failed"),
        ("no room in bin", hooks_with(|hooks| hooks.space = no_room), "no_space"),
        ("no room in previous", hooks_with(|hooks| hooks.space = room_for_bin_only), "no_space"),
        ("space unreadable", hooks_with(|hooks| hooks.space = failing_space), "install_failed"),
        (
            "running executable elsewhere",
            hooks_with(|hooks| hooks.open_exe = open_other_exe),
            WORD_UNEXPECTED_LOCATION,
        ),
        (
            "running executable unreadable",
            hooks_with(|hooks| hooks.open_exe = open_missing_exe),
            "install_failed",
        ),
    ];
    for (name, hooks, word) in cases {
        let rig = rig_with(good, hooks)?;
        let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
        assert_eq!(install_of(&rig, &order), Err(word), "{name}");
        assert_eq!(fs::read(exe_path(&rig))?, RUNNING_CONTENT, "{name}");
        assert!(!fs::exists(update_path(&rig).join(PENDING_FILE))?, "{name}");
        assert!(!fs::exists(update_path(&rig).join(HIGHEST_FILE))?, "{name}");
        assert!(temp_names(&rig)?.is_empty(), "{name}: {:?}", temp_names(&rig)?);
        assert!(!fs::exists(update_path(&rig).join(STAGE_DIR).join(&order.sha256))?, "{name}");
        assert_eq!(read_pending(Some(&update_of(&rig)?)), Ok(None), "{name}");
    }
    Ok(())
}


#[tokio::test]
async fn a_failed_install_restores_the_prior_highest_so_the_version_is_not_blocked() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(good, hooks_with(|hooks| hooks.rename = fail_final_rename))?;
    update_dir_created(&rig)?;
    fs::write(update_path(&rig).join(HIGHEST_FILE), "0.1.5\n")?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(install_of(&rig, &order), Err("install_failed"));
    assert_eq!(fs::read_to_string(update_path(&rig).join(HIGHEST_FILE))?, "0.1.5\n");
    assert!(!fs::exists(update_path(&rig).join(PENDING_FILE))?);
    let marker_failed = rig_with(good, hooks_with(|hooks| hooks.write = fail_marker_write))?;
    update_dir_created(&marker_failed)?;
    fs::write(update_path(&marker_failed).join(HIGHEST_FILE), "0.1.5\n")?;
    assert_eq!(install_of(&marker_failed, &order), Err("state_unreadable"));
    assert_eq!(fs::read_to_string(update_path(&marker_failed).join(HIGHEST_FILE))?, "0.1.5\n");
    Ok(())
}


#[tokio::test]
async fn a_directory_sync_failure_after_the_rename_keeps_the_marker_and_still_ends_the_process() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(good, hooks_with(|hooks| hooks.sync_dir = fail_sync))?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    run_update_order(&rig.env, &order, &Handle::current());
    assert_eq!(end_reason_of(&rig.env.end.reason), EndReason::Update);
    assert_eq!(fs::read(exe_path(&rig))?, STAGE_CONTENT);
    assert!(read_pending(Some(&update_of(&rig)?))?.is_some());
    assert_eq!(fs::read_to_string(update_path(&rig).join(HIGHEST_FILE))?, format!("{NEWER}\n"));
    Ok(())
}


#[tokio::test]
async fn a_failed_install_reports_its_word_and_does_not_end_the_process() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(good, hooks_with(|hooks| hooks.rename = fail_final_rename))?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    run_update_order(&rig.env, &order, &Handle::current());
    assert_eq!(end_reason_of(&rig.env.end.reason), EndReason::None);
    let text = fs::read_to_string(rig.dir.path().join("events"))?;
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("install_failed"), "{text}");
    Ok(())
}


#[tokio::test]
async fn the_backup_is_read_from_the_running_handle_never_from_the_path() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(good, hooks_with(|hooks| hooks.space = replace_path_then_room))?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(install_of(&rig, &order), Ok(()));
    assert_eq!(fs::read(previous_path(&rig).join(PREVIOUS_NAME))?, RUNNING_CONTENT);
    assert_eq!(fs::read(exe_path(&rig))?, STAGE_CONTENT);
    Ok(())
}


#[tokio::test]
async fn the_marker_and_highest_exist_before_the_final_rename() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(good, hooks_with(|hooks| hooks.rename = rename_after_record))?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(install_of(&rig, &order), Ok(()));
    assert_eq!(fs::read(exe_path(&rig))?, STAGE_CONTENT);
    Ok(())
}


#[tokio::test]
async fn both_renames_stay_inside_one_directory() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(good, hooks_with(|hooks| hooks.rename = same_directory_rename))?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(install_of(&rig, &order), Ok(()));
    Ok(())
}


#[tokio::test]
async fn a_staged_file_changed_after_the_stage_is_refused_by_the_second_hash() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Ok(()));
    let staged = update_path(&rig).join(STAGE_DIR).join(&order.sha256);
    fs::write(&staged, crate::stage_support::OTHER_CONTENT)?;
    let update = update_of(&rig)?;
    assert_eq!(
        install_locked(&rig.env.hooks, &rig.env.install_root, &order, &update, CLOCK),
        Err("digest_mismatch")
    );
    assert_untouched(&rig)?;
    fs::write(&staged, crate::stage_support::SHORT_CONTENT)?;
    assert_eq!(
        install_locked(&rig.env.hooks, &rig.env.install_root, &order, &update, CLOCK),
        Err("digest_mismatch")
    );
    assert_untouched(&rig)?;
    Ok(())
}


#[tokio::test]
async fn a_staged_file_replaced_by_a_link_or_removed_is_refused() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Ok(()));
    let staged = update_path(&rig).join(STAGE_DIR).join(&order.sha256);
    let target = rig.dir.path().join("elsewhere");
    fs::write(&target, STAGE_CONTENT)?;
    fs::remove_file(&staged)?;
    symlink(&target, &staged)?;
    let update = update_of(&rig)?;
    assert_eq!(
        install_locked(&rig.env.hooks, &rig.env.install_root, &order, &update, CLOCK),
        Err("install_failed")
    );
    assert_untouched(&rig)?;
    assert!(fs::symlink_metadata(&staged).is_err());
    assert_eq!(
        install_locked(&rig.env.hooks, &rig.env.install_root, &order, &update, CLOCK),
        Err("install_failed")
    );
    fs::write(&staged, STAGE_CONTENT)?;
    fs::hard_link(&staged, rig.dir.path().join("second"))?;
    assert_eq!(
        install_locked(&rig.env.hooks, &rig.env.install_root, &order, &update, CLOCK),
        Err("digest_mismatch")
    );
    assert_untouched(&rig)?;
    Ok(())
}


#[tokio::test]
async fn an_unreadable_highest_stops_the_install_before_the_swap() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(stage_update(&rig.env, &order, &Handle::current()), Ok(()));
    fs::write(update_path(&rig).join(HIGHEST_FILE), "garbage")?;
    let update = update_of(&rig)?;
    assert_eq!(prior_highest(&update), Err("state_unreadable"));
    assert_eq!(
        install_locked(&rig.env.hooks, &rig.env.install_root, &order, &update, CLOCK),
        Err("state_unreadable")
    );
    assert_eq!(fs::read(exe_path(&rig))?, RUNNING_CONTENT);
    fs::write(update_path(&rig).join(HIGHEST_FILE), "0.1.5\n")?;
    assert_eq!(prior_highest(&update), Ok(Some("0.1.5".to_owned())));
    fs::remove_file(update_path(&rig).join(HIGHEST_FILE))?;
    assert_eq!(prior_highest(&update), Ok(None));
    Ok(())
}


#[tokio::test]
async fn a_missing_stage_directory_is_state_unreadable_and_a_bad_directory_is_named() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let update = update_dir_created(&rig)?;
    assert_eq!(
        install_locked(&rig.env.hooks, &rig.env.install_root, &order, &update, CLOCK),
        Err("state_unreadable")
    );
    let root = rig.env.install_root.clone();
    fs::set_permissions(bin_path(&rig), fs::Permissions::from_mode(OPEN_MODE))?;
    assert_eq!(
        open_install_directory(&root, BIN_DIR, WORD_UNEXPECTED_LOCATION).err(),
        Some(WORD_PERMISSION)
    );
    fs::set_permissions(bin_path(&rig), fs::Permissions::from_mode(EXECUTABLE))?;
    fs::set_permissions(previous_path(&rig), fs::Permissions::from_mode(OPEN_MODE))?;
    assert_eq!(
        open_install_directory(&root, PREVIOUS_DIR, WORD_PREVIOUS_DIR_MISSING).err(),
        Some(WORD_PERMISSION)
    );
    fs::set_permissions(previous_path(&rig), fs::Permissions::from_mode(EXECUTABLE))?;
    fs::remove_dir(previous_path(&rig))?;
    assert_eq!(
        open_install_directory(&root, PREVIOUS_DIR, WORD_PREVIOUS_DIR_MISSING).err(),
        Some(WORD_PREVIOUS_DIR_MISSING)
    );
    assert_eq!(
        install_locked(&rig.env.hooks, &root, &order, &update, CLOCK),
        Err(WORD_PREVIOUS_DIR_MISSING)
    );
    fs::remove_dir_all(bin_path(&rig))?;
    assert_eq!(
        install_locked(&rig.env.hooks, &root, &order, &update, CLOCK),
        Err(WORD_UNEXPECTED_LOCATION)
    );
    fs::remove_dir_all(root.join("usr"))?;
    fs::write(root.join("usr"), "a file")?;
    assert_eq!(
        open_install_directory(&root, BIN_DIR, WORD_UNEXPECTED_LOCATION).err(),
        Some(WORD_INSTALL_FAILED)
    );
    Ok(())
}


#[tokio::test]
async fn the_location_is_judged_by_identity_and_the_name_must_be_statable() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let bin = open_install_directory(&rig.env.install_root, BIN_DIR, WORD_UNEXPECTED_LOCATION)?;
    let exe = fs::File::open(exe_path(&rig))?;
    assert_eq!(check_location(&bin, &exe, EXE_NAME), Ok(RUNNING_CONTENT.len() as u64));
    let other = fs::File::open("/proc/self/exe")?;
    assert_eq!(check_location(&bin, &other, EXE_NAME), Err(WORD_UNEXPECTED_LOCATION));
    let other_filesystem = fs::File::open("/proc/self/status")?;
    assert_eq!(check_location(&bin, &other_filesystem, EXE_NAME), Err(WORD_UNEXPECTED_LOCATION));
    assert_eq!(check_location(&bin, &exe, "absent"), Err(WORD_UNEXPECTED_LOCATION));
    assert_eq!(check_location(&bin, &exe, &"a".repeat(LONG_NAME)), Err(WORD_INSTALL_FAILED));
    fs::remove_file(exe_path(&rig))?;
    symlink("/proc/self/exe", exe_path(&rig))?;
    assert_eq!(check_location(&bin, &other, EXE_NAME), Err(WORD_UNEXPECTED_LOCATION));
    Ok(())
}


#[tokio::test]
async fn a_running_executable_over_the_cap_is_refused_through_the_real_large_file() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(
        good,
        hooks_with(|hooks| {
            hooks.chunk = discard_chunk;
            hooks.space = unbounded_room;
        }),
    )?;
    let exe = fs::OpenOptions::new().write(true).open(exe_path(&rig))?;
    exe.set_len(agent_command::model::MAX_PACKAGE_BYTES + 1)?;
    drop(exe);
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(install_of(&rig, &order), Err("install_failed"));
    assert!(!fs::exists(update_path(&rig).join(PENDING_FILE))?);
    assert!(temp_names(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_copy_helpers_report_a_read_failure_a_clash_and_the_space_margin() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let bin = open_install_directory(&rig.env.install_root, BIN_DIR, WORD_UNEXPECTED_LOCATION)?;
    let mut sink = create_temp(&bin, "probe")?;
    let mut directory = fs::File::open("/")?;
    assert!(copy_hashing(&mut directory, 1, &mut sink, write_chunk).is_err());
    assert!(create_temp(&bin, "probe").is_err());
    assert_eq!(copy_hashing(&mut &b"abc"[..], TWO_BYTES, &mut sink, write_chunk)?.0, TWO_BYTES);
    seal(sink)?;
    assert_eq!(fs::metadata(bin_path(&rig).join("probe"))?.permissions().mode() & MODE_MASK, EXECUTABLE);
    assert!(available_bytes(&bin)? > 0);
    assert_eq!(
        check_space(&rig.env.hooks, &bin, 0).is_ok(),
        available_bytes(&bin)? >= FREE_SPACE_MARGIN_BYTES
    );
    assert_eq!(check_space(&hooks_with(|hooks| hooks.space = unbounded_room), &bin, u64::MAX), Ok(()));
    assert!(sync_directory(&bin).is_ok());
    let mut staged = fs::File::open(exe_path(&rig))?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(copy_new(&rig.env.hooks, &mut staged, &order, &bin), Err("digest_mismatch"));
    let mut again = fs::File::open(exe_path(&rig))?;
    let matching = UpdateOrder {
        sha256: stage_sha256(RUNNING_CONTENT),
        size: u64::try_from(RUNNING_CONTENT.len())?,
        ..order
    };
    fs::write(bin_path(&rig).join(INSTALL_TEMP_NAME), "left")?;
    assert_eq!(copy_new(&rig.env.hooks, &mut again, &matching, &bin), Ok(()));
    assert_eq!(fs::read(bin_path(&rig).join(INSTALL_TEMP_NAME))?, RUNNING_CONTENT);
    let previous = open_install_directory(&rig.env.install_root, PREVIOUS_DIR, WORD_PREVIOUS_DIR_MISSING)?;
    fs::write(previous_path(&rig).join(PREVIOUS_TEMP_NAME), "left")?;
    let mut running = fs::File::open(exe_path(&rig))?;
    assert_eq!(back_up(&rig.env.hooks, &mut running, &previous), Ok(stage_sha256(RUNNING_CONTENT)));
    assert_eq!(fs::read(previous_path(&rig).join(PREVIOUS_NAME))?, RUNNING_CONTENT);
    Ok(())
}


#[test]
fn the_words_are_valid_outcome_reasons_and_the_errno_map_is_closed() -> TestResult {
    let _logging = scoped_logging();
    for word in [
        WORD_UNEXPECTED_LOCATION,
        WORD_PREVIOUS_DIR_MISSING,
        WORD_INSTALL_FAILED,
        WORD_PERMISSION,
        "no_space",
        "busy",
        "digest_mismatch",
    ] {
        assert!(valid_reason(word), "{word}");
    }
    assert_eq!(install_word(&io_error(libc::ENOSPC)), "no_space");
    assert_eq!(install_word(&io_error(libc::EDQUOT)), "no_space");
    assert_eq!(install_word(&io_error(libc::EACCES)), WORD_PERMISSION);
    assert_eq!(install_word(&io_error(libc::EPERM)), WORD_PERMISSION);
    assert_eq!(install_word(&io_error(libc::EIO)), WORD_INSTALL_FAILED);
    assert_eq!(install_word(&io::Error::other("no errno")), WORD_INSTALL_FAILED);
    Ok(())
}


#[test]
fn the_installing_event_is_a_valid_ingest_message_and_keeps_peer_text_out() -> TestResult {
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let line = update_installing_line(&order, "2026-11-30T00:00:00Z");
    assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
    assert!(siem_ingest::parse::check_message(line.replace("@timestamp", "at").as_bytes(), ENVELOPE_LIMIT).is_err());
    let value: serde_json::Value = serde_json::from_str(&line)?;
    assert_eq!(
        value.pointer("/agent/update/sha256").and_then(|digest| digest.as_str()),
        Some(order.sha256.as_str())
    );
    let rig = rig()?;
    spool_result(&rig.env, &order, &Err("busy"));
    assert_eq!(fs::read_to_string(rig.dir.path().join("events"))?.lines().count(), 1);
    Ok(())
}


#[test]
fn the_production_hooks_run_the_real_system_calls() -> TestResult {
    let _logging = scoped_logging();
    let hooks = production_hooks();
    let dir = tempdir()?;
    let handle = StateDir {
        handle: fs::File::open(dir.path())?,
    };
    let running = (hooks.open_exe)(dir.path())?.metadata()?;
    let proc_exe = fs::metadata("/proc/self/exe")?;
    assert_eq!((running.dev(), running.ino()), (proc_exe.dev(), proc_exe.ino()));
    assert_eq!(open_self_exe(dir.path())?.metadata()?.ino(), proc_exe.ino());
    assert!(((hooks.space)(&handle)?) > 0);
    assert!((hooks.sync_dir)(&handle).is_ok());
    fs::write(dir.path().join("from"), "x")?;
    (hooks.rename)(&handle, "from", &handle, "to")?;
    assert!(dir.path().join("to").exists());
    let mut file = fs::File::create(dir.path().join("chunk"))?;
    (hooks.chunk)(&mut file, b"bytes")?;
    assert_eq!(fs::read(dir.path().join("chunk"))?, b"bytes");
    write_state_text(&handle, Path::new("state"), "text")?;
    (hooks.write)(&handle, Path::new("state2"), "text")?;
    assert_eq!(fs::read(dir.path().join("state2"))?, b"text");
    let lock_file = fs::File::create(dir.path().join("lockfile"))?;
    assert!((hooks.lock)(&std::os::fd::OwnedFd::from(lock_file)).is_ok());
    Ok(())
}


#[tokio::test]
async fn a_planted_link_at_a_temporary_name_is_never_followed() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let victim = rig.dir.path().join("victim");
    fs::write(&victim, "untouched")?;
    symlink(&victim, bin_path(&rig).join(INSTALL_TEMP_NAME))?;
    assert_eq!(install_of(&rig, &order), Ok(()));
    assert_eq!(fs::read(&victim)?, b"untouched");
    assert_eq!(fs::read(exe_path(&rig))?, STAGE_CONTENT);
    assert!(fs::symlink_metadata(exe_path(&rig))?.is_file());
    let second = rig_with(good, fake_hooks())?;
    let other_victim = second.dir.path().join("victim");
    fs::write(&other_victim, "untouched")?;
    symlink(&other_victim, previous_path(&second).join(PREVIOUS_TEMP_NAME))?;
    assert_eq!(install_of(&second, &order), Ok(()));
    assert_eq!(fs::read(&other_victim)?, b"untouched");
    assert_eq!(fs::read(previous_path(&second).join(PREVIOUS_NAME))?, RUNNING_CONTENT);
    assert!(fs::symlink_metadata(previous_path(&second).join(PREVIOUS_NAME))?.is_file());
    Ok(())
}


fn temporary_paths(rig: &Rig) -> Vec<PathBuf> {
    vec![bin_path(rig).join(INSTALL_TEMP_NAME), previous_path(rig).join(PREVIOUS_TEMP_NAME)]
}


#[tokio::test]
async fn a_leftover_file_or_fifo_of_either_copy_is_replaced_and_the_install_succeeds() -> TestResult {
    let _logging = scoped_logging();
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let partial = rig()?;
    for path in temporary_paths(&partial) {
        fs::write(path, "half a binary, longer than what is copied over it")?;
    }
    assert_eq!(install_of(&partial, &order), Ok(()));
    let piped = rig()?;
    for path in temporary_paths(&piped) {
        mknodat(CWD, path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    }
    assert_eq!(install_of(&piped, &order), Ok(()));
    for rig in [partial, piped] {
        assert_eq!(fs::read(exe_path(&rig))?, STAGE_CONTENT);
        assert_eq!(fs::read(previous_path(&rig).join(PREVIOUS_NAME))?, RUNNING_CONTENT);
        assert!(temp_names(&rig)?.is_empty());
    }
    Ok(())
}


#[tokio::test]
async fn a_cut_or_failed_backup_leaves_the_older_previous_executable_as_it_was() -> TestResult {
    let _logging = scoped_logging();
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let cuts: &[fn(&mut InstallHooks)] = &[|hooks| hooks.chunk = fail_first_chunk, |hooks| hooks.rename = fail_previous_rename];
    for &cut in cuts {
        let rig = rig_with(good, hooks_with(cut))?;
        let previous = previous_path(&rig).join(PREVIOUS_NAME);
        fs::write(&previous, OTHER_BYTES)?;
        assert_eq!(install_of(&rig, &order), Err("install_failed"));
        assert_eq!(fs::read(&previous)?, OTHER_BYTES);
        assert_untouched(&rig)?;
    }
    Ok(())
}


#[tokio::test]
async fn a_directory_at_either_temporary_name_refuses_the_install_and_names_the_step() -> TestResult {
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    for index in 0..temporary_paths(&rig()?).len() {
        let rig = rig()?;
        let planted = temporary_paths(&rig).get(index).ok_or("no path")?.clone();
        fs::create_dir(&planted)?;
        let mut outcome = Ok(());
        let logs = captured_logs(|| outcome = install_of(&rig, &order))?;
        assert_eq!(outcome, Err("install_failed"));
        assert!(logs.contains("leftover of an interrupted copy not removed"), "{logs}");
        assert!(!logs.contains("File exists"), "{logs}");
        assert_eq!(fs::read(exe_path(&rig))?, RUNNING_CONTENT);
        assert!(!fs::exists(update_path(&rig).join(PENDING_FILE))?);
        assert!(planted.is_dir());
    }
    Ok(())
}


#[tokio::test]
async fn an_install_without_the_lock_leaves_the_files_of_the_holder_in_place() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    for path in temporary_paths(&rig) {
        fs::write(path, "the copy of the holder")?;
    }
    let held = take_update_lock(&update_dir_created(&rig)?)?;
    assert_eq!(install_of(&rig, &order), Err("busy"));
    for path in temporary_paths(&rig) {
        assert_eq!(fs::read_to_string(path)?, "the copy of the holder");
    }
    drop(held);
    Ok(())
}


#[test]
fn a_leftover_that_may_not_be_removed_gives_the_word_of_its_errno_and_an_absent_one_is_fine() -> TestResult {
    let _logging = scoped_logging();
    let own = StateDir {
        handle: fs::File::open("/proc/self")?,
    };
    assert_eq!(clear_leftover(&own, "status"), Err(WORD_PERMISSION));
    let dir = tempdir()?;
    let empty = StateDir {
        handle: fs::File::open(dir.path())?,
    };
    assert_eq!(clear_leftover(&empty, INSTALL_TEMP_NAME), Ok(()));
    Ok(())
}


#[tokio::test]
async fn the_state_files_of_an_install_are_private_to_root() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(install_of(&rig, &order), Ok(()));
    for name in [PENDING_FILE, HIGHEST_FILE] {
        let metadata = fs::metadata(update_path(&rig).join(name))?;
        assert_eq!(metadata.permissions().mode() & MODE_MASK, FILE_MODE, "{name}");
        assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw(), "{name}");
    }
    assert_eq!(fs::metadata(update_path(&rig))?.permissions().mode() & MODE_MASK, DIRECTORY_MODE);
    Ok(())
}


fn update_dir_of(bin: &StateDir) -> PathBuf {
    fd_path(&bin.handle)
        .ancestors()
        .nth(ANCESTORS_TO_ROOT)
        .map_or_else(PathBuf::new, |base| base.join(UPDATE_DIR))
}


fn pending_made_a_directory_then_fail(from: &StateDir, from_name: &str, to: &StateDir, to_name: &str) -> io::Result<()> {
    if to_name == EXE_NAME {
        let pending = update_dir_of(from).join(PENDING_FILE);
        fs::remove_file(&pending)?;
        fs::create_dir(&pending)?;
        Err(io_error(libc::EIO))
    } else {
        rename_in(from, from_name, to, to_name)
    }
}


fn staged_made_a_directory(directory: &StateDir) -> io::Result<()> {
    if fd_path(&directory.handle).ends_with(BIN_DIR.trim_start_matches('/')) {
        let stage = update_dir_of(directory).join(STAGE_DIR);
        for entry in fs::read_dir(&stage)? {
            let path = entry?.path();
            fs::remove_file(&path)?;
            fs::create_dir(&path)?;
        }
    }
    Ok(())
}


#[tokio::test]
async fn undo_and_cleanup_failures_are_logged_and_the_first_word_stands() -> TestResult {
    let _logging = scoped_logging();
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    let undo = rig_with(good, hooks_with(|hooks| hooks.rename = pending_made_a_directory_then_fail))?;
    assert_eq!(install_of(&undo, &order), Err("install_failed"));
    assert_eq!(fs::read(exe_path(&undo))?, RUNNING_CONTENT);
    let after = rig_with(good, hooks_with(|hooks| hooks.sync_dir = staged_made_a_directory))?;
    assert_eq!(install_of(&after, &order), Ok(()));
    assert_eq!(fs::read(exe_path(&after))?, STAGE_CONTENT);
    let bin = open_install_directory(&after.env.install_root, BIN_DIR, WORD_UNEXPECTED_LOCATION)?;
    fs::create_dir(bin_path(&after).join("a-directory"))?;
    discard(&bin, "a-directory");
    assert!(bin_path(&after).join("a-directory").is_dir());
    Ok(())
}


#[tokio::test]
async fn a_failed_flush_of_the_update_directory_aborts_before_the_rename_and_undoes_the_record() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(good, hooks_with(|hooks| hooks.sync_dir = fail_update_sync))?;
    update_dir_created(&rig)?;
    fs::write(update_path(&rig).join(HIGHEST_FILE), "0.1.5\n")?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(install_of(&rig, &order), Err("install_failed"));
    assert_eq!(fs::read(exe_path(&rig))?, RUNNING_CONTENT);
    assert!(!fs::exists(update_path(&rig).join(PENDING_FILE))?);
    assert_eq!(fs::read_to_string(update_path(&rig).join(HIGHEST_FILE))?, "0.1.5\n");
    assert!(temp_names(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failed_flush_of_the_previous_directory_aborts_before_the_marker_and_the_rename() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(good, hooks_with(|hooks| hooks.sync_dir = fail_previous_sync))?;
    let order = stage_order(NEWER, STAGE_SEED, FIRST)?;
    assert_eq!(install_of(&rig, &order), Err("install_failed"));
    assert_eq!(fs::read(exe_path(&rig))?, RUNNING_CONTENT);
    assert!(!fs::exists(update_path(&rig).join(PENDING_FILE))?);
    assert!(!fs::exists(update_path(&rig).join(HIGHEST_FILE))?);
    assert!(temp_names(&rig)?.is_empty());
    Ok(())
}
