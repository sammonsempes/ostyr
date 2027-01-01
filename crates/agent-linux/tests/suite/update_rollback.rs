use crate::support::{captured_logs, scoped_logging, wait_for_update_lock};
use crate::types::TestResult;
use agent_linux::cursor::open_state_dir;
use agent_linux::error::SourceError;
use agent_linux::model::StateDir;
use agent_linux::update_install::{read_pending, render_pending, take_update_lock, PendingMarker, INSTALL_TEMP_NAME};
use agent_linux::update_rollback::{
    booted_since, clear_marker, copy_previous, forbids_version, open_previous, reason_word, record_rolled_back, roll_back_update, system_uptime,
    uptime_under, RollbackOutcome, RollbackReason, BOOT_MARGIN_SECONDS, WORD_NO_PREVIOUS, WORD_PREVIOUS_CHANGED,
};
use agent_linux::update_stage::{open_sub, HIGHEST_FILE, MAX_ROLLED_BACK, PENDING_FILE, ROLLED_BACK_FILE, UPDATE_DIR};
use agent_linux::update_swap::{production_hooks, write_chunk, InstallHooks, CHUNK_BYTES, EXE_NAME, PREVIOUS_NAME};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const NEW: &[u8] = b"the-new-and-unhealthy-binary";


const PREVIOUS: &[u8] = b"the-previous-binary";


const VERSION: &str = "0.2.0";


const PRIOR: &str = "0.1.0";


const CREATED: u64 = 1_700_000_000;


const PRIVATE: u32 = 0o700;


const EXECUTABLE: u32 = 0o755;


const MODE_MASK: u32 = 0o777;


const FULL_LIST: usize = 16;


const CHUNKS_OF_A_LARGE_PREVIOUS: usize = 3;


const CUT_DIRECTORY: &str = "OSTYR_TEST_CUT_ROLLBACK_DIRECTORY";


const CUT_STEP: &str = "OSTYR_TEST_CUT_ROLLBACK_STEP";


const CUT_IN_THE_COPY: &str = "copy";


const CUT_BEFORE_THE_RENAME: &str = "rename";


const CUT_CHILD: &str = "update_rollback::a_rollback_child_that_kills_itself_at_the_given_step";


const HANG_GUARD_POLLS: usize = 1200;


const HANG_GUARD_POLL_MILLIS: u64 = 50;


struct Rig {
    dir: TempDir,
    root: PathBuf,
    update: StateDir,
    marker: PendingMarker,
}


fn sha_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}


fn rig(previous: Option<&[u8]>) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let root = dir.path().join("root");
    fs::create_dir_all(root.join("usr/local/bin"))?;
    fs::create_dir_all(root.join("usr/local/lib/ostyr"))?;
    fs::write(root.join("usr/local/bin").join(EXE_NAME), NEW)?;
    previous
        .iter()
        .try_for_each(|bytes| fs::write(root.join("usr/local/lib/ostyr").join(PREVIOUS_NAME), bytes))?;
    fs::create_dir(dir.path().join(UPDATE_DIR))?;
    fs::set_permissions(dir.path().join(UPDATE_DIR), fs::Permissions::from_mode(PRIVATE))?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let update = open_sub(&state, UPDATE_DIR)?;
    let marker = PendingMarker {
        version: VERSION.to_owned(),
        previous_sha256: sha_hex(PREVIOUS),
        new_sha256: sha_hex(NEW),
        starts: 1,
        created: CREATED,
        prior_highest: Some(PRIOR.to_owned()),
    };
    fs::write(dir.path().join(UPDATE_DIR).join(PENDING_FILE), render_pending(&marker))?;
    fs::write(dir.path().join(UPDATE_DIR).join(HIGHEST_FILE), format!("{VERSION}\n"))?;
    Ok(Rig { dir, root, update, marker })
}


fn bin(rig: &Rig) -> PathBuf {
    rig.root.join("usr/local/bin")
}


fn lib(rig: &Rig) -> PathBuf {
    rig.root.join("usr/local/lib/ostyr")
}


fn state_file(rig: &Rig, name: &str) -> Option<String> {
    fs::read_to_string(rig.dir.path().join(UPDATE_DIR).join(name)).ok()
}


fn executable(rig: &Rig) -> Result<Vec<u8>, io::Error> {
    fs::read(bin(rig).join(EXE_NAME))
}


fn hooks() -> InstallHooks {
    production_hooks()
}


fn fail_rename(_from: &StateDir, _from_name: &str, _to: &StateDir, _to_name: &str) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::EACCES))
}


fn fail_chunk(_file: &mut fs::File, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::EIO))
}


fn discard_chunk(_file: &mut fs::File, _bytes: &[u8]) -> io::Result<()> {
    Ok(())
}


fn fail_write(_state: &StateDir, _path: &Path, _text: &str) -> Result<(), SourceError> {
    Err(SourceError::Io(io::Error::other("injected write failure")))
}


fn directory_name(directory: &StateDir) -> io::Result<String> {
    Ok(fs::read_link(format!("/proc/self/fd/{}", directory.handle.as_raw_fd()))?
        .to_string_lossy()
        .into_owned())
}


fn fail_sync_in_update(directory: &StateDir) -> io::Result<()> {
    if directory_name(directory)?.ends_with(UPDATE_DIR) {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}


fn fail_sync_in_bin(directory: &StateDir) -> io::Result<()> {
    if directory_name(directory)?.ends_with("usr/local/bin") {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}


const CRASHED: RollbackReason = RollbackReason::Starts { booted: false };


fn run(rig: &Rig, hooks: &InstallHooks) -> RollbackOutcome {
    roll_back_for(rig, hooks, CRASHED)
}


fn roll_back_for(rig: &Rig, hooks: &InstallHooks, reason: RollbackReason) -> RollbackOutcome {
    roll_back_update(hooks, &rig.root, &rig.update, &rig.marker, reason)
}


/// Every reason with its word and whether it puts the version in the list.
const REASONS: [(RollbackReason, &str, bool); 5] = [
    (RollbackReason::VersionMismatch, "version_mismatch", true),
    (CRASHED, "starts", true),
    (RollbackReason::Starts { booted: true }, "starts", false),
    (RollbackReason::Age, "age", false),
    (RollbackReason::Watchdog, "watchdog", false),
];


#[test]
fn every_reason_restores_the_previous_binary_and_only_a_fault_of_the_image_is_listed() -> TestResult {
    let _logging = scoped_logging();
    REASONS.iter().try_for_each(|(reason, word, listed)| -> TestResult {
        let rig = rig(Some(PREVIOUS))?;
        assert_eq!(reason_word(*reason), *word);
        assert_eq!(forbids_version(*reason), *listed, "{reason:?}");
        assert_eq!(roll_back_for(&rig, &hooks(), *reason), RollbackOutcome::RolledBack, "{reason:?}");
        assert_eq!(executable(&rig)?, PREVIOUS, "{reason:?}");
        assert_eq!(state_file(&rig, ROLLED_BACK_FILE), listed.then(|| format!("{VERSION}\n")), "{reason:?}");
        assert_eq!(state_file(&rig, PENDING_FILE), None, "{reason:?}");
        assert_eq!(state_file(&rig, HIGHEST_FILE), Some(format!("{PRIOR}\n")), "{reason:?}");
        Ok(())
    })
}


#[test]
fn a_rollback_that_forbids_nothing_leaves_a_full_or_an_unreadable_list_as_it_is() -> TestResult {
    let _logging = scoped_logging();
    let full: String = (0..FULL_LIST).map(|index| format!("0.0.{}\n", index + 1)).collect();
    [full.as_str(), "not a version\n"].iter().try_for_each(|text| -> TestResult {
        let rig = rig(Some(PREVIOUS))?;
        fs::write(rig.dir.path().join(UPDATE_DIR).join(ROLLED_BACK_FILE), text)?;
        assert_eq!(roll_back_for(&rig, &hooks(), RollbackReason::Age), RollbackOutcome::RolledBack);
        assert_eq!(state_file(&rig, ROLLED_BACK_FILE).as_deref(), Some(*text));
        assert_eq!(executable(&rig)?, PREVIOUS);
        Ok(())
    })
}


const UP: u64 = 1_000;


#[test]
fn a_boot_counts_only_beyond_the_margin_and_never_on_an_unknown_or_late_clock() -> TestResult {
    let booted_at = |boot: u64| booted_since(CREATED, boot + UP, Some(UP));
    assert!(!booted_at(CREATED - 1));
    assert!(!booted_at(CREATED));
    assert!(!booted_at(CREATED + BOOT_MARGIN_SECONDS));
    assert!(booted_at(CREATED + BOOT_MARGIN_SECONDS + 1));
    assert!(!booted_since(CREATED, CREATED + UP, None));
    assert!(!booted_since(CREATED, CREATED - 1, Some(0)));
    assert!(!booted_since(CREATED, 0, Some(u64::MAX)));
    assert!(!booted_since(u64::MAX, u64::MAX, Some(0)));
    Ok(())
}


const LONGER_THAN_THE_READ: usize = 5_000;


const ALMOST_A_MINUTE: u64 = 59;


#[test]
fn the_uptime_is_whole_seconds_of_a_capped_read_and_anything_else_is_unknown() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempdir()?;
    let uptime_read = || uptime_under(dir.path(), agent_linux::capabilities::read_bounded);
    assert_eq!(uptime_read(), None);
    fs::create_dir(dir.path().join("proc"))?;
    let long = "9".repeat(LONGER_THAN_THE_READ);
    [
        ("59.99 118.02\n", Some(ALMOST_A_MINUTE)),
        ("0.00 0.00\n", Some(0)),
        ("", None),
        ("soon 1.0\n", None),
        ("-1.00 0.00\n", None),
        ("inf 0.00\n", None),
        ("1e300 0.00\n", None),
        (long.as_str(), None),
    ]
    .iter()
    .try_for_each(|(text, expected)| -> TestResult {
        fs::write(dir.path().join("proc/uptime"), text)?;
        assert_eq!(uptime_read(), *expected, "{text:.20}");
        Ok(())
    })
}


#[test]
fn the_production_uptime_is_the_boot_clock_of_the_kernel() -> TestResult {
    let boot_clock = || u64::try_from(rustix::time::clock_gettime(rustix::time::ClockId::Boottime).tv_sec);
    let before = boot_clock()?;
    let read = (production_hooks().uptime)().ok_or("no uptime on this machine")?;
    let after = boot_clock()?;
    assert!(before <= read && read <= after, "{before} {read} {after}");
    assert!(system_uptime().is_some());
    Ok(())
}


#[test]
fn a_rollback_restores_the_previous_bytes_in_the_order_the_next_start_can_finish() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    assert_eq!(executable(&rig)?, PREVIOUS);
    assert_eq!(fs::metadata(bin(&rig).join(EXE_NAME))?.permissions().mode() & MODE_MASK, EXECUTABLE);
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), Some(format!("{VERSION}\n")));
    assert_eq!(state_file(&rig, PENDING_FILE), None);
    assert_eq!(state_file(&rig, HIGHEST_FILE), Some(format!("{PRIOR}\n")));
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    Ok(())
}


#[test]
fn the_executable_is_a_copy_made_through_the_handle_never_the_renamed_previous_file() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    let previous = fs::metadata(lib(&rig).join(PREVIOUS_NAME))?;
    let running = fs::metadata(bin(&rig).join(EXE_NAME))?;
    assert_eq!(fs::read(lib(&rig).join(PREVIOUS_NAME))?, PREVIOUS);
    assert_ne!(previous.ino(), running.ino());
    Ok(())
}


#[test]
fn a_rename_that_fails_keeps_the_marker_and_the_new_binary_and_still_blocks_the_version() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let failing = InstallHooks {
        rename: fail_rename,
        ..hooks()
    };
    assert_eq!(run(&rig, &failing), RollbackOutcome::Failed("permission"));
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(state_file(&rig, PENDING_FILE), Some(render_pending(&rig.marker)));
    assert_eq!(state_file(&rig, HIGHEST_FILE), Some(format!("{VERSION}\n")));
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), Some(format!("{VERSION}\n")));
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    wait_for_update_lock(&rig.update)?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    assert_eq!(executable(&rig)?, PREVIOUS);
    Ok(())
}


#[test]
fn a_failed_flush_of_the_update_directory_before_the_rename_leaves_the_new_binary_and_the_marker() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let failing = InstallHooks {
        sync_dir: fail_sync_in_update,
        ..hooks()
    };
    assert_eq!(run(&rig, &failing), RollbackOutcome::Failed("state_unreadable"));
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(state_file(&rig, PENDING_FILE), Some(render_pending(&rig.marker)));
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    Ok(())
}


#[test]
fn a_failed_write_of_the_blocked_list_keeps_everything_and_leaves_no_temporary_file() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let failing = InstallHooks {
        write: fail_write,
        ..hooks()
    };
    assert_eq!(run(&rig, &failing), RollbackOutcome::Failed("state_unreadable"));
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), None);
    assert_eq!(state_file(&rig, PENDING_FILE), Some(render_pending(&rig.marker)));
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    Ok(())
}


#[test]
fn a_flush_failing_after_the_rename_is_logged_and_the_rollback_still_finishes() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let failing = InstallHooks {
        sync_dir: fail_sync_in_bin,
        ..hooks()
    };
    assert_eq!(run(&rig, &failing), RollbackOutcome::RolledBack);
    assert_eq!(executable(&rig)?, PREVIOUS);
    assert_eq!(state_file(&rig, PENDING_FILE), None);
    Ok(())
}


#[test]
fn a_marker_that_cannot_be_cleared_after_the_rename_is_logged_and_the_restart_still_happens() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    fs::remove_file(rig.dir.path().join(UPDATE_DIR).join(HIGHEST_FILE))?;
    fs::create_dir(rig.dir.path().join(UPDATE_DIR).join(HIGHEST_FILE))?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    assert_eq!(executable(&rig)?, PREVIOUS);
    assert_eq!(state_file(&rig, PENDING_FILE), Some(render_pending(&rig.marker)));
    Ok(())
}


#[test]
fn a_missing_previous_file_or_directory_clears_the_marker_and_keeps_the_new_binary_and_highest() -> TestResult {
    let _logging = scoped_logging();
    let without_file = rig(None)?;
    assert_eq!(run(&without_file, &hooks()), RollbackOutcome::Impossible(WORD_NO_PREVIOUS));
    assert_eq!(executable(&without_file)?, NEW);
    assert_eq!(state_file(&without_file, PENDING_FILE), None);
    assert_eq!(state_file(&without_file, HIGHEST_FILE), Some(format!("{VERSION}\n")));
    assert_eq!(state_file(&without_file, ROLLED_BACK_FILE), None);
    let without_directory = rig(None)?;
    fs::remove_dir(lib(&without_directory))?;
    assert_eq!(run(&without_directory, &hooks()), RollbackOutcome::Impossible(WORD_NO_PREVIOUS));
    assert_eq!(state_file(&without_directory, PENDING_FILE), None);
    Ok(())
}


#[test]
fn a_previous_that_is_a_link_or_a_fifo_is_no_previous_and_never_followed() -> TestResult {
    let _logging = scoped_logging();
    let linked = rig(None)?;
    fs::write(linked.dir.path().join("elsewhere"), PREVIOUS)?;
    symlink(linked.dir.path().join("elsewhere"), lib(&linked).join(PREVIOUS_NAME))?;
    assert_eq!(run(&linked, &hooks()), RollbackOutcome::Impossible(WORD_NO_PREVIOUS));
    assert_eq!(executable(&linked)?, NEW);
    let piped = rig(None)?;
    mknodat(CWD, lib(&piped).join(PREVIOUS_NAME), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert_eq!(run(&piped, &hooks()), RollbackOutcome::Impossible(WORD_NO_PREVIOUS));
    assert_eq!(state_file(&piped, PENDING_FILE), None);
    Ok(())
}


#[test]
fn a_previous_whose_digest_changed_is_never_installed() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(b"someone-replaced-the-previous-binary"))?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::Impossible(WORD_PREVIOUS_CHANGED));
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(state_file(&rig, PENDING_FILE), None);
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), None);
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    Ok(())
}


#[test]
fn a_previous_over_the_cap_is_refused_through_the_real_large_file() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let large = fs::OpenOptions::new().write(true).open(lib(&rig).join(PREVIOUS_NAME))?;
    large.set_len(agent_command::model::MAX_PACKAGE_BYTES + 1)?;
    drop(large);
    let discarding = InstallHooks {
        chunk: discard_chunk,
        ..hooks()
    };
    assert_eq!(run(&rig, &discarding), RollbackOutcome::Impossible(WORD_PREVIOUS_CHANGED));
    assert_eq!(executable(&rig)?, NEW);
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    Ok(())
}


#[test]
fn a_copy_that_fails_or_clashes_with_a_planted_temporary_name_leaves_the_target_alone() -> TestResult {
    let _logging = scoped_logging();
    let broken = rig(Some(PREVIOUS))?;
    let failing = InstallHooks {
        chunk: fail_chunk,
        ..hooks()
    };
    assert_eq!(run(&broken, &failing), RollbackOutcome::Failed("install_failed"));
    assert_eq!(executable(&broken)?, NEW);
    assert!(!fs::exists(bin(&broken).join(INSTALL_TEMP_NAME))?);
    assert_eq!(state_file(&broken, PENDING_FILE), Some(render_pending(&broken.marker)));
    let planted = rig(Some(PREVIOUS))?;
    let target = planted.dir.path().join("victim");
    fs::write(&target, "untouched")?;
    symlink(&target, bin(&planted).join(INSTALL_TEMP_NAME))?;
    assert_eq!(run(&planted, &hooks()), RollbackOutcome::RolledBack);
    assert_eq!(fs::read_to_string(&target)?, "untouched");
    assert_eq!(executable(&planted)?, PREVIOUS);
    assert!(fs::symlink_metadata(bin(&planted).join(EXE_NAME))?.is_file());
    Ok(())
}


#[test]
fn a_held_lock_or_a_missing_executable_directory_is_a_failed_rollback_with_the_marker_kept() -> TestResult {
    let _logging = scoped_logging();
    let busy = rig(Some(PREVIOUS))?;
    let held = take_update_lock(&busy.update)?;
    assert_eq!(run(&busy, &hooks()), RollbackOutcome::Failed("busy"));
    drop(held);
    assert_eq!(state_file(&busy, PENDING_FILE), Some(render_pending(&busy.marker)));
    let homeless = rig(Some(PREVIOUS))?;
    fs::remove_file(bin(&homeless).join(EXE_NAME))?;
    fs::remove_dir(bin(&homeless))?;
    assert_eq!(run(&homeless, &hooks()), RollbackOutcome::Failed("unexpected_location"));
    assert_eq!(state_file(&homeless, PENDING_FILE), Some(render_pending(&homeless.marker)));
    Ok(())
}


#[test]
fn a_previous_directory_that_is_not_trusted_is_a_failed_rollback_never_no_previous() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    fs::set_permissions(lib(&rig), fs::Permissions::from_mode(MODE_MASK))?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::Failed("permission"));
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(state_file(&rig, PENDING_FILE), Some(render_pending(&rig.marker)));
    Ok(())
}


#[test]
fn a_marker_that_cannot_be_cleared_when_nothing_is_restorable_is_a_failed_rollback() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(None)?;
    let failing = InstallHooks {
        sync_dir: fail_sync_in_update,
        ..hooks()
    };
    assert_eq!(run(&rig, &failing), RollbackOutcome::Failed("state_unreadable"));
    Ok(())
}


#[test]
fn the_blocked_list_drops_its_oldest_line_when_full_and_never_repeats_a_version() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let full: String = (0..FULL_LIST).map(|index| format!("0.0.{}\n", index + 1)).collect();
    fs::write(rig.dir.path().join(UPDATE_DIR).join(ROLLED_BACK_FILE), &full)?;
    assert_eq!(MAX_ROLLED_BACK, FULL_LIST);
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    let written = state_file(&rig, ROLLED_BACK_FILE).ok_or("no list")?;
    let listed: Vec<&str> = written.lines().collect();
    assert_eq!(listed.len(), FULL_LIST);
    assert_eq!(listed.first(), Some(&"0.0.2"));
    assert_eq!(listed.last(), Some(&VERSION));
    record_rolled_back(&rig.update, VERSION, &hooks())?;
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), Some(written));
    Ok(())
}


#[test]
fn a_corrupt_blocked_list_stops_the_rollback_before_any_rename() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    fs::write(rig.dir.path().join(UPDATE_DIR).join(ROLLED_BACK_FILE), "not a version\n")?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::Failed("state_unreadable"));
    assert_eq!(executable(&rig)?, NEW);
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    Ok(())
}


#[test]
fn the_helpers_report_their_own_refusals() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let previous = StateDir {
        handle: fs::File::open(lib(&rig))?,
    };
    assert!(open_previous(&previous)?.is_some());
    let unreadable = StateDir {
        handle: fs::File::open(rig.dir.path().join(UPDATE_DIR).join(PENDING_FILE))?,
    };
    assert!(open_previous(&unreadable).is_err());
    let bin_dir = StateDir {
        handle: fs::File::open(bin(&rig))?,
    };
    let mut source = fs::File::open(lib(&rig).join(PREVIOUS_NAME))?;
    assert!(copy_previous(&hooks(), &mut source, &bin_dir, &sha_hex(PREVIOUS))?);
    let sealed = fs::File::open(bin(&rig).join(INSTALL_TEMP_NAME))?;
    let mut again = fs::File::open(lib(&rig).join(PREVIOUS_NAME))?;
    assert!(copy_previous(&hooks(), &mut again, &bin_dir, &sha_hex(PREVIOUS))?);
    assert_ne!(sealed.metadata()?.ino(), fs::metadata(bin(&rig).join(INSTALL_TEMP_NAME))?.ino());
    assert_eq!(sealed.metadata()?.nlink(), 0);
    fs::remove_file(bin(&rig).join(INSTALL_TEMP_NAME))?;
    clear_marker(&rig.update, &hooks())?;
    assert_eq!(state_file(&rig, PENDING_FILE), None);
    Ok(())
}


fn record_sync_in_bin(directory: &StateDir) -> io::Result<()> {
    if directory_name(directory)?.ends_with("usr/local/bin") {
        rustix::fs::openat(
            &directory.handle,
            ".synced-after-the-rename",
            rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::CREATE,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(io::Error::from)?;
    }
    Ok(())
}


#[test]
fn the_executable_directory_is_flushed_after_the_rename() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let recording = InstallHooks {
        sync_dir: record_sync_in_bin,
        ..hooks()
    };
    assert_eq!(run(&rig, &recording), RollbackOutcome::RolledBack);
    assert!(fs::exists(bin(&rig).join(".synced-after-the-rename"))?);
    Ok(())
}


#[test]
fn a_leftover_file_or_fifo_is_replaced_and_the_rollback_succeeds() -> TestResult {
    let _logging = scoped_logging();
    let partial = rig(Some(PREVIOUS))?;
    fs::write(bin(&partial).join(INSTALL_TEMP_NAME), "half a binary, longer than the previous one")?;
    assert_eq!(run(&partial, &hooks()), RollbackOutcome::RolledBack);
    assert_eq!(executable(&partial)?, PREVIOUS);
    assert!(!fs::exists(bin(&partial).join(INSTALL_TEMP_NAME))?);
    let piped = rig(Some(PREVIOUS))?;
    mknodat(CWD, bin(&piped).join(INSTALL_TEMP_NAME), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert_eq!(run(&piped, &hooks()), RollbackOutcome::RolledBack);
    assert_eq!(executable(&piped)?, PREVIOUS);
    assert_eq!(state_file(&piped, PENDING_FILE), None);
    Ok(())
}


#[test]
fn a_complete_leftover_with_the_right_digest_is_never_reused() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let left = bin(&rig).join(INSTALL_TEMP_NAME);
    fs::write(&left, PREVIOUS)?;
    fs::set_permissions(&left, fs::Permissions::from_mode(EXECUTABLE))?;
    let held = fs::File::open(&left)?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    assert_ne!(fs::metadata(bin(&rig).join(EXE_NAME))?.ino(), held.metadata()?.ino());
    assert_eq!(held.metadata()?.nlink(), 0);
    Ok(())
}


#[test]
fn a_directory_at_the_temporary_name_is_a_failed_rollback_that_names_the_step() -> TestResult {
    let rig = rig(Some(PREVIOUS))?;
    fs::create_dir(bin(&rig).join(INSTALL_TEMP_NAME))?;
    let mut outcome = None;
    let logs = captured_logs(|| outcome = Some(run(&rig, &hooks())))?;
    assert_eq!(outcome, Some(RollbackOutcome::Failed("install_failed")));
    assert!(logs.contains("leftover of an interrupted copy not removed"), "{logs}");
    assert!(!logs.contains("File exists"), "{logs}");
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(state_file(&rig, PENDING_FILE), Some(render_pending(&rig.marker)));
    assert!(bin(&rig).join(INSTALL_TEMP_NAME).is_dir());
    Ok(())
}


#[test]
fn a_rollback_without_the_lock_leaves_the_file_of_the_holder_in_place() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig(Some(PREVIOUS))?;
    let working = bin(&rig).join(INSTALL_TEMP_NAME);
    fs::write(&working, "the copy of the holder")?;
    let held = take_update_lock(&rig.update)?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::Failed("busy"));
    assert_eq!(fs::read_to_string(&working)?, "the copy of the holder");
    drop(held);
    wait_for_update_lock(&rig.update)?;
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    Ok(())
}


fn kill_this_process() -> io::Result<()> {
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL).map_err(io::Error::from)
}


fn write_then_die(file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
    write_chunk(file, bytes)?;
    kill_this_process()
}


fn die_before_rename(_from: &StateDir, _from_name: &str, _to: &StateDir, _to_name: &str) -> io::Result<()> {
    kill_this_process()
}


fn cut_hooks(step: &str) -> InstallHooks {
    if step == CUT_IN_THE_COPY {
        InstallHooks {
            chunk: write_then_die,
            ..hooks()
        }
    } else {
        InstallHooks {
            rename: die_before_rename,
            ..hooks()
        }
    }
}


#[test]
fn a_rollback_child_that_kills_itself_at_the_given_step() -> TestResult {
    let _logging = scoped_logging();
    if let (Ok(directory), Ok(step)) = (std::env::var(CUT_DIRECTORY), std::env::var(CUT_STEP)) {
        let base = PathBuf::from(directory);
        let update = open_sub(&open_state_dir(&base.join("cursor"))?, UPDATE_DIR)?;
        let marker = read_pending(Some(&update))?.ok_or("no marker for the child")?;
        let outcome = roll_back_update(&cut_hooks(&step), &base.join("root"), &update, &marker, CRASHED);
        Err(format!("the child outlived its own SIGKILL: {outcome:?}").into())
    } else {
        Ok(())
    }
}


struct KillOnDrop(Child);


impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::debug!(%error, "child already gone");
        }
        if let Err(error) = self.0.wait() {
            tracing::warn!(%error, "child not reaped");
        }
    }
}


fn cut_rollback(rig: &Rig, step: &str) -> Result<ExitStatus, Box<dyn std::error::Error>> {
    let mut child = KillOnDrop(
        Command::new(std::env::current_exe()?)
            .args(["--exact", CUT_CHILD, "--test-threads=1"])
            .env(CUT_DIRECTORY, rig.dir.path())
            .env(CUT_STEP, step)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let status = (0..HANG_GUARD_POLLS).find_map(|_| {
        let polled = child.0.try_wait();
        if matches!(polled, Ok(None)) {
            std::thread::sleep(Duration::from_millis(HANG_GUARD_POLL_MILLIS));
        }
        polled.transpose()
    });
    Ok(status.ok_or("hang guard: the cut rollback never ended")??)
}


fn large_rig() -> Result<(Rig, Vec<u8>), Box<dyn std::error::Error>> {
    let large = PREVIOUS.repeat(usize::try_from(CHUNK_BYTES)?.div_ceil(PREVIOUS.len()) * CHUNKS_OF_A_LARGE_PREVIOUS);
    let small = rig(Some(&large))?;
    let marker = PendingMarker {
        previous_sha256: sha_hex(&large),
        ..small.marker
    };
    fs::write(small.dir.path().join(UPDATE_DIR).join(PENDING_FILE), render_pending(&marker))?;
    Ok((Rig { marker, ..small }, large))
}


#[test]
fn a_rollback_killed_in_its_copy_is_done_again_by_the_next_one() -> TestResult {
    let _logging = scoped_logging();
    let (rig, large) = large_rig()?;
    assert_eq!(cut_rollback(&rig, CUT_IN_THE_COPY)?.signal(), Some(libc::SIGKILL));
    assert_eq!(fs::metadata(bin(&rig).join(INSTALL_TEMP_NAME))?.len(), CHUNK_BYTES);
    assert_eq!(state_file(&rig, PENDING_FILE), Some(render_pending(&rig.marker)));
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), None);
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    assert_eq!(sha_hex(&executable(&rig)?), sha_hex(&large));
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    assert_eq!(state_file(&rig, PENDING_FILE), None);
    Ok(())
}


#[test]
fn a_rollback_killed_between_the_blocked_list_and_the_rename_is_done_again_and_lists_the_version_once() -> TestResult {
    let _logging = scoped_logging();
    let (rig, large) = large_rig()?;
    assert_eq!(cut_rollback(&rig, CUT_BEFORE_THE_RENAME)?.signal(), Some(libc::SIGKILL));
    assert_eq!(fs::read(bin(&rig).join(INSTALL_TEMP_NAME))?, large);
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), Some(format!("{VERSION}\n")));
    assert_eq!(state_file(&rig, PENDING_FILE), Some(render_pending(&rig.marker)));
    assert_eq!(executable(&rig)?, NEW);
    assert_eq!(run(&rig, &hooks()), RollbackOutcome::RolledBack);
    assert_eq!(executable(&rig)?, large);
    assert_eq!(state_file(&rig, ROLLED_BACK_FILE), Some(format!("{VERSION}\n")));
    assert!(!fs::exists(bin(&rig).join(INSTALL_TEMP_NAME))?);
    Ok(())
}
