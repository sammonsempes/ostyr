use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_linux::cursor::open_state_dir;
use agent_linux::error::SourceError;
use agent_linux::model::StateDir;
use agent_linux::update_install::{render_pending, take_update_lock, PendingMarker, INSTALL_TEMP_NAME};
use agent_linux::update_rollback::{
    clear_marker, copy_previous, open_previous, record_rolled_back, roll_back_update, RollbackOutcome, WORD_NO_PREVIOUS, WORD_PREVIOUS_CHANGED,
};
use agent_linux::update_stage::{open_sub, HIGHEST_FILE, MAX_ROLLED_BACK, PENDING_FILE, ROLLED_BACK_FILE, UPDATE_DIR};
use agent_linux::update_swap::{production_hooks, InstallHooks, EXE_NAME, PREVIOUS_NAME};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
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


fn run(rig: &Rig, hooks: &InstallHooks) -> RollbackOutcome {
    roll_back_update(hooks, &rig.root, &rig.update, &rig.marker)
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
    assert_eq!(run(&planted, &hooks()), RollbackOutcome::Failed("install_failed"));
    assert_eq!(fs::read_to_string(&target)?, "untouched");
    assert_eq!(executable(&planted)?, NEW);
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
    let mut again = fs::File::open(lib(&rig).join(PREVIOUS_NAME))?;
    assert!(copy_previous(&hooks(), &mut again, &bin_dir, &sha_hex(PREVIOUS)).is_err());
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
