use crate::support::{lines, scoped_logging};
use crate::types::TestResult;
use agent_linux::cursor::{open_state_dir, write_state_text};
use agent_linux::error::SourceError;
use agent_linux::model::StateDir;
use agent_linux::update_confirm::{announce_start, check_start, check_start_held, digest_bounded, start_line, StartOutcome};
use agent_linux::update_install::{render_pending, take_update_lock, write_pending, PendingMarker, INSTALL_TEMP_NAME};
use agent_linux::update_stage::{open_sub, HIGHEST_FILE, PENDING_FILE, UPDATE_DIR};
use agent_linux::update_swap::{production_hooks, InstallHooks};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};


const DIR_MODE: u32 = 0o700;


const PREVIOUS_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const CREATED: u64 = 1_700_000_000;


const RUNNING: &[u8] = b"the running executable";


const ENVELOPE_LIMIT: usize = 1_048_576;


const SMALL_LIMIT: u64 = 4;


const OVERSIZED_MARKER: usize = 600;


const SECOND: u32 = 2;


const THIRD: u32 = 3;


const OTHER_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";


struct Rig {
    dir: TempDir,
    state: StateDir,
    update: StateDir,
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::create_dir(dir.path().join(UPDATE_DIR))?;
    fs::set_permissions(dir.path().join(UPDATE_DIR), fs::Permissions::from_mode(DIR_MODE))?;
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let update = open_sub(&state, UPDATE_DIR)?;
    fs::write(dir.path().join("exe"), RUNNING)?;
    Ok(Rig { dir, state, update })
}


fn update_path(rig: &Rig) -> PathBuf {
    rig.dir.path().join(UPDATE_DIR)
}


fn running_sha() -> String {
    format!("{:x}", Sha256::digest(RUNNING))
}


fn marker(new_sha256: &str, prior: Option<&str>) -> PendingMarker {
    PendingMarker {
        version: "0.2.0".to_owned(),
        previous_sha256: PREVIOUS_SHA.to_owned(),
        new_sha256: new_sha256.to_owned(),
        starts: 0,
        created: CREATED,
        prior_highest: prior.map(str::to_owned),
    }
}


fn open_exe_in_root(root: &Path) -> io::Result<fs::File> {
    fs::File::open(root.join("exe"))
}


fn hooks() -> InstallHooks {
    InstallHooks {
        open_exe: open_exe_in_root,
        ..production_hooks()
    }
}


fn fail_write(_state: &StateDir, _path: &Path, _text: &str) -> Result<(), SourceError> {
    Err(SourceError::Io(io::Error::other("injected write failure")))
}


fn fail_sync(_directory: &StateDir) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::EIO))
}


fn fail_sync_without_marker(directory: &StateDir) -> io::Result<()> {
    let listing = fs::read_dir(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&directory.handle)))?;
    let names: Vec<String> = listing
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<_>>()?;
    if names.iter().any(|name| name == PENDING_FILE) {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}


fn fail_open(_root: &Path) -> io::Result<fs::File> {
    Err(io::Error::from_raw_os_error(libc::EACCES))
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}


fn start(rig: &Rig, hooks: &InstallHooks) -> StartOutcome {
    check_start(&rig.state, rig.dir.path(), hooks)
}


fn highest(rig: &Rig) -> Option<String> {
    fs::read_to_string(update_path(rig).join(HIGHEST_FILE)).ok()
}


#[test]
fn no_update_directory_and_no_marker_are_no_update() -> TestResult {
    let _logging = scoped_logging();
    let bare = tempdir()?;
    let bare_state = open_state_dir(&bare.path().join("cursor"))?;
    assert_eq!(check_start(&bare_state, bare.path(), &hooks()), StartOutcome::NoUpdate);
    let rig = rig()?;
    assert_eq!(start(&rig, &hooks()), StartOutcome::NoUpdate);
    fs::remove_dir_all(update_path(&rig))?;
    fs::write(update_path(&rig), "not a directory")?;
    assert_eq!(start(&rig, &hooks()), StartOutcome::Corrupt("state_unreadable"));
    Ok(())
}


#[test]
fn a_held_lock_is_busy_and_nothing_is_counted() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    write_pending(&rig.update, &marker(&running_sha(), None), write_state_text)?;
    let held = take_update_lock(&rig.update)?;
    assert_eq!(start(&rig, &hooks()), StartOutcome::Busy);
    drop(held);
    let text = fs::read_to_string(update_path(&rig).join(PENDING_FILE))?;
    assert!(text.contains("starts 0\n"), "{text}");
    Ok(())
}


#[test]
fn a_lock_that_cannot_be_taken_is_corrupt_and_the_marker_is_left_alone() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    write_pending(&rig.update, &marker(&running_sha(), None), write_state_text)?;
    symlink(rig.dir.path().join("exe"), update_path(&rig).join("lock"))?;
    assert_eq!(start(&rig, &hooks()), StartOutcome::Corrupt("state_unreadable"));
    let text = fs::read_to_string(update_path(&rig).join(PENDING_FILE))?;
    assert!(text.contains("starts 0\n"), "{text}");
    Ok(())
}


#[test]
fn a_hostile_marker_is_refused_by_name_and_never_deleted() -> TestResult {
    let _logging = scoped_logging();
    let marker_path = |rig: &Rig| update_path(rig).join(PENDING_FILE);
    let garbage = rig()?;
    fs::write(marker_path(&garbage), "garbage\n")?;
    let oversized = rig()?;
    fs::write(marker_path(&oversized), "x".repeat(OVERSIZED_MARKER))?;
    let linked = rig()?;
    symlink(linked.dir.path().join("exe"), marker_path(&linked))?;
    let fifo = rig()?;
    mknodat(CWD, marker_path(&fifo), FileType::Fifo, Mode::from_raw_mode(DIR_MODE), 0)?;
    let forged = rig()?;
    let mut inverted = marker(&running_sha(), Some("0.3.0"));
    fs::write(marker_path(&forged), render_pending(&inverted))?;
    inverted.prior_highest = Some("0.2.0".to_owned());
    let equal = rig()?;
    fs::write(marker_path(&equal), render_pending(&inverted))?;
    for rig in [&garbage, &oversized, &linked, &fifo, &forged, &equal] {
        assert_eq!(start(rig, &hooks()), StartOutcome::Corrupt("state_unreadable"));
        assert!(fs::symlink_metadata(marker_path(rig)).is_ok());
        assert!(rig.dir.path().join("exe").exists());
    }
    assert_eq!(fs::read(marker_path(&garbage))?, b"garbage\n");
    Ok(())
}


#[test]
fn a_matching_executable_keeps_the_marker_and_every_start_is_counted() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    write_pending(&rig.update, &marker(&running_sha(), Some("0.1.5")), write_state_text)?;
    fs::write(update_path(&rig).join(HIGHEST_FILE), "0.2.0\n")?;
    let counted: Vec<u32> = (0..THIRD)
        .map(|_start| match start(&rig, &hooks()) {
            StartOutcome::Pending(found) => Ok(found.starts),
            other => Err(format!("{other:?}")),
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(counted, vec![1, SECOND, THIRD]);
    let text = fs::read_to_string(update_path(&rig).join(PENDING_FILE))?;
    assert!(text.contains(&format!("starts {THIRD}\n")), "{text}");
    assert_eq!(highest(&rig).as_deref(), Some("0.2.0\n"));
    Ok(())
}


#[test]
fn an_install_that_never_happened_restores_highest_and_clears_the_marker() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let never = marker(OTHER_SHA, Some("0.1.5"));
    write_pending(&rig.update, &never, write_state_text)?;
    fs::write(update_path(&rig).join(HIGHEST_FILE), "0.2.0\n")?;
    let outcome = start(&rig, &hooks());
    assert_eq!(outcome, StartOutcome::Aborted(PendingMarker { starts: 1, ..never }));
    assert!(!update_path(&rig).join(PENDING_FILE).exists());
    assert_eq!(highest(&rig).as_deref(), Some("0.1.5\n"));
    let line = start_line(&outcome, "2026-12-14T00:00:00Z").ok_or("no line")?;
    assert!(line.contains("update_aborted") && line.contains("0.2.0"));
    assert!(siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok());
    Ok(())
}


#[test]
fn without_a_prior_highest_the_file_goes_away_and_a_forged_marker_never_lowers_the_floor() -> TestResult {
    let _logging = scoped_logging();
    let none = rig()?;
    write_pending(&none.update, &marker(OTHER_SHA, None), write_state_text)?;
    fs::write(update_path(&none).join(HIGHEST_FILE), "0.2.0\n")?;
    assert!(matches!(start(&none, &hooks()), StartOutcome::Aborted(_)));
    assert_eq!(highest(&none), None);
    let forged = rig()?;
    write_pending(&forged.update, &marker(OTHER_SHA, Some("0.1.0")), write_state_text)?;
    fs::write(update_path(&forged).join(HIGHEST_FILE), "0.9.0\n")?;
    assert!(matches!(start(&forged, &hooks()), StartOutcome::Aborted(_)));
    assert_eq!(highest(&forged).as_deref(), Some("0.9.0\n"));
    assert!(!update_path(&forged).join(PENDING_FILE).exists());
    let absent = rig()?;
    write_pending(&absent.update, &marker(OTHER_SHA, Some("0.1.0")), write_state_text)?;
    assert!(matches!(start(&absent, &hooks()), StartOutcome::Aborted(_)));
    assert_eq!(highest(&absent), None);
    Ok(())
}


#[test]
fn a_failing_step_is_corrupt_by_word_and_keeps_the_executable_and_the_counted_marker() -> TestResult {
    let _logging = scoped_logging();
    let counted_write = rig()?;
    write_pending(&counted_write.update, &marker(&running_sha(), None), write_state_text)?;
    let failing_write = InstallHooks {
        write: fail_write,
        ..hooks()
    };
    assert_eq!(start(&counted_write, &failing_write), StartOutcome::Corrupt("state_unreadable"));
    let counted_sync = rig()?;
    write_pending(&counted_sync.update, &marker(&running_sha(), None), write_state_text)?;
    let failing_sync = InstallHooks {
        sync_dir: fail_sync,
        ..hooks()
    };
    assert_eq!(start(&counted_sync, &failing_sync), StartOutcome::Corrupt("state_unreadable"));
    let unopened = rig()?;
    write_pending(&unopened.update, &marker(&running_sha(), None), write_state_text)?;
    let no_exe = InstallHooks {
        open_exe: fail_open,
        ..hooks()
    };
    assert_eq!(start(&unopened, &no_exe), StartOutcome::Corrupt("permission"));
    let text = fs::read_to_string(update_path(&unopened).join(PENDING_FILE))?;
    assert!(text.contains("starts 1\n"), "{text}");
    let after = rig()?;
    write_pending(&after.update, &marker(OTHER_SHA, None), write_state_text)?;
    let sync_after = InstallHooks {
        sync_dir: fail_sync_without_marker,
        ..hooks()
    };
    assert_eq!(start(&after, &sync_after), StartOutcome::Corrupt("state_unreadable"));
    let stuck = rig()?;
    write_pending(&stuck.update, &marker(OTHER_SHA, None), write_state_text)?;
    fs::create_dir(update_path(&stuck).join(HIGHEST_FILE))?;
    assert_eq!(start(&stuck, &hooks()), StartOutcome::Corrupt("state_unreadable"));
    assert!(update_path(&stuck).join(PENDING_FILE).exists());
    Ok(())
}


#[test]
fn the_digest_is_bounded_and_a_longer_input_never_equals_the_signed_digest() -> TestResult {
    let exact = digest_bounded(&b"abcd"[..], SMALL_LIMIT)?;
    assert_eq!(exact, format!("{:x}", Sha256::digest(b"abcd")));
    let longer = digest_bounded(&b"abcdef"[..], SMALL_LIMIT)?;
    assert_ne!(longer, format!("{:x}", Sha256::digest(b"abcdef")));
    assert_ne!(longer, exact);
    assert_eq!(longer, format!("{:x}", Sha256::digest(b"abcde")));
    assert!(digest_bounded(Broken, SMALL_LIMIT).is_err());
    Ok(())
}


#[test]
fn only_an_aborted_install_and_a_corrupt_state_have_a_line() -> TestResult {
    let corrupt = start_line(&StartOutcome::Corrupt("state_unreadable"), "2026-12-14T00:00:00Z").ok_or("no line")?;
    assert!(corrupt.contains("update_state_corrupt") && corrupt.contains("state_unreadable"));
    assert!(siem_ingest::parse::check_message(corrupt.as_bytes(), ENVELOPE_LIMIT).is_ok());
    let pending = StartOutcome::Pending(marker(&running_sha(), None));
    assert_eq!(start_line(&pending, "t"), None);
    assert_eq!(start_line(&StartOutcome::NoUpdate, "t"), None);
    assert_eq!(start_line(&StartOutcome::Busy, "t"), None);
    Ok(())
}


#[test]
fn an_announced_outcome_is_spooled_once_and_a_failing_spool_is_only_logged() -> TestResult {
    let _logging = scoped_logging();
    let dir = tempdir()?;
    let spool = dir.path().join("spool");
    let lock = std::sync::Arc::default();
    announce_start(&StartOutcome::Corrupt("state_unreadable"), &spool, &lock, "2026-12-14T00:00:00Z");
    announce_start(&StartOutcome::NoUpdate, &spool, &lock, "2026-12-14T00:00:00Z");
    assert_eq!(lines(&spool)?.len(), 1);
    let blocked = dir.path().join("missing").join("spool");
    announce_start(&StartOutcome::Corrupt("state_unreadable"), &blocked, &lock, "2026-12-14T00:00:00Z");
    Ok(())
}


#[test]
fn only_a_pending_install_keeps_the_start_lock_and_it_is_the_one_held() -> TestResult {
    let _logging = scoped_logging();
    let bare = tempdir()?;
    let bare_state = open_state_dir(&bare.path().join("cursor"))?;
    let (absent, absent_lock) = check_start_held(&bare_state, bare.path(), &hooks());
    assert_eq!((absent, absent_lock.is_none()), (StartOutcome::NoUpdate, true));
    let first = rig()?;
    let (empty, empty_lock) = check_start_held(&first.state, first.dir.path(), &hooks());
    assert_eq!((empty, empty_lock.is_none()), (StartOutcome::NoUpdate, true));
    write_pending(&first.update, &marker(&running_sha(), Some("0.1.5")), write_state_text)?;
    let (outcome, held) = check_start_held(&first.state, first.dir.path(), &hooks());
    assert!(matches!(outcome, StartOutcome::Pending(_)));
    assert!(held.is_some());
    assert_eq!(take_update_lock(&first.update).err(), Some("busy"));
    drop(held);
    assert!(take_update_lock(&first.update).is_ok());
    let never = rig()?;
    write_pending(
        &never.update,
        &marker(&format!("{:x}", Sha256::digest(b"never installed")), None),
        write_state_text,
    )?;
    let (aborted, kept) = check_start_held(&never.state, never.dir.path(), &hooks());
    assert!(matches!(aborted, StartOutcome::Aborted(_)));
    assert!(kept.is_none());
    let busy = rig()?;
    let holder = take_update_lock(&busy.update)?;
    let (refused, refused_lock) = check_start_held(&busy.state, busy.dir.path(), &hooks());
    assert_eq!((refused, refused_lock.is_none()), (StartOutcome::Busy, true));
    drop(holder);
    Ok(())
}


#[test]
fn the_start_check_removes_the_install_temporary_files_under_the_lock_it_keeps() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let bin = rig.dir.path().join("usr/local/bin");
    fs::create_dir_all(&bin)?;
    fs::write(bin.join(INSTALL_TEMP_NAME), "half a binary")?;
    let (outcome, held) = check_start_held(&rig.state, rig.dir.path(), &hooks());
    assert_eq!((outcome, held.is_none()), (StartOutcome::NoUpdate, true));
    assert!(!bin.join(INSTALL_TEMP_NAME).exists());
    Ok(())
}
