#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_audit::error::AuditError;
use core_audit::log::{open_with, Opener, SYSTEM_OPENER};
use core_config::heartbeat::{
    beat, check_heartbeat_path, from_audit, judge_heartbeat, next_state, remove_stale, remove_stale_with, touch, touch_with, Calls, HeartbeatError,
    HeartbeatState, HEARTBEAT_WRITE_FLAGS, MAX_HEARTBEAT_PATH_BYTES, SYSTEM_CALLS,
};
use rustix::fs::{makedev, mknodat, FileType, Mode, OFlags, CWD};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{chown, symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use tracing::dispatcher::with_default;
use tracing::{warn, Dispatch};
use types::TestResult;


const FIXED_SECONDS: u64 = 1_000_000;


const MODE_OWNER_ONLY: u32 = 0o600;


const MODE_LOOSE: u32 = 0o644;


const MODE_ALL: u32 = 0o777;


const FIFO_MODE: u32 = 0o600;


const PERMISSION_BITS: u32 = 0o777;


const TWICE: u64 = 2;


const OTHER_USER: u32 = 65_534;


const TWO_LINKS: u64 = 2;


const SOME_BYTES: u64 = 5;


const MEM_MAJOR: u32 = 1;


const NULL_MINOR: u32 = 3;


const LONG_LEAF: usize = 300;


const PINNED_FLAGS: i32 = libc::O_WRONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;


const HANG_GUARD: Duration = Duration::from_secs(600);


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


pub struct CaptureWriter(Arc<Mutex<Vec<u8>>>);


impl Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned")).map(|mut buffer| {
            buffer.extend_from_slice(bytes);
            bytes.len()
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub struct FifoGuard {
    path: PathBuf,
    worker: Option<JoinHandle<()>>,
}


impl Drop for FifoGuard {
    fn drop(&mut self) {
        let released = File::options().read(true).custom_flags(libc::O_NONBLOCK).open(&self.path);
        if released.is_err() {
            warn!("the fifo could not be opened to release a stuck writer");
        }
        if let Some(Err(_)) = self.worker.take().map(JoinHandle::join) {
            warn!("the touch thread panicked");
        }
    }
}


fn fixed() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(FIXED_SECONDS)
}


fn modified(path: &Path) -> Result<SystemTime, Box<dyn std::error::Error>> {
    Ok(fs::metadata(path)?.modified()?)
}


fn private_file(path: &Path) -> TestResult {
    fs::write(path, "")?;
    fs::set_permissions(path, fs::Permissions::from_mode(MODE_OWNER_ONLY))?;
    Ok(())
}


fn reopen_forbidden(_path: &Path, _flags: OFlags) -> Result<File, AuditError> {
    Err(AuditError::ProcUnavailable)
}


fn reopen_pinned(path: &Path, flags: OFlags) -> Result<File, AuditError> {
    if i32::try_from(flags.bits()).is_ok_and(|bits| bits == PINNED_FLAGS) {
        open_with(path, flags)
    } else {
        Err(AuditError::Io(io::Error::from(io::ErrorKind::InvalidInput)))
    }
}


fn reopen_denied(_path: &Path, _flags: OFlags) -> Result<File, AuditError> {
    Err(AuditError::Io(io::Error::from(io::ErrorKind::PermissionDenied)))
}


fn never_reopening() -> Opener {
    Opener {
        reopen: reopen_forbidden,
        ..SYSTEM_OPENER
    }
}


fn refused_before_reopen(path: &Path, expected: HeartbeatError) -> TestResult {
    assert_eq!(touch_with(path, fixed(), &never_reopening(), &SYSTEM_CALLS).err(), Some(expected));
    Ok(())
}


#[test]
fn a_touch_creates_an_empty_private_file_with_the_given_time() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    touch(&path, fixed())?;
    let metadata = fs::metadata(&path)?;
    assert_eq!(metadata.len(), 0);
    assert_eq!(metadata.permissions().mode() & PERMISSION_BITS, MODE_OWNER_ONLY);
    assert_eq!(modified(&path)?, fixed());
    touch(&path, fixed() + Duration::from_secs(1))?;
    assert_eq!(modified(&path)?, fixed() + Duration::from_secs(1));
    assert_eq!(fs::metadata(&path)?.len(), 0);
    Ok(())
}


#[test]
fn the_reopen_flags_are_exactly_the_pinned_ones() -> TestResult {
    assert_eq!(i32::try_from(HEARTBEAT_WRITE_FLAGS.bits())?, PINNED_FLAGS);
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    let opener = Opener {
        reopen: reopen_pinned,
        ..SYSTEM_OPENER
    };
    private_file(&path)?;
    touch_with(&path, fixed(), &opener, &SYSTEM_CALLS)?;
    assert_eq!(modified(&path)?, fixed());
    Ok(())
}


#[test]
fn a_missing_directory_is_a_fixed_io_failure() -> TestResult {
    let dir = tempdir()?;
    let failure = touch(&dir.path().join("none/beat"), fixed()).err().ok_or("expected a failure")?;
    assert_eq!(
        failure,
        HeartbeatError::Io {
            kind: io::ErrorKind::NotFound
        }
    );
    assert_eq!(failure.to_string(), "heartbeat file io failed: entity not found");
    Ok(())
}


#[test]
fn a_path_without_a_leaf_is_a_fixed_io_failure() -> TestResult {
    assert_eq!(
        touch(Path::new("/"), fixed()).err(),
        Some(HeartbeatError::Io {
            kind: io::ErrorKind::InvalidInput
        })
    );
    Ok(())
}


#[test]
fn a_symlink_leaf_is_refused_and_its_target_untouched() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("target");
    fs::write(&target, "")?;
    let link = dir.path().join("beat");
    symlink(&target, &link)?;
    refused_before_reopen(&link, HeartbeatError::Symlink)?;
    assert_ne!(modified(&target)?, fixed());
    Ok(())
}


#[test]
fn a_symlinked_parent_is_refused_and_nothing_is_created_behind_it() -> TestResult {
    let dir = tempdir()?;
    let real = dir.path().join("real");
    fs::create_dir(&real)?;
    symlink(&real, dir.path().join("link"))?;
    let failure = touch(&dir.path().join("link/beat"), fixed()).err().ok_or("expected a failure")?;
    assert!(matches!(failure, HeartbeatError::Io { .. }), "{failure:?}");
    assert!(fs::symlink_metadata(real.join("beat")).is_err());
    let removal = remove_stale(&dir.path().join("link/beat"), &[]).err().ok_or("expected a failure")?;
    assert!(matches!(removal, HeartbeatError::Io { .. }), "{removal:?}");
    Ok(())
}


#[test]
fn a_parent_others_can_write_is_refused() -> TestResult {
    let dir = tempdir()?;
    let open_dir = dir.path().join("open");
    fs::create_dir(&open_dir)?;
    fs::set_permissions(&open_dir, fs::Permissions::from_mode(MODE_ALL))?;
    refused_before_reopen(&open_dir.join("beat"), HeartbeatError::Untrusted)?;
    assert!(fs::symlink_metadata(open_dir.join("beat")).is_err());
    assert_eq!(remove_stale(&open_dir.join("beat"), &[]).err(), Some(HeartbeatError::Untrusted));
    Ok(())
}


#[test]
fn a_fifo_with_no_reader_is_refused_by_the_anchor_without_blocking() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    mknodat(CWD, &path, FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    let (sender, receiver): (_, Receiver<Result<(), HeartbeatError>>) = channel();
    let touched = path.clone();
    let worker = std::thread::spawn(move || {
        if sender.send(touch_with(&touched, fixed(), &never_reopening(), &SYSTEM_CALLS)).is_err() {
            warn!("the receiver is gone");
        }
    });
    let guard = FifoGuard { path, worker: Some(worker) };
    let outcome = receiver.recv_timeout(HANG_GUARD)?;
    drop(guard);
    assert_eq!(outcome.err(), Some(HeartbeatError::NotRegular));
    Ok(())
}


#[test]
fn a_device_is_refused_before_any_reopen() -> TestResult {
    refused_before_reopen(Path::new("/dev/null"), HeartbeatError::NotRegular)?;
    let dir = tempdir()?;
    let node = dir.path().join("beat");
    mknodat(
        CWD,
        &node,
        FileType::CharacterDevice,
        Mode::from_raw_mode(FIFO_MODE),
        makedev(MEM_MAJOR, NULL_MINOR),
    )?;
    refused_before_reopen(&node, HeartbeatError::NotRegular)
}


#[test]
fn a_socket_and_a_directory_are_refused_before_any_reopen() -> TestResult {
    let dir = tempdir()?;
    let socket = dir.path().join("beat");
    let listener = UnixListener::bind(&socket)?;
    refused_before_reopen(&socket, HeartbeatError::NotRegular)?;
    drop(listener);
    let directory = dir.path().join("sub");
    fs::create_dir(&directory)?;
    refused_before_reopen(&directory, HeartbeatError::NotRegular)
}


#[test]
fn a_file_with_two_links_is_refused_and_not_touched() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    private_file(&path)?;
    fs::hard_link(&path, dir.path().join("other"))?;
    assert_eq!(touch(&path, fixed()).err(), Some(HeartbeatError::Links));
    assert_ne!(modified(&path)?, fixed());
    Ok(())
}


#[test]
fn a_non_empty_file_is_refused_and_keeps_its_bytes() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    fs::write(&path, "audit line\n")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(MODE_OWNER_ONLY))?;
    assert_eq!(touch(&path, fixed()).err(), Some(HeartbeatError::NotEmpty));
    assert_eq!(fs::read_to_string(&path)?, "audit line\n");
    Ok(())
}


#[test]
fn an_empty_file_open_to_group_or_others_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    fs::write(&path, "")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(MODE_LOOSE))?;
    assert_eq!(touch(&path, fixed()).err(), Some(HeartbeatError::LooseMode));
    assert_ne!(modified(&path)?, fixed());
    Ok(())
}


#[test]
fn another_owners_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    private_file(&path)?;
    chown(&path, Some(OTHER_USER), None)?;
    assert_eq!(touch(&path, fixed()).err(), Some(HeartbeatError::Owner));
    assert_eq!(remove_stale(&path, &[]).err(), Some(HeartbeatError::Owner));
    assert!(fs::symlink_metadata(&path).is_ok());
    Ok(())
}


#[test]
fn a_failing_reopen_is_a_fixed_io_failure_and_creates_nothing() -> TestResult {
    let dir = tempdir()?;
    let opener = Opener {
        reopen: reopen_denied,
        ..SYSTEM_OPENER
    };
    let existing = dir.path().join("beat");
    private_file(&existing)?;
    let denied = Some(HeartbeatError::Io {
        kind: io::ErrorKind::PermissionDenied,
    });
    assert_eq!(touch_with(&existing, fixed(), &opener, &SYSTEM_CALLS).err(), denied);
    assert_ne!(modified(&existing)?, fixed());
    Ok(())
}


#[test]
fn a_hidden_proc_is_a_fixed_failure_and_a_created_file_is_removed() -> TestResult {
    let dir = tempdir()?;
    let opener = Opener {
        proc_fd_dir: "/nonexistent-fd-directory",
        ..SYSTEM_OPENER
    };
    let existing = dir.path().join("existing");
    private_file(&existing)?;
    assert_eq!(
        touch_with(&existing, fixed(), &opener, &SYSTEM_CALLS).err(),
        Some(HeartbeatError::ProcUnavailable)
    );
    let created = dir.path().join("created");
    assert_eq!(
        touch_with(&created, fixed(), &opener, &SYSTEM_CALLS).err(),
        Some(HeartbeatError::ProcUnavailable)
    );
    assert!(fs::symlink_metadata(&created).is_err());
    Ok(())
}


#[test]
fn the_judgement_names_each_check() -> TestResult {
    assert_eq!(judge_heartbeat(true, 1, 1, 1, MODE_OWNER_ONLY, 0), Ok(()));
    assert_eq!(judge_heartbeat(false, 1, 1, 1, MODE_OWNER_ONLY, 0), Err(HeartbeatError::NotRegular));
    assert_eq!(judge_heartbeat(true, OTHER_USER, 1, 1, MODE_OWNER_ONLY, 0), Err(HeartbeatError::Owner));
    assert_eq!(judge_heartbeat(true, 1, 1, TWO_LINKS, MODE_OWNER_ONLY, 0), Err(HeartbeatError::Links));
    assert_eq!(judge_heartbeat(true, 1, 1, 0, MODE_OWNER_ONLY, 0), Err(HeartbeatError::Links));
    assert_eq!(judge_heartbeat(true, 1, 1, 1, MODE_LOOSE, 0), Err(HeartbeatError::LooseMode));
    assert_eq!(judge_heartbeat(true, 1, 1, 1, MODE_OWNER_ONLY, SOME_BYTES), Err(HeartbeatError::NotEmpty));
    Ok(())
}


#[test]
fn each_audit_refusal_has_a_fixed_heartbeat_word() -> TestResult {
    let cases = [
        (
            AuditError::Io(io::Error::from(io::ErrorKind::TimedOut)),
            HeartbeatError::Io {
                kind: io::ErrorKind::TimedOut,
            },
        ),
        (AuditError::NotRegularFile, HeartbeatError::NotRegular),
        (AuditError::SymlinkRefused, HeartbeatError::Symlink),
        (AuditError::UntrustedDirectory { reason: "x" }, HeartbeatError::Untrusted),
        (AuditError::ProcUnavailable, HeartbeatError::ProcUnavailable),
        (
            AuditError::ForeignOwner {
                owner: 1,
                expected: OTHER_USER,
            },
            HeartbeatError::Owner,
        ),
        (AuditError::LinkedFile { links: TWO_LINKS }, HeartbeatError::Links),
        (AuditError::InsecurePermissions { mode: MODE_LOOSE }, HeartbeatError::LooseMode),
        (AuditError::LogPoisoned, HeartbeatError::Io { kind: io::ErrorKind::Other }),
    ];
    cases.into_iter().for_each(|(error, expected)| assert_eq!(from_audit(error), expected));
    Ok(())
}


#[test]
fn removing_a_stale_link_never_follows_it() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("target");
    fs::write(&target, "keep")?;
    let link = dir.path().join("beat");
    symlink(&target, &link)?;
    remove_stale(&link, &[])?;
    assert!(fs::symlink_metadata(&link).is_err());
    assert_eq!(fs::read_to_string(&target)?, "keep");
    Ok(())
}


#[test]
fn removing_a_stale_fifo_or_socket_or_empty_private_file_works() -> TestResult {
    let dir = tempdir()?;
    let fifo = dir.path().join("fifo");
    mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    remove_stale(&fifo, &[])?;
    assert!(fs::symlink_metadata(&fifo).is_err());
    let socket = dir.path().join("socket");
    drop(UnixListener::bind(&socket)?);
    remove_stale(&socket, &[])?;
    assert!(fs::symlink_metadata(&socket).is_err());
    let file = dir.path().join("file");
    private_file(&file)?;
    remove_stale(&file, &[])?;
    assert!(fs::symlink_metadata(&file).is_err());
    Ok(())
}


#[test]
fn an_absent_file_or_directory_is_fine() -> TestResult {
    let dir = tempdir()?;
    remove_stale(&dir.path().join("beat"), &[])?;
    remove_stale(&dir.path().join("none/beat"), &[])?;
    Ok(())
}


#[test]
fn a_file_that_is_not_a_stale_heartbeat_is_refused_and_kept() -> TestResult {
    let dir = tempdir()?;
    let directory = dir.path().join("directory");
    fs::create_dir(&directory)?;
    assert_eq!(remove_stale(&directory, &[]).err(), Some(HeartbeatError::NotRegular));
    assert!(directory.is_dir());
    let full = dir.path().join("full");
    fs::write(&full, "audit line\n")?;
    fs::set_permissions(&full, fs::Permissions::from_mode(MODE_OWNER_ONLY))?;
    assert_eq!(remove_stale(&full, &[]).err(), Some(HeartbeatError::NotEmpty));
    assert_eq!(fs::read_to_string(&full)?, "audit line\n");
    let loose = dir.path().join("loose");
    fs::write(&loose, "")?;
    fs::set_permissions(&loose, fs::Permissions::from_mode(MODE_LOOSE))?;
    assert_eq!(remove_stale(&loose, &[]).err(), Some(HeartbeatError::LooseMode));
    assert!(loose.exists());
    let linked = dir.path().join("linked");
    private_file(&linked)?;
    fs::hard_link(&linked, dir.path().join("alias"))?;
    assert_eq!(remove_stale(&linked, &[]).err(), Some(HeartbeatError::Links));
    assert!(linked.exists());
    let node = dir.path().join("node");
    mknodat(
        CWD,
        &node,
        FileType::CharacterDevice,
        Mode::from_raw_mode(FIFO_MODE),
        makedev(MEM_MAJOR, NULL_MINOR),
    )?;
    assert_eq!(remove_stale(&node, &[]).err(), Some(HeartbeatError::NotRegular));
    assert!(fs::symlink_metadata(&node).is_ok());
    Ok(())
}


#[test]
fn a_leaf_that_is_another_file_of_the_service_is_kept_whatever_its_spelling() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    private_file(&beat)?;
    let alias = dir.path().join("alias");
    symlink(&beat, &alias)?;
    let absent = dir.path().join("absent");
    assert_eq!(remove_stale(&beat, &[&absent, &alias]).err(), Some(HeartbeatError::Shared));
    assert!(fs::symlink_metadata(&beat)?.is_file());
    assert_eq!(fs::metadata(&beat)?.ino(), fs::metadata(&alias)?.ino());
    remove_stale(&beat, &[&absent])?;
    assert!(fs::symlink_metadata(&beat).is_err());
    Ok(())
}


#[test]
fn an_unreadable_other_file_is_a_fixed_failure_and_nothing_is_removed() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    private_file(&beat)?;
    let blocked = dir.path().join("beat/inside");
    let failure = remove_stale(&beat, &[&blocked]).err().ok_or("expected a failure")?;
    assert!(matches!(failure, HeartbeatError::Io { .. }), "{failure:?}");
    assert!(beat.exists());
    Ok(())
}


#[test]
fn a_leaf_the_system_cannot_name_is_a_fixed_io_failure() -> TestResult {
    let dir = tempdir()?;
    let failure = remove_stale_with(&dir.path().join("a".repeat(LONG_LEAF)), &[], &SYSTEM_OPENER, &SYSTEM_CALLS)
        .err()
        .ok_or("expected a failure")?;
    assert!(matches!(failure, HeartbeatError::Io { .. }), "{failure:?}");
    Ok(())
}


fn failing_inspect(_handle: &File) -> io::Result<fs::Metadata> {
    Err(io::Error::from(io::ErrorKind::TimedOut))
}


fn failing_unlink(_parent: &OwnedFd, _leaf: &OsStr) -> rustix::io::Result<()> {
    Err(rustix::io::Errno::BUSY)
}


const FAILING_INSPECT: Calls = Calls {
    inspect: failing_inspect,
    ..SYSTEM_CALLS
};


const FAILING_UNLINK: Calls = Calls {
    unlink: failing_unlink,
    ..SYSTEM_CALLS
};


#[test]
fn a_failing_inspection_or_unlink_is_a_fixed_io_failure_and_nothing_changes() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    private_file(&path)?;
    let timed_out = Some(HeartbeatError::Io {
        kind: io::ErrorKind::TimedOut,
    });
    assert_eq!(touch_with(&path, fixed(), &SYSTEM_OPENER, &FAILING_INSPECT).err(), timed_out);
    assert_ne!(modified(&path)?, fixed());
    assert_eq!(remove_stale_with(&path, &[], &SYSTEM_OPENER, &FAILING_INSPECT).err(), timed_out);
    assert!(path.exists());
    let busy = remove_stale_with(&path, &[], &SYSTEM_OPENER, &FAILING_UNLINK)
        .err()
        .ok_or("expected a failure")?;
    assert!(matches!(busy, HeartbeatError::Io { .. }), "{busy:?}");
    assert!(path.exists());
    Ok(())
}


#[test]
fn the_path_rules() -> TestResult {
    let settings = Path::new("/etc/ostyr/service.yaml");
    let other = Path::new("/etc/audit.log");
    assert_eq!(check_heartbeat_path(Path::new("/run/beat"), settings, &[other]), Ok(()));
    assert_eq!(
        check_heartbeat_path(Path::new("beat"), settings, &[other]),
        Err("must be an absolute path")
    );
    let long = format!("/{}", "a".repeat(MAX_HEARTBEAT_PATH_BYTES));
    assert_eq!(check_heartbeat_path(Path::new(&long), settings, &[]), Err("is too long"));
    let exact = format!("/{}", "a".repeat(MAX_HEARTBEAT_PATH_BYTES - 1));
    assert_eq!(check_heartbeat_path(Path::new(&exact), settings, &[]), Ok(()));
    assert!(check_heartbeat_path(other, settings, &[other]).is_err());
    assert!(check_heartbeat_path(Path::new("/etc//audit.log"), settings, &[other]).is_err());
    assert!(check_heartbeat_path(Path::new("/etc/./audit.log"), settings, &[other]).is_err());
    assert!(check_heartbeat_path(settings, settings, &[other]).is_err());
    assert!(check_heartbeat_path(Path::new("/etc/ostyr/./service.yaml"), settings, &[]).is_err());
    assert_eq!(
        check_heartbeat_path(Path::new("/run/../etc/audit.log"), settings, &[]),
        Err("must not contain a .. component")
    );
    Ok(())
}


fn capture() -> (Dispatch, Arc<Mutex<Vec<u8>>>) {
    LazyLock::force(&ANCHOR);
    let captured = Arc::<Mutex<Vec<u8>>>::default();
    let sink = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || CaptureWriter(Arc::clone(&sink)))
            .finish(),
    );
    (dispatch, captured)
}


fn count_of(captured: &Arc<Mutex<Vec<u8>>>, marker: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let buffer = captured.lock().map_err(|_| "poisoned")?;
    Ok(String::from_utf8_lossy(&buffer).matches(marker).count())
}


#[test]
fn only_a_change_of_state_is_logged_and_failures_are_counted() -> TestResult {
    let (dispatch, captured) = capture();
    let failure = Err(HeartbeatError::Links);
    let states = with_default(&dispatch, || {
        let first = next_state(HeartbeatState::default(), Ok(()));
        let second = next_state(first, failure);
        let third = next_state(second, failure);
        let fourth = next_state(third, Ok(()));
        let fifth = next_state(fourth, Ok(()));
        [first, second, third, fourth, fifth]
    });
    assert_eq!(
        states.map(|state| (state.failing, state.failures)),
        [(false, 0), (true, 1), (true, TWICE), (false, TWICE), (false, TWICE)]
    );
    assert_eq!(count_of(&captured, "heartbeat touch failing")?, 1);
    assert_eq!(count_of(&captured, "heartbeat touch recovered")?, 1);
    assert_eq!(count_of(&captured, "more than one hard link")?, 1);
    Ok(())
}


#[test]
fn a_beat_touches_and_returns_the_next_state() -> TestResult {
    LazyLock::force(&ANCHOR);
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    let state = beat(&path, fixed(), HeartbeatState::default());
    assert_eq!(state, HeartbeatState::default());
    assert_eq!(modified(&path)?, fixed());
    assert_eq!(fs::metadata(&path)?.nlink(), 1);
    let failing = beat(&dir.path().join("none/beat"), fixed(), state);
    assert!(failing.failing);
    Ok(())
}
