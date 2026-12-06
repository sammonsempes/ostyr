#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_config::heartbeat::{
    beat, check_heartbeat_path, inspect_handle, judge_heartbeat, next_state, open_heartbeat, remove_stale, touch, touch_with, HeartbeatError,
    HeartbeatState, MAX_HEARTBEAT_PATH_BYTES,
};
use rustix::fs::{mknodat, FileType, Mode, OFlags, CWD};
use std::fs::{self, File, Metadata};
use std::io::{self, Write};
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use tracing::dispatcher::with_default;
use tracing::Dispatch;
use types::TestResult;


const FIXED_SECONDS: u64 = 1_000_000;


const MODE_OWNER_ONLY: u32 = 0o600;


const FIFO_MODE: u32 = 0o600;


const PERMISSION_BITS: u32 = 0o777;


const TWICE: u64 = 2;


const OTHER_USER: u32 = 65_534;


const TWO_LINKS: u64 = 2;


const SOME_BYTES: u64 = 5;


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


fn fixed() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(FIXED_SECONDS)
}


fn modified(path: &Path) -> Result<SystemTime, Box<dyn std::error::Error>> {
    Ok(fs::metadata(path)?.modified()?)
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
fn a_symlink_is_refused_and_its_target_untouched() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("target");
    fs::write(&target, "")?;
    let link = dir.path().join("beat");
    symlink(&target, &link)?;
    let failure = touch(&link, fixed()).err().ok_or("expected a failure")?;
    assert!(matches!(failure, HeartbeatError::Io { .. }), "{failure:?}");
    assert_ne!(modified(&target)?, fixed());
    Ok(())
}


#[test]
fn a_fifo_without_a_reader_is_refused_without_blocking() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    mknodat(CWD, &path, FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    let failure = touch(&path, fixed()).err().ok_or("expected a failure")?;
    assert!(matches!(failure, HeartbeatError::Io { .. }), "{failure:?}");
    Ok(())
}


#[test]
fn a_fifo_with_a_reader_is_refused_as_not_regular() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    mknodat(CWD, &path, FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    let reader = File::options().read(true).custom_flags(OFlags::NONBLOCK.bits().try_into()?).open(&path)?;
    let failure = touch(&path, fixed()).err().ok_or("expected a failure")?;
    drop(reader);
    assert_eq!(failure, HeartbeatError::NotRegular);
    Ok(())
}


#[test]
fn a_file_with_two_links_is_refused_and_not_touched() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    fs::write(&path, "")?;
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
    assert_eq!(touch(&path, fixed()).err(), Some(HeartbeatError::NotEmpty));
    assert_eq!(fs::read_to_string(&path)?, "audit line\n");
    Ok(())
}


#[test]
fn a_directory_is_refused() -> TestResult {
    let dir = tempdir()?;
    let failure = touch(dir.path(), fixed()).err().ok_or("expected a failure")?;
    assert!(matches!(failure, HeartbeatError::Io { .. }), "{failure:?}");
    Ok(())
}


#[test]
fn the_judgement_names_each_check() -> TestResult {
    assert_eq!(judge_heartbeat(true, 1, 1, 1, 0), Ok(()));
    assert_eq!(judge_heartbeat(false, 1, 1, 1, 0), Err(HeartbeatError::NotRegular));
    assert_eq!(judge_heartbeat(true, OTHER_USER, 1, 1, 0), Err(HeartbeatError::Owner));
    assert_eq!(judge_heartbeat(true, 1, 1, TWO_LINKS, 0), Err(HeartbeatError::Links));
    assert_eq!(judge_heartbeat(true, 1, 1, 0, 0), Err(HeartbeatError::Links));
    assert_eq!(judge_heartbeat(true, 1, 1, 1, SOME_BYTES), Err(HeartbeatError::NotEmpty));
    Ok(())
}


fn failing_open(_path: &Path) -> io::Result<File> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn failing_inspect(_handle: &File) -> io::Result<Metadata> {
    Err(io::Error::from(io::ErrorKind::TimedOut))
}


fn path_only_open(path: &Path) -> io::Result<File> {
    Ok(File::from(rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?))
}


#[test]
fn an_injected_open_inspection_or_time_failure_is_a_fixed_io_failure() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    fs::write(&path, "")?;
    assert_eq!(
        touch_with(&path, fixed(), failing_open, inspect_handle).err(),
        Some(HeartbeatError::Io {
            kind: io::ErrorKind::PermissionDenied
        })
    );
    assert_eq!(
        touch_with(&path, fixed(), open_heartbeat, failing_inspect).err(),
        Some(HeartbeatError::Io {
            kind: io::ErrorKind::TimedOut
        })
    );
    let failure = touch_with(&path, fixed(), path_only_open, inspect_handle)
        .err()
        .ok_or("expected a failure")?;
    assert!(matches!(failure, HeartbeatError::Io { .. }), "{failure:?}");
    Ok(())
}


#[test]
fn removing_a_stale_file_never_follows_a_symlink() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("target");
    fs::write(&target, "keep")?;
    let link = dir.path().join("beat");
    symlink(&target, &link)?;
    remove_stale(&link)?;
    assert!(!link.exists() && fs::symlink_metadata(&link).is_err());
    assert_eq!(fs::read_to_string(&target)?, "keep");
    Ok(())
}


#[test]
fn removing_an_absent_file_is_fine_and_a_directory_is_a_failure() -> TestResult {
    let dir = tempdir()?;
    remove_stale(&dir.path().join("beat"))?;
    let failure = remove_stale(dir.path()).err().ok_or("expected a failure")?;
    assert!(matches!(failure, HeartbeatError::Io { .. }), "{failure:?}");
    let file = dir.path().join("beat");
    fs::write(&file, "")?;
    remove_stale(&file)?;
    assert!(!file.exists());
    Ok(())
}


#[test]
fn the_path_rules() -> TestResult {
    let other = Path::new("/etc/audit.log");
    assert_eq!(check_heartbeat_path(Path::new("/run/beat"), &[other]), Ok(()));
    assert_eq!(check_heartbeat_path(Path::new("beat"), &[other]), Err("must be an absolute path"));
    let long = format!("/{}", "a".repeat(MAX_HEARTBEAT_PATH_BYTES));
    assert_eq!(check_heartbeat_path(Path::new(&long), &[]), Err("is too long"));
    let exact = format!("/{}", "a".repeat(MAX_HEARTBEAT_PATH_BYTES - 1));
    assert_eq!(check_heartbeat_path(Path::new(&exact), &[]), Ok(()));
    assert!(check_heartbeat_path(other, &[other]).is_err());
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
