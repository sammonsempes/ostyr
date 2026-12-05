#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use agent_windows::lock::{lock_path, open_lock_file, take_lock, take_lock_with, try_lock_exclusive, LockError, LOCK_FILE_NAME};
use std::fs::{File, TryLockError};
use std::io::ErrorKind;
use std::path::Path;
use tempfile::tempdir;
use types::TestResult;


fn denied(_path: &Path) -> std::io::Result<File> {
    Err(std::io::Error::from(ErrorKind::PermissionDenied))
}


fn broken(_path: &Path) -> std::io::Result<File> {
    Err(std::io::Error::other("disk"))
}


fn lock_fails(_file: &File) -> Result<(), TryLockError> {
    Err(TryLockError::Error(std::io::Error::other("lock")))
}


#[test]
fn the_lock_is_one_const_file_in_the_state_directory() -> TestResult {
    assert_eq!(LOCK_FILE_NAME, "agent.lock");
    assert_eq!(lock_path(Path::new("state")), Path::new("state").join("agent.lock"));
    Ok(())
}


#[test]
fn a_second_taker_is_agent_running_until_the_first_lets_go_and_the_file_is_kept() -> TestResult {
    let root = tempdir()?;
    let first = take_lock(root.path())?;
    let second = take_lock(root.path()).err().ok_or("two holders")?;
    assert!(matches!(second, LockError::AgentRunning), "{second:?}");
    assert_eq!(second.to_string(), "agent_running");
    drop(first);
    take_lock(root.path())?;
    assert!(lock_path(root.path()).is_file());
    Ok(())
}


#[test]
fn an_access_refusal_is_not_elevated_and_another_open_error_is_io() -> TestResult {
    let path = Path::new("agent.lock");
    let refused = take_lock_with(path, denied, try_lock_exclusive).err().ok_or("opened")?;
    assert!(matches!(refused, LockError::NotElevated(_)), "{refused:?}");
    assert!(std::error::Error::source(&refused).is_some());
    let failed = take_lock_with(path, broken, try_lock_exclusive).err().ok_or("opened")?;
    assert!(matches!(failed, LockError::Io(_)), "{failed:?}");
    Ok(())
}


#[test]
fn a_lock_call_that_fails_for_another_reason_is_io_and_not_agent_running() -> TestResult {
    let root = tempdir()?;
    let failed = take_lock_with(&lock_path(root.path()), open_lock_file, lock_fails)
        .err()
        .ok_or("locked")?;
    assert!(matches!(failed, LockError::Io(_)), "{failed:?}");
    Ok(())
}
