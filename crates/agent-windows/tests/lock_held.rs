#![cfg(windows)]


#[path = "common/types.rs"]
mod types;


use agent_windows::lock::{lock_path, take_lock, LockError};
use std::fs;
use tempfile::tempdir;
use types::TestResult;


#[test]
fn a_held_lock_file_can_be_neither_removed_nor_renamed_and_a_second_taker_is_agent_running() -> TestResult {
    let root = tempdir()?;
    let held = take_lock(root.path())?;
    let path = lock_path(root.path());
    assert!(fs::remove_file(&path).is_err(), "the held lock file was removed");
    assert!(
        fs::rename(&path, root.path().join("moved.lock")).is_err(),
        "the held lock file was renamed"
    );
    let second = take_lock(root.path()).err().ok_or("two holders")?;
    assert!(matches!(second, LockError::AgentRunning), "{second:?}");
    drop(held);
    fs::remove_file(&path)?;
    Ok(())
}
