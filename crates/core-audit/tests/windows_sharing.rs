#![cfg(windows)]

#[path = "support/types.rs"]
mod types;


use core_audit::log::open_file_log;
use tempfile::tempdir;
use types::TestResult;


#[test]
fn a_held_audit_file_cannot_be_removed_or_renamed_but_opens_again() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("audit-log");
    let moved = dir.path().join("moved");
    let held = open_file_log(&path)?;
    assert!(std::fs::remove_file(&path).is_err());
    assert!(std::fs::rename(&path, &moved).is_err());
    assert!(path.exists());
    assert!(!moved.exists());
    let second = open_file_log(&path)?;
    drop(second);
    drop(held);
    std::fs::rename(&path, &moved)?;
    assert!(moved.exists());
    Ok(())
}
