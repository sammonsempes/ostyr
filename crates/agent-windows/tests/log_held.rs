#![cfg(windows)]


#[path = "common/types.rs"]
mod types;


use agent_windows::agent_log::{open_append, open_rotated};
use agent_windows::release::{open_existing_audit_file, RELEASE_OPENS};
use agent_windows::serve::CREATING_OPENS;
use std::fs;
use std::io::Read;
use tempfile::tempdir;
use types::TestResult;


const CAP: u64 = 16;


#[test]
fn a_held_agent_log_can_be_neither_removed_nor_renamed_but_still_read() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join("agent.log");
    let held = open_append(&path)?;
    assert!(fs::remove_file(&path).is_err(), "the held log was removed");
    assert!(fs::rename(&path, root.path().join("moved.log")).is_err(), "the held log was renamed");
    let mut text = String::new();
    fs::File::open(&path)?.read_to_string(&mut text)?;
    assert!(text.is_empty());
    drop(held);
    fs::remove_file(&path)?;
    Ok(())
}


#[test]
fn a_log_at_the_cap_rotates_when_no_handle_is_held() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join("agent.log");
    let previous = root.path().join("agent.log.1");
    fs::write(&path, vec![b'x'; usize::try_from(CAP)?])?;
    let fresh = open_rotated(&path, &previous, CAP)?;
    assert_eq!(fs::read(&previous)?.len(), usize::try_from(CAP)?);
    assert!(fs::remove_file(&path).is_err(), "the fresh log was removed");
    drop(fresh);
    Ok(())
}


#[test]
fn a_held_audit_file_can_be_neither_removed_nor_renamed() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join("audit-log");
    drop((CREATING_OPENS.audit)(&path)?);
    let held = open_existing_audit_file(&path)?;
    assert!(fs::remove_file(&path).is_err(), "the held audit file was removed");
    assert!(fs::rename(&path, root.path().join("moved")).is_err(), "the held audit file was renamed");
    drop(held);
    let release = (RELEASE_OPENS.audit)(&path)?;
    assert!(fs::remove_file(&path).is_err(), "the release hook audit file was removed");
    drop(release);
    let service = (CREATING_OPENS.audit)(&path)?;
    assert!(
        fs::rename(&path, root.path().join("moved")).is_err(),
        "the service hook audit file was renamed"
    );
    drop(service);
    fs::remove_file(&path)?;
    Ok(())
}
