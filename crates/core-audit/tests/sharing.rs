#![cfg(not(windows))]

#[path = "support/types.rs"]
mod types;


use core_audit::log::restrict_sharing;
use std::fs::{self, OpenOptions};
use tempfile::tempdir;
use types::TestResult;


#[test]
fn restrict_sharing_is_a_no_op_outside_windows() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("held");
    let renamed = dir.path().join("renamed");
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    restrict_sharing(&mut options);
    let held = options.open(&path)?;
    fs::rename(&path, &renamed)?;
    assert!(renamed.exists());
    drop(held);
    Ok(())
}
