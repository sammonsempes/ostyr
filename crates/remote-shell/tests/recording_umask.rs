#![cfg(unix)]


mod common;


use common::types::TestResult;
use remote_shell::recording_files::{create_recording, open_recording_dir};
use rustix::fs::Mode;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;


const PRIVATE: u32 = 0o700;


const PERMISSIONS: u32 = 0o7777;


const OWNER_ONLY: u32 = 0o600;


const UMASKS: [u32; 3] = [0o000, 0o022, 0o077];


/// Alone in its binary: the umask belongs to the whole process.
#[test]
fn a_recording_is_owner_only_whatever_the_umask() -> TestResult {
    let root = TempDir::new()?;
    fs::set_permissions(root.path(), Permissions::from_mode(PRIVATE))?;
    let dir = open_recording_dir(root.path())?;
    for (number, umask) in UMASKS.iter().enumerate() {
        rustix::process::umask(Mode::from_raw_mode(*umask));
        let file = create_recording(&dir, &format!("{number:032x}"))?;
        assert_eq!(file.metadata()?.permissions().mode() & PERMISSIONS, OWNER_ONLY, "{umask:o}");
    }
    Ok(())
}
