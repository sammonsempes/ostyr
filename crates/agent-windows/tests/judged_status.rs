#![cfg(windows)]

#[path = "common/types.rs"]
mod types;


use agent_windows::dispatch::{REASON_SETTINGS_REFUSED, STATUS_FN};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;
use types::TestResult;


const PROGRAM_DATA: &str = "C:\\ProgramData";


const ICACLS_HOST: &str = "icacls";


const SYSTEM_GRANT: &str = "SYSTEM:F";


const ADMINISTRATORS_GRANT: &str = "Administrators:F";


const DIRECTORY_SYSTEM_GRANT: &str = "SYSTEM:(OI)(CI)F";


const DIRECTORY_ADMINISTRATORS_GRANT: &str = "Administrators:(OI)(CI)F";


const ADMINISTRATORS_OWNER: &str = "*S-1-5-32-544";


const USERS_WRITE_GRANT: &str = "*S-1-5-32-545:W";


const SETTINGS: &str = "audit_file: audit-log\n";


fn icacls(target: &Path, arguments: &[&str]) -> TestResult {
    let status = Command::new(ICACLS_HOST).arg(target).args(arguments).status()?;
    assert!(status.success(), "icacls {arguments:?} failed: {status}");
    Ok(())
}


fn lock_directory(directory: &Path) -> TestResult {
    icacls(
        directory,
        &["/inheritance:r", "/grant:r", DIRECTORY_SYSTEM_GRANT, DIRECTORY_ADMINISTRATORS_GRANT],
    )?;
    icacls(directory, &["/setowner", ADMINISTRATORS_OWNER])
}


fn locked_state() -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let parent = tempfile::Builder::new().prefix("ostyr-status-").tempdir_in(PROGRAM_DATA)?;
    lock_directory(parent.path())?;
    let state = parent.path().join("state");
    std::fs::create_dir(&state)?;
    lock_directory(&state)?;
    let file = state.join("settings.yaml");
    std::fs::write(&file, SETTINGS)?;
    icacls(&file, &["/inheritance:r", "/grant:r", SYSTEM_GRANT, ADMINISTRATORS_GRANT])?;
    icacls(&file, &["/setowner", ADMINISTRATORS_OWNER])?;
    Ok((parent, state))
}


#[test]
fn the_status_read_accepts_an_installer_shaped_settings_file() -> TestResult {
    let (_parent, state) = locked_state()?;
    let status = (STATUS_FN)(&state)?;
    assert!(status.starts_with("isolation=unsupported version="), "{status}");
    Ok(())
}


#[test]
fn the_status_read_refuses_a_settings_file_in_the_user_temporary_directory() -> TestResult {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("settings.yaml"), SETTINGS)?;
    assert_eq!((STATUS_FN)(dir.path()), Err(REASON_SETTINGS_REFUSED));
    Ok(())
}


#[test]
fn the_status_read_refuses_a_user_writable_settings_file_in_a_locked_directory() -> TestResult {
    let (_parent, state) = locked_state()?;
    icacls(&state.join("settings.yaml"), &["/grant", USERS_WRITE_GRANT])?;
    assert_eq!((STATUS_FN)(&state), Err(REASON_SETTINGS_REFUSED));
    Ok(())
}
