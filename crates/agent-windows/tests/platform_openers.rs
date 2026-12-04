#![cfg(windows)]

#[path = "common/types.rs"]
mod types;


use agent_windows::agent_file::platform_openers;
use std::path::{Path, PathBuf};
use std::process::Command;
use sys_windows::types::DirAclError;
use tempfile::TempDir;
use types::TestResult;


const PROGRAM_DATA: &str = "C:\\ProgramData";


const ICACLS_HOST: &str = "icacls";


const SYSTEM_GRANT: &str = "SYSTEM:F";


const ADMINISTRATORS_GRANT: &str = "Administrators:F";


const DIRECTORY_SYSTEM_GRANT: &str = "SYSTEM:(OI)(CI)F";


const DIRECTORY_ADMINISTRATORS_GRANT: &str = "Administrators:(OI)(CI)F";


const ADMINISTRATORS_OWNER: &str = "*S-1-5-32-544";


const USERS_READ_GRANT: &str = "*S-1-5-32-545:R";


const USERS_WRITE_GRANT: &str = "*S-1-5-32-545:W";


const KEY_BYTES: &[u8] = b"-----BEGIN PRIVATE KEY-----\n";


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


fn locked_file(name: &str) -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let parent = tempfile::Builder::new().prefix("ostyr-openers-").tempdir_in(PROGRAM_DATA)?;
    lock_directory(parent.path())?;
    let leaf = parent.path().join("state");
    std::fs::create_dir(&leaf)?;
    lock_directory(&leaf)?;
    let file = leaf.join(name);
    std::fs::write(&file, KEY_BYTES)?;
    icacls(&file, &["/inheritance:r", "/grant:r", SYSTEM_GRANT, ADMINISTRATORS_GRANT])?;
    icacls(&file, &["/setowner", ADMINISTRATORS_OWNER])?;
    Ok((parent, file))
}


#[test]
fn both_platform_opens_accept_an_installer_shaped_file() -> TestResult {
    let (_parent, file) = locked_file("agent.key")?;
    (platform_openers().trusted)(&file)?;
    (platform_openers().secret)(&file)?;
    Ok(())
}


#[test]
fn the_trusted_open_refuses_a_file_in_the_user_temporary_directory() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("agent.yaml");
    std::fs::write(&file, KEY_BYTES)?;
    let verdict = (platform_openers().trusted)(&file).map(drop);
    assert!(verdict.is_err(), "{verdict:?}");
    Ok(())
}


#[test]
fn the_trusted_open_refuses_a_user_writable_file_in_a_locked_directory() -> TestResult {
    let (_parent, file) = locked_file("agent.yaml")?;
    icacls(&file, &["/grant", USERS_WRITE_GRANT])?;
    let verdict = (platform_openers().trusted)(&file).map(drop);
    assert!(matches!(verdict, Err(DirAclError::UntrustedAce { .. })), "{verdict:?}");
    Ok(())
}


#[test]
fn the_secret_open_refuses_a_key_users_can_read_where_the_trusted_open_accepts_it() -> TestResult {
    let (_parent, file) = locked_file("agent.key")?;
    icacls(&file, &["/grant", USERS_READ_GRANT])?;
    (platform_openers().trusted)(&file)?;
    let verdict = (platform_openers().secret)(&file).map(drop);
    assert!(matches!(verdict, Err(DirAclError::UntrustedRead { .. })), "{verdict:?}");
    Ok(())
}
