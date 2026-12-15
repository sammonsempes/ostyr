#![cfg(windows)]

#[path = "common/types.rs"]
mod types;


use agent_windows::desktop_switch::{read_switch_judged, switch_path, SwitchVerdict};
use std::path::Path;
use std::process::Command;
use types::TestResult;


const PROGRAM_DATA: &str = "C:\\ProgramData";


const ENABLED_BYTES: &[u8] = b"enabled: true\n";


const USERS_WRITE_GRANT: &str = "*S-1-5-32-545:W";


const SYSTEM_GRANT: &str = "SYSTEM:(OI)(CI)F";


const ADMINISTRATORS_GRANT: &str = "Administrators:(OI)(CI)F";


const ADMINISTRATORS_OWNER: &str = "*S-1-5-32-544";


fn icacls(target: &Path, arguments: &[&str]) -> TestResult {
    let status = Command::new("icacls").arg(target).args(arguments).status()?;
    assert!(status.success(), "icacls {arguments:?} failed: {status}");
    Ok(())
}


fn lock(target: &Path) -> TestResult {
    icacls(target, &["/inheritance:r", "/grant:r", SYSTEM_GRANT, ADMINISTRATORS_GRANT])?;
    icacls(target, &["/setowner", ADMINISTRATORS_OWNER])
}


#[test]
fn a_valid_switch_in_the_user_temporary_directory_is_refused_by_the_judge_never_enabled() -> TestResult {
    let directory = tempfile::tempdir()?;
    std::fs::write(switch_path(directory.path()), ENABLED_BYTES)?;
    assert_eq!(read_switch_judged(directory.path()), SwitchVerdict::Refused);
    Ok(())
}


#[test]
fn a_users_writable_switch_in_a_locked_directory_is_refused() -> TestResult {
    let parent = tempfile::Builder::new().prefix("ostyr-switch-").tempdir_in(PROGRAM_DATA)?;
    lock(parent.path())?;
    let state = parent.path().join("state");
    std::fs::create_dir(&state)?;
    lock(&state)?;
    let file = switch_path(&state);
    std::fs::write(&file, ENABLED_BYTES)?;
    icacls(&file, &["/inheritance:r", "/grant:r", "SYSTEM:F", "Administrators:F"])?;
    icacls(&file, &["/setowner", ADMINISTRATORS_OWNER])?;
    assert_eq!(read_switch_judged(&state), SwitchVerdict::Enabled);
    icacls(&file, &["/grant", USERS_WRITE_GRANT])?;
    assert_eq!(read_switch_judged(&state), SwitchVerdict::Refused);
    Ok(())
}
