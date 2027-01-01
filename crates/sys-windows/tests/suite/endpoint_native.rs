use crate::types::TestResult;
use std::path::Path;
use sys_windows::endpoint_judge::SYSTEM_SID;
use sys_windows::endpoint_native::{endpoint_pids, session_of};
use sys_windows::native::token_user_sid;
use sys_windows::types::ProcessError;


const UNUSED_PID: u32 = 4_000_000;


#[test]
fn this_executable_is_an_endpoint_only_when_it_runs_as_system() -> TestResult {
    let image = std::env::current_exe()?;
    let pids = endpoint_pids(&image)?;
    let own = std::process::id();
    assert_eq!(pids.contains(&own), token_user_sid()? == SYSTEM_SID);
    Ok(())
}


#[test]
fn another_path_matches_nothing() -> TestResult {
    let pids = endpoint_pids(Path::new("C:\\Windows\\System32\\no-such-endpoint.exe"))?;
    assert!(pids.is_empty());
    Ok(())
}


#[test]
fn a_path_that_is_not_a_drive_path_is_refused_before_any_walk() -> TestResult {
    assert!(matches!(endpoint_pids(Path::new("\\\\?\\C:\\x.exe")), Err(ProcessError::Image(_))));
    assert!(matches!(endpoint_pids(Path::new("relative.exe")), Err(ProcessError::Image(_))));
    Ok(())
}


#[test]
fn the_session_of_this_process_is_read_and_an_unused_pid_is_an_error() -> TestResult {
    let session = session_of(std::process::id())?;
    assert_eq!(session_of(std::process::id())?, session);
    assert!(matches!(session_of(UNUSED_PID), Err(ProcessError::Windows { .. })));
    Ok(())
}
