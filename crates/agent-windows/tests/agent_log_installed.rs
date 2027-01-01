#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use agent_channel::spool_dirs::accept_any_entries;
use agent_windows::agent_log::{agent_log_path, install_agent_log, CAP_MARKER};
use agent_windows::serve::{
    error_line, exit_code, judged_handle, judged_path, judged_state_directory, JudgedDirectory, ServeError, EXIT_LOG_REFUSED,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use tempfile::tempdir;
use types::TestResult;


const CAP: u64 = 64;


const INSTALLED_EVENTS: u32 = 10;


fn refuse_everything(_paths: &[PathBuf]) -> Result<(), sys_windows::types::DirAclError> {
    Err(sys_windows::types::DirAclError::ReparsePoint {
        path: PathBuf::from("refused-entry"),
    })
}


fn judged(path: &Path) -> Result<JudgedDirectory, Box<dyn std::error::Error>> {
    Ok(judged_state_directory(path)?)
}


#[test]
fn the_installed_log_follows_the_cap_and_a_second_install_is_refused() -> TestResult {
    let root = tempdir()?;
    let state = root.path();
    let held = judged(state)?;
    assert!(matches!(install_agent_log(&held, refuse_everything, CAP), Err(ServeError::LogRefused(_))));
    assert!(!agent_log_path(state).exists());
    let vanished = state.join("vanished");
    fs::create_dir(&vanished)?;
    let gone = judged(&vanished)?;
    fs::remove_dir(&vanished)?;
    assert!(matches!(
        install_agent_log(&gone, accept_any_entries, CAP),
        Err(ServeError::LogRefused(_))
    ));
    assert!(judged_state_directory(&state.join("missing")).is_err());
    let installed = install_agent_log(&held, accept_any_entries, CAP)?;
    (0..INSTALLED_EVENTS).for_each(|round| tracing::info!(round, "a line that fills the log"));
    let text = fs::read_to_string(agent_log_path(state))?;
    assert_eq!(text.matches(CAP_MARKER.trim_end()).count(), 1);
    assert!(text.contains("a line that fills the log"));
    assert_eq!(installed.lost.load(Ordering::SeqCst), 0);
    let second = install_agent_log(&held, accept_any_entries, CAP);
    assert!(matches!(second, Err(ServeError::LogRefused(_))));
    assert!(second
        .as_ref()
        .err()
        .is_some_and(|error| error_line(error).starts_with("cannot open agent.log")));
    assert_eq!(exit_code(&second.map(|_| ())), ExitCode::from(EXIT_LOG_REFUSED));
    Ok(())
}


#[test]
fn a_judged_directory_names_its_path_and_keeps_its_handle() -> TestResult {
    let root = tempdir()?;
    let held = judged(root.path())?;
    assert_eq!(judged_path(&held), root.path());
    assert!(judged_handle(&held).metadata()?.is_dir());
    Ok(())
}
