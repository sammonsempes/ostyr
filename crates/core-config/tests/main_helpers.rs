#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_config::main_helpers::{exit_code, install_logging, log_filter, stop_signals};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::low_level::raise;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;
use tracing::Level;
use types::TestResult;


const HANG_GUARD: Duration = Duration::from_secs(60);


const SPECIAL_CODE: u8 = 3;


const LEVELS: [Level; 5] = [Level::ERROR, Level::WARN, Level::INFO, Level::DEBUG, Level::TRACE];


struct Refusing;


impl Write for Refusing {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[tokio::test]
async fn sigterm_then_sigint_each_resolve_the_wait() -> TestResult {
    let first = stop_signals()?;
    raise(SIGTERM)?;
    tokio::time::timeout(HANG_GUARD, first).await?;
    let second = stop_signals()?;
    raise(SIGINT)?;
    tokio::time::timeout(HANG_GUARD, second).await?;
    Ok(())
}


#[test]
fn a_listed_target_logs_nothing_at_any_level() -> TestResult {
    let targets = log_filter(&["noisy_crate"]);
    assert!(LEVELS.iter().all(|level| !targets.would_enable("noisy_crate", level)));
    assert!(LEVELS.iter().all(|level| !targets.would_enable("noisy_crate::inner", level)));
    assert!(targets.would_enable("other", &Level::INFO));
    assert!(!targets.would_enable("other", &Level::DEBUG));
    Ok(())
}


#[test]
fn an_empty_list_caps_nothing() -> TestResult {
    assert!(log_filter(&[]).would_enable("noisy_crate", &Level::ERROR));
    Ok(())
}


#[test]
fn the_global_logging_installs_once() -> TestResult {
    assert!(install_logging(&["noisy_crate"]).is_ok());
    assert!(install_logging(&[]).is_err());
    Ok(())
}


#[test]
fn the_exit_code_reports_the_failure_and_picks_the_code() -> TestResult {
    let mut out = Vec::new();
    assert_eq!(exit_code(None, Some(SPECIAL_CODE), &mut out)?, ExitCode::SUCCESS);
    assert!(out.is_empty());
    assert_eq!(exit_code(Some(&"boom"), None, &mut out)?, ExitCode::FAILURE);
    assert_eq!(exit_code(Some(&"cap"), Some(SPECIAL_CODE), &mut out)?, ExitCode::from(SPECIAL_CODE));
    assert_eq!(String::from_utf8(out)?, "boom\ncap\n");
    Ok(())
}


#[test]
fn a_failing_output_is_an_error() -> TestResult {
    assert!(exit_code(Some(&"boom"), None, &mut Refusing).is_err());
    Ok(())
}
