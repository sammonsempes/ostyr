#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::isolate::CHILD_ARGUMENT;
use std::fs::OpenOptions;
use std::process::{Command, Output, Stdio};
use types::TestResult;


const EXIT_USAGE: i32 = 2;


const EXIT_CHILD_FAILED: i32 = 4;


const HANG_MILLIS: &str = "3600000";


const DEADLINE_MILLIS: &str = "1000";


fn run(arguments: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_ad_export"))
        .args(arguments)
        .stdin(Stdio::null())
        .output()
}


fn line(arguments: &[&str]) -> Result<(Option<i32>, String), Box<dyn std::error::Error>> {
    let output = run(arguments)?;
    Ok((output.status.code(), String::from_utf8(output.stdout)?))
}


#[test]
fn the_binary_runs_each_hook_in_its_own_child() -> TestResult {
    assert_eq!(line(&["echo", "hello"])?, (Some(0), "ok hello\n".to_owned()));
    assert_eq!(line(&["overflow"])?, (Some(1), "child_failed\n".to_owned()));
    assert_eq!(line(&["memory", "1073741824"])?, (Some(1), "child_failed\n".to_owned()));
    assert_eq!(line(&["hang", HANG_MILLIS, DEADLINE_MILLIS])?, (Some(1), "timeout\n".to_owned()));
    assert_eq!(line(&["echo", "again"])?, (Some(0), "ok again\n".to_owned()));
    Ok(())
}


#[test]
fn the_binary_prints_the_usage_for_a_bad_command_line() -> TestResult {
    let (code, text) = line(&["nothing"])?;
    assert_eq!(code, Some(EXIT_USAGE));
    assert!(text.starts_with("usage:"));
    assert_eq!(line(&[])?.0, Some(EXIT_USAGE));
    Ok(())
}


#[test]
fn the_binary_is_a_child_with_the_child_argument() -> TestResult {
    let (code, text) = line(&[CHILD_ARGUMENT])?;
    assert_eq!(code, Some(EXIT_CHILD_FAILED));
    assert!(text.is_empty());
    Ok(())
}


#[test]
fn a_refused_write_of_the_outcome_stops_the_binary() -> TestResult {
    let full = OpenOptions::new().write(true).open("/dev/full")?;
    let status = Command::new(env!("CARGO_BIN_EXE_ad_export"))
        .arg("echo")
        .stdin(Stdio::null())
        .stdout(full)
        .status()?;
    assert_eq!(status.code(), Some(1));
    Ok(())
}


#[test]
fn the_service_binary_is_a_child_with_the_child_argument_and_refuses_a_bad_command_line() -> TestResult {
    let child = Command::new(env!("CARGO_BIN_EXE_ostyr-ad-export"))
        .arg(CHILD_ARGUMENT)
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(child.status.code(), Some(EXIT_CHILD_FAILED));
    let usage = Command::new(env!("CARGO_BIN_EXE_ostyr-ad-export")).stdin(Stdio::null()).output()?;
    assert_eq!(usage.status.code(), Some(EXIT_USAGE));
    assert!(String::from_utf8(usage.stderr)?.contains("usage: ostyr-ad-export"));
    let missing = Command::new(env!("CARGO_BIN_EXE_ostyr-ad-export"))
        .arg("/nonexistent/settings.yaml")
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8(missing.stderr)?.contains("the exporter stopped"));
    Ok(())
}
