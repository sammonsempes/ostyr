#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use types::TestResult;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-posture");


fn settings_file() -> Result<(tempfile::TempDir, PathBuf), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let file = directory.path().join("posture.yaml");
    std::fs::write(&file, "tenant: lab\n")?;
    Ok((directory, file))
}


fn run_with(arguments: &[&std::path::Path]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(PROGRAM)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()?)
}


fn refused_with(output: &Output, marker: &str) -> TestResult {
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!output.status.success(), "{text}");
    assert!(text.contains(marker), "{text}");
    Ok(())
}


#[test]
fn a_command_line_other_than_one_settings_file_prints_the_usage() -> TestResult {
    refused_with(&run_with(&[])?, "usage: ostyr-posture <settings.yaml>")?;
    let (_directory, file) = settings_file()?;
    refused_with(&run_with(&[&file, &file])?, "usage: ostyr-posture <settings.yaml>")
}


#[test]
fn a_root_process_is_refused_before_anything_is_read() -> TestResult {
    let (directory, file) = settings_file()?;
    if rustix::process::geteuid().is_root() {
        refused_with(&run_with(&[&file])?, "user id 0")?;
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 1, "a refused process wrote a file");
    }
    Ok(())
}
