//! Usage: ostyr-rules check <pack-dir>.


use std::io::{stderr, stdout, Write};
use std::process::ExitCode;
use stream_correlation::rules_cli::run_check;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let base = std::env::current_dir()?;
    match run_check(&arguments, &base, &mut stdout()) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
