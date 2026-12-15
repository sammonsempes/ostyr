//! Usage: ostyr-agent-windows <state-dir> <spool> | ostyr-agent-windows service <state-dir> <spool> | ostyr-agent-windows install [--release-keys <file>].


use agent_windows::serve::{dispatch, error_line, exit_code};
use std::io::{stderr, Write};
use std::process::ExitCode;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = dispatch(&arguments);
    let code = exit_code(&result);
    result
        .err()
        .map_or(Ok(code), |error| writeln!(stderr(), "{}", error_line(&error)).map(|()| code))
}
