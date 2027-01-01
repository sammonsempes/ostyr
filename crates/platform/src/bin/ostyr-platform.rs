//! Usage: ostyr-platform <module.yaml>; with the phishing child argument it runs one isolated triage instead.


use core_config::main_helpers::checked_multi_thread_runtime;
#[cfg(unix)]
use platform::phishing::{child_requested, run_child};
#[cfg(windows)]
use platform::phishing_unsupported::{child_requested, run_child};
use platform::serve::serve_with;
use std::io::{stderr, Write};
use std::process::ExitCode;


fn serve(arguments: &[String]) -> std::io::Result<ExitCode> {
    match serve_with(arguments, checked_multi_thread_runtime) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if child_requested(&arguments) {
        Ok(run_child())
    } else {
        serve(&arguments)
    }
}
