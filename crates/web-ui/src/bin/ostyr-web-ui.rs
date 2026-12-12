//! Usage: ostyr-web-ui <web-ui.yaml>.


use core_config::main_helpers::checked_multi_thread_runtime;
use std::io::{stderr, Write};
use std::process::ExitCode;
use web_ui::serve::run_web_ui;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run_web_ui(&arguments, Box::pin(tokio::signal::ctrl_c()), checked_multi_thread_runtime) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
