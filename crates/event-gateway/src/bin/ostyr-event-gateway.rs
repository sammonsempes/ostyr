//! Usage: ostyr-event-gateway <server.yaml> <gateway.yaml>.


use core_config::main_helpers::checked_multi_thread_runtime;
use event_gateway::serve::run_service;
use std::io::{stderr, Write};
use std::process::ExitCode;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run_service(&arguments, checked_multi_thread_runtime) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
