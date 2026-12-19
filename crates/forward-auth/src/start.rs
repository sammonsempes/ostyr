//! The entry point of the binary: the runtime is built through the checked helper, so a refused worker is a named exit.

use crate::serve::run_service;
use crate::serve_error::StartError;
use crate::types::{RuntimeFn, StopFn};
use core_config::main_helpers::{exit_code, runtime_workers, stop_signals};
use std::io::{Result as IoResult, Write};
use std::process::ExitCode;


/// Builds the runtime with `build` and runs the service on it; a refused runtime is written to `err` and exits 1.
pub fn run_main(arguments: &[String], build: RuntimeFn, err: &mut dyn Write) -> IoResult<ExitCode> {
    match build(runtime_workers()) {
        Ok(runtime) => runtime.block_on(dispatch(arguments, err, stop_signals)),
        Err(source) => exit_code(Some(&StartError::Runtime(source)), None, err),
    }
}


/// Runs the service until `stop` resolves; a stop that cannot be registered is written to `err` and exits 1.
pub async fn dispatch(arguments: &[String], err: &mut dyn Write, stop: StopFn) -> IoResult<ExitCode> {
    match stop() {
        Ok(wait) => {
            let result = run_service(arguments, wait).await;
            exit_code(result.as_ref().err().map(|error| error as &dyn std::fmt::Display), None, err)
        }
        Err(error) => exit_code(Some(&error), None, err),
    }
}
