//! The entry point of the binary: the runtime is built through the checked helper, so a refused worker is a named exit.

use crate::cli::{finish_code, run};
use crate::error::StartError;
use crate::serve::{is_serve, run_service};
use crate::types::RuntimeFn;
use core_config::main_helpers::{exit_code, runtime_workers, stop_signals};
use std::io::{Result as IoResult, Write};
use std::process::ExitCode;


/// Builds the runtime with `build` and runs the command on it; a refused runtime is written to `err` and exits 1.
pub fn run_main<Out: Write, Err: Write>(arguments: &[String], build: RuntimeFn, out: &mut Out, err: &mut Err) -> IoResult<ExitCode> {
    match build(runtime_workers()) {
        Ok(runtime) => runtime.block_on(dispatch(arguments, out, err)),
        Err(source) => exit_code(Some(&StartError::Runtime(source)), None, err),
    }
}


/// `serve` runs the service, anything else the issue command.
pub async fn dispatch<Out: Write, Err: Write>(arguments: &[String], out: &mut Out, err: &mut Err) -> IoResult<ExitCode> {
    if is_serve(arguments) {
        let result = run_service(arguments, stop_signals()?).await;
        exit_code(result.as_ref().err().map(|error| error as &dyn std::fmt::Display), None, err)
    } else {
        let result = run(arguments, out).await;
        finish_code(result, err).map(ExitCode::from)
    }
}
