//! The binary's entry point: a runtime built by an injected checked builder, then the command or the service.

use crate::cli::{is_command, run_cli};
use crate::error::RuntimeError;
use crate::serve::{finish_code, interrupt_wait, run_service};
use crate::types::RuntimeFn;
use core_config::main_helpers::{checked_multi_thread_runtime, runtime_workers};
use std::io::Write;
use tokio::runtime::Runtime;


/// The runtime of the process: a refused worker is a named error, never a hang.
pub fn runtime_with(build: RuntimeFn, workers: usize) -> Result<Runtime, RuntimeError> {
    build(workers).map_err(RuntimeError)
}


/// The exit code of the binary: 1 with the named runtime error on `err` when no worker could start, else the command or the service.
pub fn run_binary(arguments: &[String], build: RuntimeFn, workers: usize, (out, err): (&mut dyn Write, &mut dyn Write)) -> std::io::Result<u8> {
    match runtime_with(build, workers) {
        Ok(runtime) => runtime.block_on(dispatch(arguments, out, err)),
        Err(refused) => writeln!(err, "{refused}").map(|()| 1),
    }
}


/// The production entry: the core-config checked builder with the available parallelism.
pub fn run_production(arguments: &[String], (out, err): (&mut dyn Write, &mut dyn Write)) -> std::io::Result<u8> {
    run_binary(arguments, checked_multi_thread_runtime, runtime_workers(), (out, err))
}


/// Command mode or service mode, as the arguments say.
pub async fn dispatch(arguments: &[String], out: &mut dyn Write, err: &mut dyn Write) -> std::io::Result<u8> {
    if is_command(arguments) {
        run_cli(arguments, (out, err)).await
    } else {
        let result = run_service(arguments, interrupt_wait()).await;
        finish_code(result, err)
    }
}
