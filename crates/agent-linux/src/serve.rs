//! The `ostyr-agent-linux` entry point: arguments, log subscriber, the agent until `SIGTERM`, the totals on stdout.
use crate::app::run_linux;
use crate::error::ServeError;
use crate::model::{EndReason, Totals, AUTHORISED_STOP_EXIT, MAX_POLLS, UPDATE_RESTART_EXIT};
use crate::sensor::run_command;
use crate::types::RuntimeFn;
use agent_channel::types::PauseFuture;
use core_config::main_helpers::runtime_workers;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;


/// The one settings file path; anything else is a usage error.
pub fn parse_args(args: &[String]) -> Result<PathBuf, ServeError> {
    match args {
        [path] => Ok(PathBuf::from(path)),
        _ => Err(ServeError::Usage),
    }
}


/// The production pause: a real sleep.
pub fn sleep_pause(delay: Duration) -> PauseFuture {
    Box::pin(tokio::time::sleep(delay))
}


pub async fn run_main(args: &[String]) -> Result<Totals, ServeError> {
    let path = parse_args(args)?;
    let totals = run_linux(&path, MAX_POLLS, &sleep_pause, run_command).await?;
    Ok(totals)
}


/// Writes the totals of a clean end to `out` and the one-line error of any other to `err`; a failed write is logged and fails the exit, except after an authorised stop (`AUTHORISED_STOP_EXIT`) or an update restart (`UPDATE_RESTART_EXIT`), which always exit with their own status.
pub fn exit_code(result: Result<Totals, ServeError>, out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let written = match &result {
        Ok(totals) => writeln!(out, "{totals:?}"),
        Err(error) => writeln!(err, "ostyr-agent-linux: {error}"),
    };
    let write_failed = written
        .as_ref()
        .err()
        .inspect(|error| tracing::error!(%error, "final line not written"))
        .is_some();
    let ended = result.as_ref().map_or(EndReason::None, |totals| totals.end);
    ExitCode::from(match ended {
        EndReason::Stop => AUTHORISED_STOP_EXIT,
        EndReason::Update => UPDATE_RESTART_EXIT,
        EndReason::None => u8::from(result.is_err() || write_failed),
    })
}


/// `main_exit` over injected output handles.
pub async fn main_exit_to(args: Vec<String>, out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    let subscriber = tracing_subscriber::fmt().with_writer(io::stderr).finish();
    let installed = tracing::subscriber::set_global_default(subscriber).is_ok();
    tracing::debug!(installed, "log subscriber");
    let result = run_main(&args).await;
    exit_code(result, out, err)
}


pub async fn main_exit(args: Vec<String>) -> ExitCode {
    main_exit_to(args, &mut io::stdout(), &mut io::stderr()).await
}


/// The whole service on a runtime built by `build` with the available parallelism; a refused worker is one line on `err` and a failure exit, never a hang.
pub fn run_service(args: Vec<String>, build: RuntimeFn, out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    match build(runtime_workers()) {
        Ok(runtime) => runtime.block_on(main_exit_to(args, out, err)),
        Err(error) => exit_code(Err(ServeError::Runtime(error)), out, err),
    }
}
