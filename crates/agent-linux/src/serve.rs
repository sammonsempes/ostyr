//! The `ostyr-agent-linux` entry point: arguments, log subscriber, the agent until `SIGTERM`, the totals on stdout.
use crate::app::run_linux;
use crate::error::ServeError;
use crate::model::{EndReason, Totals, AUTHORISED_STOP_EXIT, MAX_POLLS, UPDATE_RESTART_EXIT};
use crate::sensor::run_command;
use crate::types::RuntimeFn;
use crate::update_check::{check_main, mode_of_word, production_check_env, CheckEnv, CheckMode, ROLLBACK_CHECK_WORD};
use agent_channel::types::PauseFuture;
use core_config::main_helpers::runtime_workers;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;


/// The one settings file path; anything else is a usage error.
pub fn parse_args(args: &[String]) -> Result<PathBuf, ServeError> {
    match args {
        [path] => Ok(PathBuf::from(path)),
        _ => Err(ServeError::Usage),
    }
}


/// What the arguments ask for: the service over its settings file, or one run of the `rollback-check` mode over a state directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    Service(PathBuf),
    Check { state_dir: PathBuf, mode: CheckMode },
}


/// Exactly one argument is the service; exactly `rollback-check <absolute state directory> start|timer` is the mode; every other shape is a usage error.
pub fn parse_invocation(args: &[String]) -> Result<Invocation, ServeError> {
    match args {
        [word] if word == ROLLBACK_CHECK_WORD => Err(ServeError::Usage),
        [_path] => parse_args(args).map(Invocation::Service),
        [word, directory, mode] if word == ROLLBACK_CHECK_WORD && plain_absolute(directory) => mode_of_word(mode)
            .map(|parsed| Invocation::Check {
                state_dir: PathBuf::from(directory),
                mode: parsed,
            })
            .ok_or(ServeError::Usage),
        _ => Err(ServeError::Usage),
    }
}


/// An absolute path whose components are all plain names: no trailing slash, empty, `.` or `..` component (a trailing slash defeats `O_NOFOLLOW`).
pub fn plain_absolute(text: &str) -> bool {
    text.starts_with('/') && text.split('/').skip(1).all(|part| !part.is_empty() && part != "." && part != "..")
}


/// The production pause: a real sleep.
pub fn sleep_pause(delay: Duration) -> PauseFuture {
    Box::pin(tokio::time::sleep(delay))
}


pub async fn run_main(path: &Path) -> Result<Totals, ServeError> {
    let totals = run_linux(path, MAX_POLLS, &sleep_pause, run_command).await?;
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


/// `main_exit` over injected output handles and the environment of the `rollback-check` mode.
pub async fn main_exit_with(args: Vec<String>, out: &mut impl Write, err: &mut impl Write, check: &CheckEnv) -> ExitCode {
    let subscriber = tracing_subscriber::fmt().with_writer(io::stderr).with_ansi(false).finish();
    let installed = tracing::subscriber::set_global_default(subscriber).is_ok();
    tracing::debug!(installed, "log subscriber");
    match parse_invocation(&args) {
        Ok(Invocation::Check { state_dir, mode }) => check_main(&state_dir, mode, check, err).await,
        Ok(Invocation::Service(path)) => exit_code(run_main(&path).await, out, err),
        Err(error) => exit_code(Err(error), out, err),
    }
}


/// `main_exit` over injected output handles.
pub async fn main_exit_to(args: Vec<String>, out: &mut impl Write, err: &mut impl Write) -> ExitCode {
    main_exit_with(args, out, err, &production_check_env()).await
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
