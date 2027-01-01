//! Helpers shared by the `main` of every service binary: the stop signals, the exit code and the stderr logging.

use crate::thread::{spawn_job_named, thread_refused};
use crate::types::{BuildOutcome, InterruptWait, JobSpawnFn, ParallelismFn, RuntimeBuildFn, RuntimeWaitFn};
use std::fmt::Display;
use std::io::{self, stderr, Write};
use std::process::ExitCode;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::thread::available_parallelism;
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use tracing::subscriber::{set_global_default, SetGlobalDefaultError};
use tracing::{error, warn};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{fmt, registry};


/// The most worker threads a service may ask for.
pub const MAX_RUNTIME_WORKERS: usize = 64;


/// How long the caller waits for the runtime to be built before it names the failure.
pub const RUNTIME_BUILD_DEADLINE: Duration = Duration::from_secs(30);


const RUNTIME_THREAD: &str = "runtime-build";


/// Completes on `SIGTERM` or `SIGINT`; both handlers are installed when this returns.
#[cfg(unix)]
pub fn stop_signals() -> std::io::Result<InterruptWait> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
    }))
}


/// Completes on the console interrupt.
#[cfg(not(unix))]
pub fn stop_signals() -> std::io::Result<InterruptWait> {
    Ok(Box::pin(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            error!(%error, "cannot listen for the interrupt signal");
        }
    }))
}


/// Writes the failure in `Display` form to `out` and picks the exit code: success without a failure, `special` or failure with one.
pub fn exit_code(failure: Option<&dyn Display>, special: Option<u8>, out: &mut dyn Write) -> std::io::Result<ExitCode> {
    failure.map_or(Ok(ExitCode::SUCCESS), |error| {
        writeln!(out, "{error}").map(|()| special.map_or(ExitCode::FAILURE, ExitCode::from))
    })
}


/// INFO for everything, and nothing at any level from each of `off_targets` (a third-party target is capped `OFF`, never a level).
pub fn log_filter(off_targets: &[&str]) -> Targets {
    off_targets
        .iter()
        .fold(Targets::new().with_default(LevelFilter::INFO), |targets, target| {
            targets.with_target(*target, LevelFilter::OFF)
        })
}


/// Logs to stderr without colour through `log_filter`; `log` records are not bridged. Fails when a global default exists already.
pub fn install_logging(off_targets: &[&str]) -> Result<(), SetGlobalDefaultError> {
    set_global_default(
        registry()
            .with(fmt::layer().with_writer(stderr).with_ansi(false))
            .with(log_filter(off_targets)),
    )
}


/// The production build: a multi-thread runtime with all drivers.
pub fn build_multi_thread(workers: usize) -> BuildOutcome {
    Builder::new_multi_thread().worker_threads(workers).enable_all().build()
}


/// The worker count of a service: the available parallelism clamped to `1..=MAX_RUNTIME_WORKERS`; an unreadable count is logged and gives 1.
pub fn runtime_workers() -> usize {
    runtime_workers_from(available_parallelism)
}


/// `runtime_workers` over an injected parallelism read, so that its failure can be tested.
pub fn runtime_workers_from(read: ParallelismFn) -> usize {
    read().map_or_else(
        |error| {
            warn!(%error, "cannot read the available parallelism, using one worker");
            1
        },
        |count| count.get().clamp(1, MAX_RUNTIME_WORKERS),
    )
}


/// The multi-thread runtime of a service; a refused worker is an error the caller returns to `main`, never a hang.
pub fn checked_multi_thread_runtime(workers: usize) -> io::Result<Runtime> {
    checked_multi_thread_runtime_with(
        workers,
        spawn_job_named,
        build_multi_thread,
        Receiver::recv_timeout,
        RUNTIME_BUILD_DEADLINE,
    )
}


/// Builds on a named thread and waits at most `deadline`: tokio panics on a refused worker and the unwinding build then hangs, so it is never joined.
pub fn checked_multi_thread_runtime_with(
    workers: usize,
    spawn: JobSpawnFn,
    build: RuntimeBuildFn,
    wait: RuntimeWaitFn,
    deadline: Duration,
) -> io::Result<Runtime> {
    if (1..=MAX_RUNTIME_WORKERS).contains(&workers) {
        build_off_thread(workers, spawn, build, wait, deadline)
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "the runtime worker count is out of range"))
    }
}


/// Starts the build thread (its handle is detached, never joined) and turns the wait into the runtime or a named error.
pub fn build_off_thread(workers: usize, spawn: JobSpawnFn, build: RuntimeBuildFn, wait: RuntimeWaitFn, deadline: Duration) -> io::Result<Runtime> {
    let (sender, receiver) = channel::<BuildOutcome>();
    let job = Box::new(move || note_sent(sender.send(build(workers)).is_ok()));
    spawn(RUNTIME_THREAD, job).map_err(|refused| {
        let kind = refused.kind();
        io::Error::new(kind, thread_refused(RUNTIME_THREAD, refused))
    })?;
    wait(&receiver, deadline).map_err(wait_failure)?.map_err(build_failure)
}


/// A runtime built after the caller gave up is dropped by the build thread; that is logged.
pub fn note_sent(delivered: bool) {
    if !delivered {
        warn!("the runtime was built after the caller stopped waiting");
    }
}


/// The error of a wait that gave no answer: the build panicked, or did not finish in time.
pub fn wait_failure(failure: RecvTimeoutError) -> io::Error {
    match failure {
        RecvTimeoutError::Disconnected => io::Error::other("runtime build failed"),
        RecvTimeoutError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "runtime build did not finish"),
    }
}


/// The error of a build that failed: its kind is kept, its text is fixed, the OS number is logged once.
pub fn build_failure(failure: io::Error) -> io::Error {
    let kind = failure.kind();
    let code = failure.raw_os_error();
    error!(?kind, ?code, "the runtime could not be built");
    io::Error::new(kind, "the runtime could not be built")
}
