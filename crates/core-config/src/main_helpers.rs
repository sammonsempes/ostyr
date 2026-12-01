//! Helpers shared by the `main` of every service binary: the stop signals, the exit code and the stderr logging.

use crate::types::InterruptWait;
use std::fmt::Display;
use std::io::{stderr, Write};
use std::process::ExitCode;
#[cfg(not(unix))]
use tracing::error;
use tracing::subscriber::{set_global_default, SetGlobalDefaultError};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{fmt, registry};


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
