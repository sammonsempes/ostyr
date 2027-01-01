//! The `ostyr-web-ui` service: logs as JSON on stdout, serves until the interrupt wait resolves.


use crate::error::RuntimeError;
use crate::server::serve_web;
use crate::types::{InterruptWait, RuntimeFn, SignalsFn};
use core_api::types::ServerHandle;
use core_config::main_helpers::runtime_workers;
use std::error::Error;
use std::io;
use std::io::stdout;
use std::path::Path;
use std::time::Duration;
use tokio::runtime::Runtime;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const SHUTDOWN_GRACE_SECONDS: u64 = 5;


const USAGE: &str = "usage: ostyr-web-ui <web-ui.yaml>";


pub async fn stop_on(handle: ServerHandle, wait: InterruptWait) {
    match wait.await {
        Ok(()) => {
            tracing::info!("graceful shutdown");
            handle.graceful_shutdown(Some(Duration::from_secs(SHUTDOWN_GRACE_SECONDS)));
        }
        Err(error) => tracing::error!(%error, "cannot listen for the interrupt signal"),
    }
}


/// Logs the bound address once the server listens, so a caller that asked for port 0 can find it.
pub async fn announce(handle: ServerHandle) {
    let address = handle.listening().await;
    address.iter().for_each(|bound| {
        let text = bound.to_string();
        tracing::info!(address = text, "serving");
    });
}


/// Registers SIGINT and SIGTERM at once, so a signal sent after the call is never lost; the wait resolves on the first.
#[cfg(unix)]
pub fn stop_signals() -> io::Result<InterruptWait> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = interrupt.recv() => Ok(()),
            _ = terminate.recv() => Ok(()),
        }
    }))
}


#[cfg(not(unix))]
pub fn stop_signals() -> io::Result<InterruptWait> {
    Ok(Box::pin(tokio::signal::ctrl_c()))
}


pub async fn run(arguments: &[String], signals: SignalsFn) -> Result<(), Box<dyn Error>> {
    match arguments {
        [path] => {
            let wait = signals()?;
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_writer(BoxMakeWriter::new(stdout))
                .with_max_level(tracing::Level::INFO)
                .finish();
            tracing::subscriber::set_global_default(subscriber)?;
            let handle = ServerHandle::new();
            tokio::spawn(stop_on(handle.clone(), wait));
            tokio::spawn(announce(handle.clone()));
            serve_web(Path::new(path), handle).await?;
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}


/// The service runtime, one worker per core as the default tokio builder; a refused worker is a named error.
pub fn runtime_with(build: RuntimeFn) -> Result<Runtime, RuntimeError> {
    build(runtime_workers()).map_err(RuntimeError::Refused)
}


/// The whole service on a runtime built by `build`.
pub fn run_web_ui(arguments: &[String], signals: SignalsFn, build: RuntimeFn) -> Result<(), Box<dyn Error>> {
    runtime_with(build)?.block_on(run(arguments, signals))
}
