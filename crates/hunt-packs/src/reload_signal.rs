use crate::settings::HuntSettings;
#[cfg(not(unix))]
use crate::types::NoReload;
use crate::types::{EarlyReload, ReloadGuard, StopFn};
use core_config::reload::ReloadEngine;
use std::io;
use std::sync::Arc;
use tokio::task::spawn_blocking;
use tracing::{info, warn};


/// Registers SIGHUP now, so a reload signal during the start is queued and never kills the process: call it first, before any read.
#[cfg(unix)]
pub fn early_reload() -> io::Result<EarlyReload> {
    core_config::signal::early_signals()
}


#[cfg(not(unix))]
pub fn early_reload() -> io::Result<EarlyReload> {
    Ok(NoReload)
}


/// Hands the early stream to the reload thread: the signals queued since `early_reload` are handled now.
#[cfg(unix)]
pub fn spawn_reload(early: EarlyReload, engine: &Arc<ReloadEngine<HuntSettings>>) -> ReloadGuard {
    core_config::signal::reload_on_stream(early.reload, Arc::clone(engine))
}


#[cfg(not(unix))]
pub fn spawn_reload(_early: EarlyReload, _engine: &Arc<ReloadEngine<HuntSettings>>) -> ReloadGuard {
    NoReload
}


#[cfg(unix)]
pub fn stop_reload_thread(guard: ReloadGuard) -> bool {
    core_config::signal::stop_signals(guard)
}


#[cfg(not(unix))]
pub fn stop_reload_thread(_guard: ReloadGuard) -> bool {
    true
}


/// Stops the reload thread off the async workers; a reload in flight finishes its audit first. Logged, never silent.
pub async fn stop_reload(guard: ReloadGuard, stop: StopFn) -> bool {
    let joined = spawn_blocking(move || stop(guard)).await;
    let clean = joined.as_ref().is_ok_and(|ended| *ended);
    match joined {
        Ok(_) => info!(clean, "reload thread stopped"),
        Err(error) => warn!(%error, "reload thread stop task failed"),
    }
    clean
}
