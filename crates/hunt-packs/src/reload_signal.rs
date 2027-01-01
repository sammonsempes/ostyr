use crate::settings::HuntSettings;
#[cfg(not(unix))]
use crate::types::NoReload;
use crate::types::{EarlyReload, ReloadGuard, SpawnFn, StopFn};
use core_config::reload::ReloadEngine;
use std::io;
use std::sync::Arc;
use thiserror::Error;
use tokio::task::spawn_blocking;
#[cfg(unix)]
use tracing::error;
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


/// The reload thread was refused at the start: the source keeps the kind and a fixed text, never OS text.
#[derive(Debug, Error)]
#[error("the reload thread could not be started")]
pub struct ReloadStartError(#[source] pub io::Error);


/// The production spawn of the reload thread: a fixed name, a refusal is an error.
#[cfg(unix)]
pub const RELOAD_SPAWN: SpawnFn = core_config::signal::spawn_named;


#[cfg(not(unix))]
pub const RELOAD_SPAWN: SpawnFn = no_spawn;


#[cfg(not(unix))]
pub fn no_spawn() {}


/// Hands the early stream to the reload thread: the signals queued since `early_reload` are handled now. A refusal leaves no handler registered.
#[cfg(unix)]
pub fn spawn_reload(early: EarlyReload, engine: &Arc<ReloadEngine<HuntSettings>>, spawn: SpawnFn) -> Result<ReloadGuard, ReloadStartError> {
    core_config::signal::start_reload_thread(early.reload, Arc::clone(engine), spawn).map_err(|refused| {
        let thread = core_config::signal::RELOAD_THREAD_NAME;
        error!(thread, "the reload thread was refused");
        ReloadStartError(refused)
    })
}


#[cfg(not(unix))]
pub fn spawn_reload(_early: EarlyReload, _engine: &Arc<ReloadEngine<HuntSettings>>, _spawn: SpawnFn) -> Result<ReloadGuard, ReloadStartError> {
    Ok(NoReload)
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
