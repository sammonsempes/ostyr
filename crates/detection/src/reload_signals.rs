//! SIGHUP reload threads of the service engines: registered before any read, stopped explicitly after the watchers (the T945 adopter rules).

#[cfg(not(unix))]
use crate::types::NoReload;
use crate::types::{EarlyReload, ReloadGuard};
use core_config::reload::ReloadEngine;
use std::io;
use std::sync::Arc;
use tracing::{info, warn};


/// One early stream per engine of the service (ingest, rules, postgres, retro), so each queues its own SIGHUP.
pub struct EarlyReloads {
    pub ingest: EarlyReload,
    pub rules: EarlyReload,
    pub pg: EarlyReload,
    pub retro: EarlyReload,
}


/// Registers SIGHUP now, so a reload signal during the start is queued and never kills the process: call it before the first read.
#[cfg(unix)]
pub fn early_reload() -> io::Result<EarlyReload> {
    core_config::signal::early_signals()
}


#[cfg(not(unix))]
pub fn early_reload() -> io::Result<EarlyReload> {
    Ok(NoReload)
}


pub fn early_reloads() -> io::Result<EarlyReloads> {
    Ok(EarlyReloads {
        ingest: early_reload()?,
        rules: early_reload()?,
        pg: early_reload()?,
        retro: early_reload()?,
    })
}


/// Hands the early stream to the reload thread: the signals queued since `early_reload` are handled now.
#[cfg(unix)]
pub fn spawn_reload<Config: Send + Sync + 'static>(early: EarlyReload, engine: &Arc<ReloadEngine<Config>>) -> ReloadGuard {
    core_config::signal::reload_on_stream(early.reload, Arc::clone(engine))
}


#[cfg(not(unix))]
pub fn spawn_reload<Config: Send + Sync + 'static>(_early: EarlyReload, _engine: &Arc<ReloadEngine<Config>>) -> ReloadGuard {
    NoReload
}


/// Closes the stream and joins the thread, a reload in flight finishing its audit first; true when it ended cleanly.
#[cfg(unix)]
pub fn stop_reload_thread(guard: ReloadGuard) -> bool {
    core_config::signal::stop_signals(guard)
}


#[cfg(not(unix))]
pub fn stop_reload_thread(_guard: ReloadGuard) -> bool {
    true
}


/// Stops every reload thread, one at a time, logging the result; true when all ended cleanly. Never call it while holding a gate or a store lock.
pub fn stop_reloads(guards: Vec<ReloadGuard>) -> bool {
    let total = guards.len();
    let clean = guards.into_iter().map(stop_reload_thread).filter(|ended| *ended).count();
    if clean == total {
        info!(total, "reload threads stopped");
    } else {
        warn!(total, clean, "a reload thread did not end cleanly");
    }
    clean == total
}
