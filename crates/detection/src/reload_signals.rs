//! SIGHUP reload threads of the service engines: registered before any read, stopped explicitly after the watchers (the T945 adopter rules).

use crate::error::ReloadStartError;
#[cfg(not(unix))]
use crate::types::NoReload;
use crate::types::{EarlyReload, ReloadGuard, SpawnFn, StartReloadFn};
use core_config::reload::ReloadEngine;
use std::io;
use std::sync::Arc;
use tracing::{error, info, warn};


/// The number of reload streams of the service.
pub const STREAMS: usize = 4;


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


/// The fixed words naming the four reload streams in a start error.
pub const STREAM_INGEST: &str = "ingest";


pub const STREAM_RULES: &str = "rules";


pub const STREAM_PG: &str = "pg";


pub const STREAM_RETRO: &str = "retro";


/// The production spawn of a reload thread: a fixed name, a refusal is an error.
#[cfg(unix)]
pub const RELOAD_SPAWN: SpawnFn = core_config::signal::spawn_named;


#[cfg(not(unix))]
pub const RELOAD_SPAWN: SpawnFn = no_spawn;


#[cfg(not(unix))]
pub fn no_spawn() {}


/// Hands the early stream to the reload thread: the signals queued since `early_reload` are handled now. A refusal leaves no handler registered.
#[cfg(unix)]
pub fn spawn_reload<Config: Send + Sync + 'static>(
    early: EarlyReload,
    engine: &Arc<ReloadEngine<Config>>,
    spawn: SpawnFn,
) -> io::Result<ReloadGuard> {
    core_config::signal::start_reload_thread(early.reload, Arc::clone(engine), spawn)
}


#[cfg(not(unix))]
pub fn spawn_reload<Config: Send + Sync + 'static>(
    _early: EarlyReload,
    _engine: &Arc<ReloadEngine<Config>>,
    _spawn: SpawnFn,
) -> io::Result<ReloadGuard> {
    Ok(NoReload)
}


/// One slot of the start: present when its engine exists.
pub fn reload_slot<Config: Send + Sync + 'static>(early: EarlyReload, engine: Option<&Arc<ReloadEngine<Config>>>) -> Option<StartReloadFn> {
    engine.map(|kept| {
        let owned = Arc::clone(kept);
        let start: StartReloadFn = Box::new(move |spawn| spawn_reload(early, &owned, spawn));
        start
    })
}


/// Starts the reload threads in order; the first refusal stops the ones already started and names its stream.
pub fn start_reloads(slots: [(&'static str, Option<StartReloadFn>); STREAMS], spawn: SpawnFn) -> Result<Vec<ReloadGuard>, ReloadStartError> {
    slots
        .into_iter()
        .filter_map(|(stream, slot)| slot.map(|start| (stream, start)))
        .try_fold(Vec::new(), |mut guards, (stream, start)| match start(spawn) {
            Ok(guard) => {
                guards.push(guard);
                Ok(guards)
            }
            Err(source) => {
                error!(stream, "a reload thread was refused");
                stop_reloads(guards);
                Err(ReloadStartError { stream, source })
            }
        })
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
