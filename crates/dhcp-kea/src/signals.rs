//! The reload sources of `ostyr-dhcp`: SIGHUP streams registered before any read, a file watch per engine, all stopped and joined together.

use crate::error::ReloadStartError;
use crate::serve::{KnownDevices, ServiceSettings};
use crate::types::{ReloadSpawn, Stopper};
use core_config::error::WatchError;
use core_config::reload::ReloadEngine;
#[cfg(unix)]
use core_config::signal::{early_signals, spawn_named, start_reload_thread, stop_signals, EarlySignals, RELOAD_THREAD_NAME};
use core_config::watch::{stop_watcher, watch_files};
use std::mem::take;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use tracing::error;
use tracing::warn;


/// The fixed word of the settings engine in a start error.
pub const SETTINGS_WORD: &str = "settings";


/// The fixed word of the known-devices engine in a start error.
pub const KNOWN_WORD: &str = "known";


pub const DEBOUNCE: Duration = Duration::from_millis(300);


/// The SIGHUP streams of the two engines, registered in `main` before any read: a SIGHUP during the start queues in them.
#[cfg(unix)]
pub struct EarlyReloads {
    pub settings: EarlySignals,
    pub known: EarlySignals,
}


#[cfg(not(unix))]
pub struct EarlyReloads;


/// Registers SIGHUP twice (one stream per engine) now; call it first in `main`.
#[cfg(unix)]
pub fn early_reloads() -> std::io::Result<EarlyReloads> {
    Ok(EarlyReloads {
        settings: early_signals()?,
        known: early_signals()?,
    })
}


#[cfg(not(unix))]
pub fn early_reloads() -> std::io::Result<EarlyReloads> {
    Ok(EarlyReloads)
}


/// The reload sources of a running service and their stop switch: `stopping` is set when the stop begins, and the audit refuses every record after it.
#[derive(Default)]
pub struct Reloaders {
    pub stoppers: Vec<Stopper>,
    pub stopping: Arc<AtomicBool>,
}


impl Drop for Reloaders {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        stop_all(take(&mut self.stoppers));
    }
}


/// Runs every stopper (a reload in flight finishes first) and answers whether all of them ended cleanly.
pub fn stop_all(stoppers: Vec<Stopper>) -> bool {
    let ended: Vec<bool> = stoppers.into_iter().map(|stop| stop()).collect();
    let clean = ended.iter().all(|done| *done);
    if !clean {
        warn!("a reload source did not stop cleanly");
    }
    clean
}


/// Stops the sources on the blocking pool, so the runtime keeps polling the round in flight meanwhile.
pub async fn stop_sources(reloaders: &mut Reloaders) -> std::io::Result<bool> {
    reloaders.stopping.store(true, Ordering::SeqCst);
    let stoppers = take(&mut reloaders.stoppers);
    Ok(tokio::task::spawn_blocking(move || stop_all(stoppers)).await?)
}


/// Watches one file: the stopper ends the watcher's event thread, so no reload starts after it returns.
pub fn watch_stopper<Config: Send + Sync + 'static>(engine: Arc<ReloadEngine<Config>>, file: &Path) -> Result<Stopper, WatchError> {
    let watcher = watch_files(engine, &[file.to_path_buf()], DEBOUNCE)?;
    Ok(Box::new(move || {
        stop_watcher(watcher);
        true
    }))
}


/// The thread spawn the service uses: named, and refused with an error when the OS has no thread left.
#[cfg(unix)]
pub fn production_spawn() -> ReloadSpawn {
    spawn_named
}


#[cfg(not(unix))]
pub fn production_spawn() -> ReloadSpawn {}


/// One reload thread of one engine; a refusal is logged by its fixed word and keeps only the error kind.
#[cfg(unix)]
pub fn signal_stopper<Config: Send + Sync + 'static>(
    early: EarlySignals,
    engine: Arc<ReloadEngine<Config>>,
    (engine_word, spawn): (&'static str, ReloadSpawn),
) -> Result<Stopper, ReloadStartError> {
    start_reload_thread(early.reload, engine, spawn)
        .map(|guard| -> Stopper { Box::new(move || stop_signals(guard)) })
        .map_err(|refused| {
            let thread = RELOAD_THREAD_NAME;
            error!(thread, engine_word, "the reload thread was refused");
            ReloadStartError {
                engine: engine_word,
                source: refused,
            }
        })
}


/// One reload per SIGHUP of each stream, queued ones included; a refusal stops the first thread before the error returns.
#[cfg(unix)]
pub fn signal_stoppers(
    early: EarlyReloads,
    settings: Arc<ReloadEngine<ServiceSettings>>,
    known: Arc<ReloadEngine<KnownDevices>>,
    spawn: ReloadSpawn,
) -> Result<Vec<Stopper>, ReloadStartError> {
    let first = signal_stopper(early.settings, settings, (SETTINGS_WORD, spawn))?;
    match signal_stopper(early.known, known, (KNOWN_WORD, spawn)) {
        Ok(second) => Ok(vec![first, second]),
        Err(refused) => {
            stop_all(vec![first]);
            Err(refused)
        }
    }
}


#[cfg(not(unix))]
pub fn signal_stoppers(
    _early: EarlyReloads,
    _settings: Arc<ReloadEngine<ServiceSettings>>,
    _known: Arc<ReloadEngine<KnownDevices>>,
    _spawn: ReloadSpawn,
) -> Result<Vec<Stopper>, ReloadStartError> {
    Ok(Vec::new())
}
