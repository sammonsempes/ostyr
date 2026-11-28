//! The reload sources of `ostyr-dhcp`: SIGHUP streams registered before any read, a file watch per engine, all stopped and joined together.

use crate::serve::{KnownDevices, ServiceSettings};
use crate::types::Stopper;
use core_config::error::WatchError;
use core_config::reload::ReloadEngine;
#[cfg(unix)]
use core_config::signal::{early_signals, reload_on_stream, stop_signals, EarlySignals};
use core_config::watch::{stop_watcher, watch_files};
use std::mem::take;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;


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


/// One reload per SIGHUP of each stream, queued ones included; a stopper closes its stream and joins the thread and any reload it runs.
#[cfg(unix)]
pub fn signal_stoppers(early: EarlyReloads, settings: Arc<ReloadEngine<ServiceSettings>>, known: Arc<ReloadEngine<KnownDevices>>) -> Vec<Stopper> {
    let settings_guard = reload_on_stream(early.settings.reload, settings);
    let known_guard = reload_on_stream(early.known.reload, known);
    vec![
        Box::new(move || stop_signals(settings_guard)),
        Box::new(move || stop_signals(known_guard)),
    ]
}


#[cfg(not(unix))]
pub fn signal_stoppers(_early: EarlyReloads, _settings: Arc<ReloadEngine<ServiceSettings>>, _known: Arc<ReloadEngine<KnownDevices>>) -> Vec<Stopper> {
    Vec::new()
}
