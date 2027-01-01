//! The reload sources of the service: SIGHUP registered before any read, stopped and joined before the final drain.

use crate::types::{ReloadSpawn, ReloadStreams, Stopper};
use core_config::error::WatchError;
use core_config::reload::ReloadEngine;
#[cfg(unix)]
use core_config::signal::{early_signals, spawn_named, start_reload_thread, stop_signals, RELOAD_THREAD_NAME};
use core_config::watch::{stop_watcher, watch_files};
use std::io;
#[cfg(unix)]
use std::os::raw::c_int;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use thiserror::Error;
#[cfg(unix)]
use tracing::error;
use tracing::info;


/// Called first in `main` after the stop signals: a SIGHUP during the start queues here and is handled once the engines exist.
#[cfg(unix)]
pub fn early_reload_streams() -> io::Result<ReloadStreams> {
    Ok(ReloadStreams {
        settings: early_signals()?.reload,
        rules: early_signals()?.reload,
    })
}


#[cfg(not(unix))]
pub fn early_reload_streams() -> io::Result<ReloadStreams> {
    Ok(ReloadStreams)
}


/// Streams that listen to no signal, for callers that drive the service in-process.
#[cfg(unix)]
pub fn quiet_reload_streams() -> io::Result<ReloadStreams> {
    Ok(ReloadStreams {
        settings: signal_hook::iterator::Signals::new(Vec::<c_int>::new())?,
        rules: signal_hook::iterator::Signals::new(Vec::<c_int>::new())?,
    })
}


#[cfg(not(unix))]
pub fn quiet_reload_streams() -> io::Result<ReloadStreams> {
    Ok(ReloadStreams)
}


/// The refusal of a reload thread at start, with fixed text: the OS text never reaches `Display` or `Debug`.
#[derive(Debug, Error)]
pub enum ReloadStartError {
    #[error("the reload thread was refused, the service cannot start")]
    Refused(#[source] io::Error),
}


/// The thread spawn the service uses: named, and refused with an error when the OS has no thread left.
#[cfg(unix)]
pub fn production_spawn() -> ReloadSpawn {
    spawn_named
}


#[cfg(not(unix))]
pub fn production_spawn() -> ReloadSpawn {}


/// One reload per received signal; the stopper closes the stream and waits until the thread, and any reload it runs, is over.
#[cfg(unix)]
pub fn signal_stopper<Config: Send + Sync + 'static>(
    stream: signal_hook::iterator::Signals,
    engine: Arc<ReloadEngine<Config>>,
    spawn: ReloadSpawn,
) -> io::Result<Stopper> {
    start_reload_thread(stream, engine, spawn).map(|guard| -> Stopper {
        Box::new(move || {
            let joined = stop_signals(guard);
            info!(joined, "reload signal thread stopped");
        })
    })
}


/// The two reload threads, one per engine, started from the early streams; a refusal stops the first before the error returns.
#[cfg(unix)]
pub fn signal_stoppers<Settings: Send + Sync + 'static, Rules: Send + Sync + 'static>(
    streams: ReloadStreams,
    settings_engine: Arc<ReloadEngine<Settings>>,
    rules_engine: Arc<ReloadEngine<Rules>>,
    spawn: ReloadSpawn,
) -> Result<Vec<Stopper>, ReloadStartError> {
    let first = signal_stopper(streams.settings, settings_engine, spawn).map_err(refused_start)?;
    match signal_stopper(streams.rules, rules_engine, spawn) {
        Ok(second) => Ok(vec![first, second]),
        Err(refused) => {
            first();
            Err(refused_start(refused))
        }
    }
}


#[cfg(unix)]
fn refused_start(refused: io::Error) -> ReloadStartError {
    let thread = RELOAD_THREAD_NAME;
    error!(thread, "the reload thread was refused");
    ReloadStartError::Refused(refused)
}


#[cfg(not(unix))]
pub fn signal_stoppers<Settings, Rules>(
    _streams: ReloadStreams,
    _settings_engine: Arc<ReloadEngine<Settings>>,
    _rules_engine: Arc<ReloadEngine<Rules>>,
    _spawn: ReloadSpawn,
) -> Result<Vec<Stopper>, ReloadStartError> {
    Ok(Vec::new())
}


/// The file watch of the engine; its stopper joins the event thread.
pub fn watch_stopper<Config: Send + Sync + 'static>(
    engine: Arc<ReloadEngine<Config>>,
    files: &[PathBuf],
    debounce: Duration,
) -> Result<Stopper, WatchError> {
    watch_files(engine, files, debounce).map(|watch| -> Stopper { Box::new(move || stop_watcher(watch)) })
}


/// The reload sources of a running service, stopped together; dropping it stops what is left, so a failed start never leaks a thread.
#[derive(Default)]
pub struct Reloaders {
    pub stoppers: Vec<Stopper>,
}


impl Drop for Reloaders {
    fn drop(&mut self) {
        self.stoppers.drain(..).for_each(|stop| stop());
    }
}


/// Returns when every source has ended, so no reload starts or finishes after it; the blocking joins run off the async worker.
pub async fn stop_reloaders(mut reloaders: Reloaders) {
    let stoppers = std::mem::take(&mut reloaders.stoppers);
    let joined = tokio::task::spawn_blocking(move || stoppers.into_iter().for_each(|stop| stop())).await;
    let clean = joined.is_ok();
    info!(clean, "reload sources stopped");
}


/// Takes the reload gate, so a reload in flight has published and audited its record before this returns.
pub fn drain_reloads<Config>(engine: &ReloadEngine<Config>) {
    let _drained = engine.gate.lock().unwrap_or_else(PoisonError::into_inner);
}
