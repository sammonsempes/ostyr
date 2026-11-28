//! The reload sources of the service: SIGHUP registered before any read, stopped and joined before the final drain.

use crate::types::{ReloadStreams, Stopper};
use core_config::error::WatchError;
use core_config::reload::ReloadEngine;
#[cfg(unix)]
use core_config::signal::{early_signals, reload_on_stream, stop_signals};
use core_config::watch::{stop_watcher, watch_files};
use std::io;
#[cfg(unix)]
use std::os::raw::c_int;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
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


/// One reload per received signal; the stopper closes the stream and waits until the thread, and any reload it runs, is over.
#[cfg(unix)]
pub fn signal_stopper<Config: Send + Sync + 'static>(stream: signal_hook::iterator::Signals, engine: Arc<ReloadEngine<Config>>) -> Stopper {
    let guard = reload_on_stream(stream, engine);
    Box::new(move || {
        let joined = stop_signals(guard);
        info!(joined, "reload signal thread stopped");
    })
}


/// The two reload threads, one per engine, started from the early streams.
#[cfg(unix)]
pub fn signal_stoppers<Settings: Send + Sync + 'static, Rules: Send + Sync + 'static>(
    streams: ReloadStreams,
    settings_engine: Arc<ReloadEngine<Settings>>,
    rules_engine: Arc<ReloadEngine<Rules>>,
) -> Vec<Stopper> {
    vec![
        signal_stopper(streams.settings, settings_engine),
        signal_stopper(streams.rules, rules_engine),
    ]
}


#[cfg(not(unix))]
pub fn signal_stoppers<Settings, Rules>(
    _streams: ReloadStreams,
    _settings_engine: Arc<ReloadEngine<Settings>>,
    _rules_engine: Arc<ReloadEngine<Rules>>,
) -> Vec<Stopper> {
    Vec::new()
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
