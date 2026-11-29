//! Starting and ending the retro thread; a host without Unix directory handles refuses a configured retro run.

use crate::error::{DetectionError, RetroError};
use crate::model::{RetroAdapters, RetroHandle, RetroParts};
use crate::pg::commit_pg_unless_stopped;
use crate::retro::{run_retro, RetroOutcome, RetroQuery, RetroSettings};
use crate::types::SharedStopFn;
use sigma_sql::mapping::FieldMapping;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use tracing::warn;


/// One read under the deadline of the reader settings.
pub fn read_window(settings: &RetroSettings, mapping: &FieldMapping, query: &RetroQuery) -> Result<RetroOutcome, RetroError> {
    let started = Instant::now();
    run_retro(settings, mapping, query, &|| started.elapsed())
}


pub fn real_adapters() -> RetroAdapters {
    RetroAdapters {
        read: read_window,
        insert: commit_pg_unless_stopped,
    }
}


/// Starts the thread when the service file has a `retro` section (`parts` is then `Some`).
#[cfg(unix)]
pub fn start_retro(parts: Option<RetroParts>, stop: Arc<SharedStopFn>, adapters: RetroAdapters) -> Result<Option<RetroHandle>, DetectionError> {
    parts.map(|owned| crate::retro_thread::spawn_retro(owned, stop, adapters)).transpose()
}


#[cfg(not(unix))]
pub fn start_retro(parts: Option<RetroParts>, _stop: Arc<SharedStopFn>, _adapters: RetroAdapters) -> Result<Option<RetroHandle>, DetectionError> {
    parts.map(|_| Err(DetectionError::RetroUnsupported)).transpose()
}


/// Tells the thread to end after its step, then waits for it; true when there was none or it ended cleanly.
pub fn finish_retro(handle: Option<RetroHandle>) -> bool {
    handle.is_none_or(|owned| {
        owned.done.store(true, Ordering::SeqCst);
        owned.thread.join().inspect_err(|_| warn!("retro thread ended in a panic")).is_ok()
    })
}
