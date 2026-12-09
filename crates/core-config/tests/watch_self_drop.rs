#![cfg(unix)]


#[path = "common/reload.rs"]
mod support;
#[path = "common/types.rs"]
mod types;
#[path = "common/wait.rs"]
mod wait;


use core_config::model::ModuleConfig;
use core_config::reload::Subscriber;
use core_config::types::WatchGuard;
use core_config::watch::{stop_watcher, watch_files};
use std::fs;
use std::io;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use support::{engine_for, entries, module_text, recording_audit, replace_file, retention};
use tempfile::tempdir;
use types::TestResult;
use wait::wait_until;


const DEBOUNCE: Duration = Duration::from_millis(200);


const HANG_GUARD: Duration = Duration::from_secs(20);


fn live_threads() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/task")?.count())
}


#[test]
fn a_watch_stopped_by_its_own_reload_callback_returns_and_ends_its_thread() -> TestResult {
    let logger = tracing_subscriber::fmt().with_writer(io::sink).finish();
    tracing::subscriber::set_global_default(logger)?;
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let slot: Arc<Mutex<Option<WatchGuard>>> = Arc::new(Mutex::new(None));
    let (finished, callback_returned) = channel();
    let dropping_slot = Arc::clone(&slot);
    let subscriber: Subscriber<ModuleConfig> = Subscriber {
        section: "settings.retention".to_owned(),
        validate: Box::new(|_config| Ok(())),
        apply: Box::new(move |_config| {
            let old = dropping_slot.lock().unwrap_or_else(PoisonError::into_inner).take();
            old.into_iter().for_each(stop_watcher);
            finished
                .send(())
                .unwrap_or_else(|error| tracing::error!(%error, "the test receiver is gone"));
        }),
    };
    let engine = Arc::new(engine_for(&path, audit, vec![subscriber])?);
    let baseline = live_threads()?;
    let guard = watch_files(Arc::clone(&engine), std::slice::from_ref(&path), DEBOUNCE)?;
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(guard);
    replace_file(&path, &module_text("90d"))?;
    callback_returned.recv_timeout(HANG_GUARD)?;
    assert!(wait_until(|| live_threads().is_ok_and(|count| count <= baseline)));
    assert_eq!(retention(&engine).as_deref(), Some("90d"));
    assert_eq!(entries(&recorded)?.len(), 1);
    Ok(())
}
