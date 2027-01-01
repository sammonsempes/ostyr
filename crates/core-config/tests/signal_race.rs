#![cfg(unix)]


#[path = "common/gate.rs"]
mod gate;
#[path = "common/reload.rs"]
mod support;
#[path = "common/types.rs"]
mod types;
#[path = "common/wait.rs"]
mod wait;


use core_audit::model::NewEntry;
use core_config::reload::{reload_from, ReloadOutcome, ReloadTrigger};
use core_config::signal::reload_on_signals;
use gate::{gated_audit, Gate, HANG_GUARD};
use signal_hook::consts::SIGHUP;
use signal_hook::iterator::Signals;
use signal_hook::low_level::raise;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use support::{engine_for, entries, module_text, recording_audit, replace_file, retention};
use tempfile::tempdir;
use types::TestResult;
use wait::wait_until;


#[test]
fn a_change_seen_by_both_triggers_is_audited_once_with_the_trigger_that_applied_it() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let Gate {
        audit: gated,
        entered,
        release,
        audited,
    } = gated_audit();
    let (recording, recorded) = recording_audit();
    let audit = move |entry: NewEntry| gated(entry.clone()).and_then(|_| recording(entry));
    let engine = Arc::new(engine_for(&path, Box::new(audit), Vec::new())?);
    let keep_alive = Signals::new([SIGHUP])?;
    let guard = reload_on_signals(Arc::clone(&engine), &[SIGHUP])?;
    replace_file(&path, &module_text("90d"))?;
    let watch_engine = Arc::clone(&engine);
    let watch_reload = thread::spawn(move || reload_from(&watch_engine, ReloadTrigger::Watch));
    entered.recv_timeout(HANG_GUARD)?;
    raise(SIGHUP)?;
    release.send(())?;
    release.send(())?;
    let first = watch_reload.join().map_err(|_| io::Error::other("watch reload panicked"))?;
    assert!(matches!(first, ReloadOutcome::Applied { .. }));
    replace_file(&path, &module_text("120d"))?;
    raise(SIGHUP)?;
    assert!(wait_until(|| retention(&engine).as_deref() == Some("120d")));
    let seen = entries(&recorded)?;
    let origins: Vec<&str> = seen
        .iter()
        .filter_map(|entry| entry.parameters.get("origin"))
        .map(String::as_str)
        .collect();
    assert_eq!(origins, ["config-reload/watch", "config-reload/sighup"]);
    assert!(audited.load(Ordering::SeqCst));
    drop(guard);
    drop(keep_alive);
    Ok(())
}
