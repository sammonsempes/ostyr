#[cfg(target_os = "linux")]
#[path = "common/gate.rs"]
mod gate;
#[path = "common/reload.rs"]
mod support;
#[path = "common/types.rs"]
mod types;


use core_audit::model::Outcome;
use core_config::reload::{begin_stop, reload, ReloadOutcome};
use core_config::watch::handle_events;
#[cfg(target_os = "linux")]
use gate::{gated_audit, HANG_GUARD};
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind};
use notify_debouncer_full::DebouncedEvent;
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::fs;
use std::sync::atomic::AtomicUsize;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
#[cfg(target_os = "linux")]
use std::sync::mpsc::channel;
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::thread;
use std::time::Instant;
use support::{engine_for, entries, module_text, recording_audit, replace_file, retention};
use tempfile::tempdir;
use types::TestResult;


#[test]
fn a_reload_already_past_the_check_finishes_and_is_audited() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = engine_for(&path, audit, Vec::new())?;
    replace_file(&path, &module_text("90d"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    begin_stop(&engine);
    let written = entries(&recorded)?;
    assert_eq!(written.len(), 1);
    assert_eq!(written.first().ok_or("no entry")?.outcome, Outcome::Success);
    replace_file(&path, &module_text("120d"))?;
    assert_eq!(reload(&engine), ReloadOutcome::Stopping);
    assert_eq!(entries(&recorded)?.len(), 1);
    Ok(())
}


#[test]
fn a_watcher_event_after_the_stop_reloads_nothing() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = engine_for(&path, audit, Vec::new())?;
    replace_file(&path, &module_text("90d"))?;
    begin_stop(&engine);
    let names = [OsString::from("module.yaml")];
    let watched = DebouncedEvent::new(
        Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::To))).add_path(path),
        Instant::now(),
    );
    handle_events(&engine, &names, &AtomicUsize::new(0), Ok(vec![watched]));
    assert_eq!(retention(&engine).as_deref(), Some("30d"));
    assert!(entries(&recorded)?.is_empty());
    Ok(())
}


#[cfg(target_os = "linux")]
const SLEEPING: &str = ") S";


#[cfg(target_os = "linux")]
fn is_sleeping(task: &str) -> bool {
    fs::read_to_string(format!("/proc/self/task/{task}/stat")).is_ok_and(|stat| stat.contains(SLEEPING))
}


#[cfg(target_os = "linux")]
#[test]
fn a_reload_blocked_on_the_gate_returns_stopping_and_loads_nothing() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let held = gated_audit();
    let shared = Arc::new(engine_for(&path, held.audit, Vec::new())?);
    replace_file(&path, &module_text("90d"))?;
    let first_engine = Arc::clone(&shared);
    let in_flight = thread::spawn(move || reload(&first_engine));
    held.entered.recv_timeout(HANG_GUARD)?;
    replace_file(&path, &module_text("120d"))?;
    let second_engine = Arc::clone(&shared);
    let (task_sender, task_receiver) = channel::<String>();
    let waiting = thread::spawn(move || {
        let sent = fs::read_link("/proc/thread-self")
            .ok()
            .and_then(|link| link.file_name().map(|name| name.to_string_lossy().into_owned()))
            .and_then(|task| task_sender.send(task).ok());
        (sent.is_some(), reload(&second_engine))
    });
    let task = task_receiver.recv_timeout(HANG_GUARD)?;
    let started = Instant::now();
    assert!((0..u32::MAX)
        .find_map(|_| (is_sleeping(&task) || started.elapsed() > HANG_GUARD).then_some(()))
        .is_some());
    assert!(is_sleeping(&task), "the second reload never blocked on the gate");
    begin_stop(&shared);
    held.release.send(())?;
    let first = in_flight.join().map_err(|_| "in-flight reload panicked")?;
    let (announced, second) = waiting.join().map_err(|_| "waiting reload panicked")?;
    assert!(announced);
    assert!(matches!(first, ReloadOutcome::Applied { .. }));
    assert_eq!(second, ReloadOutcome::Stopping);
    assert_eq!(retention(&shared).as_deref(), Some("90d"));
    assert!(held.audited.load(Ordering::SeqCst));
    Ok(())
}
