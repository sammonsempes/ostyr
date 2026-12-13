#![cfg(unix)]


#[path = "common/reload.rs"]
mod support;
#[path = "common/types.rs"]
mod types;
#[path = "common/wait.rs"]
mod wait;


use core_audit::model::NewEntry;
use core_config::signal::{reload_on_signals, reload_on_signals_with, SPAWN_REFUSED_TEXT};
use core_config::types::ReloadBody;
use signal_hook::consts::SIGHUP;
use signal_hook::flag;
use signal_hook::iterator::Signals;
use signal_hook::low_level::raise;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::thread::JoinHandle;
use std::time::Duration;
use support::{engine_for, entries, module_text, recording_audit, replace_file, retention};
use tempfile::tempdir;
use types::TestResult;
use wait::wait_until;


const SETTLE: Duration = Duration::from_millis(500);


const INVALID_SIGNAL: i32 = 0;


#[test]
fn sighup_causes_exactly_one_reload_and_dropping_the_guard_stops_it() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = Arc::new(engine_for(&path, audit, Vec::new())?);
    let keep_alive = Signals::new([SIGHUP])?;
    let guard = reload_on_signals(Arc::clone(&engine), &[SIGHUP])?;
    replace_file(&path, &module_text("90d"))?;
    raise(SIGHUP)?;
    assert!(wait_until(|| retention(&engine).as_deref() == Some("90d")));
    thread::sleep(SETTLE);
    assert_eq!(entries(&recorded)?.len(), 1);
    drop(guard);
    thread::sleep(SETTLE);
    replace_file(&path, &module_text("120d"))?;
    raise(SIGHUP)?;
    thread::sleep(SETTLE);
    assert_eq!(retention(&engine).as_deref(), Some("90d"));
    drop(keep_alive);
    Ok(())
}


#[test]
fn an_unhandleable_signal_is_an_error() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, _recorded) = recording_audit();
    let engine = Arc::new(engine_for(&path, audit, Vec::new())?);
    assert!(reload_on_signals(engine, &[INVALID_SIGNAL]).is_err());
    Ok(())
}


const EAGAIN: i32 = 11;


const THREAD_COMM: &str = "core-config-rel";


fn refuse_spawn(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn comm_of_every_thread() -> io::Result<Vec<String>> {
    fs::read_dir("/proc/self/task")?
        .map(|task| task.and_then(|entry| fs::read_to_string(entry.path().join("comm"))))
        .collect()
}


#[test]
fn a_refused_thread_is_a_named_error_and_no_hangup_reaches_the_engine() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = Arc::new(engine_for(&path, audit, Vec::new())?);
    let seen = Arc::new(AtomicBool::new(false));
    flag::register(SIGHUP, Arc::clone(&seen))?;
    let refused = reload_on_signals_with(Arc::clone(&engine), &[SIGHUP], refuse_spawn);
    let error = refused.err().ok_or("the refused spawn must be an error")?;
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(error.raw_os_error(), None);
    assert_eq!(error.to_string(), SPAWN_REFUSED_TEXT);
    assert!(!format!("{error:?}").contains("os error"));
    assert!(std::error::Error::source(&error).is_none());
    replace_file(&path, &module_text("90d"))?;
    raise(SIGHUP)?;
    assert!(wait_until(|| seen.load(Ordering::SeqCst)));
    thread::sleep(SETTLE);
    assert_eq!(retention(&engine).as_deref(), Some("30d"));
    assert!(entries(&recorded)?.is_empty());
    assert_eq!(Arc::strong_count(&engine), 1);
    Ok(())
}


#[test]
fn the_reload_thread_carries_its_fixed_name() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, _recorded) = recording_audit();
    let engine = Arc::new(engine_for(&path, audit, Vec::new())?);
    let keep_alive = Signals::new([SIGHUP])?;
    let guard = reload_on_signals(engine, &[SIGHUP])?;
    assert!(wait_until(
        || comm_of_every_thread().is_ok_and(|names| names.iter().any(|name| name.trim_end() == THREAD_COMM))
    ));
    drop(guard);
    drop(keep_alive);
    Ok(())
}


fn origin_pairs(recorded: &Arc<Mutex<Vec<NewEntry>>>) -> io::Result<Vec<String>> {
    Ok(entries(recorded)?
        .iter()
        .filter_map(|entry| entry.parameters.get("result").zip(entry.parameters.get("origin")))
        .map(|(result, origin)| format!("{result} {origin}"))
        .collect())
}


#[test]
fn sighup_audits_applied_and_refused_reloads_with_the_sighup_origin() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = Arc::new(engine_for(&path, audit, Vec::new())?);
    let keep_alive = Signals::new([SIGHUP])?;
    let guard = reload_on_signals(Arc::clone(&engine), &[SIGHUP])?;
    replace_file(&path, &module_text("90d"))?;
    raise(SIGHUP)?;
    assert!(wait_until(|| entries(&recorded).is_ok_and(|seen| seen.len() == 1)));
    replace_file(&path, "not: [valid")?;
    raise(SIGHUP)?;
    assert!(wait_until(|| entries(&recorded).is_ok_and(|seen| seen.len() > 1)));
    let seen = origin_pairs(&recorded)?;
    assert!(seen.contains(&"applied config-reload/sighup".to_owned()));
    assert!(seen.contains(&"refused config-reload/sighup".to_owned()));
    assert!(seen.iter().all(|line| line.ends_with(" config-reload/sighup")));
    drop(guard);
    drop(keep_alive);
    Ok(())
}
