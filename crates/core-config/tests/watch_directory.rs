#[path = "common/reload.rs"]
mod support;
#[path = "common/types.rs"]
mod types;
#[path = "common/wait.rs"]
mod wait;


use core_config::error::WatchError;
use core_config::watch::{check_windows_path, handle_directory_events, stop_watcher, watch_directory, watch_directory_checked};
use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
use notify::{Event, EventKind};
use notify_debouncer_full::DebouncedEvent;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::{engine_for, entries, module_text, recording_audit, replace_file, retention};
use tempfile::tempdir;
use types::TestResult;
use wait::wait_until;


const DEBOUNCE: Duration = Duration::from_millis(200);


fn event_on(kind: EventKind, path: PathBuf) -> DebouncedEvent {
    DebouncedEvent::new(Event::new(kind).add_path(path), Instant::now())
}


#[test]
fn any_name_in_the_directory_reloads_and_access_is_only_counted() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = engine_for(&path, audit, Vec::new())?;
    replace_file(&path, &module_text("90d"))?;
    let ignored = AtomicUsize::new(0);
    handle_directory_events(&engine, &ignored, Err(vec![notify::Error::generic("injected")]));
    handle_directory_events(&engine, &ignored, Ok(Vec::new()));
    let read_only = event_on(EventKind::Access(AccessKind::Open(AccessMode::Read)), path.clone());
    handle_directory_events(&engine, &ignored, Ok(vec![read_only]));
    assert_eq!(retention(&engine).as_deref(), Some("30d"));
    assert_eq!(entries(&recorded)?.len(), 0);
    assert_eq!(ignored.load(Ordering::Relaxed), 1);
    let other_name = event_on(EventKind::Modify(ModifyKind::Name(RenameMode::To)), dir.path().join("brand-new.jsonl"));
    handle_directory_events(&engine, &ignored, Ok(vec![other_name]));
    assert_eq!(retention(&engine).as_deref(), Some("90d"));
    Ok(())
}


#[test]
fn a_new_file_in_the_watched_directory_causes_a_reload() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, _recorded) = recording_audit();
    let engine = Arc::new(engine_for(&path, audit, Vec::new())?);
    let watcher = watch_directory(Arc::clone(&engine), dir.path(), DEBOUNCE, Arc::new(AtomicUsize::new(0)))?;
    replace_file(&path, &module_text("90d"))?;
    replace_file(&dir.path().join("brand-new.jsonl"), "{}")?;
    assert!(wait_until(|| retention(&engine).as_deref() == Some("90d")));
    stop_watcher(watcher);
    Ok(())
}


#[test]
fn a_missing_directory_and_a_refused_path_are_errors() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, _recorded) = recording_audit();
    let engine = Arc::new(engine_for(&path, audit, Vec::new())?);
    let missing = watch_directory(Arc::clone(&engine), &dir.path().join("absent"), DEBOUNCE, Arc::new(AtomicUsize::new(0)));
    assert!(matches!(missing, Err(WatchError::Notify(_))));
    let refused = watch_directory_checked(
        engine,
        std::path::Path::new("C:pack"),
        DEBOUNCE,
        Arc::new(AtomicUsize::new(0)),
        check_windows_path,
    );
    assert!(matches!(refused, Err(WatchError::DriveRelative(_))));
    Ok(())
}
