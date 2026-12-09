#![cfg(unix)]


#[path = "common/reload.rs"]
mod support;
#[path = "common/types.rs"]
mod types;


use core_config::signal::reload_on_signals_with;
use core_config::types::ReloadBody;
use signal_hook::consts::SIGHUP;
use std::fs;
use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use support::{engine_for, entries, module_text, recording_audit, replace_file, retention};
use tempfile::tempdir;
use types::TestResult;


const EAGAIN: i32 = 11;


fn refuse_spawn(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn open_descriptors() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/fd")?.count())
}


#[test]
fn a_refused_thread_releases_the_registration_and_its_self_pipe() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("module.yaml");
    replace_file(&path, &module_text("30d"))?;
    let (audit, recorded) = recording_audit();
    let engine = Arc::new(engine_for(&path, audit, Vec::new())?);
    let warm_up = reload_on_signals_with(Arc::clone(&engine), &[SIGHUP], refuse_spawn);
    assert!(warm_up.is_err());
    let before = open_descriptors()?;
    let refused = reload_on_signals_with(Arc::clone(&engine), &[SIGHUP], refuse_spawn);
    assert!(refused.is_err());
    assert_eq!(open_descriptors()?, before);
    assert_eq!(retention(&engine).as_deref(), Some("30d"));
    assert!(entries(&recorded)?.is_empty());
    Ok(())
}
