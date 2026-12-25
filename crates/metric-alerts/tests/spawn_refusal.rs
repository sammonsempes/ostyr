#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::signal::spawn_named;
use core_config::types::ReloadBody;
use metric_alerts::service::{open_rules, MIN_ROUND_SECONDS};
use metric_alerts::signals::{early_reload_streams, production_spawn, signal_stoppers, ReloadStartError};
use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;


const SETTLE_POLLS: usize = 200;


const SETTLE_STEP: Duration = Duration::from_millis(10);


const RELOAD_THREADS: usize = 2;


const EAGAIN: i32 = 11;


const OS_TEXT_MARKERS: [&str; 3] = ["os error", "Resource temporarily", "11"];


const RULES: &str = "rules:\n  - id: disk\n    metric: disk.used\n    condition: {kind: threshold, direction: above, threshold: 90}\n    close_after: 60\n    severity: high\n    runbook: https://r.example.org\n";


fn refuse_spawn(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn thread_count() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/task")?.count())
}


fn settled_thread_count(expected: usize) -> io::Result<usize> {
    (0..SETTLE_POLLS).try_fold(thread_count()?, |count, _poll| {
        if count > expected {
            std::thread::sleep(SETTLE_STEP);
        }
        thread_count()
    })
}


static RUN_NONCE: LazyLock<u128> = LazyLock::new(|| SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_nanos()));


fn marker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("f074b1-first-spawn-{}-{}", std::process::id(), *RUN_NONCE))
}


struct MarkerGuard;


impl Drop for MarkerGuard {
    fn drop(&mut self) {
        remove_logged(&marker_path());
    }
}


fn remove_logged(path: &Path) {
    if let Err(error) = fs::remove_file(path) {
        let kind = error.kind();
        if kind != io::ErrorKind::NotFound {
            tracing::warn!(?kind, "marker removal failed");
        }
    }
}


fn open_descriptors() -> io::Result<usize> {
    Ok(fs::read_dir("/proc/self/fd")?.count())
}


fn accept_the_first_only(body: ReloadBody) -> io::Result<JoinHandle<()>> {
    match fs::OpenOptions::new().write(true).create_new(true).open(marker_path()) {
        Ok(_marker) => spawn_named(body),
        Err(_taken) => refuse_spawn(body),
    }
}


fn assert_fixed_text(error: &ReloadStartError) {
    let shown = error.to_string();
    let debug = format!("{error:?}");
    let source = error
        .source()
        .map_or_else(|| "no source".to_owned(), |cause| format!("{cause} {cause:?}"));
    OS_TEXT_MARKERS.iter().for_each(|marker| {
        assert!(
            ![&shown, &debug, &source].iter().any(|text| text.contains(marker)),
            "{marker} in {shown} {debug} {source}"
        )
    });
}


#[test]
fn a_refused_reload_thread_is_a_named_error_and_leaves_no_thread_nor_handler() -> TestResult {
    let _marker_guard = MarkerGuard;
    let dir = tempdir()?;
    let rules_file = dir.path().join("rules.yaml");
    fs::write(&rules_file, RULES)?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_rules(
        &rules_file,
        Box::new(|| MIN_ROUND_SECONDS),
        Box::new(move |entry| append(&log, entry)),
    )?);
    let threads = thread_count()?;
    let warm_up = early_reload_streams()?;
    let before = open_descriptors()?;
    drop(warm_up);
    let baseline = open_descriptors()?;
    assert!(baseline < before);
    let first_refused = early_reload_streams()?;
    let refused = signal_stoppers(first_refused, Arc::clone(&engine), Arc::clone(&engine), refuse_spawn);
    let error = refused.err().ok_or("the refused first spawn must be an error")?;
    assert_fixed_text(&error);
    assert_eq!(open_descriptors()?, baseline);
    assert_eq!(settled_thread_count(threads)?, threads);
    let second_refused = early_reload_streams()?;
    let refused_second = signal_stoppers(second_refused, Arc::clone(&engine), Arc::clone(&engine), accept_the_first_only);
    let error_second = refused_second.err().ok_or("the refused second spawn must be an error")?;
    assert_fixed_text(&error_second);
    assert_eq!(settled_thread_count(threads)?, threads, "the first reload thread outlived the refusal");
    fs::remove_file(marker_path())?;
    assert_eq!(open_descriptors()?, baseline);
    let accepted = signal_stoppers(early_reload_streams()?, Arc::clone(&engine), Arc::clone(&engine), production_spawn())?;
    assert_eq!(accepted.len(), RELOAD_THREADS);
    accepted.into_iter().for_each(|stop| stop());
    assert_eq!(settled_thread_count(threads)?, threads);
    remove_logged(dir.path());
    assert!(dir.path().is_dir());
    sources_hold_no_bare_spawn()
}


fn sources_hold_no_bare_spawn() -> TestResult {
    let sources = fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))?
        .map(|entry| entry.map(|file| file.path()))
        .collect::<Result<Vec<_>, _>>()?;
    let offenders = sources
        .iter()
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .map(fs::read_to_string)
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .filter(|text| text.contains(concat!("reload_on", "_stream")))
        .count();
    assert_eq!(offenders, 0);
    Ok(())
}
