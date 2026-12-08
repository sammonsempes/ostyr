use crate::common::types::TestResult;
use crate::site::{start_clickhouse, write_site};
use sla_report::error::ReloadThreadError;
use sla_report::serve::{early_reload, serving_spawning, ReloadSpawns};
use std::io::ErrorKind;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tempfile::tempdir;


#[path = "../support/spawns.rs"]
mod spawns;


use spawns::{refuse, refuse_seeing_first, spawn_first, spawn_second, threads_named, EAGAIN, FIRST_NAME, SECOND_NAME};


const NOW: u64 = 1_792_976_400;


const ONE_ROUND: u64 = 1;


const NO_THREAD: usize = 0;


fn no_rows(_request: &str) -> String {
    String::new()
}


fn no_wait(_duration: Duration, _stop: &AtomicBool) {}


fn refusal_of(spawns: &ReloadSpawns) -> Result<ReloadThreadError, Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let stub = start_clickhouse(no_rows)?;
    let site = write_site(directory.path(), stub.port, "reports: []\n")?;
    let refused = serving_spawning(&site.settings_file, ONE_ROUND, early_reload()?, spawns, &|| NOW, &no_wait)
        .err()
        .ok_or("the start was not refused")?;
    Ok(*refused.downcast::<ReloadThreadError>().map_err(|other| other.to_string())?)
}


#[test]
fn a_refused_first_thread_is_named_settings_and_starts_no_thread() -> TestResult {
    let refused = refusal_of(&ReloadSpawns {
        settings: refuse,
        reports: spawn_second,
    })?;
    assert_eq!(refused.stream, "settings");
    assert_eq!(refused.to_string(), "the settings reload thread was refused");
    assert_eq!(threads_named(SECOND_NAME)?, NO_THREAD);
    Ok(())
}


#[test]
fn a_refused_second_thread_is_named_reports_and_the_first_is_gone() -> TestResult {
    let refused = refusal_of(&ReloadSpawns {
        settings: spawn_first,
        reports: refuse_seeing_first,
    })?;
    assert_eq!(refused.stream, "reports");
    assert_eq!(refused.to_string(), "the reports reload thread was refused");
    assert_eq!(refused.source.kind(), ErrorKind::OutOfMemory);
    assert_eq!(threads_named(FIRST_NAME)?, NO_THREAD);
    Ok(())
}


#[test]
fn the_refusal_holds_no_os_text() -> TestResult {
    let refused = refusal_of(&ReloadSpawns {
        settings: refuse,
        reports: refuse,
    })?;
    let shown = format!("{refused} {refused:?} {}", refused.source);
    assert!(!shown.contains(&EAGAIN.to_string()));
    assert!(!shown.contains("temporarily"));
    assert!(refused.source.raw_os_error().is_none());
    Ok(())
}


#[test]
fn the_crate_has_no_unnamed_reload_thread() -> TestResult {
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/serve.rs"))?;
    assert!(!source.contains("reload_on_stream"));
    Ok(())
}
