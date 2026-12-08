#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_audit::error::AuditError;
use core_config::signal::{early_signals, spawn_named};
use signal_hook::consts::SIGHUP;
use signal_hook::low_level::raise;
use sla_report::serve::keep_signals;
use sla_report::settings::open_reports;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;
use tempfile::tempdir;


const POLLS: usize = 2000;


const POLL: Duration = Duration::from_millis(10);


const CHANGED: &str = "reports:\n  - id: weekly-web\n    tenant: acme\n    title: Weekly\n    services: [web]\n    cadence: weekly\n    utc_offset_minutes: 0\n    objective_ppm: 999000\n    grace_seconds: 0\n    formats: [csv]\n";


const TWO_ENGINES: usize = 2;


const AUDITS_PER_REFUSED_RELOAD: usize = 2;


#[test]
fn one_sighup_reloads_each_engine_once() -> TestResult {
    let directory = tempdir()?;
    let file = directory.path().join("reports.yaml");
    fs::write(&file, "reports: []\n")?;
    let audited = Arc::new(AtomicUsize::new(0));
    let streams = (0..TWO_ENGINES).map(|_| early_signals()).collect::<std::io::Result<Vec<_>>>()?;
    let engines = (0..TWO_ENGINES)
        .map(|_| {
            let counter = Arc::clone(&audited);
            open_reports(
                &file,
                Box::new(move |_entry| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Err(AuditError::Io(std::io::Error::other("refused")))
                }),
            )
            .map(Arc::new)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let guards = streams
        .into_iter()
        .zip(engines.iter())
        .map(|(stream, engine)| keep_signals(stream, engine, spawn_named))
        .collect::<std::io::Result<Vec<_>>>()?;
    fs::write(&file, CHANGED)?;
    raise(SIGHUP)?;
    let seen = (0..POLLS).find(|_| {
        sleep(POLL);
        audited.load(Ordering::SeqCst) >= TWO_ENGINES * AUDITS_PER_REFUSED_RELOAD
    });
    drop(guards);
    assert!(seen.is_some());
    assert_eq!(audited.load(Ordering::SeqCst), TWO_ENGINES * AUDITS_PER_REFUSED_RELOAD);
    Ok(())
}
