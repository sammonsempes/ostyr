#![cfg(unix)]


mod common;
#[path = "support/site.rs"]
mod site;


use common::types::TestResult;
use site::{start_clickhouse, write_site};
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;
use tempfile::tempdir;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-sla-report");


const POLLS: usize = 1200;


const POLL: Duration = Duration::from_millis(50);


const FORMAT_FILES: usize = 2;


const REQUESTS_PER_FIGURE: usize = 2;


const START: i64 = 1_792_368_000;


const HOUR: i64 = 3600;


const REPORTS: &str = "reports:\n  - id: weekly-web\n    tenant: acme\n    title: Weekly\n    services: [web]\n    cadence: weekly\n    utc_offset_minutes: 0\n    objective_ppm: 999000\n    grace_seconds: 0\n    formats: [csv, json]\n";


struct Guard(Child);


impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::warn!(%error, "child not killed");
        }
        if let Err(error) = self.0.wait() {
            tracing::warn!(%error, "child not reaped");
        }
    }
}


fn rows(_request: &str) -> String {
    format!("{START}\t1\n{}\t0\n", START + HOUR)
}


fn appears(path: &Path) -> bool {
    (0..POLLS).any(|_| {
        sleep(POLL);
        path.exists()
    })
}


#[test]
fn no_argument_prints_the_usage_and_fails() -> TestResult {
    let output = Command::new(PROGRAM).output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage: ostyr-sla-report <service.yaml>"));
    Ok(())
}


#[test]
fn an_unreadable_settings_file_fails() -> TestResult {
    let directory = tempdir()?;
    let output = Command::new(PROGRAM).arg(directory.path().join("absent.yaml")).output()?;
    assert_eq!(output.status.code(), Some(1));
    Ok(())
}


#[test]
fn the_service_writes_the_report_and_stops_cleanly_on_sigterm() -> TestResult {
    let directory = tempdir()?;
    let stub = start_clickhouse(rows)?;
    let site = write_site(directory.path(), stub.port, REPORTS)?;
    let mut guard = Guard(
        Command::new(PROGRAM)
            .arg(&site.settings_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    assert!(appears(&site.state_file));
    let names: Vec<String> = fs::read_dir(&site.out_dir)?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    assert_eq!(names.len(), FORMAT_FILES);
    assert!(names.iter().all(|name| name.starts_with("weekly-web_")));
    assert!(site.audit_file.exists());
    assert!(site.fetch_file.exists());
    assert!(site.reports_file.exists());
    assert!(stub.requests.lock().map_err(|_| "poisoned")?.len() >= REQUESTS_PER_FIGURE);
    let terminated = Command::new("kill").arg("-TERM").arg(guard.0.id().to_string()).status()?;
    assert!(terminated.success());
    let status = (0..POLLS).find_map(|_| {
        sleep(POLL);
        guard.0.try_wait().ok().flatten()
    });
    assert!(status.is_some_and(|code| code.success()));
    Ok(())
}
