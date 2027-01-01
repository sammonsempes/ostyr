#![cfg(unix)]


mod common;
#[path = "support/site.rs"]
mod site;


use common::types::TestResult;
use site::{start_clickhouse, write_site};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;
use tempfile::tempdir;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-sla-report");


const POLLS: usize = 12_000;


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


fn wait_for_file(child: &mut Child, path: &Path) -> Result<(), String> {
    let outcome = (0..POLLS).find_map(|_| {
        sleep(POLL);
        if path.exists() {
            Some(Ok(()))
        } else {
            match child.try_wait() {
                Ok(Some(status)) => Some(Err(format!("service exited with {status} before writing {}", path.display()))),
                Ok(None) => None,
                Err(error) => Some(Err(format!("service status unreadable: {error}"))),
            }
        }
    });
    outcome.unwrap_or_else(|| Err(format!("hang guard: {} never appeared", path.display())))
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
    wait_for_file(&mut guard.0, &site.state_file)?;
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


const SIGHUP_BIT: u64 = 1;


const HEX_RADIX: u32 = 16;


fn sighup_caught(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("SigCgt:"))
                .and_then(|mask| u64::from_str_radix(mask.trim(), HEX_RADIX).ok())
        })
        .is_some_and(|mask| mask & SIGHUP_BIT != 0)
}


const NONBLOCK: i32 = 0o4000;


const FILL_CHUNK: [u8; 4096] = [b'x'; 4096];


const MAX_FILL_CHUNKS: usize = 1000;


fn full_pipe(path: &Path) -> Result<(fs::File, fs::File, fs::File), Box<dyn std::error::Error>> {
    assert!(Command::new("mkfifo").arg(path).status()?.success());
    let reader = fs::OpenOptions::new().read(true).custom_flags(NONBLOCK).open(path)?;
    let mut filler = fs::OpenOptions::new().write(true).custom_flags(NONBLOCK).open(path)?;
    let filled = (0..MAX_FILL_CHUNKS).all(|_| filler.write(&FILL_CHUNK).is_ok());
    assert!(!filled);
    let child_end = fs::OpenOptions::new().write(true).open(path)?;
    Ok((reader, filler, child_end))
}


#[test]
fn sighup_is_caught_before_the_start_reads_anything_even_when_its_stderr_is_full() -> TestResult {
    let directory = tempdir()?;
    let (_reader, _filler, child_end) = full_pipe(&directory.path().join("stderr.fifo"))?;
    let guard = Guard(
        Command::new(PROGRAM)
            .arg(directory.path().join("absent.yaml"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(child_end)
            .spawn()?,
    );
    let caught = (0..POLLS).any(|_| {
        sighup_caught(guard.0.id()) || {
            sleep(POLL);
            false
        }
    });
    assert!(caught);
    Ok(())
}
