#![cfg(unix)]


#[path = "common/rig.rs"]
mod rig_support;
#[path = "common/site.rs"]
mod site_support;
#[path = "common/types.rs"]
mod types;


use rig_support::at;
use site_support::{count, site, statements};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::thread::{sleep, spawn};
use std::time::Duration;
use types::TestResult;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-cost");


const HANG_GUARD: Duration = Duration::from_secs(120);


const MAX_LINES: usize = 100_000;


const EXIT_POLLS: usize = 1200;


const EXIT_POLL: Duration = Duration::from_millis(100);


struct Service {
    child: Child,
    lines: Receiver<String>,
}


impl Drop for Service {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "the service had already ended");
        }
        if let Err(error) = self.child.wait() {
            tracing::debug!(%error, "the service could not be reaped");
        }
    }
}


fn spawn_service(settings: &std::path::Path) -> Result<Service, Box<dyn std::error::Error>> {
    let mut child = Command::new(PROGRAM)
        .arg(settings)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr = child.stderr.take().ok_or("no stderr pipe")?;
    let (sender, lines) = channel();
    spawn(move || {
        BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
            .for_each(|line| drop(sender.send(line)))
    });
    Ok(Service { child, lines })
}


fn wait_for(service: &Service, needle: &str) -> Result<String, Box<dyn std::error::Error>> {
    let found = (0..MAX_LINES).find_map(|_line| match service.lines.recv_timeout(HANG_GUARD) {
        Ok(line) if line.contains(needle) => Some(Ok(line)),
        Ok(_other) => None,
        Err(error) => Some(Err(error)),
    });
    Ok(found.ok_or("the line never came")??)
}


#[test]
fn a_missing_argument_or_file_is_a_usage_error_with_exit_code_one() -> TestResult {
    let bare = Command::new(PROGRAM).stdin(Stdio::null()).output()?;
    assert_eq!(bare.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bare.stderr).contains("usage: ostyr-cost <service.yaml>"));
    let absent = Command::new(PROGRAM).arg("/nonexistent/service.yaml").stdin(Stdio::null()).output()?;
    assert_eq!(absent.status.code(), Some(1));
    assert!(!absent.stderr.is_empty());
    Ok(())
}


#[test]
fn sigterm_ends_the_service_after_the_round_with_exit_code_zero() -> TestResult {
    let mut site = site("")?;
    let mut service = spawn_service(&at(&site.rig, "service.yaml"))?;
    wait_for(&service, "serving")?;
    wait_for(&service, "round done")?;
    let incomplete = wait_for(&service, "round incomplete")?;
    assert!(incomplete.contains("failed_sources 1"));
    let killed = Command::new("kill").arg("-TERM").arg(service.child.id().to_string()).status()?;
    assert!(killed.success());
    let ended = (0..EXIT_POLLS).find_map(|_poll| match service.child.try_wait() {
        Ok(Some(status)) => Some(Ok(status)),
        Ok(None) => {
            sleep(EXIT_POLL);
            None
        }
        Err(error) => Some(Err(error)),
    });
    let status = ended.ok_or("the service did not stop")??;
    assert_eq!(status.code(), Some(0));
    assert!(count(&statements(&mut site), "cloud_cost_ddl") >= 1);
    Ok(())
}
