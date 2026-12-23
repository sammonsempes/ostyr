#![cfg(unix)]

#[path = "support/types.rs"]
mod types;


use rustix::process::{kill_process, Pid, Signal};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;


const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-site-canary");


const HANG_GUARD: Duration = Duration::from_secs(120);


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3000;


const PRIVATE_MODE: u32 = 0o700;


const LOGIN: &str = r#"{"src_host":"10.99.0.2","src_port":40000,"dst_port":22,"logtype":4002,"logdata":{"USERNAME":"root","PASSWORD":"hunter2"}}"#;


const SLOWER: u32 = 2;


const THREE_RECORDS: usize = 3;


const FOUR_RECORDS: usize = 4;


struct Running {
    child: Child,
    lines: Receiver<String>,
}


impl Drop for Running {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "child already gone");
        }
        if let Err(error) = self.child.wait() {
            tracing::debug!(%error, "child already reaped");
        }
    }
}


fn start(settings: &Path) -> Result<Running, Box<dyn std::error::Error>> {
    let mut child = Command::new(BINARY).arg(settings).stderr(Stdio::piped()).stdout(Stdio::null()).spawn()?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let (sender, lines) = channel();
    thread::spawn(move || {
        BufReader::new(stderr).lines().map_while(Result::ok).for_each(|line| {
            if let Err(error) = sender.send(line) {
                tracing::debug!(%error, "nobody reads the line");
            }
        });
    });
    Ok(Running { child, lines })
}


fn wait_line(running: &Running, needle: &str) -> Result<String, Box<dyn std::error::Error>> {
    let found = std::iter::repeat_with(|| running.lines.recv_timeout(HANG_GUARD))
        .map_while(Result::ok)
        .find(|line| line.contains(needle));
    found.ok_or_else(|| format!("no log line with {needle:?} within the hang guard").into())
}


fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    (0..MAX_POLLS).any(|_| {
        let done = condition();
        if !done {
            thread::sleep(POLL);
        }
        done
    })
}


fn terminate(running: &mut Running) -> Result<ExitStatus, Box<dyn std::error::Error>> {
    send(running, Signal::TERM)?;
    Ok(running.child.wait()?)
}


fn send(running: &Running, signal: Signal) -> Result<(), Box<dyn std::error::Error>> {
    let raw = i32::try_from(running.child.id())?;
    Ok(kill_process(Pid::from_raw(raw).ok_or("bad pid")?, signal)?)
}


fn settings_text(base: &Path, tenant: &str, interval: u32) -> String {
    let shown = base.display();
    format!(
        "tenant: {tenant}\naddress: 10.0.0.5\nlog_file: {shown}/opencanary.log\nagent_spool_file: {shown}/outbox/events\naudit_file: {shown}/audit.log\nstate_dir: {shown}/state\ninterval_seconds: {interval}\n"
    )
}


#[test]
fn the_binary_refuses_a_bad_command_line_and_a_bad_settings_file() -> TestResult {
    let usage = Command::new(BINARY).output()?;
    assert!(!usage.status.success());
    assert!(String::from_utf8(usage.stderr)?.contains("usage: ostyr-site-canary <settings-file>"));
    let dir = tempdir()?;
    fs::write(dir.path().join("bad.yaml"), "listen: nowhere\n")?;
    let refused = Command::new(BINARY).arg(dir.path().join("bad.yaml")).output()?;
    assert!(!refused.status.success());
    assert!(String::from_utf8(refused.stderr)?.contains("ostyr-site-canary: "));
    Ok(())
}


#[test]
fn the_binary_follows_the_log_obeys_sighup_and_sums_up_on_sigterm() -> TestResult {
    let dir = tempdir()?;
    let base = dir.path();
    ["outbox", "state"].iter().try_for_each(|name| -> TestResult {
        fs::create_dir(base.join(name))?;
        fs::set_permissions(base.join(name), fs::Permissions::from_mode(PRIVATE_MODE))?;
        Ok(())
    })?;
    let settings = base.join("settings.yaml");
    fs::write(&settings, settings_text(base, "acme", 1))?;
    let mut running = start(&settings)?;
    wait_line(&running, "site canary reader started")?;
    fs::write(base.join("opencanary.log"), format!("{LOGIN}\n{LOGIN}\nnot json\n"))?;
    let outbox = base.join("outbox/events");
    assert!(wait_until(|| fs::read_to_string(&outbox).is_ok_and(|text| text.contains("10.99.0.2"))));
    fs::write(&settings, settings_text(base, "acme", SLOWER))?;
    send(&running, Signal::HUP)?;
    wait_line(&running, "configuration reloaded")?;
    fs::write(&settings, settings_text(base, "other", SLOWER))?;
    send(&running, Signal::HUP)?;
    wait_line(&running, "configuration reload refused")?;
    let audit_file = base.join("audit.log");
    assert!(wait_until(
        || fs::read_to_string(&audit_file).is_ok_and(|text| text.lines().count() == THREE_RECORDS)
    ));
    thread::sleep(POLL);
    let status = terminate(&mut running)?;
    assert!(status.success(), "{status:?}");
    let stopped = wait_line(&running, "site canary reader stopped")?;
    assert!(stopped.contains("appended=2") && stopped.contains("pending=0"), "{stopped}");
    assert!(stopped.contains("uptime_ms=") && !stopped.contains("uptime_ms=0"), "{stopped}");
    let cursor = fs::read_to_string(base.join("state/canary.cursor"))?;
    let log_end = fs::metadata(base.join("opencanary.log"))?.len();
    assert!(cursor.contains(&format!("\"offset\":{log_end}")), "{cursor}");
    let events = fs::read_to_string(&outbox)?;
    assert!(!events.contains(r#""@timestamp":"1970"#), "{events}");
    assert!(
        events
            .lines()
            .last()
            .is_some_and(|line| line.contains(r#""canary_skipped":"1","canary_suppressed":"1""#)),
        "{events}"
    );
    let audit = fs::read_to_string(&audit_file)?;
    let records = audit.lines().collect::<Vec<_>>();
    assert_eq!(records.len(), FOUR_RECORDS, "{audit}");
    let expected = ["canary.start", "applied", "refused", "canary.window"];
    records
        .iter()
        .zip(expected)
        .for_each(|(record, word)| assert!(record.contains(word), "{word}: {record}"));
    Ok(())
}
