#![cfg(unix)]

#[path = "support/loopback.rs"]
mod loopback;
#[path = "support/types.rs"]
mod types;


use rustix::process::{kill_process, Pid, Signal};
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::UdpSocket;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;


const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-site-collector");


const HANG_GUARD: Duration = Duration::from_secs(120);


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3000;


const LINE: &str = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - hello";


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
    let raw = i32::try_from(running.child.id())?;
    kill_process(Pid::from_raw(raw).ok_or("bad pid")?, Signal::TERM)?;
    Ok(running.child.wait()?)
}


fn settings_text(base: &Path, ip: &str, extra: &str) -> String {
    let shown = base.display();
    format!(
        "listen: \"{ip}:0\"\ntenant: acme\naudit_file: {shown}/audit.log\nspool_dir: {shown}/spool\nagent_spool_file: {shown}/agent/agent.spool\n{extra}"
    )
}


#[test]
fn the_binary_refuses_a_bad_command_line_and_a_bad_settings_file() -> TestResult {
    let usage = Command::new(BINARY).output()?;
    assert!(!usage.status.success());
    assert!(String::from_utf8(usage.stderr)?.contains("usage: ostyr-site-collector <settings-file>"));
    let dir = tempdir()?;
    fs::write(dir.path().join("bad.yaml"), "listen: nowhere\n")?;
    let refused = Command::new(BINARY).arg(dir.path().join("bad.yaml")).output()?;
    assert!(!refused.status.success());
    assert!(String::from_utf8(refused.stderr)?.contains("ostyr-site-collector: "));
    Ok(())
}


#[test]
fn the_binary_serves_reloads_on_sighup_and_stops_on_sigterm_with_its_counters() -> TestResult {
    let dir = tempdir()?;
    fs::create_dir(dir.path().join("spool"))?;
    fs::create_dir(dir.path().join("agent"))?;
    let ip = loopback::unique_ip(dir.path());
    let settings = dir.path().join("settings.yaml");
    fs::write(&settings, settings_text(dir.path(), &ip, ""))?;
    let mut running = start(&settings)?;
    wait_line(&running, "site collector started")?;
    let port = loopback::bound_port(&ip)?;
    UdpSocket::bind("127.0.0.1:0")?.send_to(LINE.as_bytes(), format!("{ip}:{port}"))?;
    let agent_spool = dir.path().join("agent/agent.spool");
    assert!(wait_until(|| fs::read_to_string(&agent_spool).is_ok_and(|text| text.contains("hello"))));
    let stamped = fs::read_to_string(&agent_spool)?;
    let event: serde_json::Value = serde_json::from_str(stamped.lines().next().ok_or("no event")?)?;
    let ingested = event
        .pointer("/event/ingested")
        .and_then(serde_json::Value::as_str)
        .ok_or("no ingested")?;
    assert!(ingested > "2026-12-21", "{ingested}");
    let staging = dir.path().join("settings.staging");
    fs::write(&staging, settings_text(dir.path(), &ip, "rate_per_second: 7\n"))?;
    fs::rename(&staging, &settings)?;
    let raw = i32::try_from(running.child.id())?;
    kill_process(Pid::from_raw(raw).ok_or("bad pid")?, Signal::HUP)?;
    wait_line(&running, "configuration reloaded")?;
    let status = terminate(&mut running)?;
    assert!(status.success(), "{status:?}");
    let counters = wait_line(&running, "site collector stopped")?;
    assert!(counters.contains("accepted: 1"), "{counters}");
    assert!(fs::read_to_string(dir.path().join("audit.log"))?.contains("\"tenant\":\"all\""));
    Ok(())
}
