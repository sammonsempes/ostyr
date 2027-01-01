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


const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-site-kea");


const HANG_GUARD: Duration = Duration::from_secs(120);


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3000;


const PRIVATE_MODE: u32 = 0o700;


const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const ROW: &str = "10.0.2.1,aa:bb:cc:dd:ee:01,01,3600,4102444800,1,0,0,h1.example.,0,";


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


#[test]
fn the_binary_refuses_a_bad_command_line_and_a_bad_settings_file() -> TestResult {
    let usage = Command::new(BINARY).output()?;
    assert!(!usage.status.success());
    assert!(String::from_utf8(usage.stderr)?.contains("usage: ostyr-site-kea <settings-file>"));
    let dir = tempdir()?;
    fs::write(dir.path().join("bad.yaml"), "listen: nowhere\n")?;
    let refused = Command::new(BINARY).arg(dir.path().join("bad.yaml")).output()?;
    assert!(!refused.status.success());
    assert!(String::from_utf8(refused.stderr)?.contains("ostyr-site-kea: "));
    Ok(())
}


#[test]
fn the_binary_follows_a_lease_file_into_the_outbox_and_stops_on_sigterm() -> TestResult {
    let dir = tempdir()?;
    let base = dir.path();
    fs::create_dir(base.join("outbox"))?;
    fs::create_dir(base.join("state"))?;
    fs::set_permissions(base.join("outbox"), fs::Permissions::from_mode(PRIVATE_MODE))?;
    fs::set_permissions(base.join("state"), fs::Permissions::from_mode(PRIVATE_MODE))?;
    let leases = base.join("kea-leases4.csv");
    fs::write(&leases, format!("{HEADER}\n{ROW}\n"))?;
    let shown = base.display();
    let settings = base.join("settings.yaml");
    fs::write(
        &settings,
        format!(
            "tenant: acme\nlease_files:\n  - {}\nagent_spool_file: {shown}/outbox/events\naudit_file: {shown}/audit.log\nstate_dir: {shown}/state\ninterval_seconds: 1\n",
            leases.display()
        ),
    )?;
    let mut running = start(&settings)?;
    wait_line(&running, "site kea collector started")?;
    let outbox = base.join("outbox/events");
    assert!(wait_until(|| fs::read_to_string(&outbox).is_ok_and(|text| text.contains("10.0.2.1"))));
    let status = terminate(&mut running)?;
    assert!(status.success(), "{status:?}");
    let counts = wait_line(&running, "lease follower counts")?;
    assert!(counts.contains("appended=1"), "{counts}");
    Ok(())
}


const SLOWER: u32 = 2;


const TWO_RECORDS: usize = 2;


fn send_hup(running: &Running) -> Result<(), Box<dyn std::error::Error>> {
    let raw = i32::try_from(running.child.id())?;
    kill_process(Pid::from_raw(raw).ok_or("bad pid")?, Signal::HUP)?;
    Ok(())
}


#[test]
fn a_real_sighup_is_audited_applied_or_denied_by_the_binary() -> TestResult {
    let dir = tempdir()?;
    let base = dir.path();
    fs::create_dir(base.join("outbox"))?;
    fs::create_dir(base.join("state"))?;
    fs::set_permissions(base.join("outbox"), fs::Permissions::from_mode(PRIVATE_MODE))?;
    fs::set_permissions(base.join("state"), fs::Permissions::from_mode(PRIVATE_MODE))?;
    let leases = base.join("kea-leases4.csv");
    fs::write(&leases, format!("{HEADER}\n{ROW}\n"))?;
    let shown = base.display();
    let settings_text = |tenant: &str, interval: u32| {
        format!(
            "tenant: {tenant}\nlease_files:\n  - {}\nagent_spool_file: {shown}/outbox/events\naudit_file: {shown}/audit.log\nstate_dir: {shown}/state\ninterval_seconds: {interval}\n",
            leases.display()
        )
    };
    let settings = base.join("settings.yaml");
    fs::write(&settings, settings_text("acme", 1))?;
    let mut running = start(&settings)?;
    wait_line(&running, "site kea collector started")?;
    fs::write(&settings, settings_text("acme", SLOWER))?;
    send_hup(&running)?;
    wait_line(&running, "configuration reloaded")?;
    fs::write(&settings, settings_text("other", SLOWER))?;
    send_hup(&running)?;
    wait_line(&running, "configuration reload refused")?;
    let audit_file = base.join("audit.log");
    assert!(wait_until(
        || fs::read_to_string(&audit_file).is_ok_and(|text| text.lines().count() == TWO_RECORDS)
    ));
    let audit = fs::read_to_string(base.join("audit.log"))?;
    let lines: Vec<&str> = audit.lines().collect();
    assert_eq!(lines.len(), TWO_RECORDS, "{audit}");
    assert!(lines.first().is_some_and(|line| line.contains("applied")), "{audit}");
    assert!(
        lines.get(1).is_some_and(|line| line.contains("refused") && line.contains("tenant")),
        "{audit}"
    );
    let status = terminate(&mut running)?;
    assert!(status.success(), "{status:?}");
    Ok(())
}
