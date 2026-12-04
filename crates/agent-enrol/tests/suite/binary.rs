use std::error::Error;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-agent-enrol");


const HANG_GUARD: Duration = Duration::from_secs(600);


struct Guarded {
    child: Child,
    disarm: Sender<()>,
    _guard: JoinHandle<()>,
}


impl Drop for Guarded {
    fn drop(&mut self) {
        if let Err(error) = self.disarm.send(()) {
            tracing::debug!(%error, "the hang guard had already ended");
        }
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "the child had already ended");
        }
        if let Err(error) = self.child.wait() {
            tracing::debug!(%error, "the child could not be reaped");
        }
    }
}


fn guarded_start(arguments: &[&str]) -> Result<Guarded, Box<dyn Error>> {
    let child = Command::new(PROGRAM)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (disarm, armed) = channel();
    let pid = child.id();
    let guard = spawn(move || {
        if armed.recv_timeout(HANG_GUARD) == Err(RecvTimeoutError::Timeout) {
            match Command::new("kill").arg("-KILL").arg(pid.to_string()).status() {
                Ok(status) => tracing::debug!(%status, "the hang guard killed a stuck command"),
                Err(error) => tracing::debug!(%error, "the hang guard could not kill the command"),
            }
        }
    });
    Ok(Guarded {
        child,
        disarm,
        _guard: guard,
    })
}


fn failing(arguments: &[&str], needle: &str) -> Result<(), Box<dyn Error>> {
    let mut running = guarded_start(arguments)?;
    let mut text = String::new();
    running.child.stderr.take().ok_or("no stderr")?.read_to_string(&mut text)?;
    let mut printed = String::new();
    running.child.stdout.take().ok_or("no stdout")?.read_to_string(&mut printed)?;
    assert_eq!(running.child.wait()?.code(), Some(1), "{text}");
    assert!(text.contains(needle), "{text}");
    assert_eq!(printed, "");
    Ok(())
}


#[test]
fn the_binary_refuses_bad_arguments_and_settings_with_exit_one() -> Result<(), Box<dyn Error>> {
    failing(&[], "usage: ostyr-agent-enrol")?;
    failing(&["issue-code", "-x"], "the tenant name is refused")?;
    failing(&["--settings", "/nonexistent/enrol.yaml", "issue-code", "acme"], "settings:")
}
