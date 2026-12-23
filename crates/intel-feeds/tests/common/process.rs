use crate::types::TestResult;
use rustix::process::{kill_process, Pid, Signal};
use std::error::Error;
use std::io::{BufRead, BufReader};
use std::iter::from_fn;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};


pub const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-intel");


pub const HANG_GUARD: Duration = Duration::from_secs(120);


const EXIT_POLL: Duration = Duration::from_millis(10);


pub struct Running {
    pub child: Child,
    lines: Receiver<String>,
    pub seen: Vec<String>,
}


impl Drop for Running {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "child already gone");
        }
        if let Err(error) = self.child.wait() {
            tracing::warn!(%error, "child not reaped");
        }
    }
}


pub fn start(settings: &Path) -> Result<Running, Box<dyn Error>> {
    let mut child = Command::new(BINARY).arg(settings).stderr(Stdio::piped()).spawn()?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let (sender, lines) = channel();
    spawn(move || {
        BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
            .for_each(|line| drop(sender.send(line)))
    });
    Ok(Running {
        child,
        lines,
        seen: Vec::new(),
    })
}


pub fn wait_for(running: &mut Running, wanted: &str) -> Result<String, Box<dyn Error>> {
    let known = running.seen.iter().find(|line| line.contains(wanted)).cloned();
    let deadline = Instant::now() + HANG_GUARD;
    let found = known.or_else(|| {
        from_fn(|| {
            deadline
                .checked_duration_since(Instant::now())
                .and_then(|left| running.lines.recv_timeout(left).ok())
        })
        .inspect(|line| running.seen.push(line.clone()))
        .find(|line| line.contains(wanted))
    });
    Ok(found.ok_or_else(|| format!("the line `{wanted}` never came"))?)
}


pub fn wait_exit(running: &mut Running) -> Result<ExitStatus, Box<dyn Error>> {
    let deadline = Instant::now() + HANG_GUARD;
    let exited = from_fn(|| (Instant::now() < deadline).then(|| running.child.try_wait()))
        .find_map(|polled| match polled {
            Ok(None) => {
                sleep(EXIT_POLL);
                None
            }
            other => Some(other),
        })
        .transpose()?
        .flatten();
    Ok(exited.ok_or("hang guard: the child did not exit after the signal")?)
}


pub fn signal(running: &Running, which: Signal) -> TestResult {
    let pid = Pid::from_child(&running.child);
    Ok(kill_process(pid, which)?)
}
