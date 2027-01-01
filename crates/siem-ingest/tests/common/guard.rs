use std::error::Error;
use std::io::Read;
use std::process::{Child, ExitStatus};
use std::thread::sleep;
use std::time::Duration;


const HANG_POLLS: usize = 12_000;


const HANG_POLL_MS: u64 = 10;


/// A spawned binary that is killed and reaped when the test ends, however it ends.
pub struct Spawned {
    pub child: Child,
}


impl Drop for Spawned {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            tracing::warn!(%error, "cannot kill the test child");
        }
        if let Err(error) = self.child.wait() {
            tracing::warn!(%error, "cannot reap the test child");
        }
    }
}


/// Waits for the child to exit; a child still running after the hang guard is a named error, never a hang.
pub fn exit_status(spawned: &mut Spawned) -> Result<ExitStatus, Box<dyn Error + Send + Sync>> {
    let mut polls = 0;
    let mut status = spawned.child.try_wait()?;
    while status.is_none() && polls < HANG_POLLS {
        sleep(Duration::from_millis(HANG_POLL_MS));
        polls += 1;
        status = spawned.child.try_wait()?;
    }
    status.ok_or_else(|| "the service did not exit: hang guard reached".into())
}


/// Reads what an exited child wrote to stderr.
pub fn stderr_text(spawned: &mut Spawned) -> Result<String, Box<dyn Error + Send + Sync>> {
    let mut text = String::new();
    spawned.child.stderr.take().ok_or("no stderr")?.read_to_string(&mut text)?;
    Ok(text)
}
