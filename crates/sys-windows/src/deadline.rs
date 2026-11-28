use crate::types::{BoundedError, SpawnFn};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::Duration;


/// Starts `job` on a named thread; a thread that cannot be created is an `Err`, never a panic.
pub fn spawn_thread(job: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    std::thread::Builder::new().name("sys-windows-bounded".to_owned()).spawn(job).map(drop)
}


/// Runs `work` through `spawn` and waits at most `deadline`; a late worker is left to finish alone and the answer is `Timeout`.
pub fn run_bounded<Answer: Send + 'static>(
    deadline: Duration,
    spawn: SpawnFn,
    work: Box<dyn FnOnce() -> Answer + Send>,
) -> Result<Answer, BoundedError> {
    let (sender, receiver) = channel();
    let millis = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX);
    spawn(Box::new(move || {
        let late = sender.send(work()).is_err();
        tracing::debug!(late, "bounded work answered");
    }))
    .map_err(|error| {
        let kind = error.kind();
        tracing::warn!(?kind, "cannot start the bounded worker");
        BoundedError::WorkerFailed
    })?;
    receiver.recv_timeout(deadline).map_err(|error| match error {
        RecvTimeoutError::Timeout => BoundedError::Timeout { millis },
        RecvTimeoutError::Disconnected => BoundedError::WorkerFailed,
    })
}
