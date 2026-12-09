use crate::types::{Handover, JobSpawnFn, StopBody};
use std::future::Future;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{channel, Receiver, SendError};
use std::thread::{self, JoinHandle};
use thiserror::Error;
use tokio::sync::oneshot::{self, error::RecvError};


/// The system refused to start a thread; the kind is kept, the OS text never is.
#[derive(Debug, Error)]
#[error("the system refused the {thread} thread")]
pub struct ThreadRefused {
    pub thread: &'static str,
    pub kind: io::ErrorKind,
}


/// The production spawn: a named thread whose handle goes to the caller.
pub fn spawn_job_named(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name(name.to_owned()).spawn(job)
}


/// Builds the refusal and logs it once, with the OS number (never kept in the error).
pub fn thread_refused(thread: &'static str, error: io::Error) -> ThreadRefused {
    let kind = error.kind();
    let code = error.raw_os_error();
    tracing::error!(thread, ?kind, ?code, "the system refused a thread");
    ThreadRefused { thread, kind }
}


/// Runs a stop; a panic is a `false` with one warning.
pub fn run_caught(thread: &'static str, stop: StopBody) -> bool {
    match catch_unwind(AssertUnwindSafe(stop)) {
        Ok(joined) => joined,
        Err(_payload) => {
            tracing::warn!(thread, "the stop panicked");
            false
        }
    }
}


/// A result nobody reads is logged, never discarded silently.
pub fn note_delivery(delivered: bool) {
    if !delivered {
        tracing::debug!("stop result dropped, the caller is gone");
    }
}


/// The body of the stop thread: takes the stop handed over, runs it, sends its result.
pub fn run_handed_stop(thread: &'static str, stops: Receiver<StopBody>, result: oneshot::Sender<bool>) {
    let joined = match stops.recv() {
        Ok(stop) => run_caught(thread, stop),
        Err(_closed) => {
            tracing::warn!(thread, "no stop was handed over");
            false
        }
    };
    note_delivery(result.send(joined).is_ok());
}


/// A lost result (the thread ended without sending) is `false`, with one warning.
pub fn lost(_closed: RecvError) -> bool {
    tracing::warn!("the stop result was lost");
    false
}


/// The fallback: the stop runs on the calling thread, so the join still happens before the answer.
pub fn run_inline(thread: &'static str, stop: StopBody) -> bool {
    tracing::warn!(thread, "the stop runs on the calling thread");
    run_caught(thread, stop)
}


/// Hands the stop to the thread just spawned; a dropped job gives the stop back, to run inline.
pub fn hand_over(thread: &'static str, stops: std::sync::mpsc::Sender<StopBody>, stop: StopBody, result: oneshot::Receiver<bool>) -> Handover {
    match stops.send(stop) {
        Ok(()) => Handover::Pending(result),
        Err(SendError(back)) => Handover::Inline(run_inline(thread, back)),
    }
}


/// Starts the stop on its own named thread at the call (never an `async fn`); the future gives its `bool`.
pub fn stop_off_runtime(spawn: JobSpawnFn, thread: &'static str, stop: StopBody) -> impl Future<Output = bool> + Send {
    let (stop_sender, stop_receiver) = channel::<StopBody>();
    let (result_sender, result_receiver) = oneshot::channel::<bool>();
    let job = Box::new(move || run_handed_stop(thread, stop_receiver, result_sender));
    let handover = match spawn(thread, job) {
        Ok(_detached) => hand_over(thread, stop_sender, stop, result_receiver),
        Err(error) => {
            let refused = thread_refused(thread, error);
            tracing::warn!(thread, kind = ?refused.kind, "the stop thread was refused");
            Handover::Inline(run_inline(thread, stop))
        }
    };
    async move {
        match handover {
            Handover::Inline(joined) => joined,
            Handover::Pending(result) => result.await.unwrap_or_else(lost),
        }
    }
}
