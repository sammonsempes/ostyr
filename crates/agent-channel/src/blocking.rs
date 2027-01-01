use crate::error::{AppError, BlockingError};
use crate::types::SpawnFn;
use futures_util::TryFutureExt;
use std::future::Future;
use std::io;
use tokio::sync::oneshot;
use tokio::sync::oneshot::error::RecvError;


pub const SETTLE_SITE: &str = "settle_events";


pub const SETTLE_THREAD: &str = "settle-events";


pub const CLAIM_SITE: &str = "claim_spool";


pub const CLAIM_THREAD: &str = "claim-spool";


/// The production spawn: a named detached `std::thread`; a refusal is the `io::Error` of the OS.
pub fn spawn_named(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    std::thread::Builder::new().name(name.to_owned()).spawn(job).map(|_detached| ())
}


/// The spawn refusal as a named error; checked before the receiver is read, since a refused spawn drops the job.
pub fn started(result: io::Result<()>) -> Result<(), BlockingError> {
    result.map_err(|error| BlockingError::Unavailable {
        kind: error.kind(),
        code: error.raw_os_error(),
    })
}


/// The receiver ended without a value: the closure unwound or the job was dropped.
pub fn lost(_closed: RecvError) -> BlockingError {
    BlockingError::Lost
}


/// A result nobody reads is logged, never discarded silently.
pub fn note_delivery(delivered: bool) {
    if !delivered {
        tracing::debug!("blocking result dropped, the caller is gone");
    }
}


/// Starts `work` on its own named thread at once (never an `async fn`: nothing would start before the first poll); the future gives its value.
pub fn start_on_thread<Output: Send + 'static>(
    spawn: SpawnFn,
    name: &'static str,
    work: impl FnOnce() -> Output + Send + 'static,
) -> Result<impl Future<Output = Result<Output, BlockingError>> + Unpin + Send, BlockingError> {
    let (sender, receiver) = oneshot::channel();
    let job = Box::new(move || note_delivery(sender.send(work()).is_ok()));
    started(spawn(name, job))?;
    Ok(receiver.map_err(lost as fn(RecvError) -> BlockingError))
}


/// Waits for a started thread; a refusal or a lost result is the named error of its site.
pub async fn await_started<Output>(
    site: &'static str,
    pending: Result<impl Future<Output = Result<Output, BlockingError>>, BlockingError>,
) -> Result<Output, AppError> {
    let future = pending.map_err(|source| AppError::Blocking { site, source })?;
    future.await.map_err(|source| AppError::Blocking { site, source })
}
