//! The outcome line of a settled admin order: appended to the spool on its own thread, never fatal (F083F).

use crate::dispatch::{command_kind, kind_name, AdminOrder};
use crate::isolation::joined;
use crate::room::{fits, pending_bytes};
use crate::types::Settled;
use agent_channel::blocking::start_on_thread;
use agent_channel::error::BlockingError;
use agent_channel::outcome::outcome_line;
use agent_channel::spool::append_locked;
use agent_channel::types::SpawnFn;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;
use time::OffsetDateTime;
use tracing::warn;


/// The thread name of one outcome append.
pub const OUTCOME_THREAD: &str = "outcome-append";


/// Where an outcome line goes and how: the spool, its cap read once per append, the bounded lock attempts and their pause, the clock.
pub struct OutcomeSink {
    pub spool: PathBuf,
    pub limit: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub lock_attempts: u32,
    pub pause: Arc<dyn Fn() + Send + Sync>,
    pub now: fn() -> OffsetDateTime,
    pub failed: AtomicU64,
}


/// Why an outcome line was not written.
#[derive(Debug, Error)]
pub enum OutcomeLoss {
    #[error("the line does not fit the spool cap")]
    NotFit,
    #[error("the spool size could not be read")]
    Size(#[source] io::Error),
    #[error("the spool append failed")]
    Append(#[source] io::Error),
    #[error("the append thread did not finish")]
    Thread(#[source] BlockingError),
}


/// The size check against the cap read now, then the append under the bounded lock.
pub fn append_line(sink: &OutcomeSink, line: String) -> Result<(), OutcomeLoss> {
    let limit = (sink.limit)();
    let pending = pending_bytes(&sink.spool).map_err(OutcomeLoss::Size)?;
    let lines = [line];
    let room = fits(pending, &lines, limit);
    let [text] = lines;
    if room {
        append_locked(std::iter::once(Ok(text)), &sink.spool, sink.lock_attempts, &mut || (sink.pause)())
            .map(|_appended| ())
            .map_err(OutcomeLoss::Append)
    } else {
        Err(OutcomeLoss::NotFit)
    }
}


/// The result the line carries: success, or the same fixed reason word the audit record got; the status text never.
pub fn result_of(settled: &Settled) -> Result<(), &'static str> {
    settled.0.as_ref().map(|_status| ()).map_err(|reason| *reason)
}


/// The line of one order.
pub fn line_of(sink: &OutcomeSink, order: AdminOrder, result: Result<(), &'static str>) -> String {
    outcome_line(
        command_kind(order.kind),
        order.key_class,
        order.sequence,
        order.issued_at,
        result,
        (sink.now)(),
    )
}


/// Counts a lost line and logs it; the count is logged on powers of two.
pub fn note_loss(sink: &OutcomeSink, order: AdminOrder, loss: &OutcomeLoss) {
    let kind = kind_name(order.kind);
    let sequence = order.sequence;
    let lost = sink.failed.fetch_add(1, Ordering::SeqCst).saturating_add(1);
    let logged = lost.is_power_of_two();
    if logged {
        warn!(kind, sequence, lost, %loss, "outcome line not written");
    }
}


/// Appends the line of a settled order on its own named thread; no result is fatal and none changes anything else.
pub async fn write_outcome(sink: &Arc<OutcomeSink>, spawn: SpawnFn, order: AdminOrder, result: Result<(), &'static str>) {
    write_line(sink, spawn, order, line_of(sink, order, result)).await;
}


/// Appends one line about an order on its own named thread; a line that cannot be written is counted and logged, never fatal.
pub async fn write_line(sink: &Arc<OutcomeSink>, spawn: SpawnFn, order: AdminOrder, line: String) {
    let worker = Arc::clone(sink);
    let started = start_on_thread(spawn, OUTCOME_THREAD, move || append_line(&worker, line));
    let finished = joined(started).await;
    if let Err(loss) = finished.map_err(OutcomeLoss::Thread).and_then(|written| written) {
        note_loss(sink, order, &loss);
    }
}
