use crate::canary_dedupe::{admit, canary_key, prune};
use crate::canary_follow::{fault_of, follow_limits, read_log};
use crate::canary_line::{hit_event_line, parse_canary_line, summary_event_line};
use crate::canary_model::{
    Admit, CanaryCounts, CanaryIo, CanaryLine, CanaryRecord, CanaryRuntime, LogFault, LogRead, SummaryWindow, CANARY_SUMMARY_MS, MAX_TICKS_PER_ROUND,
};
use crate::error::CanaryLineError;
use crate::kea::outbox_bytes;
use crate::kea_model::{Drain, MAX_OUTBOX_BYTES};
use crate::serve::error_chain;
use crate::types::Millis;
use ndr::model::Cursor;
use std::io;
use tracing::{error, info, warn};


pub const CURSOR_NAME: &str = "canary.cursor";


pub const CURSOR_TEMPORARY: &str = "canary.cursor.tmp";


fn queue_line(runtime: &mut CanaryRuntime, line: Result<String, CanaryLineError>) -> bool {
    let accepted = line.is_ok();
    match line {
        Ok(text) => runtime.pending.push(text),
        Err(_) => runtime.totals.refused_contract += 1,
    }
    accepted
}


fn absorb_hit(runtime: &mut CanaryRuntime, io: &CanaryIo, record: &CanaryRecord, now_ms: Millis) {
    match admit(&mut runtime.table, canary_key(record), now_ms) {
        Admit::Emit { repeats } => {
            queue_line(runtime, hit_event_line(record, runtime.address, repeats, (io.wall)()));
        }
        Admit::Fold => runtime.window.counts.suppressed += 1,
        Admit::Capped => runtime.window.counts.capped += 1,
    }
}


/// One log line: an event to append, or one more in the counter that names why it is not.
pub fn absorb_line(runtime: &mut CanaryRuntime, io: &CanaryIo, line: &str, now_ms: Millis) {
    match parse_canary_line(line) {
        Ok(CanaryLine::Hit(record)) => absorb_hit(runtime, io, &record, now_ms),
        Ok(CanaryLine::NotAHit) => runtime.totals.ignored += 1,
        Err(CanaryLineError::Oversize) => runtime.window.counts.oversize += 1,
        Err(_) => runtime.window.counts.skipped += 1,
    }
}


fn add_missed(window: &mut SummaryWindow, missed: u64) {
    window.counts.missed = window.counts.missed.saturating_add(missed);
}


fn absorb_read(runtime: &mut CanaryRuntime, io: &CanaryIo, read: &LogRead, now_ms: Millis) {
    let stuck = read.skipping && !runtime.window.skipping;
    runtime.window.skipping |= read.skipping;
    runtime.window.counts.oversize += read.oversize + u64::from(stuck);
    add_missed(&mut runtime.window, read.missed);
    read.lines.iter().for_each(|line| absorb_line(runtime, io, line, now_ms));
}


/// A log that is absent or refused is tried again at the next tick; only a change is a log line, a refusal is counted each time.
pub fn note_fault(runtime: &mut CanaryRuntime, fault: Option<LogFault>) {
    if runtime.fault != fault {
        match fault {
            Some(LogFault::Absent) => warn!("the canary log does not exist yet, the reader waits for it"),
            Some(LogFault::Refused) => warn!("the canary log is not a regular file with one name and is refused"),
            Some(LogFault::Unreadable) => warn!("the canary log cannot be read"),
            None => info!("the canary log is read again"),
        }
    }
    let lost = fault.is_some_and(|kind| kind != LogFault::Absent);
    add_missed(&mut runtime.window, u64::from(lost));
    runtime.fault = fault;
}


/// Keeps the cursor to store once the lines before it are in the outbox; without one the last stored cursor stays.
pub fn note_cursor(runtime: &mut CanaryRuntime, cursor: io::Result<Cursor>) {
    match cursor {
        Ok(place) => runtime.awaiting = Some(place),
        Err(failure) => {
            runtime.totals.cursor_failures += 1;
            warn!(kind = ?failure.kind(), "the place in the canary log cannot be computed");
        }
    }
}


/// Reads one tick into `pending` and the counters; true when more lines wait.
fn read_tick(runtime: &mut CanaryRuntime, io: &CanaryIo) -> bool {
    let now_ms = (io.monotonic)();
    prune(&mut runtime.table, now_ms);
    match read_log(
        &mut runtime.reader,
        &runtime.log_file,
        &follow_limits(),
        &mut runtime.window.counts.missed,
    ) {
        Ok(read) => {
            note_fault(runtime, None);
            absorb_read(runtime, io, &read, now_ms);
            note_cursor(runtime, read.cursor);
            read.more
        }
        Err(failure) => {
            note_fault(runtime, Some(fault_of(&failure)));
            false
        }
    }
}


fn append_pending(runtime: &mut CanaryRuntime, io: &CanaryIo) -> io::Result<Drain> {
    let spool = &runtime.agent.spool_path;
    let bytes = runtime.pending.iter().map(|line| line.len() as u64 + 1).sum::<u64>();
    if runtime.pending.is_empty() {
        Ok(Drain::Done)
    } else if outbox_bytes(spool)?.saturating_add(bytes) > MAX_OUTBOX_BYTES {
        Ok(Drain::Full)
    } else {
        (io.append)(&runtime.pending, spool)?;
        runtime.totals.appended += runtime.pending.len() as u64;
        runtime.pending.clear();
        Ok(Drain::Done)
    }
}


fn note_pause(runtime: &mut CanaryRuntime, full: bool) {
    if full && !runtime.paused {
        runtime.totals.outbox_pauses += 1;
        warn!("the outbox is full, the canary reader is paused and nothing is dropped");
    }
    if !full && runtime.paused {
        info!("the outbox has room again, the canary reader resumes");
    }
    runtime.paused = full;
}


fn store_cursor(runtime: &mut CanaryRuntime, io: &CanaryIo) -> bool {
    match runtime.awaiting.take() {
        None => true,
        Some(cursor) if runtime.written.as_ref() == Some(&cursor) => true,
        Some(cursor) => match (io.store_cursor)(&runtime.state_dir, CURSOR_TEMPORARY, CURSOR_NAME, &cursor) {
            Ok(()) => {
                runtime.written = Some(cursor);
                true
            }
            Err(failure) => {
                runtime.totals.cursor_failures += 1;
                runtime.awaiting = Some(cursor);
                let cause = error_chain(&failure);
                warn!(cause, "the canary cursor cannot be written, nothing more is read until it is");
                false
            }
        },
    }
}


/// Appends the pending lines, then stores the cursor of the tick they came from; false when either has to be tried again.
pub fn settle(runtime: &mut CanaryRuntime, io: &CanaryIo) -> bool {
    match append_pending(runtime, io) {
        Ok(Drain::Done) => {
            note_pause(runtime, false);
            store_cursor(runtime, io)
        }
        Ok(Drain::Full) => {
            note_pause(runtime, true);
            false
        }
        Err(error) => {
            runtime.totals.append_failures += 1;
            warn!(kind = ?error.kind(), "the outbox cannot be written, the events stay pending");
            false
        }
    }
}


/// One step: what is pending is settled before the next tick is read, and that tick is settled at once; true when more lines wait.
pub fn canary_step(runtime: &mut CanaryRuntime, io: &CanaryIo) -> bool {
    if settle(runtime, io) {
        let more = read_tick(runtime, io);
        settle(runtime, io) && more
    } else {
        false
    }
}


/// Ends the summary window: its line is queued when a counter is not zero, and the counters are returned for the audit.
fn close_window(runtime: &mut CanaryRuntime, io: &CanaryIo) -> Option<CanaryCounts> {
    let counts = runtime.window.counts;
    let quiet = counts == CanaryCounts::default();
    let queued = !quiet && queue_line(runtime, summary_event_line(counts, runtime.address, (io.wall)()));
    if quiet || queued {
        runtime.window = SummaryWindow {
            started_ms: Some((io.monotonic)()),
            ..SummaryWindow::default()
        };
    }
    queued.then_some(counts)
}


fn log_refusals(runtime: &CanaryRuntime, before: u64) {
    let refused = runtime.totals.refused_contract - before;
    if refused > 0 {
        error!(refused, "canary events were refused by the line contract and dropped");
    }
}


/// A round: ticks while more lines wait, at most `MAX_TICKS_PER_ROUND`, then the summary of a window that is over.
pub fn canary_round(runtime: &mut CanaryRuntime, io: &CanaryIo) -> Option<CanaryCounts> {
    let refused_before = runtime.totals.refused_contract;
    let started = *runtime.window.started_ms.get_or_insert_with(io.monotonic);
    (0..MAX_TICKS_PER_ROUND).find(|_| !canary_step(runtime, io));
    let over = (io.monotonic)().saturating_sub(started) >= CANARY_SUMMARY_MS;
    let summary = if over && runtime.pending.is_empty() {
        close_window(runtime, io)
    } else {
        None
    };
    settle(runtime, io);
    log_refusals(runtime, refused_before);
    summary
}


/// The last summary, so a stop loses no counter.
pub fn finish(runtime: &mut CanaryRuntime, io: &CanaryIo) -> Option<CanaryCounts> {
    let refused_before = runtime.totals.refused_contract;
    let summary = close_window(runtime, io);
    settle(runtime, io);
    log_refusals(runtime, refused_before);
    summary
}


/// The counts of the run as fixed names and numbers, never a word of a peer.
pub fn totals_summary(runtime: &CanaryRuntime) -> String {
    let totals = &runtime.totals;
    format!(
        "appended={} ignored={} refused_contract={} outbox_pauses={} append_failures={} cursor_failures={} pending={}",
        totals.appended,
        totals.ignored,
        totals.refused_contract,
        totals.outbox_pauses,
        totals.append_failures,
        totals.cursor_failures,
        runtime.pending.len()
    )
}
