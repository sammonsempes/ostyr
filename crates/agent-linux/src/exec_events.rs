use crate::file_canary::CanaryState;
use crate::file_decoy::DecoyBook;
use crate::file_events::{file_pending, final_file_status, FileDelivery, OwnProcess};
use crate::spool::append_within;
use crate::types::{MonotonicFn, OffsetFn, SharedSource, SpoolLock};
use core_audit::ecs::ECS_VERSION;
use ebpf_probes::drain::{missing_exec_drain, DrainReport, Drained, KernelDropped, ProbeDrain, ProbeDrained, RecursionMisses};
use ebpf_probes::record::ExecRecord;
use serde_json::{json, Value};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


/// The exec producer may keep at most `max_spool_bytes / EXEC_SPOOL_DIVISOR` pending, so its lines never take the headroom of the other producers.
pub const EXEC_SPOOL_DIVISOR: u64 = 8;


/// The stamp written when the clock cannot be formatted.
pub const EPOCH_TEXT: &str = "1970-01-01T00:00:00Z";


pub const STATUS_INTERVAL_SECONDS: u64 = 60;


pub const DATASET_EXEC: &str = "ostyr.exec";


pub const DATASET_STATUS: &str = "ostyr.exec_probe.status";


pub const NANOS_PER_SECOND: i128 = 1_000_000_000;


pub const NANOS_PER_SECOND_U64: u64 = 1_000_000_000;


/// Where the exec producer writes and the clocks it reads.
#[derive(Clone, Debug)]
pub struct ExecSink {
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub lock: SpoolLock,
    pub settings: SharedSource,
    pub offset: OffsetFn,
    pub monotonic: MonotonicFn,
    pub line_limit: usize,
    pub own: OwnProcess,
    pub host: Option<String>,
}


/// What was lost since the last status event; the two counter faults are drain counts, kept apart from the sums.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Losses {
    pub limited: u64,
    pub kernel_dropped: u64,
    pub refused: u64,
    pub spool_full: u64,
    pub bad_time: u64,
    pub counter_unknown: u64,
    pub counter_went_down: u64,
    pub recursion_missed: u64,
    pub recursion_unknown: u64,
    pub recursion_went_down: u64,
}


/// What the delivery keeps between two drains.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Delivery {
    pub losses: Losses,
    pub last_status: Option<u64>,
}


/// Realtime minus monotonic nanoseconds, sampled once per drain.
pub fn system_offset() -> i128 {
    let monotonic = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let monotonic_ns = i128::from(monotonic.tv_sec) * NANOS_PER_SECOND + i128::from(monotonic.tv_nsec);
    OffsetDateTime::now_utc().unix_timestamp_nanos() - monotonic_ns
}


/// The byte bound of the exec producer for one settings snapshot.
pub fn exec_cap(max_spool_bytes: u64) -> u64 {
    max_spool_bytes / EXEC_SPOOL_DIVISOR
}


/// `@timestamp` of a record: none when the sum leaves RFC 3339's range.
pub fn timestamp_text(offset: i128, monotonic_ns: u64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp_nanos(offset.saturating_add(i128::from(monotonic_ns)))
        .ok()
        .and_then(|time| time.format(&Rfc3339).ok())
}


/// The stamp of a line built now.
pub fn now_text() -> String {
    epoch_unless(OffsetDateTime::now_utc().format(&Rfc3339).ok())
}


/// The stamp, or the epoch (logged) when the clock leaves RFC 3339's range.
pub fn epoch_unless(stamp: Option<String>) -> String {
    stamp.unwrap_or_else(|| {
        tracing::error!("the clock cannot be written as RFC 3339");
        EPOCH_TEXT.to_owned()
    })
}


/// One exec event; `process.name` is the exec'ing user's text (untrusted), the ids are the real uid and gid of the record in the initial pid namespace.
pub fn exec_line(record: &ExecRecord, timestamp: &str, host: Option<&str>) -> String {
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "event", "category": ["process"], "type": ["start"], "dataset": DATASET_EXEC},
            "process": {
                "pid": record.pid,
                "name": record.comm,
                "parent": {"pid": record.ppid},
                "real_user": {"id": record.uid.to_string()},
                "real_group": {"id": record.gid.to_string()},
            },
        }),
        host,
    )
    .to_string()
}


/// The lines of a drain and the count of records refused for an unwritable time.
pub fn exec_lines(records: &[ExecRecord], offset: i128, host: Option<&str>) -> (Vec<String>, u64) {
    let lines: Vec<String> = records
        .iter()
        .filter_map(|record| timestamp_text(offset, record.monotonic_ns).map(|stamp| exec_line(record, &stamp, host)))
        .collect();
    let refused = u64::try_from(records.len().saturating_sub(lines.len())).unwrap_or(u64::MAX);
    (lines, refused)
}


/// Adds one drain report to the pending losses.
pub fn add_report(losses: Losses, report: &DrainReport) -> Losses {
    let (dropped, unknown, went_down) = match report.kernel_dropped {
        KernelDropped::Counted(count) => (count, 0, 0),
        KernelDropped::Unknown => (0, 1, 0),
        KernelDropped::CounterWentDown => (0, 0, 1),
    };
    let (missed, recursion_unknown, recursion_went_down) = match report.recursion_misses {
        RecursionMisses::Counted(count) => (count, 0, 0),
        RecursionMisses::Unknown => (0, 1, 0),
        RecursionMisses::CounterWentDown => (0, 0, 1),
        RecursionMisses::Unsupported => (0, 0, 0),
    };
    Losses {
        recursion_missed: losses.recursion_missed.saturating_add(missed),
        recursion_unknown: losses.recursion_unknown.saturating_add(recursion_unknown),
        recursion_went_down: losses.recursion_went_down.saturating_add(recursion_went_down),
        limited: losses.limited.saturating_add(report.limited),
        kernel_dropped: losses.kernel_dropped.saturating_add(dropped),
        refused: losses.refused.saturating_add(report.refused),
        counter_unknown: losses.counter_unknown.saturating_add(unknown),
        counter_went_down: losses.counter_went_down.saturating_add(went_down),
        ..losses
    }
}


/// Whether the status event is due: losses pending and none sent within `STATUS_INTERVAL_SECONDS`.
pub fn status_due(losses: &Losses, last_status: Option<u64>, now: u64) -> bool {
    losses != &Losses::default() && last_status.is_none_or(|last| now.saturating_sub(last) >= STATUS_INTERVAL_SECONDS)
}


/// The status event: every count under its own name, the two counter faults never folded into `kernel_dropped`.
pub fn status_line(losses: &Losses, timestamp: &str, host: Option<&str>) -> String {
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "state", "category": ["process"], "type": ["info"], "dataset": DATASET_STATUS},
            "ostyr": {"exec_probe": {
                "limited": losses.limited,
                "kernel_dropped": losses.kernel_dropped,
                "refused": losses.refused,
                "spool_full": losses.spool_full,
                "bad_time": losses.bad_time,
                "counter_unknown": losses.counter_unknown,
                "counter_went_down": losses.counter_went_down,
                "recursion_missed": losses.recursion_missed,
                "recursion_unknown": losses.recursion_unknown,
                "recursion_went_down": losses.recursion_went_down,
            }},
        }),
        host,
    )
    .to_string()
}


/// `@timestamp` of a status event at `seconds` of the monotonic clock: none when it leaves RFC 3339's range, as for a record.
pub fn status_timestamp(offset: i128, seconds: u64) -> Option<String> {
    timestamp_text(offset, seconds.saturating_mul(NANOS_PER_SECOND_U64))
}


/// Adds `host.name` and `host.hostname` (agent-asserted, for display) to an event; nothing when the host name is unknown.
pub fn with_host(mut event: Value, host: Option<&str>) -> Value {
    if let (Some(name), Some(fields)) = (host, event.as_object_mut()) {
        fields.insert("host".to_owned(), json!({"name": name, "hostname": name}));
    }
    event
}


/// The one extra warn text of a drain whose own losses (spool bound, time) are not in the loader's line.
pub fn own_loss_text(spool_full: u64, bad_time: u64) -> Option<String> {
    (spool_full > 0 || bad_time > 0).then(|| format!("exec producer lost events: spool_full={spool_full} bad_time={bad_time}"))
}


/// One drain: the event lines within the exec cap, then the status event when due (one line a minute, so it is held to the whole bound, never the exec cap: a producer at its cap must still be able to report it); a failing write is the error.
pub fn deliver(sink: &ExecSink, state: Delivery, drained: &Drained) -> io::Result<Delivery> {
    let (lines, bad_time) = exec_lines(&drained.records, (sink.offset)(), sink.host.as_deref());
    let bound = sink.settings.load().max_spool_bytes;
    let cap = exec_cap(bound);
    let written = append_within(&sink.lock, &sink.spool, &sink.sending, cap, &lines)?;
    let spool_full = if written { 0 } else { lines.len() as u64 };
    let pending = Losses {
        spool_full: state.losses.spool_full.saturating_add(spool_full),
        bad_time: state.losses.bad_time.saturating_add(bad_time),
        ..add_report(state.losses, &drained.report)
    };
    let now = (sink.monotonic)();
    let status: Vec<String> = status_timestamp((sink.offset)(), now)
        .iter()
        .map(|text| status_line(&pending, text, sink.host.as_deref()))
        .collect();
    let sent =
        status_due(&pending, state.last_status, now) && !status.is_empty() && append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)?;
    own_loss_text(spool_full, bad_time).iter().for_each(|text| tracing::warn!("{text}"));
    Ok(if sent {
        Delivery {
            losses: Losses::default(),
            last_status: Some(now),
        }
    } else {
        Delivery {
            losses: pending,
            last_status: state.last_status,
        }
    })
}


/// `deliver` for the probe thread: a failing write sets `stop` and reports the error to the controller, and the state keeps the drain's report counts for the final status.
pub fn deliver_or_stop(sink: &ExecSink, state: Delivery, drained: &Drained, stop: &AtomicBool, failures: &Sender<io::Error>) -> Delivery {
    deliver(sink, state.clone(), drained).unwrap_or_else(|error| {
        tracing::error!(%error, "exec spool write failed, the probe stops");
        stop.store(true, Ordering::Relaxed);
        failures.send(error).inspect_err(|_| tracing::warn!("the controller is gone")).ok();
        Delivery {
            losses: add_report(state.losses, &drained.report),
            ..state
        }
    })
}


/// The delivery state of a probe thread; when the thread ends (disable, spool failure, panic) the drop writes the pending counts as one last status.
#[derive(Debug)]
pub struct ThreadDelivery {
    pub sink: ExecSink,
    pub state: Delivery,
    pub file_state: FileDelivery,
    pub canary: CanaryState,
    pub decoy: DecoyBook,
}


impl Drop for ThreadDelivery {
    fn drop(&mut self) {
        log_final_status(
            final_status(&self.sink, &self.state.losses),
            self.state.losses != Losses::default(),
            "exec",
        );
        let owed = file_pending(&self.file_state);
        log_final_status(final_file_status(&self.sink, &self.file_state), owed, "file");
    }
}


/// Logs a final status that failed, or that the bound refused while counts were pending.
pub fn log_final_status(result: io::Result<bool>, pending: bool, kind: &str) {
    match result {
        Err(error) => tracing::warn!(%error, kind, "final status not written"),
        Ok(false) if pending => tracing::warn!(kind, "final status refused, the counts are lost"),
        Ok(_) => {}
    }
}


/// The exec drain of one poll; a poll that carries none reads as the unknown exec drain (the loader already guarantees one).
pub fn exec_drain(drains: Vec<ProbeDrain>) -> Drained {
    drains
        .into_iter()
        .find_map(|entry| match entry.drained {
            ProbeDrained::Exec(drained) => Some(drained),
            ProbeDrained::File(_) => None,
        })
        .unwrap_or_else(missing_exec_drain)
}


/// The pending counts as one status line within the whole `max_spool_bytes`, whatever the interval; `false` when nothing is pending or the bound refuses it.
pub fn final_status(sink: &ExecSink, losses: &Losses) -> io::Result<bool> {
    let bound = sink.settings.load().max_spool_bytes;
    let status: Vec<String> = status_timestamp((sink.offset)(), (sink.monotonic)())
        .iter()
        .map(|text| status_line(losses, text, sink.host.as_deref()))
        .collect();
    if losses == &Losses::default() || status.is_empty() {
        Ok(false)
    } else {
        append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)
    }
}
