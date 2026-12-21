use crate::exec_events::{add_report, status_timestamp, timestamp_text, with_host, ExecSink, Losses, STATUS_INTERVAL_SECONDS};
use crate::kill::INIT_PID_NAMESPACE_INODE;
use crate::spool::append_within;
use crate::types::NamespaceFn;
use core_audit::ecs::ECS_VERSION;
use ebpf_probes::decoy::DecoyHit;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, ProbeDrain, ProbeDrained, RecursionMisses};
use ebpf_probes::record::FileRecord;
use serde_json::{json, Map, Value};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;


/// The file producer may keep at most `max_spool_bytes / FILE_SPOOL_DIVISOR` pending: half of the exec cap, so a file flood always leaves exec `max / 16` of headroom.
pub const FILE_SPOOL_DIVISOR: u64 = 16;


pub const DATASET_FILE: &str = "ostyr.file";


pub const DATASET_FILE_STATUS: &str = "ostyr.file_probe.status";


/// The longest file line the worst-case record can make (256 path bytes all escaped, every integer at its maximum).
pub const MAX_FILE_LINE_BYTES: usize = 1_792;


/// The decoy counts since the last file status event: key sets that changed, entries refused, hardlink duplicates, and decoy opens whose records were lost.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DecoyLosses {
    pub set_changed: u64,
    pub refused: u64,
    pub duplicates: u64,
    pub kept: u64,
    pub skipped_lines: u64,
    pub lost: u64,
    pub ring_dropped: u64,
}


/// What was lost since the last file status event: the shared counts plus the lines over the batch line limit.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileLosses {
    pub base: Losses,
    pub oversized: u64,
    pub pid_namespace: u64,
    pub canary: u64,
    pub decoy: DecoyLosses,
}


/// The agent's own kernel identity: its tgid and whether it runs in the initial pid namespace (the only one where that tgid matches a record's `pid`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnProcess {
    pub pid: u32,
    pub initial_namespace: bool,
}


/// What the kernel program skipped for the agent's own tgid, apart from every loss: the cumulative delta, and how many drains could not read or went down.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OwnKernel {
    pub skipped: u64,
    pub unknown: u64,
    pub went_down: u64,
}


/// The records of one drain split by what the agent does with them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileBatch {
    pub lines: Vec<String>,
    pub bad_time: u64,
    pub oversized: u64,
    pub own_agent: u64,
    pub pid_namespace: u64,
}


/// What the file probe is, as the status line says it: `attached` and `stalled` come from the liveness canary only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FileState {
    #[default]
    Unconfirmed,
    Attached,
    Stalled,
    Unavailable,
    Disabled,
    NotBuilt,
}


/// The state and its fixed reason word (a `LoadError` variant name, `Panic`, `Spawn` or `LoadDeadline`; never an errno, a path or peer text).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FileHealth {
    pub state: FileState,
    pub reason: Option<&'static str>,
}


/// What the file delivery keeps between two drains.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileDelivery {
    pub health: FileHealth,
    pub written: Option<FileHealth>,
    pub losses: FileLosses,
    pub last_status: Option<u64>,
    pub own_agent: u64,
    pub own_kernel: OwnKernel,
}


/// The byte bound of the file producer for one settings snapshot.
pub fn file_cap(max_spool_bytes: u64) -> u64 {
    max_spool_bytes / FILE_SPOOL_DIVISOR
}


/// One file-open event; `file.path` is the opener's text (untrusted, escaped, absent when the kernel could not name it), `(file.device, file.inode)` is the identity.
pub fn file_line(record: &FileRecord, timestamp: &str, host: Option<&str>) -> String {
    let path = (!record.too_long && !record.path_error).then(|| ("path", json!(record.path)));
    let file: Map<String, Value> = [("inode", json!(record.inode.to_string())), ("device", json!(record.device))]
        .into_iter()
        .chain(path)
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    let decoy = record.decoy.then_some(("decoy", json!(1)));
    let ostyr: Map<String, Value> = [
        ("flags", json!(record.flags)),
        ("mode", json!(record.mode)),
        ("mount_namespace", json!(record.mount_namespace)),
        ("too_long", json!(record.too_long)),
        ("path_error", json!(record.path_error)),
        ("unlinked", json!(record.unlinked)),
    ]
    .into_iter()
    .chain(decoy)
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "event", "category": ["file"], "type": ["access"], "action": "open", "dataset": DATASET_FILE},
            "process": {"pid": record.pid, "real_user": {"id": record.uid.to_string()}},
            "file": file,
            "ostyr": {"file": ostyr},
        }),
        host,
    )
    .to_string()
}


/// The agent's identity read once at start; an unreadable or other pid namespace is warned once and every file record is then refused.
pub fn own_process(namespace: NamespaceFn, pid: u32) -> OwnProcess {
    let initial_namespace = namespace().is_ok_and(|inode| inode == INIT_PID_NAMESPACE_INODE);
    if !initial_namespace {
        tracing::warn!("file probe: not in the initial pid namespace, file lines are not written");
    }
    OwnProcess { pid, initial_namespace }
}


/// The tgid the kernel file program skips: the agent's own, only in the initial pid namespace where it matches a record's `pid`, else 0 (nothing skipped).
pub fn kernel_own_tgid(own: &OwnProcess) -> u32 {
    if own.initial_namespace {
        own.pid
    } else {
        0
    }
}


/// The kernel skip count of the file probe in a poll's drains (none when the file probe is not attached).
pub fn file_own_skipped(drains: &[ProbeDrain]) -> Option<KernelDropped> {
    drains.iter().find_map(|entry| match entry.drained {
        ProbeDrained::File(_) => entry.own_skipped,
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => None,
    })
}


/// Adds one poll's kernel skip count: a failed read or a lower counter is counted apart, never as 0 skipped.
pub fn add_own_kernel(state: FileDelivery, skipped: Option<KernelDropped>) -> FileDelivery {
    let own = state.own_kernel;
    let own_kernel = match skipped {
        None => own,
        Some(KernelDropped::Counted(count)) => OwnKernel {
            skipped: own.skipped.saturating_add(count),
            ..own
        },
        Some(KernelDropped::Unknown) => OwnKernel {
            unknown: own.unknown.saturating_add(1),
            ..own
        },
        Some(KernelDropped::CounterWentDown) => OwnKernel {
            went_down: own.went_down.saturating_add(1),
            ..own
        },
    };
    FileDelivery { own_kernel, ..state }
}


/// The lines of a drain: the agent's own records (initial namespace only) or every record (other namespace) are counted, never written.
pub fn file_lines(records: &[FileRecord], offset: i128, line_limit: usize, own: &OwnProcess, host: Option<&str>) -> FileBatch {
    let foreign: Vec<&FileRecord> = records.iter().filter(|record| own.initial_namespace && record.pid != own.pid).collect();
    let stamped: Vec<String> = foreign
        .iter()
        .filter_map(|record| timestamp_text(offset, record.monotonic_ns).map(|stamp| file_line(record, &stamp, host)))
        .collect();
    let lines: Vec<String> = stamped.iter().filter(|line| line.len() <= line_limit).cloned().collect();
    let refused = records.len().saturating_sub(foreign.len());
    let own_agent = if own.initial_namespace { refused } else { 0 };
    let pid_namespace = if own.initial_namespace { 0 } else { refused };
    FileBatch {
        bad_time: count(foreign.len().saturating_sub(stamped.len())),
        oversized: count(stamped.len().saturating_sub(lines.len())),
        own_agent: count(own_agent),
        pid_namespace: count(pid_namespace),
        lines,
    }
}


fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}


/// Adds one drain report to the pending file losses.
pub fn add_file_report(losses: FileLosses, report: &DrainReport) -> FileLosses {
    FileLosses {
        base: add_report(losses.base, report),
        ..losses
    }
}


/// The word of a state in `ostyr.file_probe.state`.
pub fn state_name(state: FileState) -> &'static str {
    match state {
        FileState::Unconfirmed => "unconfirmed",
        FileState::Attached => "attached",
        FileState::Stalled => "stalled",
        FileState::Unavailable => "unavailable",
        FileState::Disabled => "disabled",
        FileState::NotBuilt => "not_built",
    }
}


/// Whether the file status event is due: the state or reason changed since the last line written, else a heartbeat every `STATUS_INTERVAL_SECONDS`.
pub fn file_status_due(health: &FileHealth, written: Option<FileHealth>, last_status: Option<u64>, now: u64) -> bool {
    written != Some(*health) || last_status.is_none_or(|last| now.saturating_sub(last) >= STATUS_INTERVAL_SECONDS)
}


/// The `state` and optional `reason` keys of a status line.
pub fn health_keys(health: &FileHealth) -> Map<String, Value> {
    [
        ("state", Some(json!(state_name(health.state)))),
        ("reason", health.reason.map(|word| json!(word))),
    ]
    .into_iter()
    .filter_map(|(key, value)| value.map(|present| (key.to_owned(), present)))
    .collect()
}


/// The file status event: the state, every count under its own name, as the exec status.
pub fn file_status_line(
    health: &FileHealth,
    losses: &FileLosses,
    own_agent: u64,
    own_kernel: &OwnKernel,
    timestamp: &str,
    host: Option<&str>,
) -> String {
    let base = &losses.base;
    let mut counts = with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "state", "category": ["file"], "type": ["info"], "dataset": DATASET_FILE_STATUS},
            "ostyr": {"file_probe": {
                "limited": base.limited,
                "kernel_dropped": base.kernel_dropped,
                "refused": base.refused,
                "spool_full": base.spool_full,
                "bad_time": base.bad_time,
                "oversized": losses.oversized,
                "pid_namespace": losses.pid_namespace,
                "canary": losses.canary,
                "decoy_set_changed": losses.decoy.set_changed,
                "decoy_refused": losses.decoy.refused,
                "decoy_duplicates": losses.decoy.duplicates,
                "decoy_kept": losses.decoy.kept,
                "decoy_skipped_lines": losses.decoy.skipped_lines,
                "decoy_lost": losses.decoy.lost,
                "decoy_ring_dropped": losses.decoy.ring_dropped,
                "own_agent": own_agent,
                "own_agent_kernel": own_kernel.skipped,
                "own_agent_kernel_unknown": own_kernel.unknown,
                "own_agent_kernel_went_down": own_kernel.went_down,
                "counter_unknown": base.counter_unknown,
                "counter_went_down": base.counter_went_down,
                "recursion_missed": base.recursion_missed,
                "recursion_unknown": base.recursion_unknown,
                "recursion_went_down": base.recursion_went_down,
            }},
        }),
        host,
    );
    counts
        .pointer_mut("/ostyr/file_probe")
        .and_then(Value::as_object_mut)
        .iter_mut()
        .for_each(|object| object.extend(health_keys(health)));
    counts.to_string()
}


/// A health-only status line (no losses, the controller's writer) within the whole `max_spool_bytes`; `false` when the bound or the clock refuses it.
pub fn write_health_status(sink: &ExecSink, health: &FileHealth, now: u64) -> io::Result<bool> {
    let bound = sink.settings.load().max_spool_bytes;
    let status: Vec<String> = status_timestamp((sink.offset)(), now)
        .iter()
        .map(|text| file_status_line(health, &FileLosses::default(), 0, &OwnKernel::default(), text, sink.host.as_deref()))
        .collect();
    if status.is_empty() {
        Ok(false)
    } else {
        append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)
    }
}


/// The drain of a poll that carries no file entry: nothing delivered, nothing lost.
pub fn empty_file_drain() -> Drained<FileRecord> {
    Drained {
        records: Vec::new(),
        report: DrainReport {
            delivered: 0,
            refused: 0,
            first_refused_len: None,
            limited: 0,
            kernel_dropped: KernelDropped::Counted(0),
            recursion_misses: RecursionMisses::Unsupported,
            more_pending: false,
        },
    }
}


/// The one extra warn text of a file drain whose own losses are not in the loader's line.
pub fn own_file_loss_text(spool_full: u64, bad_time: u64, oversized: u64, pid_namespace: u64) -> Option<String> {
    (spool_full > 0 || bad_time > 0 || oversized > 0 || pid_namespace > 0).then(|| {
        format!("file producer lost events: spool_full={spool_full} bad_time={bad_time} oversized={oversized} pid_namespace={pid_namespace}")
    })
}


/// One file drain: the lines within the file cap, then the status event when due (held to the whole bound); a failing write is the error.
pub fn deliver_file(sink: &ExecSink, state: FileDelivery, drained: &Drained<FileRecord>) -> io::Result<FileDelivery> {
    let batch = file_lines(&drained.records, (sink.offset)(), sink.line_limit, &sink.own, sink.host.as_deref());
    let bound = sink.settings.load().max_spool_bytes;
    let written = append_within(&sink.lock, &sink.spool, &sink.sending, file_cap(bound), &batch.lines)?;
    let spool_full = if written { 0 } else { batch.lines.len() as u64 };
    let reported = add_file_report(state.losses, &drained.report);
    let pending = FileLosses {
        base: Losses {
            spool_full: reported.base.spool_full.saturating_add(spool_full),
            bad_time: reported.base.bad_time.saturating_add(batch.bad_time),
            ..reported.base
        },
        oversized: reported.oversized.saturating_add(batch.oversized),
        pid_namespace: reported.pid_namespace.saturating_add(batch.pid_namespace),
        canary: reported.canary,
        decoy: reported.decoy,
    };
    let own_agent = state.own_agent.saturating_add(batch.own_agent);
    let now = (sink.monotonic)();
    let status: Vec<String> = status_timestamp((sink.offset)(), now)
        .iter()
        .map(|text| file_status_line(&state.health, &pending, own_agent, &state.own_kernel, text, sink.host.as_deref()))
        .collect();
    let sent = file_status_due(&state.health, state.written, state.last_status, now)
        && !status.is_empty()
        && append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)?;
    own_file_loss_text(spool_full, batch.bad_time, batch.oversized, batch.pid_namespace)
        .iter()
        .for_each(|text| tracing::warn!("{text}"));
    Ok(if sent {
        FileDelivery {
            health: state.health,
            written: Some(state.health),
            losses: FileLosses::default(),
            last_status: Some(now),
            own_agent,
            own_kernel: state.own_kernel,
        }
    } else {
        FileDelivery {
            health: state.health,
            written: state.written,
            losses: pending,
            last_status: state.last_status,
            own_agent,
            own_kernel: state.own_kernel,
        }
    })
}


/// Sets the probe thread's stop flag and sends the error to the controller; a controller already gone is logged.
pub fn stop_with_error(stop: &AtomicBool, failures: &Sender<io::Error>, error: io::Error) {
    stop.store(true, Ordering::Relaxed);
    failures.send(error).inspect_err(|_| tracing::warn!("the controller is gone")).ok();
}


/// `deliver_file` for the probe thread: a failing write sets `stop` and reports the error, and the state keeps the drain's report counts.
pub fn deliver_file_or_stop(
    sink: &ExecSink,
    state: FileDelivery,
    drained: &Drained<FileRecord>,
    stop: &AtomicBool,
    failures: &Sender<io::Error>,
) -> FileDelivery {
    deliver_file(sink, state.clone(), drained).unwrap_or_else(|error| {
        tracing::error!(%error, "file spool write failed, the probe stops");
        stop_with_error(stop, failures, error);
        FileDelivery {
            losses: add_file_report(state.losses, &drained.report),
            ..state
        }
    })
}


/// The decoy hit counters the kernel reported in a poll's file drain (none when the file probe or its decoy map is absent).
pub fn file_hits(drains: &[ProbeDrain]) -> Option<&Vec<DecoyHit>> {
    drains.iter().find_map(|entry| match entry.drained {
        ProbeDrained::File(_) => entry.decoy_hits.as_ref(),
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => None,
    })
}


/// One status-less spool write of the decoy event lines within the file cap: each line says which decoy was opened how often without a record, `ostyr.file.decoy` 1 so the rule on the flag sees it.
pub fn decoy_lost_line(text: &str, timestamp: &str, host: Option<&str>) -> String {
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "event", "category": ["file"], "type": ["access"], "action": "open", "dataset": DATASET_FILE},
            "message": text,
            "ostyr": {"file": {"decoy": 1}},
        }),
        host,
    )
    .to_string()
}


/// What one decoy-ring drain left after its own spool write: the records that reached the spool (the only ones the ledger may count as delivered) and its own losses.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DecoyRingOutcome {
    pub delivered: Vec<FileRecord>,
    pub batch: FileBatch,
    pub spool_full: u64,
    pub ring_dropped: u64,
}


/// The decoy ring of a poll's file entry (none when the probe has no decoy ring).
pub fn decoy_drain(drains: &[ProbeDrain]) -> Option<&Drained<FileRecord>> {
    drains.iter().find_map(|entry| match entry.drained {
        ProbeDrained::File(_) => entry.decoy_drained.as_ref(),
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => None,
    })
}


/// How many decoy records the ring lost in a poll: the delta, or one for a counter that could not be read or went down (loud, never 0).
pub fn ring_loss_count(dropped: KernelDropped) -> u64 {
    match dropped {
        KernelDropped::Counted(count) => count,
        KernelDropped::Unknown | KernelDropped::CounterWentDown => 1,
    }
}


/// The text of the decoy line written when the decoy ring overflowed: the ring and the count, never a path or a decoy.
pub fn ring_lost_text(count: u64) -> String {
    format!("decoy ring dropped {count} records")
}


/// Writes one poll's decoy-ring records, and the ring-overflow line when the kernel counted a drop, in their own `append_within` against the whole `max_spool_bytes`, before the file batch; a refused write leaves the records undelivered for the ledger and counts them `spool_full`.
pub fn deliver_decoy_ring(sink: &ExecSink, drained: &Drained<FileRecord>, now: u64) -> io::Result<DecoyRingOutcome> {
    let batch = file_lines(&drained.records, (sink.offset)(), sink.line_limit, &sink.own, sink.host.as_deref());
    let ring_dropped = ring_loss_count(drained.report.kernel_dropped);
    let loss: Vec<String> = status_timestamp((sink.offset)(), now)
        .iter()
        .filter(|_| ring_dropped > 0)
        .map(|stamp| decoy_lost_line(&ring_lost_text(ring_dropped), stamp, sink.host.as_deref()))
        .collect();
    let lines: Vec<String> = batch.lines.iter().cloned().chain(loss).collect();
    let written = append_within(&sink.lock, &sink.spool, &sink.sending, sink.settings.load().max_spool_bytes, &lines)?;
    let delivered = if written { drained.records.clone() } else { Vec::new() };
    let spool_full = if written { 0 } else { count(lines.len()) };
    Ok(DecoyRingOutcome {
        delivered,
        batch,
        spool_full,
        ring_dropped,
    })
}


/// The file drain of a poll, when the file probe is attached.
pub fn file_drain(drains: &[ProbeDrain]) -> Option<&Drained<FileRecord>> {
    drains.iter().find_map(|entry| match &entry.drained {
        ProbeDrained::File(drained) => Some(drained),
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => None,
    })
}


/// Whether the delivery state holds anything a final status must report: losses, own-agent drops in user space or skips in the kernel.
pub fn file_pending(state: &FileDelivery) -> bool {
    FileLosses {
        canary: 0,
        ..state.losses.clone()
    } != FileLosses::default()
        || state.own_agent > 0
        || state.own_kernel != OwnKernel::default()
}


/// The pending file counts and the own-agent total as one status line within the whole `max_spool_bytes`, whatever the interval; `false` when there is nothing to say or the bound refuses it.
pub fn final_file_status(sink: &ExecSink, state: &FileDelivery) -> io::Result<bool> {
    let bound = sink.settings.load().max_spool_bytes;
    let status: Vec<String> = status_timestamp((sink.offset)(), (sink.monotonic)())
        .iter()
        .map(|text| {
            file_status_line(
                &state.health,
                &state.losses,
                state.own_agent,
                &state.own_kernel,
                text,
                sink.host.as_deref(),
            )
        })
        .collect();
    if !file_pending(state) || status.is_empty() {
        Ok(false)
    } else {
        append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)
    }
}
