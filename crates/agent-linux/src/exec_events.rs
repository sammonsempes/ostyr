use crate::cgroup::{add_causes, add_losses, ingest, proc_lookup_of, resolve_all, CgroupIndex, CgroupInput, CgroupLosses, NO_CGROUP_INPUT};
use crate::cgroup_walk::CgroupEnv;
use crate::container::{Container, Lookup};
use crate::container_names::{name_containers, ContainerNames};
use crate::exec_path::{paths_of, ExecPaths, PathEnv};
use crate::file_canary::CanaryState;
use crate::file_decoy::{DecoyBook, DecoyOwed};
use crate::file_document::{send_documents, DocumentWindows};
use crate::file_events::{file_pending, final_counts, final_file_status, state_name, FileDelivery, FileHealth, OwnProcess};
use crate::file_group::FileGroups;
use crate::file_program::StartTable;
use crate::lanes::{append_lane, EXEC_LANE};
use crate::spool::append_within;
use crate::types::{MonotonicFn, OffsetFn, ReadProcFn, SharedDocker, SharedNamespaces, SharedSource, SpoolLock};
use core_audit::ecs::ECS_VERSION;
use ebpf_probes::drain::{missing_exec_drain, DrainReport, Drained, KernelDropped, ProbeDrain, ProbeDrained, RecursionMisses};
use ebpf_probes::record::{CgroupRecord, ExecRecord, FilenameStatus};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


/// The exec events may keep `max_spool_bytes / EXEC_SPOOL_DIVISOR` in their lane.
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
    pub read_cgroup: ReadProcFn,
    pub paths: PathEnv,
    pub cgroup: CgroupEnv,
    pub docker: SharedDocker,
    pub namespaces: SharedNamespaces,
    pub created_unseen: bool,
}


/// What was lost since the last status event; the two counter faults are drain counts, kept apart from the sums.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Losses {
    pub limited: u64,
    pub kernel_dropped: u64,
    pub refused: u64,
    pub spool_full: u64,
    pub bad_time: u64,
    pub container_gone: u64,
    pub container_unreadable: u64,
    pub path_unread: u64,
    pub counter_unknown: u64,
    pub counter_went_down: u64,
    pub recursion_missed: u64,
    pub recursion_unknown: u64,
    pub recursion_went_down: u64,
    pub cgroup: CgroupLosses,
    pub container_name: BTreeMap<&'static str, u64>,
}


/// What a status line says of the exec probe, and of the cgroup probe on a line of an attached thread only (the controller never tried it).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExecHealth {
    pub probe: FileHealth,
    pub cgroup: Option<FileHealth>,
}


/// What the delivery keeps between two drains.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Delivery {
    pub health: ExecHealth,
    pub written: Option<ExecHealth>,
    pub losses: Losses,
    pub last_status: Option<u64>,
    pub cgroup: CgroupIndex,
    pub names: ContainerNames,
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
pub fn exec_line(record: &ExecRecord, timestamp: &str, host: Option<&str>, container: Option<&Container>, paths: &ExecPaths) -> String {
    let event = json!({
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
    });
    with_host(with_container(with_paths(with_executable(event, record), paths), container), host).to_string()
}


/// Adds `process.executable` (the probe's escaped, bounded filename) when the record holds one, and `process.executable_cut` when it was cut.
pub fn with_executable(mut event: Value, record: &ExecRecord) -> Value {
    let cut = record.filename_status == FilenameStatus::Cut;
    let kept = cut || record.filename_status == FilenameStatus::Complete;
    if let (true, Some(process)) = (kept, event.get_mut("process").and_then(Value::as_object_mut)) {
        process.insert("executable".to_owned(), json!(record.filename));
        if cut {
            process.insert("executable_cut".to_owned(), json!(1));
        }
    }
    event
}


/// Adds `ostyr.exec.paths`, the real paths beside the typed name, when one is known, and `ostyr.exec.paths_cut` when one was cut.
pub fn with_paths(mut event: Value, paths: &ExecPaths) -> Value {
    if let (false, Some(fields)) = (paths.texts.is_empty(), event.as_object_mut()) {
        let exec = if paths.cut {
            json!({"paths": paths.texts, "paths_cut": 1})
        } else {
            json!({"paths": paths.texts})
        };
        fields.insert("ostyr".to_owned(), json!({"exec": exec}));
    }
    event
}


/// Adds `container.id` and `container.runtime` when the cgroup named a container, and `container.name` when Docker's name of it was read.
pub fn with_container(mut event: Value, container: Option<&Container>) -> Value {
    if let (Some(found), Some(fields)) = (container, event.as_object_mut()) {
        let labels = found.name.as_ref().map_or_else(
            || json!({"id": found.id, "runtime": found.runtime}),
            |name| json!({"id": found.id, "runtime": found.runtime, "name": name}),
        );
        fields.insert("container".to_owned(), labels);
    }
    event
}


/// The lines of one drain with what was lost on the way.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExecLines {
    pub lines: Vec<String>,
    pub bad_time: u64,
    pub container_gone: u64,
    pub container_unreadable: u64,
    pub path_unread: u64,
}


/// The lines of a drain without their real paths: one cgroup read per written record (none for a record refused for an unwritable time), the gone and unreadable reads counted.
pub fn exec_lines(records: &[ExecRecord], offset: i128, host: Option<&str>, read_cgroup: ReadProcFn) -> ExecLines {
    let stamped = stamp_records(records, offset);
    let lookups: Vec<Lookup> = stamped.iter().map(|(record, _)| proc_lookup_of(read_cgroup, record)).collect();
    let paths = vec![ExecPaths::default(); stamped.len()];
    lines_of(records.len(), &stamped, &lookups, &paths, host)
}


/// The records whose time can be written, with their stamp.
pub fn stamp_records(records: &[ExecRecord], offset: i128) -> Vec<(&ExecRecord, String)> {
    records
        .iter()
        .filter_map(|record| timestamp_text(offset, record.monotonic_ns).map(|stamp| (record, stamp)))
        .collect()
}


/// The lines of the stamped records with one lookup and one set of paths each.
pub fn lines_of(total: usize, stamped: &[(&ExecRecord, String)], lookups: &[Lookup], paths: &[ExecPaths], host: Option<&str>) -> ExecLines {
    let lines = stamped
        .iter()
        .zip(lookups)
        .zip(paths)
        .map(|(((record, stamp), lookup), known)| {
            exec_line(
                record,
                stamp,
                host,
                match lookup {
                    Lookup::Found(container) => Some(container),
                    Lookup::Absent | Lookup::Gone | Lookup::Unreadable => None,
                },
                known,
            )
        })
        .collect();
    ExecLines {
        lines,
        bad_time: u64::try_from(total.saturating_sub(stamped.len())).unwrap_or(u64::MAX),
        container_gone: u64::try_from(lookups.iter().filter(|lookup| **lookup == Lookup::Gone).count()).unwrap_or(u64::MAX),
        container_unreadable: u64::try_from(lookups.iter().filter(|lookup| **lookup == Lookup::Unreadable).count()).unwrap_or(u64::MAX),
        path_unread: u64::try_from(paths.iter().filter(|known| known.unread).count()).unwrap_or(u64::MAX),
    }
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


/// Whether a status event is due: the health changed since the last line written, else a heartbeat every `STATUS_INTERVAL_SECONDS`, losses or not.
pub fn status_due<Health: PartialEq>(health: &Health, written: Option<&Health>, last_status: Option<u64>, now: u64) -> bool {
    written != Some(health) || last_status.is_none_or(|last| now.saturating_sub(last) >= STATUS_INTERVAL_SECONDS)
}


/// The state and reason keys of both probes on an exec status line, each present only when it has something to say.
pub fn exec_health_keys(health: &ExecHealth) -> Map<String, Value> {
    [
        ("state", Some(state_name(health.probe.state))),
        ("reason", health.probe.reason),
        ("cgroup_state", health.cgroup.map(|cgroup| state_name(cgroup.state))),
        ("cgroup_reason", health.cgroup.and_then(|cgroup| cgroup.reason)),
    ]
    .into_iter()
    .filter_map(|(key, word)| word.map(|present| (key.to_owned(), json!(present))))
    .collect()
}


/// The status event: the state, every count under its own name, the two counter faults never folded into `kernel_dropped`.
pub fn status_line(health: &ExecHealth, losses: &Losses, timestamp: &str, host: Option<&str>) -> String {
    let mut event = with_host(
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
                "container_gone": losses.container_gone,
                "container_unreadable": losses.container_unreadable,
                "path_unread": losses.path_unread,
                "counter_unknown": losses.counter_unknown,
                "counter_went_down": losses.counter_went_down,
                "recursion_missed": losses.recursion_missed,
                "recursion_unknown": losses.recursion_unknown,
                "recursion_went_down": losses.recursion_went_down,
                "cgroup": {
                    "unresolved": losses.cgroup.unresolved,
                    "causes": losses.cgroup.causes,
                    "walk_truncated": losses.cgroup.walk_truncated,
                    "walk_failed": losses.cgroup.walk_failed,
                    "mode_other": losses.cgroup.mode_other,
                    "path_cut": losses.cgroup.path_cut,
                },
                "container_name": losses.container_name,
            }},
        }),
        host,
    );
    event
        .pointer_mut("/ostyr/exec_probe")
        .and_then(Value::as_object_mut)
        .iter_mut()
        .for_each(|object| object.extend(exec_health_keys(health)));
    event.to_string()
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
    deliver_with(sink, state, drained, &NO_CGROUP_INPUT)
}


/// `deliver` with the cgroup drain of the same poll: the real paths are read first, before their processes end, and the mkdir records are read into the index before the exec records are resolved.
pub fn deliver_with(sink: &ExecSink, state: Delivery, drained: &Drained, input: &CgroupInput) -> io::Result<Delivery> {
    let (ingested, behind, ingest_losses) = ingest(state.cgroup, input);
    let stamped = stamp_records(&drained.records, (sink.offset)());
    let wanted: Vec<&ExecRecord> = stamped.iter().map(|(record, _)| *record).collect();
    let needs_index = input.report.is_some() || wanted.iter().any(|record| record.cgroup_id != 0);
    let boot_lead = (sink.paths.boot_lead)();
    let paths: Vec<ExecPaths> = wanted
        .iter()
        .map(|record| paths_of(&sink.paths, record, boot_lead, sink.own.initial_namespace))
        .collect();
    let (resolved, lookups, resolve_losses) = if needs_index {
        resolve_all(ingested, &sink.cgroup, &wanted, behind, &|record| {
            proc_lookup_of(sink.read_cgroup, record)
        })
    } else {
        let proc_lookups = wanted.iter().map(|record| proc_lookup_of(sink.read_cgroup, record)).collect();
        (ingested, proc_lookups, CgroupLosses::default())
    };
    let now = (sink.monotonic)();
    let (names, labelled, name_faults) = name_containers(state.names, &sink.docker.load().containers_dir, lookups, now);
    let batch = lines_of(drained.records.len(), &stamped, &labelled, &paths, sink.host.as_deref());
    let lines = &batch.lines;
    let bound = sink.settings.load().max_spool_bytes;
    let cap = exec_cap(bound);
    let written = append_lane(&sink.lock, &sink.spool, &sink.sending, &EXEC_LANE, cap, lines)?;
    let spool_full = if written { 0 } else { lines.len() as u64 };
    let reported = add_report(state.losses, &drained.report);
    let pending = Losses {
        spool_full: reported.spool_full.saturating_add(spool_full),
        bad_time: reported.bad_time.saturating_add(batch.bad_time),
        container_gone: reported.container_gone.saturating_add(batch.container_gone),
        container_unreadable: reported.container_unreadable.saturating_add(batch.container_unreadable),
        path_unread: reported.path_unread.saturating_add(batch.path_unread),
        cgroup: add_losses(add_losses(reported.cgroup.clone(), ingest_losses), resolve_losses),
        container_name: add_causes(reported.container_name.clone(), name_faults),
        ..reported
    };
    let status: Vec<String> = status_timestamp((sink.offset)(), now)
        .iter()
        .map(|text| status_line(&state.health, &pending, text, sink.host.as_deref()))
        .collect();
    let sent = status_due(&state.health, state.written.as_ref(), state.last_status, now)
        && !status.is_empty()
        && append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)?;
    own_loss_text(spool_full, batch.bad_time).iter().for_each(|text| tracing::warn!("{text}"));
    Ok(if sent {
        Delivery {
            health: state.health,
            written: Some(state.health),
            losses: Losses::default(),
            last_status: Some(now),
            cgroup: resolved,
            names,
        }
    } else {
        Delivery {
            health: state.health,
            written: state.written,
            losses: pending,
            last_status: state.last_status,
            cgroup: resolved,
            names,
        }
    })
}


/// `deliver` for the probe thread: a failing write sets `stop` and reports the error to the controller, and the state keeps the drain's report counts for the final status.
pub fn deliver_or_stop(sink: &ExecSink, state: Delivery, drained: &Drained, stop: &AtomicBool, failures: &Sender<io::Error>) -> Delivery {
    deliver_or_stop_with(sink, state, (drained, &NO_CGROUP_INPUT), stop, failures)
}


/// `deliver_or_stop` with the cgroup drain of the same poll.
pub fn deliver_or_stop_with(
    sink: &ExecSink,
    state: Delivery,
    polled: (&Drained, &CgroupInput),
    stop: &AtomicBool,
    failures: &Sender<io::Error>,
) -> Delivery {
    let (drained, input) = polled;
    deliver_with(sink, state.clone(), drained, input).unwrap_or_else(|error| {
        tracing::error!(%error, "exec spool write failed, the probe stops");
        stop.store(true, Ordering::Relaxed);
        failures.send(error).inspect_err(|_| tracing::warn!("the controller is gone")).ok();
        Delivery {
            losses: add_report(state.losses, &drained.report),
            ..state
        }
    })
}


/// The delivery state of a probe thread; when the thread ends (disable, spool failure, panic) the drop writes the lines about documents that wait, then the pending counts as one last status.
#[derive(Debug)]
pub struct ThreadDelivery {
    pub sink: ExecSink,
    pub state: Delivery,
    pub file_state: FileDelivery,
    pub canary: CanaryState,
    pub decoy: DecoyBook,
    pub decoy_owed: DecoyOwed,
    pub groups: FileGroups,
    pub documents: DocumentWindows,
    pub starts: StartTable,
}


impl Drop for ThreadDelivery {
    fn drop(&mut self) {
        let ended = (self.sink.monotonic)();
        log_final_status(send_documents(&self.sink, &mut self.documents, ended, true), true, "documents");
        log_final_status(
            final_status(&self.sink, &self.state.health, &self.state.losses),
            self.state.losses != Losses::default(),
            "exec",
        );
        self.file_state = final_counts(&self.sink, std::mem::take(&mut self.file_state), &mut self.groups);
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
            ProbeDrained::File(_) | ProbeDrained::Cgroup(_) => None,
        })
        .unwrap_or_else(missing_exec_drain)
}


/// The exec drain of a poll that is still to be delivered, if there is one.
pub fn exec_entry(drains: &[ProbeDrain]) -> Option<&Drained> {
    drains.iter().find_map(|entry| match &entry.drained {
        ProbeDrained::Exec(drained) => Some(drained),
        ProbeDrained::File(_) | ProbeDrained::Cgroup(_) => None,
    })
}


/// The cgroup drain of one poll, if the probe delivered one.
pub fn cgroup_drain(drains: &[ProbeDrain]) -> Option<&Drained<CgroupRecord>> {
    drains.iter().find_map(|entry| match &entry.drained {
        ProbeDrained::Cgroup(drained) => Some(drained),
        ProbeDrained::Exec(_) | ProbeDrained::File(_) => None,
    })
}


/// The pending counts as one status line within the whole `max_spool_bytes`, whatever the interval; `false` when nothing is pending or the bound refuses it.
pub fn final_status(sink: &ExecSink, health: &ExecHealth, losses: &Losses) -> io::Result<bool> {
    let bound = sink.settings.load().max_spool_bytes;
    let status: Vec<String> = status_timestamp((sink.offset)(), (sink.monotonic)())
        .iter()
        .map(|text| status_line(health, losses, text, sink.host.as_deref()))
        .collect();
    if losses == &Losses::default() || status.is_empty() {
        Ok(false)
    } else {
        append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)
    }
}
