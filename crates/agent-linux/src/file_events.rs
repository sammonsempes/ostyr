use crate::exec_events::{add_report, status_due, status_line, status_timestamp, timestamp_text, with_host, ExecHealth, ExecSink, Losses};
use crate::file_document::{deliver_documents, DocumentWindows};
use crate::file_group::{closings, count_line, decide, settle_closings, sweep, writer_of, Closing, FileGroups, Writer, MAX_CLOSINGS};
use crate::file_program::{program_of, with_program, ProgramReads, StartTable};
use crate::kill::INIT_PID_NAMESPACE_INODE;
use crate::lanes::{append_pieces, PiecesReport, FILE_LANE, FILE_WATCHED_LANE};
use crate::model::Lane;
use crate::mount_scan::{HostNamespaces, ScanFaults};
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
use std::sync::Arc;


/// The file events may keep `max_spool_bytes / FILE_SPOOL_DIVISOR` in their lane.
pub const FILE_SPOOL_DIVISOR: u64 = 16;


/// The lines of the watched places may keep `max_spool_bytes / WATCHED_SPOOL_DIVISOR` in a lane of their own.
pub const WATCHED_SPOOL_DIVISOR: u64 = 32;


/// Every writer but the root of the host stops at this part of the watched lane.
pub const OTHERS_WATCHED_DIVISOR: u64 = 2;


pub const ACTION_CREATED: &str = "file_created";


pub const ACTION_REWRITTEN: &str = "file_rewritten";


pub const DATASET_FILE: &str = "ostyr.file";


pub const DATASET_FILE_STATUS: &str = "ostyr.file_probe.status";


/// The longest file line the worst-case record can make (a decoy: 256 path bytes all escaped, every integer at its maximum, the widest program).
pub const MAX_FILE_LINE_BYTES: usize = 2_240;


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


/// What was lost since the last file status event: the shared counts plus the lines over the batch line limit; `grouped` is no loss, it is told by the count lines.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileLosses {
    pub base: Losses,
    pub oversized: u64,
    pub pid_namespace: u64,
    pub canary: u64,
    pub decoy: DecoyLosses,
    pub grouped: u64,
    pub groups_full: u64,
    pub watched_spool_full: u64,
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


/// The bit of `mode` the kernel sets before the hook when this open made the file (from 4.20 only).
pub const FMODE_CREATED: u32 = 0x0010_0000;


/// The bit of `mode` of an open the kernel made for itself: the file under an overlay, opened after the one the program asked for.
pub const FMODE_NOACCOUNT: u32 = 0x2000_0000;


/// What the machine tells about every record of a drain: whether its kernel leaves `FMODE_CREATED` unset, and the namespaces of the host.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileFacts {
    pub created_unseen: bool,
    pub namespaces: Arc<HostNamespaces>,
}


/// The facts of one drain, one snapshot of the live list.
pub fn facts_of(sink: &ExecSink) -> FileFacts {
    FileFacts {
        created_unseen: sink.created_unseen,
        namespaces: sink.namespaces.load_full(),
    }
}


/// `event.action` and `event.type`; `file_rewritten` says only that an existing file was opened for writing, `open` that nobody can tell.
pub fn action_of(record: &FileRecord, created_unseen: bool) -> (&'static str, &'static str) {
    if created_unseen || record.decoy || record.mode & FMODE_NOACCOUNT != 0 {
        ("open", "access")
    } else if record.mode & FMODE_CREATED != 0 {
        (ACTION_CREATED, "creation")
    } else {
        (ACTION_REWRITTEN, "change")
    }
}


/// Whether a namespace is not known to see the disk of the host; without a number or a list nobody says so.
pub fn is_other_mount(namespaces: &HostNamespaces, number: u32) -> bool {
    number != 0 && namespaces.numbers.as_ref().is_some_and(|known| !known.contains(&number))
}


/// The byte bound of the file producer for one settings snapshot.
pub fn file_cap(max_spool_bytes: u64) -> u64 {
    max_spool_bytes / FILE_SPOOL_DIVISOR
}


/// The byte bound of the lines of the watched places for one settings snapshot.
pub fn watched_cap(max_spool_bytes: u64) -> u64 {
    max_spool_bytes / WATCHED_SPOOL_DIVISOR
}


/// One file-open event; `file.path` is the opener's text (untrusted, escaped, absent when the kernel could not name it), `(file.device, file.inode)` is the identity.
pub fn file_event(record: &FileRecord, timestamp: &str, host: Option<&str>, facts: &FileFacts) -> Value {
    let (action, kind) = action_of(record, facts.created_unseen);
    let path = (!record.too_long && !record.path_error).then(|| ("path", json!(record.path)));
    let file: Map<String, Value> = [("inode", json!(record.inode.to_string())), ("device", json!(record.device))]
        .into_iter()
        .chain(path)
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    let decoy = record.decoy.then_some(("decoy", json!(1)));
    let other_mount = is_other_mount(&facts.namespaces, record.mount_namespace).then_some(("other_mount", json!(1)));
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
    .chain(other_mount)
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "event", "category": ["file"], "type": [kind], "action": action, "dataset": DATASET_FILE},
            "process": {"pid": record.pid, "real_user": {"id": record.uid.to_string()}},
            "file": file,
            "ostyr": {"file": ostyr},
        }),
        host,
    )
}


/// `file_event` as the line it is written as.
pub fn file_line(record: &FileRecord, timestamp: &str, host: Option<&str>, facts: &FileFacts) -> String {
    file_event(record, timestamp, host, facts).to_string()
}


/// The line of a decoy with the program that opened it; over the limit it goes without the program, then without the mark, never lost for either.
pub fn decoy_line(record: &FileRecord, timestamp: &str, host: Option<&str>, facts: &FileFacts, line_limit: usize, programs: &ProgramReads) -> String {
    let event = file_event(record, timestamp, host, facts);
    let bare = event.to_string();
    let named = program_of(programs, record).map(|program| with_program(event.clone(), Some(&program)).to_string());
    named
        .into_iter()
        .chain([with_program(event, None).to_string()])
        .find(|line| line.len() <= line_limit)
        .unwrap_or(bare)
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


/// The records of a drain the agent may write, each with its stamp, and how many it may not.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StampedRecords<'records> {
    pub records: Vec<(&'records FileRecord, String)>,
    pub bad_time: u64,
    pub own_agent: u64,
    pub pid_namespace: u64,
}


/// The agent's own records (initial namespace only) or every record (other namespace) are counted, never written, and so is one whose time cannot be written.
pub fn stamp_file_records<'records>(records: &'records [FileRecord], offset: i128, own: &OwnProcess) -> StampedRecords<'records> {
    let foreign: Vec<&FileRecord> = records.iter().filter(|record| own.initial_namespace && record.pid != own.pid).collect();
    let stamped: Vec<(&FileRecord, String)> = foreign
        .iter()
        .filter_map(|record| timestamp_text(offset, record.monotonic_ns).map(|stamp| (*record, stamp)))
        .collect();
    let refused = records.len().saturating_sub(foreign.len());
    let own_agent = if own.initial_namespace { refused } else { 0 };
    let pid_namespace = if own.initial_namespace { 0 } else { refused };
    StampedRecords {
        bad_time: count(foreign.len().saturating_sub(stamped.len())),
        own_agent: count(own_agent),
        pid_namespace: count(pid_namespace),
        records: stamped,
    }
}


/// The lines of a drain, one for each record that may be written and fits the line limit; a decoy alone names its program.
pub fn file_lines(
    records: &[FileRecord],
    offset: i128,
    line_limit: usize,
    own: &OwnProcess,
    host: Option<&str>,
    facts: &FileFacts,
    programs: &ProgramReads,
) -> FileBatch {
    let stamped = stamp_file_records(records, offset, own);
    let lines: Vec<String> = stamped
        .records
        .iter()
        .map(|(record, stamp)| {
            if record.decoy {
                decoy_line(record, stamp, host, facts, line_limit, programs)
            } else {
                file_line(record, stamp, host, facts)
            }
        })
        .filter(|line| line.len() <= line_limit)
        .collect();
    FileBatch {
        bad_time: stamped.bad_time,
        oversized: count(stamped.records.len().saturating_sub(lines.len())),
        own_agent: stamped.own_agent,
        pid_namespace: stamped.pid_namespace,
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


/// What the scan of the mount namespaces could not do, one key each, absent when it did.
pub fn scan_keys(faults: &ScanFaults) -> Map<String, Value> {
    [
        ("mount_scan_unreadable", faults.unreadable),
        ("mount_scan_processes_over", faults.processes_over),
        ("mount_scan_namespaces_over", faults.namespaces_over),
    ]
    .into_iter()
    .filter(|(_, set)| *set)
    .map(|(key, _)| (key.to_owned(), json!(1)))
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
    scan: &ScanFaults,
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
                "grouped": losses.grouped,
                "groups_full": losses.groups_full,
                "watched_spool_full": losses.watched_spool_full,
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
        .for_each(|object| object.extend(health_keys(health).into_iter().chain(scan_keys(scan))));
    counts.to_string()
}


/// The two health-only status lines of the controller, file then exec (no losses, no cgroup word), in one append: both written or none.
pub fn write_health_status(sink: &ExecSink, health: &FileHealth, now: u64) -> io::Result<bool> {
    let bound = sink.settings.load().max_spool_bytes;
    let status: Vec<String> = status_timestamp((sink.offset)(), now)
        .iter()
        .flat_map(|text| {
            let host = sink.host.as_deref();
            let exec = ExecHealth {
                probe: *health,
                cgroup: None,
            };
            [
                file_status_line(
                    health,
                    &FileLosses::default(),
                    0,
                    &OwnKernel::default(),
                    text,
                    host,
                    &sink.namespaces.load().faults,
                ),
                status_line(&exec, &Losses::default(), text, host),
            ]
        })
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


/// The records of a drain that leave as lines, by class, and how many are only counted or met a full table.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SortedRecords<'records> {
    pub host_watched: Vec<(&'records FileRecord, String)>,
    pub others_watched: Vec<(&'records FileRecord, String)>,
    pub plain: Vec<(&'records FileRecord, String)>,
    pub grouped: u64,
    pub groups_full: u64,
}


/// Decides every record before any line is made.
pub fn sort_records<'records>(
    records: Vec<(&'records FileRecord, String)>,
    namespaces: &HostNamespaces,
    groups: &mut FileGroups,
    now: u64,
) -> SortedRecords<'records> {
    records.into_iter().fold(SortedRecords::default(), |mut sorted, (record, stamp)| {
        let other_mount = is_other_mount(namespaces, record.mount_namespace);
        let fate = decide(groups, record, &stamp, other_mount, now);
        sorted.groups_full += u64::from(fate.common);
        if !fate.leaves {
            sorted.grouped += 1;
        } else if !fate.watched {
            sorted.plain.push((record, stamp));
        } else if writer_of(record, other_mount) == Writer::Host {
            sorted.host_watched.push((record, stamp));
        } else {
            sorted.others_watched.push((record, stamp));
        }
        sorted
    })
}


/// Writes the numbers that are due and forgets the ones an accepted piece told; a refused one keeps its number.
pub fn write_counts(sink: &ExecSink, groups: &mut FileGroups, now: u64, all: bool, limit: usize) -> io::Result<PiecesReport> {
    let bound = sink.settings.load().max_spool_bytes;
    let due = closings(groups, now, all, limit);
    let mut lines = due.iter().map(|closing| count_line(closing, sink.host.as_deref()));
    let report = append_pieces(sink, &FILE_LANE, (file_cap(bound), bound), &mut lines)?;
    let told: Vec<Closing> = due.into_iter().take(report.settled).collect();
    settle_closings(groups, &told, now);
    Ok(report)
}


/// The numbers still open when the thread ends, before its last status; those the lane refuses are lost and counted as such.
pub fn final_counts(sink: &ExecSink, mut state: FileDelivery, groups: &mut FileGroups) -> FileDelivery {
    let open = closings(groups, u64::MAX, true, usize::MAX).len();
    let refused = write_counts(sink, groups, (sink.monotonic)(), true, usize::MAX).map_or_else(
        |error| {
            tracing::warn!(%error, "last file counts not written");
            open
        },
        |report| report.refused,
    );
    state.losses.base.spool_full = state.losses.base.spool_full.saturating_add(count(refused));
    state
}


/// One file drain: the lines about documents first, against the whole bound, then the lines of the watched places in their own lane, the root of the host first, then the other lines and the counts within the file cap, then the status event when due (held to the whole bound); a failing write is the error.
pub fn deliver_file(
    sink: &ExecSink,
    state: FileDelivery,
    groups: &mut FileGroups,
    documents: &mut DocumentWindows,
    drained: &Drained<FileRecord>,
) -> io::Result<FileDelivery> {
    let facts = facts_of(sink);
    let bound = sink.settings.load().max_spool_bytes;
    let started = (sink.monotonic)();
    sweep(groups, started);
    let batch = stamp_file_records(&drained.records, (sink.offset)(), &sink.own);
    deliver_documents(sink, documents, &facts, &batch.records, started)?;
    let sorted = sort_records(batch.records, &facts.namespaces, groups, started);
    let write = |lane: &Lane, share: u64, records: &[(&FileRecord, String)]| {
        let mut lines = records
            .iter()
            .map(|(record, stamp)| file_line(record, stamp, sink.host.as_deref(), &facts));
        append_pieces(sink, lane, (share, bound), &mut lines)
    };
    let host_watched = write(&FILE_WATCHED_LANE, watched_cap(bound), &sorted.host_watched)?;
    let others_watched = write(&FILE_WATCHED_LANE, watched_cap(bound) / OTHERS_WATCHED_DIVISOR, &sorted.others_watched)?;
    let plain = write(&FILE_LANE, file_cap(bound), &sorted.plain)?;
    let counts = write_counts(sink, groups, started, false, MAX_CLOSINGS)?;
    let watched_spool_full = count(host_watched.refused + others_watched.refused);
    let spool_full = watched_spool_full + count(plain.refused);
    let oversized = count(host_watched.oversized + others_watched.oversized + plain.oversized + counts.oversized);
    let reported = add_file_report(state.losses, &drained.report);
    let pending = FileLosses {
        base: Losses {
            spool_full: reported.base.spool_full.saturating_add(spool_full),
            bad_time: reported.base.bad_time.saturating_add(batch.bad_time),
            ..reported.base
        },
        oversized: reported.oversized.saturating_add(oversized),
        pid_namespace: reported.pid_namespace.saturating_add(batch.pid_namespace),
        canary: reported.canary,
        decoy: reported.decoy,
        grouped: reported.grouped.saturating_add(sorted.grouped),
        groups_full: reported.groups_full.saturating_add(sorted.groups_full),
        watched_spool_full: reported.watched_spool_full.saturating_add(watched_spool_full),
    };
    let own_agent = state.own_agent.saturating_add(batch.own_agent);
    let now = (sink.monotonic)();
    let status: Vec<String> = status_timestamp((sink.offset)(), now)
        .iter()
        .map(|text| {
            file_status_line(
                &state.health,
                &pending,
                own_agent,
                &state.own_kernel,
                text,
                sink.host.as_deref(),
                &facts.namespaces.faults,
            )
        })
        .collect();
    let sent = status_due(&state.health, state.written.as_ref(), state.last_status, now)
        && !status.is_empty()
        && append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)?;
    own_file_loss_text(spool_full, batch.bad_time, oversized, batch.pid_namespace)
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
    groups: &mut FileGroups,
    documents: &mut DocumentWindows,
    drained: &Drained<FileRecord>,
    stop: &AtomicBool,
    failures: &Sender<io::Error>,
) -> FileDelivery {
    deliver_file(sink, state.clone(), groups, documents, drained).unwrap_or_else(|error| {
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
pub fn deliver_decoy_ring(sink: &ExecSink, drained: &Drained<FileRecord>, starts: &StartTable, now: u64) -> io::Result<DecoyRingOutcome> {
    let facts = facts_of(sink);
    let programs = ProgramReads {
        env: sink.paths,
        boot_lead_ns: (sink.paths.boot_lead)(),
        starts,
    };
    let batch = file_lines(
        &drained.records,
        (sink.offset)(),
        sink.line_limit,
        &sink.own,
        sink.host.as_deref(),
        &facts,
        &programs,
    );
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


/// Takes the records of a poll's file drain out of it, when the file probe is attached; its report stays.
pub fn take_file_drain(drains: &mut [ProbeDrain]) -> Option<Drained<FileRecord>> {
    drains.iter_mut().find_map(|entry| match &mut entry.drained {
        ProbeDrained::File(drained) => Some(Drained {
            records: std::mem::take(&mut drained.records),
            report: drained.report,
        }),
        ProbeDrained::Exec(_) | ProbeDrained::Cgroup(_) => None,
    })
}


/// Whether the delivery state holds anything a final status must report: losses, own-agent drops in user space or skips in the kernel; what the counts told is none.
pub fn file_pending(state: &FileDelivery) -> bool {
    FileLosses {
        canary: 0,
        grouped: 0,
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
                &sink.namespaces.load().faults,
            )
        })
        .collect();
    if !file_pending(state) || status.is_empty() {
        Ok(false)
    } else {
        append_within(&sink.lock, &sink.spool, &sink.sending, bound, &status)
    }
}
