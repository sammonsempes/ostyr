//! Decisions of one drain of the exec ring: decode, refuse, rate limit, count and report.

use crate::decoy::DecoyHit;
use crate::fdinfo::FdinfoRead;
use crate::limiter::{
    admit, admit_user, take_dropped, Limiter, UserShares, MAX_EXEC_EVENTS_PER_SECOND, MAX_NON_ROOT_EXEC_EVENTS_PER_SECOND,
    MAX_USER_EXEC_EVENTS_PER_SECOND, NANOS_PER_SECOND,
};
use crate::record::{cgroup_time, decode_cgroup, decode_exec, decode_file, exec_time, exec_uid, file_time, CgroupRecord, ExecRecord, FileRecord};
use crate::types::{DecodeFn, TimeFn};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;


pub const MAX_DRAIN_PER_POLL: usize = 2048;


pub const POLL_INTERVAL_MILLIS: u64 = 250;


pub const EXEC_PROBE_NAME: &str = "exec";


pub const EXEC_EVENTS_TEXT: &str = "exec events";


pub const REASON_UNKNOWN: &str = "kernel_dropped_unknown";


pub const REASON_WENT_DOWN: &str = "counter_went_down";


#[derive(Clone, Copy, Debug)]
pub struct Decoder<Item> {
    pub decode: DecodeFn<Item>,
    pub time_of: TimeFn<Item>,
    pub per_second: u32,
    pub shares: Option<UserShares<Item>>,
}


pub const EXEC_DECODER: Decoder<ExecRecord> = Decoder {
    decode: decode_exec,
    time_of: exec_time,
    per_second: MAX_EXEC_EVENTS_PER_SECOND,
    shares: Some(UserShares {
        uid_of: exec_uid,
        all_users: MAX_NON_ROOT_EXEC_EVENTS_PER_SECOND,
        one_user: MAX_USER_EXEC_EVENTS_PER_SECOND,
    }),
};


pub const FILE_DECODER: Decoder<FileRecord> = Decoder {
    decode: decode_file,
    time_of: file_time,
    per_second: u32::MAX,
    shares: None,
};


pub const CGROUP_DECODER: Decoder<CgroupRecord> = Decoder {
    decode: decode_cgroup,
    time_of: cgroup_time,
    per_second: u32::MAX,
    shares: None,
};


pub const DECOY_DECODER: Decoder<FileRecord> = Decoder {
    decode: decode_file,
    time_of: file_time,
    per_second: u32::MAX,
    shares: None,
};


/// The decoy ring's size in bytes, the same as `DECOY_RING_BYTES` in the kernel object (a test pins both).
pub const DECOY_RING_BYTES: usize = 16 * 1024;


/// The bytes one ring entry takes: the 304-byte file record plus the 8-byte ring header.
pub const FILE_RING_ENTRY_BYTES: usize = 312;


/// The most decoy records one drain reads: above the ring's capacity in records, so every poll empties the ring.
pub const MAX_DECOY_DRAIN_PER_POLL: usize = 64;


/// The file ring's size in bytes, the same as `FILE_RING_BYTES` in the kernel object (a test pins both).
pub const FILE_RING_BYTES: usize = 8 * 1024 * 1024;


/// The most file records one drain reads: the first power of two above the ring's capacity in records, so a poll empties the ring and one that reaches it was overtaken by the writers.
pub const MAX_FILE_DRAIN_PER_POLL: usize = 32_768;


pub const DECOY_PROBE_NAME: &str = "decoy";


pub const DECOY_EVENTS_TEXT: &str = "decoy opens";


/// The most cgroup records one drain reads: above the ring's capacity in records (64 KiB of 288-byte entries), so a drain that reaches it was overtaken by the writers.
pub const MAX_CGROUP_DRAIN_PER_POLL: usize = 256;


/// The uid one drain refused the most records of, and how many.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimitedUid {
    pub uid: u32,
    pub count: u64,
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Batch<Item = ExecRecord> {
    pub records: Vec<Item>,
    pub read: usize,
    pub refused: u64,
    pub first_refused_len: Option<usize>,
    pub limited: u64,
    pub limited_uid: Option<LimitedUid>,
}


impl<Item> Default for Batch<Item> {
    fn default() -> Self {
        Batch {
            records: Vec::new(),
            read: 0,
            refused: 0,
            first_refused_len: None,
            limited: 0,
            limited_uid: None,
        }
    }
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelDropped {
    Counted(u64),
    Unknown,
    CounterWentDown,
}


impl fmt::Display for KernelDropped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KernelDropped::Counted(count) => write!(formatter, "{count}"),
            KernelDropped::Unknown => write!(formatter, "{REASON_UNKNOWN}"),
            KernelDropped::CounterWentDown => write!(formatter, "{REASON_WENT_DOWN}"),
        }
    }
}


pub const REASON_RECURSION_UNKNOWN: &str = "recursion_misses_unknown";


pub const REASON_RECURSION_WENT_DOWN: &str = "recursion_counter_went_down";


pub const REASON_RECURSION_UNSUPPORTED: &str = "recursion_misses_unsupported";


pub const RECURSION_LOSS_SUFFIX: &str = "skipped by recursion (any mode)";


pub const SECONDS_PER_MINUTE: u64 = 60;


pub const UNKNOWN_LOG_INTERVAL_NS: u64 = SECONDS_PER_MINUTE * NANOS_PER_SECOND;


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecursionMisses {
    Counted(u64),
    Unknown,
    CounterWentDown,
    Unsupported,
}


impl fmt::Display for RecursionMisses {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecursionMisses::Counted(count) => write!(formatter, "{count}"),
            RecursionMisses::Unknown => write!(formatter, "{REASON_RECURSION_UNKNOWN}"),
            RecursionMisses::CounterWentDown => write!(formatter, "{REASON_RECURSION_WENT_DOWN}"),
            RecursionMisses::Unsupported => write!(formatter, "{REASON_RECURSION_UNSUPPORTED}"),
        }
    }
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DrainReport {
    pub delivered: usize,
    pub refused: u64,
    pub first_refused_len: Option<usize>,
    pub limited: u64,
    pub kernel_dropped: KernelDropped,
    pub recursion_misses: RecursionMisses,
    pub more_pending: bool,
}


/// Sums the per-CPU values of the drop counter; a sum past `u64::MAX` stays there.
pub fn sum_per_cpu(values: &[u64]) -> u64 {
    values.iter().fold(0, |sum: u64, value| sum.saturating_add(*value))
}


/// Whether the probe may go on to attach: false once `stop` is set (a disable seen during a slow load).
pub fn may_proceed(stop: &AtomicBool) -> bool {
    !stop.load(Ordering::Relaxed)
}


/// Admits one decoded record by its own kernel time, within the shares by user when the decoder has some; a refusal under shares is counted by uid in `refused_by_uid`.
fn admit_record<Item>(limiter: &mut Limiter, decoder: &Decoder<Item>, record: &Item, refused_by_uid: &mut BTreeMap<u32, u64>) -> bool {
    let now_ns = (decoder.time_of)(record);
    match &decoder.shares {
        None => admit(limiter, now_ns, decoder.per_second),
        Some(shares) => {
            let uid = (shares.uid_of)(record);
            let allowed = admit_user(limiter, now_ns, uid, decoder.per_second, shares);
            if !allowed {
                let count = refused_by_uid.entry(uid).or_insert(0);
                *count = count.saturating_add(1);
            }
            allowed
        }
    }
}


/// The uid with the most refusals; a tie gives the lowest uid.
fn most_refused(refused_by_uid: &BTreeMap<u32, u64>) -> Option<LimitedUid> {
    refused_by_uid
        .iter()
        .max_by_key(|(uid, count)| (**count, Reverse(**uid)))
        .map(|(uid, count)| LimitedUid { uid: *uid, count: *count })
}


/// Reads at most `max_records` raw records, decodes each with `decoder` (a refused one is counted with its length only) and rate limits by the record's own kernel time, the decoder's own budget and its shares; the table of refusals by uid lives for this drain, so it holds at most `max_records` entries.
pub fn decode_batch<Item>(raw: &mut dyn Iterator<Item = Vec<u8>>, limiter: &mut Limiter, max_records: usize, decoder: &Decoder<Item>) -> Batch<Item> {
    let mut refused_by_uid = BTreeMap::new();
    let mut batch = raw.take(max_records).fold(Batch::default(), |mut batch, bytes| {
        batch.read = batch.read.saturating_add(1);
        match (decoder.decode)(&bytes) {
            Err(_) => {
                batch.refused = batch.refused.saturating_add(1);
                batch.first_refused_len = batch.first_refused_len.or(Some(bytes.len()));
            }
            Ok(record) => {
                if admit_record(limiter, decoder, &record, &mut refused_by_uid) {
                    batch.records.push(record);
                }
            }
        }
        batch
    });
    batch.limited = take_dropped(limiter);
    batch.limited_uid = most_refused(&refused_by_uid);
    batch
}


/// Turns the kernel counter into a delta against the baseline kept by the probe: an unreadable counter is `Unknown`, a lower value is `CounterWentDown` and becomes the baseline.
pub fn kernel_dropped(baseline: &mut u64, current: Option<u64>) -> KernelDropped {
    match current {
        None => KernelDropped::Unknown,
        Some(value) if value < *baseline => {
            *baseline = value;
            KernelDropped::CounterWentDown
        }
        Some(value) => {
            let delta = value.saturating_sub(*baseline);
            *baseline = value;
            KernelDropped::Counted(delta)
        }
    }
}


/// The kernel's own-agent skip count as a delta: a failed read of the map is `Unknown`, never 0.
pub fn own_skipped<Failure>(baseline: &mut u64, read: Result<u64, Failure>) -> KernelDropped {
    kernel_dropped(baseline, read.ok())
}


/// Turns the program's `recursion_misses` into a delta against its own baseline (from 0): unreadable is `Unknown`, never 0; a lower value is `CounterWentDown` and becomes the baseline.
pub fn recursion_delta(baseline: &mut u64, current: FdinfoRead) -> RecursionMisses {
    match current {
        FdinfoRead::Unknown => RecursionMisses::Unknown,
        FdinfoRead::Unsupported => RecursionMisses::Unsupported,
        FdinfoRead::Counted(value) if value < *baseline => {
            *baseline = value;
            RecursionMisses::CounterWentDown
        }
        FdinfoRead::Counted(value) => {
            let delta = value.saturating_sub(*baseline);
            *baseline = value;
            RecursionMisses::Counted(delta)
        }
    }
}


/// Builds the report; `more_pending` is only information, the caller never polls again at once.
pub fn report_of<Item>(batch: &Batch<Item>, max_records: usize, kernel: KernelDropped, recursion: RecursionMisses) -> DrainReport {
    DrainReport {
        delivered: batch.records.len(),
        refused: batch.refused,
        first_refused_len: batch.first_refused_len,
        limited: batch.limited,
        kernel_dropped: kernel,
        recursion_misses: recursion,
        more_pending: batch.read >= max_records,
    }
}


/// One line of counts for the probe `name` (its own events named `events`) when anything was lost or refused, with the uid most limited when there is one; an unreadable or unsupported recursion counter alone never makes it.
pub fn warning_text(name: &str, events: &str, report: &DrainReport, limited_uid: Option<LimitedUid>) -> Option<String> {
    let kernel_lost = report.kernel_dropped != KernelDropped::Counted(0);
    let recursion_lost = !matches!(
        report.recursion_misses,
        RecursionMisses::Counted(0) | RecursionMisses::Unknown | RecursionMisses::Unsupported
    );
    let lossy = report.limited > 0 || report.refused > 0 || kernel_lost || recursion_lost;
    let first_refused = report.first_refused_len.map_or_else(|| "none".to_string(), |length| length.to_string());
    let most_limited = limited_uid.map_or_else(String::new, |most| format!(" limited_uid={} limited_uid_count={}", most.uid, most.count));
    lossy.then(|| {
        format!(
            "{} drain lost events: delivered={} refused={} first_refused_len={} limited={}{} kernel_dropped={} {} {}={} more_pending={}",
            name,
            report.delivered,
            report.refused,
            first_refused,
            report.limited,
            most_limited,
            report.kernel_dropped,
            events,
            RECURSION_LOSS_SUFFIX,
            report.recursion_misses,
            report.more_pending
        )
    })
}


/// The wait before the next poll: always the fixed interval, whatever `more_pending` says (the overflow stays in the kernel drop counter).
pub fn wait_after() -> Duration {
    Duration::from_millis(POLL_INTERVAL_MILLIS)
}


#[derive(Clone, Debug)]
pub struct Drained<Item = ExecRecord> {
    pub records: Vec<Item>,
    pub report: DrainReport,
}


/// Finishes one drain: the delta against the baseline, the report and the single warn text (none when nothing was lost, refused or unknown).
pub fn finish_drain<Item>(
    name: &str,
    batch: Batch<Item>,
    max_records: usize,
    baseline: &mut u64,
    current: Option<u64>,
    events: &str,
    recursion: (&mut u64, FdinfoRead),
) -> (Drained<Item>, Option<String>) {
    let kernel = kernel_dropped(baseline, current);
    let missed = recursion_delta(recursion.0, recursion.1);
    let report = report_of(&batch, max_records, kernel, missed);
    let warning = warning_text(name, events, &report, batch.limited_uid);
    (
        Drained {
            records: batch.records,
            report,
        },
        warning,
    )
}


#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnknownLog {
    pub last_ns: Option<u64>,
    pub total: u64,
}


/// A read result as a value and the `io::ErrorKind` of a failure, which is `Unknown`, never 0 and never the error text.
pub fn classify_read(result: std::io::Result<FdinfoRead>) -> (FdinfoRead, Option<ErrorKind>) {
    match result {
        Ok(read) => (read, None),
        Err(error) => (FdinfoRead::Unknown, Some(error.kind())),
    }
}


/// The read of one drain: a probe flagged unsupported at load is `Unsupported` without reading; otherwise the read, where a line that vanished is `Unknown` (loud) and a failed read is `Unknown` with its `io::ErrorKind`, never silent and never logged here.
pub fn drain_read(unsupported_at_load: bool, read: &mut dyn FnMut() -> std::io::Result<FdinfoRead>) -> (FdinfoRead, Option<ErrorKind>) {
    if unsupported_at_load {
        (FdinfoRead::Unsupported, None)
    } else {
        match classify_read(read()) {
            (FdinfoRead::Unsupported, _) => (FdinfoRead::Unknown, None),
            other => other,
        }
    }
}


/// The one line logged at load when the kernel reports no `recursion_misses` for the probe's program.
pub fn unsupported_text(name: &str, events: &str) -> String {
    format!("{name}: recursion misses not reported by this kernel, {events} {RECURSION_LOSS_SUFFIX} cannot be counted")
}


/// Counts an `Unknown` recursion read and returns the line to log at most once per minute of the injected monotonic clock, with the total so far.
pub fn unknown_line(
    log: &mut UnknownLog,
    name: &str,
    events: &str,
    recursion: RecursionMisses,
    cause: Option<ErrorKind>,
    now_ns: u64,
) -> Option<String> {
    let unknown = recursion == RecursionMisses::Unknown;
    log.total = log.total.saturating_add(u64::from(unknown));
    let due = unknown && log.last_ns.is_none_or(|last| now_ns.saturating_sub(last) >= UNKNOWN_LOG_INTERVAL_NS);
    if due {
        log.last_ns = Some(now_ns);
    }
    let kind = cause.map_or_else(String::new, |found| format!(", read failed: {found:?}"));
    due.then(|| {
        format!(
            "{name}: {events} {RECURSION_LOSS_SUFFIX} unreadable ({REASON_RECURSION_UNKNOWN}){kind}, unreadable reads so far {}",
            log.total
        )
    })
}


/// One probe's drain, named as in the probe table.
#[derive(Clone, Debug)]
pub enum ProbeDrained {
    Exec(Drained<ExecRecord>),
    File(Drained<FileRecord>),
    Cgroup(Drained<CgroupRecord>),
}


#[derive(Clone, Debug)]
pub struct ProbeDrain {
    pub name: &'static str,
    pub drained: ProbeDrained,
    pub own_skipped: Option<KernelDropped>,
    pub decoy_hits: Option<Vec<DecoyHit>>,
    pub decoy_drained: Option<Drained<FileRecord>>,
}


/// The exec drain of a poll that read no exec ring: no records, an unknown kernel drop count and unknown recursion misses (loud, never an empty success).
pub fn missing_exec_drain() -> Drained {
    finish_drain(
        EXEC_PROBE_NAME,
        Batch::default(),
        0,
        &mut 0,
        None,
        EXEC_EVENTS_TEXT,
        (&mut 0, FdinfoRead::Unknown),
    )
    .0
}


/// The drains of a poll with an exec entry always present: a poll without one gets the unknown exec drain in front.
pub fn with_exec(drains: Vec<ProbeDrain>) -> Vec<ProbeDrain> {
    let has_exec = drains.iter().any(|entry| matches!(entry.drained, ProbeDrained::Exec(_)));
    if has_exec {
        drains
    } else {
        std::iter::once(ProbeDrain {
            name: EXEC_PROBE_NAME,
            drained: ProbeDrained::Exec(missing_exec_drain()),
            own_skipped: None,
            decoy_hits: None,
            decoy_drained: None,
        })
        .chain(drains)
        .collect()
    }
}


/// Polls at most `max_polls` times or until `stop` is set: one drain of every probe, one delivery (always with an exec entry), one fixed wait per poll, and the count of polls done.
pub fn poll_loop(
    stop: &AtomicBool,
    max_polls: u32,
    drain: &mut dyn FnMut() -> Vec<ProbeDrain>,
    deliver: &mut dyn FnMut(Vec<ProbeDrain>),
    sleep: &mut dyn FnMut(Duration),
) -> u32 {
    let polls = (0..max_polls).take_while(|_| !stop.load(Ordering::Relaxed)).map(|_| {
        let drained = with_exec(drain());
        deliver(drained);
        sleep(wait_after());
    });
    u32::try_from(polls.count()).unwrap_or(u32::MAX)
}


/// The life of a probe: prepare, check `stop` (a disable seen during a slow load ends it with zero polls), attach, report the attached state once before the first poll, poll; a failing step is the error.
pub fn run_steps<State, Failure>(
    stop: &AtomicBool,
    prepare: &mut dyn FnMut() -> Result<State, Failure>,
    attach: &mut dyn FnMut(&mut State) -> Result<(), Failure>,
    on_attached: &mut dyn FnMut(&State),
    poll: &mut dyn FnMut(&mut State) -> u32,
) -> Result<u32, Failure> {
    let mut state = prepare()?;
    let polls = if may_proceed(stop) {
        attach(&mut state)?;
        on_attached(&state);
        poll(&mut state)
    } else {
        0
    };
    Ok(polls)
}
