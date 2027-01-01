//! Reader of the relay's window-sample spool (T991C): the relay controls every byte of the file, so nothing about it is assumed.

use crate::consume::count;
use crate::consumer_settings::{metrics_view, Engines, SpoolSettings};
use crate::insert::{encode_rows, EncodeError, InsertError};
use crate::model::{MetricKind, SampleRow};
use crate::settings::MetricsSettings;
use crate::types::{SendFn, Tally, Windows};
use core_config::reload::current_config;
use rustix::fs::{open, Mode, OFlags};
use serde::Deserialize;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::time::Duration;
use tracing::{info, warn};


pub const SPOOL_FILE: &str = "samples.jsonl";


/// The bytes read from the file in one poll.
pub const MAX_READ_BYTES: usize = 65_536;


/// How many leading bytes fingerprint the file, so a new file that got a freed inode is not read as the old one.
pub const HEAD_BYTES: u64 = 64;


/// A line above this is skipped to its newline without being buffered; it is above any honest row (about 250 bytes plus the relay name).
pub const MAX_LINE_BYTES: usize = 1_024;


/// At least two windows of the 15 series; past it the poll stops and the rest is read at the next poll, nothing is dropped.
pub const MAX_ROWS_PER_POLL: usize = 60;


pub const WINDOW_NANOS: u64 = 60_000_000_000;


/// The windows a relay rotation carries into the new file: the 15-minute bound plus one (the relay's `model.rs` `BACKFILL_WINDOWS` is the same number).
pub const BACKFILL_WINDOWS: u64 = 16;


/// The backfill bound after a reader restart: 15 windows.
pub const MAX_ROW_AGE_NANOS: u64 = 900_000_000_000;


/// A row may not be dated further ahead than one window, so a forged future stamp blocks at most the next window of its series.
pub const MAX_FUTURE_NANOS: u64 = WINDOW_NANOS;


pub const MIN_SPOOL_VALUE: f64 = 0.0;


pub const MAX_SPOOL_VALUE: f64 = 1_000_000_000.0;


pub const TENANT: &str = "default";


pub const KIND_GAUGE: &str = "gauge";


pub const POLL_SECONDS: u64 = 2;


pub const MAX_SPOOL_CYCLES: u64 = 10_000_000;


pub const SERIES_COUNT: usize = 15;


pub const UNIT_CONNECTION: &str = "{connection}";


/// The only series the relay writes: metric name, unit and the `reason` label (empty when there is none).
pub const SERIES: [(&str, &str, &str); SERIES_COUNT] = [
    ("ostyr.relay.refused", UNIT_CONNECTION, "total"),
    ("ostyr.relay.refused", UNIT_CONNECTION, "source"),
    ("ostyr.relay.ended", UNIT_CONNECTION, "completed"),
    ("ostyr.relay.ended", UNIT_CONNECTION, "idle"),
    ("ostyr.relay.ended", UNIT_CONNECTION, "lifetime"),
    ("ostyr.relay.ended", UNIT_CONNECTION, "copy_error"),
    ("ostyr.relay.ended", UNIT_CONNECTION, "connect_failed"),
    ("ostyr.relay.ended", UNIT_CONNECTION, "connect_timeout"),
    ("ostyr.relay.ended", UNIT_CONNECTION, "header_failed"),
    ("ostyr.relay.ended", UNIT_CONNECTION, "shutdown_cut"),
    ("ostyr.relay.accept_errors", UNIT_CONNECTION, ""),
    ("ostyr.relay.peer_unknown", UNIT_CONNECTION, ""),
    ("ostyr.relay.live", UNIT_CONNECTION, ""),
    ("ostyr.relay.sources", UNIT_CONNECTION, ""),
    ("ostyr.relay.samples_skipped", "{window}", ""),
];


/// Where the reader stands: the file identity and offset, whether the rest of an oversized line is being skipped, and the last window per series.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpoolState {
    pub identity: Option<(u64, u64)>,
    pub head: Vec<u8>,
    pub offset: u64,
    pub skipping: bool,
    pub windows: Windows,
}


/// What one poll found: the rows to store, the state to commit once they are stored, and the fixed-reason counts of what was dropped.
#[derive(Debug, Clone, PartialEq)]
pub struct Polled {
    pub rows: Vec<SampleRow>,
    pub next: SpoolState,
    pub dropped: Tally,
}


/// Identity and size of the open file, from one `fstat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub identity: (u64, u64),
    pub head: Vec<u8>,
    pub len: u64,
}


/// The complete lines of a chunk, the count of oversized ones, the bytes consumed and whether an oversized line continues past the chunk.
#[derive(Debug, PartialEq, Eq)]
pub struct Split<'a> {
    pub lines: Vec<&'a [u8]>,
    pub ends: Vec<usize>,
    pub too_long: u64,
    pub consumed: usize,
    pub skipping: bool,
}


/// An unknown or repeated key is a parse error of the derive, so the key set is bounded without building any map.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolLabels {
    relay: String,
    #[serde(default)]
    reason: String,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolLine {
    #[serde(rename = "@timestamp")]
    timestamp: u64,
    name: String,
    unit: String,
    kind: String,
    value: f64,
    labels: SpoolLabels,
}


/// A line that passed the static checks: its series index, window and value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Parsed {
    pub series: usize,
    pub timestamp: u64,
    pub value: f64,
}


struct Scan<'a> {
    in_skip: bool,
    position: usize,
    kept: Vec<&'a [u8]>,
    ends: Vec<usize>,
    too_long: u64,
}


#[derive(Debug)]
pub struct Taken {
    pub used: usize,
    pub rows: Vec<SampleRow>,
    pub windows: Windows,
    pub dropped: Tally,
}


pub fn open_spool(dir: &Path) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    open(dir.join(SPOOL_FILE), flags, Mode::empty()).map(File::from).map_err(io::Error::from)
}


/// `None` when the open handle is not a regular file (a FIFO, a device, a directory); identity and size come from the same `fstat`.
pub fn inspect(file: &File) -> io::Result<Option<Seen>> {
    let metadata = file.metadata()?;
    metadata
        .is_file()
        .then(|| {
            read_chunk(file, 0, metadata.len().min(HEAD_BYTES)).map(|head| Seen {
                identity: (metadata.dev(), metadata.ino()),
                head,
                len: metadata.len(),
            })
        })
        .transpose()
}


/// A changed identity, a first-bytes fingerprint that no longer matches (a reused inode) or a size below the saved offset is a new file read from 0.
pub fn start_of(state: &SpoolState, seen: &Seen) -> (u64, bool) {
    if state.identity == Some(seen.identity) && seen.head.starts_with(&state.head) && state.offset <= seen.len {
        (state.offset, state.skipping)
    } else {
        (0, false)
    }
}


/// At most `MAX_READ_BYTES` from `offset`, bounded by the size the `fstat` gave.
pub fn read_chunk(file: &File, offset: u64, len: u64) -> io::Result<Vec<u8>> {
    let wanted = usize::try_from(len.saturating_sub(offset)).unwrap_or(usize::MAX).min(MAX_READ_BYTES);
    let mut chunk = vec![0; wanted];
    let got = file.read_at(&mut chunk, offset)?;
    chunk.truncate(got);
    Ok(chunk)
}


/// Complete lines only; an unterminated tail within the cap is left for the next poll, a longer one is skipped to its newline, never buffered.
pub fn split_lines(chunk: &[u8], skipping: bool) -> Split<'_> {
    let cut = chunk.iter().rposition(|byte| *byte == b'\n').map_or(0, |position| position + 1);
    let (complete, tail) = chunk.split_at(cut);
    let start = Scan {
        in_skip: skipping,
        position: 0,
        kept: Vec::new(),
        ends: Vec::new(),
        too_long: 0,
    };
    let scan = complete
        .strip_suffix(b"\n")
        .into_iter()
        .flat_map(|body| body.split(|byte| *byte == b'\n'))
        .fold(start, |mut scan, line| {
            scan.position += line.len() + 1;
            if scan.in_skip {
                scan.in_skip = false;
            } else if line.len() > MAX_LINE_BYTES {
                scan.too_long += 1;
            } else if !line.is_empty() {
                scan.kept.push(line);
                scan.ends.push(scan.position);
            }
            scan
        });
    let tail_too_long = !scan.in_skip && tail.len() > MAX_LINE_BYTES;
    let skipping_on = scan.in_skip || tail_too_long;
    Split {
        lines: scan.kept,
        ends: scan.ends,
        too_long: scan.too_long + u64::from(tail_too_long),
        consumed: if skipping_on { chunk.len() } else { cut },
        skipping: skipping_on,
    }
}


/// The static checks of one line against the configured relay name; every refusal is a fixed word, never serde's text or the line.
pub fn parse_line(line: &[u8], relay: &str) -> Result<Parsed, &'static str> {
    let parsed = serde_json::from_slice::<SpoolLine>(line).map_err(|_failure| "bad_json")?;
    let series = SERIES
        .iter()
        .position(|(name, unit, reason)| *name == parsed.name && *unit == parsed.unit && *reason == parsed.labels.reason);
    if parsed.kind != KIND_GAUGE {
        Err("bad_kind")
    } else if parsed.labels.relay != relay {
        Err("bad_relay")
    } else if !(MIN_SPOOL_VALUE..=MAX_SPOOL_VALUE).contains(&parsed.value) {
        Err("bad_value")
    } else if parsed.timestamp % WINDOW_NANOS != 0 {
        Err("unaligned")
    } else {
        series.map_or(Err("bad_series"), |index| {
            Ok(Parsed {
                series: index,
                timestamp: parsed.timestamp,
                value: parsed.value,
            })
        })
    }
}


/// Within the 15-minute backfill bound, not past one window ahead, and strictly later than the last window accepted for the series.
pub fn admit_window(parsed: &Parsed, windows: &Windows, now: u64) -> Result<(), &'static str> {
    if parsed.timestamp.saturating_add(MAX_ROW_AGE_NANOS) < now {
        Err("too_old")
    } else if parsed.timestamp > now.saturating_add(MAX_FUTURE_NANOS) {
        Err("too_new")
    } else if windows.get(&parsed.series).is_some_and(|last| parsed.timestamp <= *last) {
        Err("not_later")
    } else {
        Ok(())
    }
}


pub fn row_of(parsed: &Parsed, relay: &str) -> Option<SampleRow> {
    SERIES.get(parsed.series).map(|(name, unit, reason)| {
        let mut labels = vec![("relay".to_owned(), relay.to_owned())];
        if !reason.is_empty() {
            labels.push(("reason".to_owned(), (*reason).to_owned()));
        }
        SampleRow {
            tenant: TENANT.to_owned(),
            name: (*name).to_owned(),
            unit: (*unit).to_owned(),
            kind: MetricKind::Gauge,
            monotonic: false,
            labels,
            timestamp_nanos: parsed.timestamp,
            value: parsed.value,
            buckets: Vec::new(),
        }
    })
}


/// Turns the lines into rows and stops at `MAX_ROWS_PER_POLL`; `used` is the count of lines examined, the rest are read at the next poll.
pub fn take_rows(lines: &[&[u8]], relay: &str, windows: &Windows, now: u64) -> Taken {
    let start = Taken {
        used: 0,
        rows: Vec::new(),
        windows: windows.clone(),
        dropped: Tally::new(),
    };
    lines.iter().fold(start, |mut taken, line| {
        if taken.rows.len() < MAX_ROWS_PER_POLL {
            taken.used += 1;
            match parse_line(line, relay).and_then(|parsed| admit_window(&parsed, &taken.windows, now).map(|()| parsed)) {
                Ok(parsed) => {
                    taken.windows.insert(parsed.series, parsed.timestamp);
                    taken.rows.extend(row_of(&parsed, relay));
                }
                Err(reason) => count(&mut taken.dropped, reason, 1),
            }
        }
        taken
    })
}


pub fn nothing(state: &SpoolState, reason: &str) -> Polled {
    let mut dropped = Tally::new();
    count(&mut dropped, reason, 1);
    Polled {
        rows: Vec::new(),
        next: state.clone(),
        dropped,
    }
}


/// The handle's identity and size, the offset to read from and the bounded chunk read there.
#[derive(Debug)]
pub struct Read {
    pub seen: Seen,
    pub offset: u64,
    pub skipping: bool,
    pub chunk: Vec<u8>,
}


/// `None` when the handle is not a regular file; the size and identity come from one `fstat` and the read is bounded by it.
pub fn read_state(file: &File, state: &SpoolState) -> io::Result<Option<Read>> {
    inspect(file).and_then(|inspected| {
        inspected
            .map(|seen| {
                let (offset, skipping) = start_of(state, &seen);
                read_chunk(file, offset, seen.len).map(|chunk| Read {
                    seen,
                    offset,
                    skipping,
                    chunk,
                })
            })
            .transpose()
    })
}


/// At the per-poll cap the poll consumes only up to the end of the last line examined, so the rest is read at the next poll.
pub fn cut_at_cap<'a>(chunk: &'a [u8], split: Split<'a>, used: usize, skipping: bool) -> Split<'a> {
    let last_end = used.checked_sub(1).and_then(|last| split.ends.get(last)).copied();
    match last_end {
        Some(end) if used < split.lines.len() => split_lines(chunk.get(..end).unwrap_or(chunk), skipping),
        _ => split,
    }
}


/// Windows missing between the last one stored and the first one of a file that replaced the read one; 0 when there is no gap or no earlier state.
pub fn gap_windows(state: &SpoolState, offset: u64, lines: &[&[u8]], relay: &str) -> u64 {
    let last = state.windows.values().max().copied();
    let first = lines.iter().find_map(|line| parse_line(line, relay).ok()).map(|parsed| parsed.timestamp);
    match (state.identity, offset, last, first) {
        (Some(_identity), 0, Some(stored), Some(opening)) if opening > stored.saturating_add(WINDOW_NANOS) => (opening - stored) / WINDOW_NANOS - 1,
        _ => 0,
    }
}


pub fn poll_file(file: &File, settings: &SpoolSettings, state: &SpoolState, now: u64) -> Polled {
    match read_state(file, state) {
        Err(_failure) => nothing(state, "read_failed"),
        Ok(None) => nothing(state, "not_regular"),
        Ok(Some(read)) => {
            let whole = split_lines(&read.chunk, read.skipping);
            let mut taken = take_rows(&whole.lines, &settings.relay_name, &state.windows, now);
            let gap = gap_windows(state, read.offset, &whole.lines, &settings.relay_name);
            let split = cut_at_cap(&read.chunk, whole, taken.used, read.skipping);
            count(&mut taken.dropped, "line_too_long", split.too_long);
            count(&mut taken.dropped, "relay_spool_gap", gap);
            taken.dropped.retain(|_reason, amount| *amount > 0);
            Polled {
                rows: taken.rows,
                next: SpoolState {
                    identity: Some(read.seen.identity),
                    head: read.seen.head,
                    offset: read.offset + u64::try_from(split.consumed).unwrap_or(u64::MAX),
                    skipping: split.skipping,
                    windows: taken.windows,
                },
                dropped: taken.dropped,
            }
        }
    }
}


/// One poll: open the fixed name, check the handle, read a bounded chunk. A missing file is quiet; every other failure is a counted reason.
pub fn poll_spool(settings: &SpoolSettings, state: &SpoolState, now: u64) -> Polled {
    match open_spool(&settings.dir) {
        Ok(file) => poll_file(&file, settings, state, now),
        Err(failure) if failure.kind() == ErrorKind::NotFound => Polled {
            rows: Vec::new(),
            next: state.clone(),
            dropped: Tally::new(),
        },
        Err(_failure) => nothing(state, "open_failed"),
    }
}


/// The poll's drops are logged as `relay_spool_dropped` with a fixed reason each.
pub fn log_dropped(dropped: &Tally) {
    dropped.iter().for_each(|(reason, amount)| {
        let reason_text = reason.as_str();
        let total = *amount;
        warn!(reason = reason_text, total, "relay_spool_dropped");
    });
}


/// Sends the rows the poll found; the state is committed only after they were stored, so a failed insert is read again.
pub fn spool_cycle(
    settings: &SpoolSettings,
    metrics: &MetricsSettings,
    state: &mut SpoolState,
    (now, send): (u64, SendFn),
) -> Result<usize, SpoolError> {
    let polled = poll_spool(settings, state, now);
    log_dropped(&polled.dropped);
    let encoded = encode_rows(&polled.rows, &metrics.limits, now)?;
    if !encoded.batches.is_empty() {
        send(metrics, &encoded.batches)?;
    }
    let refused: u64 = encoded.refused.values().sum();
    if refused > 0 {
        warn!(refused, "relay_spool_dropped: rows refused by the encoder");
    }
    *state = polled.next;
    Ok(polled.rows.len())
}


#[derive(Debug, thiserror::Error)]
pub enum SpoolError {
    #[error("the spool rows could not be encoded")]
    Encode(#[from] EncodeError),
    #[error("the spool insert failed after {} batches", .0.sent)]
    Insert(#[from] InsertError),
}


/// The loop's injected clock, sleep and sender, as function pointers so the thread owns them.
#[derive(Clone, Copy)]
pub struct SpoolHooks {
    pub now: fn() -> u64,
    pub sleep: fn(Duration),
    pub send: SendFn,
    pub max_cycles: u64,
}


/// Polls every `POLL_SECONDS` until `stop` or the cycle cap; the settings are one snapshot per cycle.
pub fn run_spool_loop(settings: &SpoolSettings, engines: &Engines, state: &mut SpoolState, (hooks, stop): (&SpoolHooks, &dyn Fn() -> bool)) -> u64 {
    let mut cycles: u64 = 0;
    while !stop() && cycles < hooks.max_cycles.min(MAX_SPOOL_CYCLES) {
        cycles += 1;
        let metrics = metrics_view(&current_config(&engines.ingest), &current_config(&engines.limits));
        match spool_cycle(settings, &metrics, state, ((hooks.now)(), hooks.send)) {
            Ok(rows) if rows > 0 => info!(rows, "relay spool rows stored"),
            Ok(_none) => {}
            Err(failure) => warn!(%failure, "relay spool cycle failed, read again next cycle"),
        }
        (hooks.sleep)(Duration::from_secs(POLL_SECONDS));
    }
    cycles
}
