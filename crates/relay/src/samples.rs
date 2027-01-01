//! The relay's window counters as one JSON line per `ostyr.relay.*` gauge in a bounded spool file; metrics-ingest reads it, the relay holds no store credential (T991C).

use crate::model::{
    RelaySettings, Sampling, Server, Summary, BACKFILL_WINDOWS, MAX_ROW_BYTES, MAX_SPOOL_FILE_BYTES, SPOOL_FILE, SPOOL_TMP_FILE, WINDOW_NANOS,
};
use crate::types::{SpoolFn, WallFn};
use core_config::reload::current_config;
use std::fs::{rename, symlink_metadata, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};
use tracing::{debug, warn};


pub const NAME_REFUSED: &str = "ostyr.relay.refused";


pub const NAME_ENDED: &str = "ostyr.relay.ended";


pub const NAME_ACCEPT_ERRORS: &str = "ostyr.relay.accept_errors";


pub const NAME_PEER_UNKNOWN: &str = "ostyr.relay.peer_unknown";


pub const NAME_LIVE: &str = "ostyr.relay.live";


pub const NAME_SOURCES: &str = "ostyr.relay.sources";


pub const NAME_SAMPLES_SKIPPED: &str = "ostyr.relay.samples_skipped";


pub const UNIT_CONNECTION: &str = "{connection}";


pub const UNIT_WINDOW: &str = "{window}";


/// Two refusal reasons, eight end reasons and five single rows: the most one window writes.
pub const MAX_ROWS_PER_WINDOW: usize = 15;


/// The lines a rotation keeps: `BACKFILL_WINDOWS` windows of `MAX_ROWS_PER_WINDOW` lines.
pub const BACKFILL_LINES: usize = BACKFILL_WINDOWS * MAX_ROWS_PER_WINDOW;


/// Compile-time proof that the cap holds `BACKFILL_WINDOWS + 1` windows of the largest rows: the array length is 0, not 1, when it does not.
const _: [(); 1] = [(); ((BACKFILL_LINES + MAX_ROWS_PER_WINDOW) as u64 * MAX_ROW_BYTES as u64 <= MAX_SPOOL_FILE_BYTES) as usize];


/// Where and as whom one relay writes: the spool directory and the relay name, both start-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub dir: PathBuf,
    pub relay: String,
}


/// Nanoseconds since the epoch, `None` (logged) when the reading is before it or does not fit 64 bits.
pub fn nanos_of(reading: Result<Duration, SystemTimeError>) -> Option<u64> {
    match reading.map(|elapsed| u64::try_from(elapsed.as_nanos())) {
        Ok(Ok(nanos)) => Some(nanos),
        Ok(Err(_overflow)) => {
            warn!("the wall clock does not fit 64 bits of nanoseconds");
            None
        }
        Err(_before_epoch) => {
            warn!("the wall clock is before the epoch");
            None
        }
    }
}


pub fn wall_nanos() -> Option<u64> {
    nanos_of(SystemTime::now().duration_since(UNIX_EPOCH))
}


/// Samples are written only when both start-only settings are present (validation requires them together).
pub fn target_of(settings: &RelaySettings) -> Option<Target> {
    match (&settings.spool_dir, &settings.relay_name) {
        (Some(dir), Some(relay)) => Some(Target {
            dir: dir.clone(),
            relay: relay.clone(),
        }),
        _ => None,
    }
}


pub fn new_sampling(wall: WallFn, spool: SpoolFn) -> Sampling {
    Sampling {
        wall,
        spool,
        skipped: AtomicU64::new(0),
    }
}


pub fn real_sampling() -> Sampling {
    new_sampling(wall_nanos, write_spool)
}


/// The start of the minute that holds `nanos`: the reader keeps one row per series per such window.
pub fn window_start(nanos: u64) -> u64 {
    nanos - nanos % WINDOW_NANOS
}


/// One JSON line: every text is a fixed word or the start-only relay name (`[a-z0-9-]`), so nothing needs escaping.
pub fn row_line(target: &Target, (name, unit, reason, value): (&str, &str, Option<&str>, u64), stamp: u64) -> String {
    let reason_label = reason.map_or_else(String::new, |word| format!(",\"reason\":\"{word}\""));
    let relay = &target.relay;
    let head = format!("{{\"@timestamp\":{stamp},\"name\":\"{name}\",\"unit\":\"{unit}\",\"kind\":\"gauge\",\"value\":{value},");
    let labels = format!("\"labels\":{{\"relay\":\"{relay}\"{reason_label}}}}}\n");
    head + &labels
}


/// The counts of the window (`take_summary` resets them each window, hence gauges) and the windows lost since the last write, one line each.
pub fn window_lines(target: &Target, summary: &Summary, skipped: u64, stamp: u64) -> String {
    let counts: [(&str, &str, Option<&str>, u64); MAX_ROWS_PER_WINDOW] = [
        (NAME_REFUSED, UNIT_CONNECTION, Some("total"), summary.refused_total),
        (NAME_REFUSED, UNIT_CONNECTION, Some("source"), summary.refused_source),
        (NAME_ENDED, UNIT_CONNECTION, Some("completed"), summary.completed),
        (NAME_ENDED, UNIT_CONNECTION, Some("idle"), summary.idle_end),
        (NAME_ENDED, UNIT_CONNECTION, Some("lifetime"), summary.lifetime_end),
        (NAME_ENDED, UNIT_CONNECTION, Some("copy_error"), summary.copy_error),
        (NAME_ENDED, UNIT_CONNECTION, Some("connect_failed"), summary.connect_failed),
        (NAME_ENDED, UNIT_CONNECTION, Some("connect_timeout"), summary.connect_timeout),
        (NAME_ENDED, UNIT_CONNECTION, Some("header_failed"), summary.header_failed),
        (NAME_ENDED, UNIT_CONNECTION, Some("shutdown_cut"), summary.shutdown_cut),
        (NAME_ACCEPT_ERRORS, UNIT_CONNECTION, None, summary.accept_error),
        (NAME_PEER_UNKNOWN, UNIT_CONNECTION, None, summary.peer_unknown),
        (NAME_LIVE, UNIT_CONNECTION, None, summary.live as u64),
        (NAME_SOURCES, UNIT_CONNECTION, None, summary.sources as u64),
        (NAME_SAMPLES_SKIPPED, UNIT_WINDOW, None, skipped),
    ];
    counts.iter().map(|count| row_line(target, *count, stamp)).collect()
}


/// The length of the spool file, 0 when it does not exist yet; any other error is returned.
pub fn spool_len(path: &Path) -> io::Result<u64> {
    match symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    }
}


/// Writes `bytes` to a new file and renames it over the spool name: the reader sees a new identity and starts it from 0.
pub fn replace_spool(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    let staged = dir.join(SPOOL_TMP_FILE);
    let mut file = File::create(&staged)?;
    file.write_all(bytes)?;
    rename(&staged, dir.join(SPOOL_FILE))
}


/// The complete lines of the old spool that a rotation keeps: the last `BACKFILL_LINES`, so the reader still finds every window it may need.
pub fn kept_backfill(existing: &[u8]) -> Vec<u8> {
    let complete = existing.iter().rposition(|byte| *byte == b'\n').map_or(0, |position| position + 1);
    let lines: Vec<&[u8]> = existing.split_at(complete).0.split_inclusive(|byte| *byte == b'\n').collect();
    let skipped = lines.len().saturating_sub(BACKFILL_LINES);
    lines.iter().skip(skipped).flat_map(|line| line.iter().copied()).collect()
}


/// The last `MAX_SPOOL_FILE_BYTES` of the old spool.
pub fn read_old_spool(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let start = file.metadata()?.len().saturating_sub(MAX_SPOOL_FILE_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut old = Vec::new();
    file.take(MAX_SPOOL_FILE_BYTES).read_to_end(&mut old)?;
    Ok(old)
}


/// Appends one window in a single `write_all`; past `MAX_SPOOL_FILE_BYTES` a new file holds the last `BACKFILL_WINDOWS` windows and the new one, renamed over the old.
pub fn write_spool(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    let path = dir.join(SPOOL_FILE);
    let added = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if spool_len(&path)?.saturating_add(added) > MAX_SPOOL_FILE_BYTES {
        let mut rotated = kept_backfill(&read_old_spool(&path)?);
        rotated.extend_from_slice(bytes);
        replace_spool(dir, &rotated)
    } else {
        OpenOptions::new().create(true).append(true).open(&path)?.write_all(bytes)
    }
}


/// A failed write costs this window only: it is counted into the next row and warned at each power of two.
pub fn lose_window(sampling: &Sampling, kind: ErrorKind) {
    let lost = sampling.skipped.fetch_add(1, Ordering::Relaxed) + 1;
    if lost.is_power_of_two() {
        warn!(lost, ?kind, "samples_failed: the spool write failed");
    }
}


/// Writes the window's lines under the minute's start; the lost-window count is reset only after a write succeeded.
pub fn dispatch_window(server: &Server, summary: &Summary) {
    let settings = current_config(&server.engine);
    if let Some(target) = target_of(&settings) {
        match (server.sampling.wall)() {
            None => lose_window(&server.sampling, ErrorKind::Other),
            Some(now) => {
                let carried = server.sampling.skipped.load(Ordering::Relaxed);
                let lines = window_lines(&target, summary, carried, window_start(now));
                match (server.sampling.spool)(&target.dir, lines.as_bytes()) {
                    Ok(()) => {
                        server.sampling.skipped.fetch_sub(carried, Ordering::Relaxed);
                        debug!("samples spooled");
                    }
                    Err(failure) => lose_window(&server.sampling, failure.kind()),
                }
            }
        }
    }
}
