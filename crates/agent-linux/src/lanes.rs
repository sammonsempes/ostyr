use crate::blocking::{on_thread, LANES_SITE, LANES_THREAD};
use crate::cursor::{open_state_dir, state_dir_fault};
use crate::docker_logs::DOCKER_SPOOL_DIVISOR;
use crate::error::{RefillFault, SourceError, StateDirReason};
use crate::exec_events::{now_text, with_host, ExecSink, EXEC_SPOOL_DIVISOR};
use crate::file_events::{FILE_SPOOL_DIVISOR, WATCHED_SPOOL_DIVISOR};
use crate::follow::file_len;
use crate::journal::JOURNAL_SPOOL_DIVISOR;
use crate::model::{Lane, LaneBook, LaneEnv, LaneListing, LaneState, RefillRetry, Segment, StateDir, MAX_LINE_BYTES_CEILING};
use crate::packages::PACKAGES_SPOOL_DIVISOR;
use crate::remote_addresses::REMOTE_SPOOL_DIVISOR;
use crate::site_drain::COLLECTOR_SPOOL_DIVISOR;
use crate::suricata::SURICATA_SPOOL_DIVISOR;
use crate::types::{SegmentWriteFn, SpoolLock};
use agent_channel::agent_app::now_seconds;
use agent_channel::spool::{
    append_back, cut_tail, is_current_spool, open_locked_with, open_regular, pause_between_lock_attempts, suffixed, REJECTED_SUFFIX,
    SPOOL_LOCK_ATTEMPTS,
};
use agent_channel::types::PauseFn;
use core_audit::ecs::ECS_VERSION;
use rustix::fs::{mkdirat, openat, renameat, statat, unlinkat, AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde_json::{json, Value};
use std::collections::btree_map::Entry;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;


/// The directory of the lanes is the spool file's name with this suffix.
pub const LANES_SUFFIX: &str = ".lanes";


/// A batch opens a new segment when it would take the last one over this size.
pub const LANE_SEGMENT_BYTES: u64 = 262_144;


/// The digits of a segment name: the width of the largest `u64`, so names sort as their numbers do.
pub const SEGMENT_DIGITS: usize = 20;


/// A refill moves segments while the spool and the sending file hold less than this (or than the ceiling of the lanes when it is lower).
pub const SPOOL_LOW_WATER_BYTES: u64 = 1_048_576;


/// What the lanes bring to the spool stops at `max_spool_bytes / LANES_SPOOL_DIVISOR`; the rest is kept for the lines that have no lane.
pub const LANES_SPOOL_DIVISOR: u64 = 8;


/// A lane that holds something gives one segment at least this often, whatever the low water, while the spool is under the ceiling of the lanes.
pub const LANE_FORCED_REFILL_SECONDS: u64 = 30;


/// A lane directory with more entries is set aside whole.
pub const MAX_LANE_ENTRIES: usize = 4_096;


/// The longest delay before a failed refill is tried again; the first is one second, then each doubles.
pub const MAX_REFILL_RETRY_SECONDS: u64 = 60;


const REFILL_RETRY_GROWTH: u64 = 2;


/// The segments one round moves at most; the next round goes on.
pub const MAX_ROUND_SEGMENTS: usize = 64;


pub const LANES_PAUSE_MILLIS: u64 = 1_000;


/// A piece of a class takes this part of the room of its lane at most, so little is lost with the one refused.
const PIECES_OF_ROOM: u64 = 8;


/// The suffix of a segment too large to be read, and of a lane directory set aside.
pub const REFUSED_SUFFIX: &str = ".refused";


const REJECTED_LOCK_SUFFIX: &str = ".rejected.lock";


const COMPANION_SUFFIXES: [&str; 2] = [REJECTED_SUFFIX, REJECTED_LOCK_SUFFIX];


const DESCRIPTOR_DIRECTORY: &str = "/proc/self/fd";


const NUMBERS_SPENT: &str = "the lane has no segment number left";


/// The Tetragon export may wait up to `max_spool_bytes / TETRAGON_SPOOL_DIVISOR` in its lane.
pub const TETRAGON_SPOOL_DIVISOR: u64 = 4;


/// At most one `source_refused` line for each source in this time.
pub const SOURCE_LINE_SECONDS: u64 = 60;


pub const SOURCE_DATASET: &str = "ostyr.agent.source";


pub const SOURCE_ACTION: &str = "source_refused";


pub const GAP_ACTION: &str = "source_gap";


pub const EXEC_LANE: Lane = Lane {
    name: "exec",
    divisor: EXEC_SPOOL_DIVISOR,
    told: false,
};


pub const FILE_LANE: Lane = Lane {
    name: "file",
    divisor: FILE_SPOOL_DIVISOR,
    told: false,
};


pub const FILE_WATCHED_LANE: Lane = Lane {
    name: "file-watched",
    divisor: WATCHED_SPOOL_DIVISOR,
    told: false,
};


pub const JOURNAL_LANE: Lane = told_lane("journal", JOURNAL_SPOOL_DIVISOR);


pub const SURICATA_LANE: Lane = told_lane("suricata", SURICATA_SPOOL_DIVISOR);


pub const REMOTE_LANE: Lane = told_lane("remote", REMOTE_SPOOL_DIVISOR);


pub const DOCKER_LANE: Lane = told_lane("docker", DOCKER_SPOOL_DIVISOR);


pub const PACKAGES_LANE: Lane = told_lane("packages", PACKAGES_SPOOL_DIVISOR);


pub const TETRAGON_LANE: Lane = told_lane("tetragon", TETRAGON_SPOOL_DIVISOR);


/// Every lane, in the order of the turn; the last six are the kinds of the site collector.
pub const LANES: [Lane; 15] = [
    EXEC_LANE,
    FILE_LANE,
    FILE_WATCHED_LANE,
    JOURNAL_LANE,
    SURICATA_LANE,
    REMOTE_LANE,
    DOCKER_LANE,
    PACKAGES_LANE,
    TETRAGON_LANE,
    collector_lane("syslog"),
    collector_lane("netflow"),
    collector_lane("snmp-trap"),
    collector_lane("kea"),
    collector_lane("redfish"),
    collector_lane("canary"),
];


const fn told_lane(name: &'static str, divisor: u64) -> Lane {
    Lane { name, divisor, told: true }
}


/// The lane of one kind of the site collector.
pub const fn collector_lane(name: &'static str) -> Lane {
    told_lane(name, COLLECTOR_SPOOL_DIVISOR)
}


/// The part of `max_spool_bytes` one lane may hold.
pub fn lane_share(lane: &Lane, max_spool_bytes: u64) -> u64 {
    max_spool_bytes / lane.divisor
}


/// The directory that holds the lanes of a spool.
pub fn lanes_root(spool: &Path) -> PathBuf {
    suffixed(spool, LANES_SUFFIX)
}


/// The name of a segment: its number, always as wide.
pub fn segment_name(number: u64) -> String {
    format!("{number:0width$}", width = SEGMENT_DIGITS)
}


/// At or above this many bytes in the spool and the sending file nothing leaves a lane.
pub fn lanes_ceiling(max_spool_bytes: u64) -> u64 {
    max_spool_bytes / LANES_SPOOL_DIVISOR
}


fn low_water(max_spool_bytes: u64) -> u64 {
    lanes_ceiling(max_spool_bytes).min(SPOOL_LOW_WATER_BYTES)
}


fn pending_of(spool: &Path, sending: &Path) -> io::Result<u64> {
    Ok(file_len(spool)?.saturating_add(file_len(sending)?))
}


fn refused_directory(path: &Path, reason: StateDirReason) -> io::Error {
    io::Error::other(SourceError::StateDir(path.to_path_buf(), reason))
}


/// The error of a lane directory that could not be opened: a link or a file in its place is refused by name.
pub fn open_fault(path: &Path, errno: Errno) -> io::Error {
    if errno == Errno::NOTDIR || errno == Errno::LOOP {
        refused_directory(path, StateDirReason::NotDirectory)
    } else {
        io::Error::from(errno)
    }
}


/// Creates the directory `path` (0700) under the held one when it is missing, opens it without following a link and judges it on the handle.
fn open_below(parent: &StateDir, path: &Path) -> io::Result<StateDir> {
    let name = path.file_name().unwrap_or(path.as_os_str());
    match mkdirat(&parent.handle, name, Mode::RWXU) {
        Ok(()) => parent.handle.sync_all()?,
        Err(errno) if errno == Errno::EXIST => {}
        Err(errno) => Err(errno)?,
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let handle = openat(&parent.handle, name, flags, Mode::empty())
        .map(File::from)
        .map_err(|errno| open_fault(path, errno))?;
    let metadata = handle.metadata()?;
    match state_dir_fault(metadata.uid(), rustix::process::geteuid().as_raw(), metadata.permissions().mode()) {
        None => Ok(StateDir { handle }),
        Some(reason) => Err(refused_directory(path, reason)),
    }
}


fn open_root(spool: &Path) -> io::Result<StateDir> {
    let parent = open_state_dir(spool).map_err(io::Error::other)?;
    open_below(&parent, &lanes_root(spool))
}


/// The state of a lane, its directory opened and judged at the first use and held from then on.
fn state_of<'book>(book: &'book mut LaneBook, spool: &Path, lane: &Lane) -> io::Result<&'book mut LaneState> {
    match book.lanes.entry(lane.name) {
        Entry::Occupied(held) => Ok(held.into_mut()),
        Entry::Vacant(free) => {
            let directory = open_below(&open_root(spool)?, &lanes_root(spool).join(lane.name))?;
            Ok(free.insert(LaneState {
                directory,
                due: None,
                foreign_told: false,
                refused: 0,
                told_at: None,
            }))
        }
    }
}


/// The path of an entry through the held directory, so a swap of the directory's name changes nothing.
fn held_path(directory: &StateDir, name: &str) -> PathBuf {
    Path::new(DESCRIPTOR_DIRECTORY).join(directory.handle.as_raw_fd().to_string()).join(name)
}


fn entry_names(directory: &StateDir) -> io::Result<Vec<OsString>> {
    Dir::read_from(&directory.handle)?
        .map(|entry| entry.map(|found| OsString::from_vec(found.file_name().to_bytes().to_vec())))
        .filter(|name| !matches!(name, Ok(text) if text == "." || text == ".."))
        .take(MAX_LANE_ENTRIES + 1)
        .map(|name| name.map_err(io::Error::from))
        .collect()
}


/// The number and the rest of a name that starts as a segment does.
fn numbered(name: &OsString) -> Option<(u64, &str)> {
    std::str::from_utf8(name.as_bytes())
        .ok()
        .and_then(|text| text.split_at_checked(SEGMENT_DIGITS))
        .filter(|(digits, _)| digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|(digits, rest)| digits.parse().ok().map(|number| (number, rest)))
}


/// The size of an entry that is a regular file of the agent with one link; nothing is opened.
fn own_size(directory: &StateDir, name: &OsString) -> io::Result<Option<u64>> {
    let found = statat(&directory.handle, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let ours =
        FileType::from_raw_mode(found.st_mode) == FileType::RegularFile && found.st_uid == rustix::process::geteuid().as_raw() && found.st_nlink == 1;
    Ok(ours.then_some(found.st_size.unsigned_abs()))
}


fn add_entry(mut listing: LaneListing, directory: &StateDir, name: &OsString) -> io::Result<LaneListing> {
    let parsed = numbered(name);
    listing.next = parsed.map_or(listing.next, |(number, _)| listing.next.max(number.saturating_add(1)));
    match (parsed, own_size(directory, name)?) {
        (Some((number, "")), Some(bytes)) => listing.segments.push(Segment { number, bytes }),
        (Some((_, REJECTED_SUFFIX | REJECTED_LOCK_SUFFIX)), Some(bytes)) => listing.companion_bytes += bytes,
        (Some((_, REFUSED_SUFFIX)), Some(_)) => {}
        _ => listing.foreign += 1,
    }
    Ok(listing)
}


/// Renames a segment no writer of the agent can have made that large, told once; it is never read.
fn refuse_segment(directory: &StateDir, lane: &Lane, segment: &Segment) -> io::Result<()> {
    let name = segment_name(segment.number);
    renameat(&directory.handle, &name, &directory.handle, format!("{name}{REFUSED_SUFFIX}"))?;
    let (lane_name, bytes) = (lane.name, segment.bytes);
    tracing::warn!(lane = lane_name, bytes, "lane segment too large, set aside unread");
    Ok(())
}


/// Sets a lane with too many entries aside whole, told by name, and opens an empty one in its place.
fn set_lane_aside(spool: &Path, lane: &Lane) -> io::Result<StateDir> {
    let root = open_root(spool)?;
    let aside = format!("{}{REFUSED_SUFFIX}-{}", lane.name, now_seconds());
    renameat(&root.handle, lane.name, &root.handle, &aside)?;
    let lane_name = lane.name;
    tracing::warn!(lane = lane_name, "lane holds too many entries, set aside whole");
    open_below(&root, &lanes_root(spool).join(lane.name))
}


/// What a lane holds, read from its directory: the segments in order, what stands beside them, and the entries that are not the agent's.
pub fn listing_of(book: &mut LaneBook, spool: &Path, lane: &Lane, max_spool_bytes: u64) -> io::Result<LaneListing> {
    let state = state_of(book, spool, lane)?;
    let found = entry_names(&state.directory)?;
    let names = if found.len() > MAX_LANE_ENTRIES {
        state.directory = set_lane_aside(spool, lane)?;
        Vec::new()
    } else {
        found
    };
    let directory = &state.directory;
    let listed = names
        .iter()
        .try_fold(LaneListing::default(), |listing, name| add_entry(listing, directory, name))?;
    if listed.foreign > 0 && !state.foreign_told {
        let (lane_name, entries) = (lane.name, listed.foreign);
        tracing::warn!(lane = lane_name, entries, "lane entries that are not the agent's left alone");
        state.foreign_told = true;
    }
    let limit = lane_share(lane, max_spool_bytes).saturating_add(MAX_LINE_BYTES_CEILING);
    let (mut segments, oversized): (Vec<Segment>, Vec<Segment>) = listed.segments.into_iter().partition(|segment| segment.bytes <= limit);
    oversized.iter().try_for_each(|segment| refuse_segment(&state.directory, lane, segment))?;
    segments.sort_by_key(|segment| segment.number);
    Ok(LaneListing { segments, ..listed })
}


/// The bytes that count against the share of a lane.
pub fn waiting_bytes(listing: &LaneListing) -> u64 {
    listing
        .segments
        .iter()
        .fold(listing.companion_bytes, |sum, segment| sum.saturating_add(segment.bytes))
}


/// Cuts a batch where a segment is full: the first piece goes on the last segment, which holds `filled` bytes, each other one opens its own.
pub fn pieces_of(lines: &[String], filled: u64) -> Vec<Vec<&String>> {
    let (mut done, last, _) = lines
        .iter()
        .fold((Vec::new(), Vec::new(), filled), |(mut pieces, mut piece, held), line| {
            let bytes = line.len() as u64 + 1;
            let together = held.saturating_add(bytes);
            if together > LANE_SEGMENT_BYTES {
                pieces.push(piece);
                (pieces, vec![line], bytes)
            } else {
                piece.push(line);
                (pieces, piece, together)
            }
        });
    done.push(last);
    done
}


/// The number of the segment that takes a piece: the last one for the first piece, a new one above every other for the rest.
fn piece_number(listing: &LaneListing, index: usize) -> io::Result<u64> {
    match (index.checked_sub(1), listing.segments.last()) {
        (None, Some(last)) => Some(last.number),
        (step, _) => listing.next.checked_add(step.unwrap_or(0) as u64),
    }
    .ok_or_else(|| io::Error::other(NUMBERS_SPENT))
}


/// Writes the pieces of a batch, each synced, then syncs the directory for the names of the new segments.
fn append_segments(directory: &StateDir, listing: &LaneListing, lines: &[String]) -> io::Result<()> {
    let filled = listing.segments.last().map_or(LANE_SEGMENT_BYTES, |segment| segment.bytes);
    pieces_of(lines, filled)
        .iter()
        .enumerate()
        .filter(|(_, piece)| !piece.is_empty())
        .try_for_each(|(index, piece)| {
            let path = held_path(directory, &segment_name(piece_number(listing, index)?));
            append_back(piece.iter().map(|line| Ok((*line).clone())), &path)?;
            if index > 0 {
                directory.handle.sync_all()?;
            }
            Ok(())
        })
}


/// `append_bounded` with the share of the lane as the caller reads it from its own settings.
pub fn append_lane(lock: &SpoolLock, spool: &Path, sending: &Path, lane: &Lane, share: u64, lines: &[String]) -> io::Result<bool> {
    append_bounded(lock, spool, sending, lane, (share, share.saturating_mul(lane.divisor)), lines)
}


/// The batch of one source: straight to the spool while its lane is empty, the spool low and the ceiling not passed, else to its lane; `false` writes nothing (the lane is at `share`) and is counted for the source.
pub fn append_bounded(lock: &SpoolLock, spool: &Path, sending: &Path, lane: &Lane, (share, whole): (u64, u64), lines: &[String]) -> io::Result<bool> {
    let mut book = lock.lock();
    let pending = pending_of(spool, sending)?;
    let bytes: u64 = lines.iter().map(|line| line.len() as u64 + 1).sum();
    if bytes == 0 {
        Ok(true)
    } else {
        let listing = listing_of(&mut book, spool, lane, whole)?;
        if waiting_bytes(&listing).saturating_add(bytes) > share {
            state_of(&mut book, spool, lane)?.refused += 1;
            Ok(false)
        } else if listing.segments.is_empty() && pending < low_water(whole) && pending.saturating_add(bytes) <= lanes_ceiling(whole) {
            append_back(lines.iter().cloned().map(Ok), spool)
        } else {
            append_segments(&state_of(&mut book, spool, lane)?.directory, &listing, lines)?;
            refill_guarded(&mut book, spool, sending, whole, write_text).map(|_| true)
        }
    }
}


/// The lines of one class of a drain on their way: the piece being filled, how many lines are settled, and whether the lane refused a piece.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Pieces {
    lines: Vec<String>,
    bytes: u64,
    taken: usize,
    too_long: usize,
    settled: usize,
    oversized: usize,
    refused: bool,
}


/// What became of the lines of one class: the first `settled` ones are written, or left out as too long (`oversized` of them); the lane had no room for the last `refused` ones.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PiecesReport {
    pub settled: usize,
    pub refused: usize,
    pub oversized: usize,
}


fn flush_piece(sink: &ExecSink, lane: &Lane, bounds: (u64, u64), held: Pieces) -> io::Result<Pieces> {
    let accepted = append_bounded(&sink.lock, &sink.spool, &sink.sending, lane, bounds, &held.lines)?;
    Ok(if accepted {
        Pieces {
            settled: held.settled + held.taken,
            oversized: held.oversized + held.too_long,
            ..Pieces::default()
        }
    } else {
        Pieces {
            settled: held.settled,
            oversized: held.oversized,
            refused: true,
            ..Pieces::default()
        }
    })
}


/// Adds one line to the piece, written first when the line would take it over `limit`; a refused piece ends the class, so no later line is even made.
fn add_line(sink: &ExecSink, lane: &Lane, bounds: (u64, u64), limit: u64, held: Pieces, line: String) -> ControlFlow<io::Result<Pieces>, Pieces> {
    let bytes = line.len() as u64 + 1;
    let ready = if !held.lines.is_empty() && held.bytes.saturating_add(bytes) > limit {
        flush_piece(sink, lane, bounds, held)
    } else {
        Ok(held)
    };
    match ready {
        Ok(mut piece) if !piece.refused => {
            piece.taken += 1;
            if line.len() > sink.line_limit {
                piece.too_long += 1;
            } else {
                piece.bytes += bytes;
                piece.lines.push(line);
            }
            ControlFlow::Continue(piece)
        }
        ended => ControlFlow::Break(ended),
    }
}


/// Writes the lines of one class in pieces, the text of one piece at a time: a piece is a segment or an eighth of the room of the lane at most, and the first one refused ends the class.
pub fn append_pieces(
    sink: &ExecSink,
    lane: &Lane,
    (share, whole): (u64, u64),
    mut lines: &mut dyn ExactSizeIterator<Item = String>,
) -> io::Result<PiecesReport> {
    let total = lines.len();
    if total == 0 {
        Ok(PiecesReport::default())
    } else {
        let room = share.saturating_sub(lane_waiting(&sink.lock, &sink.spool, lane, whole)?);
        let limit = (room / PIECES_OF_ROOM).min(LANE_SEGMENT_BYTES);
        let filled = match Iterator::try_fold(&mut lines, Pieces::default(), |held, line| {
            add_line(sink, lane, (share, whole), limit, held, line)
        }) {
            ControlFlow::Continue(last) => flush_piece(sink, lane, (share, whole), last)?,
            ControlFlow::Break(ended) => ended?,
        };
        Ok(PiecesReport {
            settled: filled.settled,
            refused: total - filled.settled,
            oversized: filled.oversized,
        })
    }
}


/// The bytes that wait in one lane.
pub fn lane_waiting(lock: &SpoolLock, spool: &Path, lane: &Lane, max_spool_bytes: u64) -> io::Result<u64> {
    listing_of(&mut lock.lock(), spool, lane, max_spool_bytes).map(|listing| waiting_bytes(&listing))
}


/// Counts a batch its source did not even read because its lane has no room.
pub fn note_refused(lock: &SpoolLock, spool: &Path, lane: &Lane) -> io::Result<()> {
    state_of(&mut lock.lock(), spool, lane)?.refused += 1;
    Ok(())
}


/// The line that says how many batches of a source were refused since its last one; refused, never lost: most sources read them again.
pub fn source_line(name: &str, refused: u64, timestamp: &str, host: Option<&str>) -> String {
    source_event(SOURCE_ACTION, &json!({"name": name, "refused": refused}), timestamp, host)
}


/// The line that says how many entries of a source were gone before they were read.
pub fn gap_line(name: &str, missing: u64, timestamp: &str, host: Option<&str>) -> String {
    source_event(GAP_ACTION, &json!({"name": name, "missing": missing}), timestamp, host)
}


fn source_event(action: &str, source: &Value, timestamp: &str, host: Option<&str>) -> String {
    let event = json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": SOURCE_DATASET, "action": action},
        "ostyr": {"agent": {"source": source}},
    });
    with_host(event, host).to_string()
}


/// Writes the line of one source when one is due, straight to the spool under the whole bound; a line the spool refuses, or that fails, keeps its count.
fn tell_source(book: &mut LaneBook, env: &LaneEnv, lane: &Lane, max_spool_bytes: u64) -> io::Result<()> {
    let now = book.now;
    let state = state_of(book, &env.spool, lane)?;
    let due = state.told_at.is_none_or(|told| now.saturating_sub(told) >= SOURCE_LINE_SECONDS);
    if lane.told && state.refused > 0 && due {
        let line = source_line(lane.name, state.refused, &now_text(), env.host.as_deref());
        if pending_of(&env.spool, &env.sending)?.saturating_add(line.len() as u64 + 1) <= max_spool_bytes {
            state.told_at = Some(now);
            match append_back(std::iter::once(Ok(line)), &env.spool) {
                Ok(_) => state.refused = 0,
                Err(error) => tracing::warn!(%error, "source refused line not written"),
            }
        }
    }
    Ok(())
}


/// The production write of a refill.
pub fn write_text(out: &mut File, bytes: &[u8]) -> io::Result<()> {
    out.write_all(bytes)
}


fn remove_entry(directory: &StateDir, name: &str) -> io::Result<()> {
    match unlinkat(&directory.handle, name, AtFlags::empty()) {
        Err(errno) if errno != Errno::NOENT => Err(errno.into()),
        _ => Ok(()),
    }
}


/// Removes a segment after what stands beside it, so nothing is left without its segment.
fn remove_segment(directory: &StateDir, name: &str) -> io::Result<()> {
    COMPANION_SUFFIXES
        .iter()
        .try_for_each(|suffix| remove_entry(directory, &format!("{name}{suffix}")))?;
    remove_entry(directory, name)
}


/// The complete lines of a segment; a cut last line is set aside as the spool does.
fn read_segment(directory: &StateDir, segment: &Segment) -> io::Result<Vec<u8>> {
    let path = held_path(directory, &segment_name(segment.number));
    let file = open_regular(OpenOptions::new().read(true).write(true), &path)?;
    cut_tail(&path, &file)?;
    let mut reader = &file;
    reader.rewind()?;
    let mut bytes = Vec::new();
    reader.take(segment.bytes).read_to_end(&mut bytes)?;
    Ok(bytes)
}


/// Appends a segment to the spool and syncs it, then removes it; a failure cuts the spool back to its length before, so the next try writes each line once.
fn move_segment(directory: &StateDir, segment: &Segment, spool: &Path, write: SegmentWriteFn) -> Result<(), RefillFault> {
    let bytes = read_segment(directory, segment)?;
    let mut out = open_locked_with(spool, SPOOL_LOCK_ATTEMPTS, &mut pause_between_lock_attempts, is_current_spool)?;
    cut_tail(spool, &out)?;
    let length = out.seek(SeekFrom::End(0))?;
    write(&mut out, &bytes)
        .and_then(|()| out.sync_all())
        .and_then(|()| remove_segment(directory, &segment_name(segment.number)))
        .or_else(|error| {
            out.set_len(length).and_then(|()| out.sync_all()).map_err(RefillFault::Fatal)?;
            Err(RefillFault::Kept(error))
        })
}


/// The oldest segment of a lane and whether its forced turn has come; that turn is counted from when the lane was first seen to hold something.
fn oldest_of(book: &mut LaneBook, spool: &Path, lane: &Lane, max_spool_bytes: u64) -> io::Result<Option<(Segment, bool)>> {
    let now = book.now;
    let oldest = listing_of(book, spool, lane, max_spool_bytes)?.segments.first().copied();
    let state = state_of(book, spool, lane)?;
    let due = state.due.unwrap_or(now.saturating_add(LANE_FORCED_REFILL_SECONDS));
    state.due = oldest.map(|_| due);
    Ok(oldest.map(|segment| (segment, now >= due)))
}


/// Moves one segment of the next lane in turn: under the low water any lane that holds something, under the ceiling only one whose forced turn has come, above it none; its bytes count against the whole bound alone, and an empty spool takes any segment.
fn refill_one(book: &mut LaneBook, spool: &Path, sending: &Path, max_spool_bytes: u64, write: SegmentWriteFn) -> Result<bool, RefillFault> {
    let pending = pending_of(spool, sending)?;
    let low = pending < low_water(max_spool_bytes);
    let under_ceiling = pending < lanes_ceiling(max_spool_bytes);
    let waiting = LANES
        .iter()
        .enumerate()
        .cycle()
        .skip(book.turn)
        .take(LANES.len())
        .map(|(index, lane)| Ok((index, lane, oldest_of(book, spool, lane, max_spool_bytes)?)))
        .collect::<io::Result<Vec<_>>>()?;
    let chosen = waiting.into_iter().find_map(|(index, lane, oldest)| {
        oldest
            .filter(|(segment, forced)| {
                let fits = pending.saturating_add(segment.bytes) <= max_spool_bytes;
                pending == 0 || (fits && (low || (*forced && under_ceiling)))
            })
            .map(|(segment, _)| (index, lane, segment))
    });
    if let Some((index, lane, segment)) = chosen {
        book.turn = (index + 1) % LANES.len();
        let state = state_of(book, spool, lane)?;
        move_segment(&state.directory, &segment, spool, write)?;
        state.due = None;
        Ok(true)
    } else {
        Ok(false)
    }
}


/// `refill_one` unless a failed one still waits: a failure keeps the segment, is told once and waits twice as long each time; only a spool that cannot be cut back is an error.
pub fn refill_guarded(book: &mut LaneBook, spool: &Path, sending: &Path, max_spool_bytes: u64, write: SegmentWriteFn) -> io::Result<bool> {
    if book.retry.is_some_and(|retry| book.now < retry.at) {
        Ok(false)
    } else {
        match refill_one(book, spool, sending, max_spool_bytes, write) {
            Ok(moved) => {
                if moved && book.retry.take().is_some() {
                    tracing::info!("lane segments leave for the spool again");
                }
                Ok(moved)
            }
            Err(RefillFault::Kept(error)) => {
                if book.retry.is_none() {
                    tracing::warn!(%error, "a lane segment could not reach the spool, it is kept");
                }
                let doubled = |retry: RefillRetry| retry.delay.saturating_mul(REFILL_RETRY_GROWTH).min(MAX_REFILL_RETRY_SECONDS);
                let delay = book.retry.map_or(1, doubled);
                let at = book.now.saturating_add(delay);
                book.retry = Some(RefillRetry { at, delay });
                Ok(false)
            }
            Err(RefillFault::Fatal(error)) => Err(error),
        }
    }
}


/// Opens and judges every lane before any producer runs, and tells what the last run left.
pub fn take_up(lock: &SpoolLock, spool: &Path, max_spool_bytes: u64) -> io::Result<()> {
    let mut book = lock.lock();
    LANES.iter().try_for_each(|lane| {
        let listing = listing_of(&mut book, spool, lane, max_spool_bytes)?;
        let (lane_name, segments, bytes) = (lane.name, listing.segments.len(), waiting_bytes(&listing));
        if segments > 0 {
            tracing::info!(lane = lane_name, segments, bytes, "lane left by the last run taken up");
        }
        Ok(())
    })
}


/// One round: the lines of the refused sources that are due, then segments leave one at a time, the lock given back between two, until none may.
pub fn lane_round(env: &LaneEnv) -> io::Result<()> {
    let max_spool_bytes = env.settings.load().max_spool_bytes;
    env.lock.lock().now = (env.monotonic)();
    let tell = |lane: &Lane| tell_source(&mut env.lock.lock(), env, lane, max_spool_bytes);
    LANES.iter().try_for_each(tell)?;
    let (mut moving, mut moves) = (true, 0);
    while moving && moves < MAX_ROUND_SEGMENTS {
        moving = refill_guarded(&mut env.lock.lock(), &env.spool, &env.sending, max_spool_bytes, env.write)?;
        moves += 1;
    }
    Ok(())
}


/// Every second, one `lane_round` on its own named thread; a refused thread skips the round, a spool that cannot be cut back ends the agent.
pub async fn run_lanes(env: Arc<LaneEnv>, max_polls: u64, pause: &PauseFn) -> Result<(), SourceError> {
    for _ in 0..max_polls {
        let shared = Arc::clone(&env);
        match on_thread(env.spawn, LANES_SITE, LANES_THREAD, move || lane_round(&shared)).await {
            Ok(outcome) => outcome?,
            Err(error) => tracing::warn!(%error, "lane refill could not start, skipping this round"),
        }
        pause(Duration::from_millis(LANES_PAUSE_MILLIS)).await;
    }
    Ok(())
}
