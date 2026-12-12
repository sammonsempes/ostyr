use crate::error::{HeaderError, KeaError, RowError};
use crate::header::{parse_header, Columns};
use crate::row::{convert_row, Converted};
use crate::types::{FileIdentity, LeaseKey, MalformedCounts, SeenLeases};
use ecs_normalise::stream::RawLine;
use std::collections::VecDeque;
#[cfg(not(unix))]
use std::fs::symlink_metadata;
use std::fs::{File, Metadata};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};


const COLUMN_COUNT_KIND: &str = "column-count";


pub const MAX_LINE_BYTES: u64 = 65_536;


pub const MAX_SEEN_LEASES: usize = 100_000;


pub const MAX_LINES_PER_POLL: usize = 10_000;


pub const MAX_OPEN_HANDLES: usize = 8;


pub const MAX_BYTES_PER_POLL: u64 = 67_108_864;


const LINE_END: u8 = b'\n';


const COMPACTED_SUFFIX: &str = ".2";


/// The bounds of one reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_line: u64,
    pub max_seen: usize,
    pub max_lines: usize,
    /// Bytes one poll may read once it is skipping an over-long line, so such a line is skipped over several polls.
    pub max_bytes: u64,
    /// Unix seconds when the follower started: a lease whose start is at or after it is new, an older one is history.
    pub started: i64,
}


impl Default for Limits {
    fn default() -> Self {
        Self {
            max_line: MAX_LINE_BYTES,
            max_seen: MAX_SEEN_LEASES,
            max_lines: MAX_LINES_PER_POLL,
            max_bytes: MAX_BYTES_PER_POLL,
            started: i64::MAX,
        }
    }
}


/// Where the reader stands in the file: its handle and identity, the offset of the next unread line and the columns read from the header.
#[derive(Debug, Default)]
pub struct FollowState {
    pub open: Option<File>,
    pub identity: Option<FileIdentity>,
    pub offset: u64,
    pub columns: Option<Columns>,
    pub seen: SeenLeases,
    pub queued: VecDeque<Queued>,
    pub compacted: Option<Compacted>,
    pub missing_counted: bool,
    /// The rest of an over-long line is still being skipped from `offset`.
    pub skipping: bool,
    /// The last poll of the main file stopped on its byte budget.
    pub stalled: bool,
    /// `resume_follow` could not restore the cursor and read the file from its header.
    pub cursor_reset: bool,
    /// The last poll read the main file to the end of the length it opened, with no queued file, skip, stall or open compacted pass.
    pub caught_up: bool,
}


/// The compacted file being read: its handle, identity and offset persist across polls until its end.
#[derive(Debug)]
pub struct Compacted {
    pub file: File,
    pub identity: FileIdentity,
    pub offset: u64,
    pub columns: Option<Columns>,
    pub row_failed: bool,
    pub beyond_warned: bool,
    pub skipping: bool,
    pub done: bool,
}


/// A newer file seen while the current one was still draining; it is read from its header once the current one is drained.
#[derive(Debug)]
pub struct Queued {
    pub file: File,
    pub identity: FileIdentity,
}


#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts {
    pub processed: u64,
    pub duplicate: u64,
    pub evicted: u64,
    /// Reads restarted at a header: one per main-file identity change, plus one per rewrite of the same file.
    pub restarts: u64,
    pub absent: u64,
    pub refused: u64,
    pub recovered: u64,
    pub unrecovered: u64,
    /// New leases of a compacted file that fell below the frontier of a full seen set: counted, never emitted.
    pub beyond_seen: u64,
    pub malformed: MalformedCounts,
}


#[cfg(unix)]
pub fn identity(metadata: &Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}


#[cfg(not(unix))]
pub fn identity(_metadata: &Metadata) -> FileIdentity {
    (0, 0)
}


#[cfg(unix)]
fn open_handle(path: &Path) -> Result<Option<(File, Metadata)>, KeaError> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
        .open(path)
    {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => Err(KeaError::NotRegular),
        Err(error) => Err(KeaError::Io(error)),
        Ok(file) => {
            let metadata = file.metadata()?;
            Ok(Some((file, metadata)))
        }
    }
}


#[cfg(not(unix))]
fn open_handle(path: &Path) -> Result<Option<(File, Metadata)>, KeaError> {
    match symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(KeaError::Io(error)),
        Ok(linked) if !linked.file_type().is_file() => Err(KeaError::NotRegular),
        Ok(_) => {
            let file = File::open(path)?;
            let metadata = file.metadata()?;
            Ok(Some((file, metadata)))
        }
    }
}


fn open_regular(path: &Path) -> Result<Option<(File, FileIdentity, u64)>, KeaError> {
    match open_handle(path)? {
        None => Ok(None),
        Some((file, metadata)) if metadata.is_file() => Ok(Some((file, identity(&metadata), metadata.len()))),
        Some(_) => Err(KeaError::NotRegular),
    }
}


enum Capped {
    Open,
    Complete(Vec<u8>),
    Long(u64),
}


struct Cursor {
    offset: u64,
    skipping: bool,
}


struct Progress {
    lines: usize,
    stalled: bool,
    done: bool,
}


fn read_capped<Input: BufRead>(input: &mut Input, max_line: u64) -> io::Result<Capped> {
    let mut buffer = Vec::new();
    let mut limited = input.by_ref().take(max_line + 1);
    let read = limited.read_until(LINE_END, &mut buffer)?;
    let exhausted = limited.limit() == 0;
    if read > 0 && buffer.last() == Some(&LINE_END) {
        buffer.pop();
        Ok(Capped::Complete(buffer))
    } else if read > 0 && exhausted {
        Ok(Capped::Long(read as u64))
    } else {
        Ok(Capped::Open)
    }
}


fn skip_line<Input: BufRead + Seek>(input: &mut Input, budget: u64) -> io::Result<(u64, bool)> {
    let bytes = input.by_ref().take(budget).skip_until(LINE_END)? as u64;
    match bytes {
        0 => Ok((0, false)),
        _ => {
            input.seek_relative(-1)?;
            let mut last = [0u8; 1];
            input.read_exact(&mut last)?;
            Ok((bytes, last.first() == Some(&LINE_END)))
        }
    }
}


fn skip_step(reader: &mut BufReader<&File>, cursor: &mut Cursor, budget: u64, progress: Progress) -> io::Result<Progress> {
    let (bytes, found) = skip_line(reader, budget)?;
    cursor.offset += bytes;
    cursor.skipping = !found;
    Ok(Progress {
        lines: progress.lines + 1,
        stalled: !found && bytes >= budget,
        done: !found,
    })
}


fn read_step<Handle: FnMut(RawLine) -> Result<(), KeaError>>(
    reader: &mut BufReader<&File>,
    cursor: &mut Cursor,
    limits: &Limits,
    handle: &mut Handle,
    progress: Progress,
) -> Result<Progress, KeaError> {
    match read_capped(reader, limits.max_line)? {
        Capped::Open => Ok(Progress { done: true, ..progress }),
        Capped::Complete(bytes) => {
            let consumed = bytes.len() as u64 + 1;
            handle(RawLine::Text(bytes))?;
            cursor.offset += consumed;
            Ok(Progress {
                lines: progress.lines + 1,
                ..progress
            })
        }
        Capped::Long(consumed) => {
            handle(RawLine::TooLong)?;
            cursor.offset += consumed;
            cursor.skipping = true;
            Ok(Progress {
                lines: progress.lines + 1,
                ..progress
            })
        }
    }
}


fn bounded_step<Handle: FnMut(RawLine) -> Result<(), KeaError>>(
    reader: &mut BufReader<&File>,
    cursor: &mut Cursor,
    start: u64,
    limits: &Limits,
    handle: &mut Handle,
    progress: Progress,
) -> Result<Progress, KeaError> {
    let budget = limits.max_bytes.saturating_sub(cursor.offset - start);
    if progress.done {
        Ok(progress)
    } else if cursor.skipping {
        Ok(skip_step(reader, cursor, budget, progress)?)
    } else if budget == 0 {
        Ok(Progress {
            stalled: true,
            done: true,
            ..progress
        })
    } else {
        read_step(reader, cursor, limits, handle, progress)
    }
}


/// Reads complete lines from the cursor, at most `max_lines` lines and `max_bytes` bytes, and hands each to `handle`.
fn read_bounded<Handle: FnMut(RawLine) -> Result<(), KeaError>>(
    file: &File,
    cursor: &mut Cursor,
    limits: &Limits,
    mut handle: Handle,
) -> Result<Progress, KeaError> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(cursor.offset))?;
    let start = cursor.offset;
    (0..limits.max_lines).try_fold(
        Progress {
            lines: 0,
            stalled: false,
            done: false,
        },
        |progress, _| bounded_step(&mut reader, cursor, start, limits, &mut handle, progress),
    )
}


fn drained(progress: &Progress, limits: &Limits) -> bool {
    progress.lines < limits.max_lines && !progress.stalled
}


fn header_text(raw: RawLine) -> Result<Columns, HeaderError> {
    match raw {
        RawLine::TooLong => Err(HeaderError::TooLong),
        RawLine::Text(bytes) => parse_header(std::str::from_utf8(&bytes)?),
    }
}


fn row_text(raw: RawLine) -> Result<String, RowError> {
    match raw {
        RawLine::TooLong => Err(RowError::TooLong),
        RawLine::Text(bytes) => String::from_utf8(bytes).map_err(|_| RowError::Utf8),
    }
}


/// What recording a lease key did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remembered {
    Fresh,
    Known,
    Beyond,
}


/// Records a lease key. The smallest key is evicted past `max_seen` and the eviction counted; a key evicted on its own insert is `Beyond`.
pub fn remember_key(seen: &mut SeenLeases, key: LeaseKey, max_seen: usize, counts: &mut Counts) -> Remembered {
    let inserted = seen.insert(key.clone());
    let evicted = if seen.len() > max_seen { seen.pop_first() } else { None };
    counts.evicted += u64::from(evicted.is_some());
    match (inserted, evicted.as_ref() == Some(&key)) {
        (false, _) => Remembered::Known,
        (true, true) => Remembered::Beyond,
        (true, false) => Remembered::Fresh,
    }
}


/// Records a lease key; true when it is new and still held.
pub fn remember(seen: &mut SeenLeases, key: LeaseKey, max_seen: usize, counts: &mut Counts) -> bool {
    remember_key(seen, key, max_seen, counts) == Remembered::Fresh
}


fn count_malformed(counts: &mut Counts, error: &RowError) {
    let kind = error.to_string();
    let slot = counts.malformed.entry(kind.clone()).or_insert(0);
    let first = *slot == 0;
    *slot += 1;
    if first {
        warn!(kind, "lease row refused, further rows of this kind are only counted");
    }
}


fn handle_row(columns: &Columns, state_seen: &mut SeenLeases, limits: &Limits, counts: &mut Counts, out: &mut Vec<Converted>, raw: RawLine) {
    match row_text(raw).and_then(|text| convert_row(columns, &text)) {
        Ok(converted) => match remember_key(state_seen, converted.key.clone(), limits.max_seen, counts) {
            Remembered::Fresh => {
                out.push(converted);
                counts.processed += 1;
            }
            Remembered::Known => counts.duplicate += 1,
            Remembered::Beyond => counts.beyond_seen += 1,
        },
        Err(error) => count_malformed(counts, &error),
    }
}


fn handle_line(state: &mut FollowState, limits: &Limits, counts: &mut Counts, out: &mut Vec<Converted>, raw: RawLine) -> Result<(), KeaError> {
    match state.columns.as_ref() {
        None => {
            let columns = header_text(raw)?;
            state.columns = Some(columns);
        }
        Some(columns) => handle_row(columns, &mut state.seen, limits, counts, out, raw),
    }
    Ok(())
}


fn read_lines(file: &File, state: &mut FollowState, limits: &Limits, counts: &mut Counts, out: &mut Vec<Converted>) -> Result<Progress, KeaError> {
    let mut cursor = Cursor {
        offset: state.offset,
        skipping: state.skipping,
    };
    let result = read_bounded(file, &mut cursor, limits, |raw| handle_line(state, limits, counts, out, raw));
    state.offset = cursor.offset;
    state.skipping = cursor.skipping;
    result
}


/// The path as it was opened: the handle, its identity and its length.
#[derive(Debug)]
pub struct Opened {
    pub file: File,
    pub identity: FileIdentity,
    pub length: u64,
}


fn newest_identity(state: &FollowState) -> Option<FileIdentity> {
    state.queued.back().map(|queued| queued.identity).or(state.identity)
}


fn queue_new(opened: Opened, state: &mut FollowState) {
    if state.queued.len() < MAX_OPEN_HANDLES {
        state.queued.push_back(Queued {
            file: opened.file,
            identity: opened.identity,
        });
    }
}


fn restart_at_header(state: &mut FollowState) {
    state.offset = 0;
    state.columns = None;
    state.skipping = false;
}


fn register(opened: Opened, state: &mut FollowState, counts: &mut Counts) -> File {
    match (state.open.take(), newest_identity(state)) {
        (Some(current), Some(newest)) if newest == opened.identity => {
            if state.queued.is_empty() && opened.length < state.offset {
                counts.restarts += 1;
                restart_at_header(state);
            }
            current
        }
        (Some(current), Some(_)) => {
            queue_new(opened, state);
            current
        }
        (_, _) => {
            state.identity = Some(opened.identity);
            restart_at_header(state);
            opened.file
        }
    }
}


fn read_chain_step(
    current: &mut File,
    active: bool,
    state: &mut FollowState,
    limits: &Limits,
    counts: &mut Counts,
    out: &mut Vec<Converted>,
) -> Result<bool, KeaError> {
    if active {
        let progress = read_lines(current, state, limits, counts, out)?;
        state.stalled = progress.stalled;
        match drained(&progress, limits).then(|| state.queued.pop_front()).flatten() {
            Some(next) => {
                counts.restarts += 1;
                restart_at_header(state);
                state.identity = Some(next.identity);
                *current = next.file;
                Ok(true)
            }
            None => Ok(false),
        }
    } else {
        Ok(false)
    }
}


fn read_new(opened: Opened, state: &mut FollowState, limits: &Limits, counts: &mut Counts, out: &mut Vec<Converted>) -> Result<(), KeaError> {
    let mut current = register(opened, state, counts);
    let result = (0..=MAX_OPEN_HANDLES).try_fold(true, |active, _| read_chain_step(&mut current, active, state, limits, counts, out));
    state.open = Some(current);
    result.map(|_| ())
}


fn read_header(file: &File) -> Result<Option<(Columns, u64)>, KeaError> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(0))?;
    match read_capped(&mut reader, MAX_LINE_BYTES)? {
        Capped::Open => Ok(None),
        Capped::Complete(bytes) => {
            let end = bytes.len() as u64 + 1;
            Ok(Some((header_text(RawLine::Text(bytes))?, end)))
        }
        Capped::Long(_) => Err(KeaError::Header(HeaderError::TooLong)),
    }
}


fn ends_line(file: &File, offset: u64) -> io::Result<bool> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(offset.saturating_sub(1)))?;
    let mut last = [0u8; 1];
    reader.read_exact(&mut last)?;
    Ok(last.first() == Some(&LINE_END))
}


/// Restores a follow at a stored cursor through the production open: same file, an offset inside it, past the header and on a line start; else a fresh state from the header with `cursor_reset` set. `None` when the file is absent.
pub fn resume_follow(path: &Path, identity: FileIdentity, offset: u64) -> Result<Option<FollowState>, KeaError> {
    match open_regular(path)? {
        None => Ok(None),
        Some((file, found, length)) => {
            let header = read_header(&file)?;
            let header_end = header.as_ref().map_or(0, |(_, end)| *end);
            let restorable = header.is_some() && found == identity && offset <= length && offset >= header_end && ends_line(&file, offset)?;
            if !restorable {
                info!("lease cursor not restored, the lease file is read from its header");
            }
            Ok(Some(FollowState {
                identity: Some(found),
                offset: if restorable { offset } else { header_end },
                columns: header.map(|(columns, _)| columns),
                open: Some(file),
                cursor_reset: !restorable,
                ..FollowState::default()
            }))
        }
    }
}


pub fn compacted_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(COMPACTED_SUFFIX);
    PathBuf::from(name)
}


/// How one compacted row ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowOutcome {
    Read,
    Failed,
    Beyond,
}


/// Remembers the row; it is emitted only when new, that is created at or after `limits.started`.
fn recover_row(columns: &Columns, seen: &mut SeenLeases, limits: &Limits, counts: &mut Counts, out: &mut Vec<Converted>, raw: RawLine) -> RowOutcome {
    match row_text(raw).and_then(|text| convert_row(columns, &text)) {
        Ok(converted) => match (
            remember_key(seen, converted.key.clone(), limits.max_seen, counts),
            converted.cltt >= limits.started,
        ) {
            (Remembered::Fresh, true) => {
                out.push(converted);
                counts.recovered += 1;
                RowOutcome::Read
            }
            (Remembered::Beyond, true) => {
                counts.beyond_seen += 1;
                RowOutcome::Beyond
            }
            (_, _) => RowOutcome::Read,
        },
        Err(error) => {
            count_malformed(counts, &error);
            RowOutcome::Failed
        }
    }
}


fn note_row_failure(held: &mut Compacted, counts: &mut Counts, outcome: RowOutcome) {
    if outcome == RowOutcome::Failed && !held.row_failed {
        held.row_failed = true;
        counts.unrecovered += 1;
        warn!("a row of the compacted lease file could not be read: leases may be missing");
    }
    if outcome == RowOutcome::Beyond && !held.beyond_warned {
        held.beyond_warned = true;
        warn!("new leases of the compacted file fell below a full seen set and were not emitted");
    }
}


fn handle_compacted_line(
    held: &mut Compacted,
    seen: &mut SeenLeases,
    limits: &Limits,
    counts: &mut Counts,
    out: &mut Vec<Converted>,
    raw: RawLine,
) -> Result<(), KeaError> {
    match held.columns.as_ref() {
        None => {
            let columns = header_text(raw)?;
            held.columns = Some(columns);
        }
        Some(columns) => {
            let outcome = recover_row(columns, seen, limits, counts, out, raw);
            note_row_failure(held, counts, outcome);
        }
    }
    Ok(())
}


/// Reads up to `max_lines` lines of the held compacted file from its saved offset.
fn read_held(
    held: &mut Compacted,
    seen: &mut SeenLeases,
    limits: &Limits,
    counts: &mut Counts,
    out: &mut Vec<Converted>,
) -> Result<Progress, KeaError> {
    let file = held.file.try_clone()?;
    let mut cursor = Cursor {
        offset: held.offset,
        skipping: held.skipping,
    };
    let result = read_bounded(&file, &mut cursor, limits, |raw| {
        handle_compacted_line(held, seen, limits, counts, out, raw)
    });
    held.offset = cursor.offset;
    held.skipping = cursor.skipping;
    result
}


fn continue_compacted(state: &mut FollowState, limits: &Limits, counts: &mut Counts, out: &mut Vec<Converted>) {
    match state.compacted.take() {
        Some(mut held) if !held.done => {
            match read_held(&mut held, &mut state.seen, limits, counts, out) {
                Ok(progress) => held.done = drained(&progress, limits),
                Err(error) => {
                    counts.unrecovered += 1;
                    held.done = true;
                    warn!(%error, "the compacted lease file could not be read");
                }
            }
            state.compacted = Some(held);
        }
        other => state.compacted = other,
    }
}


fn count_unrecovered(state: &mut FollowState, counts: &mut Counts, rotated: bool) {
    if rotated && !state.missing_counted {
        state.missing_counted = true;
        counts.unrecovered += 1;
        warn!("a rotation was seen but the compacted lease file could not be read: leases may be missing");
    }
}


fn replace_compacted(state: &mut FollowState, counts: &mut Counts, file: File, identity: FileIdentity) {
    if state.compacted.as_ref().is_some_and(|held| !held.done) {
        counts.unrecovered += 1;
        warn!("the compacted lease file was replaced before its end was read: leases may be missing");
    }
    state.compacted = Some(Compacted {
        file,
        identity,
        offset: 0,
        columns: None,
        row_failed: false,
        beyond_warned: false,
        skipping: false,
        done: false,
    });
}


/// Follows `<path>.2` (Kea's compacted state): a new identity is read from its header over as many polls as its length needs, so rows lost to a rotation that was never seen come back here.
fn recover_compacted(path: &Path, state: &mut FollowState, limits: &Limits, counts: &mut Counts, out: &mut Vec<Converted>, rotated: bool) {
    match open_regular(&compacted_path(path)) {
        Ok(Some((file, found, _))) => {
            state.missing_counted = false;
            if state.compacted.as_ref().map(|held| held.identity) != Some(found) {
                replace_compacted(state, counts, file, found);
            }
        }
        Ok(None) => count_unrecovered(state, counts, rotated),
        Err(error) => {
            debug!(%error, "the compacted lease path is not readable");
            count_unrecovered(state, counts, rotated);
        }
    }
    continue_compacted(state, limits, counts, out);
}


fn column_count_refusals(counts: &Counts) -> u64 {
    counts.malformed.get(COLUMN_COUNT_KIND).copied().unwrap_or(0)
}


fn warn_beyond_seen(before: u64, counts: &Counts) {
    let total = counts.beyond_seen;
    if total > before {
        warn!(total, "new leases fell below a full seen set and were not emitted");
    }
}


fn warn_column_count(before: u64, counts: &Counts) {
    let total = column_count_refusals(counts);
    if total > before {
        warn!(total, "lease rows with a wrong field count were left out");
    }
}


fn compacted_done(state: &FollowState) -> bool {
    state.compacted.as_ref().is_none_or(|held| held.done)
}


/// True when the poll that opened `identity` with `length` left nothing unread: no error, no queued file, no skip, no stall, no open `.2` pass.
pub fn is_caught_up(state: &FollowState, identity: FileIdentity, length: u64, read_ok: bool) -> bool {
    read_ok
        && state.queued.is_empty()
        && state.identity == Some(identity)
        && state.offset >= length
        && !state.skipping
        && !state.stalled
        && compacted_done(state)
}


/// Reads the lines added since the last call into `out`; a replaced file is first read to its end through the old handle, then the new one is read from its header; a shorter file restarts at the header, a non-regular file is refused.
pub fn poll(path: &Path, state: &mut FollowState, limits: &Limits, counts: &mut Counts, out: &mut Vec<Converted>) -> Result<(), KeaError> {
    state.caught_up = false;
    match open_regular(path)? {
        None => {
            counts.absent += 1;
            Ok(())
        }
        Some((file, identity, length)) => {
            let before = column_count_refusals(counts);
            let restarts = counts.restarts;
            let beyond = counts.beyond_seen;
            let result = read_new(Opened { file, identity, length }, state, limits, counts, out);
            warn_beyond_seen(beyond, counts);
            recover_compacted(path, state, limits, counts, out, counts.restarts > restarts);
            warn_column_count(before, counts);
            state.caught_up = is_caught_up(state, identity, length, result.is_ok());
            result
        }
    }
}


/// The counts as one `kind=count` list, never any row content.
pub fn malformed_summary(counts: &Counts) -> String {
    counts
        .malformed
        .iter()
        .map(|(kind, number)| format!("{kind}={number}"))
        .collect::<Vec<String>>()
        .join(",")
}
