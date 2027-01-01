//! The end dates of the certificates, keys and tokens: read from the file a program of the host makes, told once at each step.

use crate::error::FileFault;
use crate::limits::{END_STEPS_DAYS, MAX_ENDS, MAX_END_NAME, MAX_END_SECONDS, SECONDS_PER_DAY};
use crate::stack_model::{DueEnd, EndRecord, EndsView, JudgedEnds};
use crate::stack_read::is_digits;
use crate::types::EndRecords;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};


/// What the maker writes before the name of a source that it could not read.
pub const UNREADABLE: &str = "unreadable/";


/// The one entry for every end past the limit of the file.
pub const OTHERS: &str = "others";


/// The end of an unreadable source, whatever the file says: an end that moves at each run would be told at each run.
pub const UNREADABLE_END: u64 = 1;


#[cfg(unix)]
pub const ROOT: u32 = 0;


#[cfg(unix)]
pub const ENDS_FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::RDONLY
    .union(rustix::fs::OFlags::CLOEXEC)
    .union(rustix::fs::OFlags::NOCTTY)
    .union(rustix::fs::OFlags::NOFOLLOW)
    .union(rustix::fs::OFlags::NONBLOCK);


/// The process user is root in production; another one is a test on a machine without root.
#[cfg(unix)]
pub fn judge_ends_file(is_file: bool, owner: u32, process_user: u32) -> Result<(), FileFault> {
    if !is_file {
        Err(FileFault::NotRegular)
    } else if owner != ROOT && owner != process_user {
        Err(FileFault::Owner)
    } else {
        Ok(())
    }
}


/// Opened once, judged on the handle, read through a cap: a link is refused, a FIFO never blocks.
#[cfg(unix)]
pub fn read_ends_file(path: &Path) -> Result<Vec<u8>, FileFault> {
    use crate::limits::MAX_ENDS_BYTES;
    use crate::stack_files::read_fault;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let descriptor = rustix::fs::open(path, ENDS_FLAGS, rustix::fs::Mode::empty()).map_err(|error| read_fault(error.into()))?;
    let handle = std::fs::File::from(descriptor);
    let metadata = handle.metadata().map_err(read_fault)?;
    judge_ends_file(metadata.is_file(), metadata.uid(), rustix::process::geteuid().as_raw())?;
    let mut bytes = Vec::new();
    handle
        .take(MAX_ENDS_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(read_fault)?;
    if bytes.len() as u64 > MAX_ENDS_BYTES {
        Err(FileFault::Long { max: MAX_ENDS_BYTES })
    } else {
        Ok(bytes)
    }
}


#[cfg(not(unix))]
pub fn read_ends_file(_path: &Path) -> Result<Vec<u8>, FileFault> {
    Err(FileFault::Read {
        kind: std::io::ErrorKind::Unsupported,
    })
}


/// The grammar of a name; an unreadable source has a name of its own.
pub fn is_end_name(name: &str) -> bool {
    name.len() <= MAX_END_NAME
        && name != UNREADABLE
        && name.starts_with(|first: char| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
}


/// `<name> <seconds since 1970>` and its line feed: a last line without one can be a number cut short.
pub fn parse_end(line: &[u8]) -> Option<(String, u64)> {
    let text = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?;
    let (name, seconds) = text.split_once(' ').filter(|(name, seconds)| is_end_name(name) && is_digits(seconds))?;
    let end = seconds.parse().ok().filter(|end| (1..=MAX_END_SECONDS).contains(end))?;
    Some((name.to_owned(), if name.starts_with(UNREADABLE) { UNREADABLE_END } else { end }))
}


/// The good lines among the first `MAX_ENDS`, a name written twice with its soonest end, and the count of the other lines.
pub fn parse_ends(bytes: &[u8]) -> (BTreeMap<String, u64>, usize) {
    let lines = || bytes.split_inclusive(|byte| *byte == b'\n');
    let ends = lines()
        .take(MAX_ENDS)
        .filter_map(parse_end)
        .fold(BTreeMap::new(), |mut ends: BTreeMap<String, u64>, (name, end)| {
            ends.entry(name).and_modify(|kept| *kept = end.min(*kept)).or_insert(end);
            ends
        });
    let refused = lines().count().saturating_sub(ends.len());
    (ends, refused)
}


pub fn read_ends(path: &str) -> EndsView {
    let (ends, fault) = match read_ends_file(Path::new(path)) {
        Ok(bytes) => {
            let (ends, refused) = parse_ends(&bytes);
            (ends, (refused > 0).then_some(FileFault::Lines { refused }))
        }
        Err(fault) => (BTreeMap::new(), Some(fault)),
    };
    EndsView {
        path: path.to_owned(),
        ends,
        fault,
    }
}


/// An end that moved later is a renewal: its steps start again.
pub fn next_end(record: Option<&EndRecord>, end: u64) -> EndRecord {
    EndRecord {
        end,
        told: record.filter(|kept| end <= kept.end).and_then(|kept| kept.told),
    }
}


/// The records to store before the send. A name leaves with its line, but while a part of the file is unread every other record is kept as it is.
pub fn next_ends(records: &EndRecords, view: &EndsView) -> EndRecords {
    let room = if view.fault.is_some() {
        MAX_ENDS.saturating_sub(view.ends.len())
    } else {
        0
    };
    let kept = records
        .iter()
        .filter(|(name, _)| !view.ends.contains_key(*name))
        .take(room)
        .map(|(name, record)| (name.clone(), record.clone()));
    view.ends
        .iter()
        .map(|(name, end)| (name.clone(), next_end(records.get(name), *end)))
        .chain(kept)
        .collect()
}


pub fn wall_seconds(wall: SystemTime) -> u64 {
    wall.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}


/// Days left, a started one counted: 0 once it has ended.
pub fn days_left(end: u64, now: u64) -> u64 {
    end.saturating_sub(now).div_ceil(SECONDS_PER_DAY)
}


/// The smallest step that is reached.
pub fn step_of(days: u64) -> Option<u64> {
    END_STEPS_DAYS.into_iter().find(|step| days <= *step)
}


/// The names of the file at a step below the last one told, the soonest end first.
pub fn due_ends(records: &EndRecords, view: &EndsView, now: u64) -> Vec<DueEnd> {
    let mut due: Vec<DueEnd> = view
        .ends
        .iter()
        .filter_map(|(name, end)| {
            let days = days_left(*end, now);
            let told = records.get(name).and_then(|record| record.told);
            step_of(days).filter(|step| told.is_none_or(|last| *step < last)).map(|step| DueEnd {
                name: name.clone(),
                end: *end,
                days,
                step,
            })
        })
        .collect();
    due.sort_by_key(|entry| entry.end);
    due
}


pub fn judge_ends(records: &EndRecords, view: &EndsView, wall: SystemTime) -> JudgedEnds {
    let next = next_ends(records, view);
    JudgedEnds {
        due: due_ends(&next, view, wall_seconds(wall)),
        records: next,
    }
}


/// Called after a send that succeeded, with the ends whose line was in the message.
pub fn mark_ends(records: &EndRecords, shown: &[DueEnd]) -> EndRecords {
    records
        .iter()
        .map(|(name, record)| {
            let step = shown.iter().find(|entry| entry.name == *name).map(|entry| entry.step);
            (
                name.clone(),
                EndRecord {
                    end: record.end,
                    told: step.or(record.told),
                },
            )
        })
        .collect()
}
