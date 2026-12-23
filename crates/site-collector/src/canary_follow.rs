use crate::canary_model::{LogFault, LogRead, LogReader, CANARY_LINES_PER_TICK, CANARY_MAX_LINE_BYTES, LOG_BACKUPS};
use ndr::error::NdrError;
use ndr::follow::{cursor_of, follow_tick, resume};
use ndr::model::{FollowCounts, Follower, Limits, Ticked};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};


const GAP_READS: usize = 2;


/// The bounds of one tick over the log.
pub fn follow_limits() -> Limits {
    Limits {
        max_line_bytes: CANARY_MAX_LINE_BYTES,
        max_lines_per_tick: CANARY_LINES_PER_TICK,
        max_files_per_tick: CANARY_LINES_PER_TICK,
        ..Limits::default()
    }
}


/// Everything the follower says it could not read, bytes and files added up.
pub fn missed_of(counts: &FollowCounts) -> u64 {
    [
        counts.rotated_unread_bytes,
        counts.missed_bytes,
        counts.successors_missed,
        counts.successors_refused,
        counts.eve_truncated,
        counts.rotated_while_down,
        counts.device_changed,
    ]
    .into_iter()
    .fold(0, u64::saturating_add)
}


fn backup_path(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}


/// The inodes of the log and its rotated files, newest first; 0 for a name that cannot be read.
fn log_inodes(path: &Path) -> Vec<u64> {
    std::iter::once(path.to_path_buf())
        .chain((1..=LOG_BACKUPS).map(|index| backup_path(path, index)))
        .map(|name| fs::symlink_metadata(name).map_or(0, |meta| meta.ino()))
        .collect()
}


/// The files rotated between `older` and `newer`, read off the rotation names; an inode under no name counts as one file.
fn files_between(path: &Path, older: u64, newer: u64) -> u64 {
    let inodes = log_inodes(path);
    let places = |inode: u64| inodes.iter().enumerate().filter(move |(_, seen)| **seen == inode).map(|(index, _)| index);
    places(older)
        .flat_map(|old| places(newer).filter_map(move |new| old.checked_sub(new + 1)))
        .min()
        .map_or(1, |between| between as u64)
}


/// The file a tick started to hold as the next one, when it did.
fn new_successor(before: &Follower, after: &Follower) -> Option<u64> {
    match (&before.next, &after.next) {
        (Some(_), _) => None,
        (None, Some(_)) => Some(after.next_inode),
        (None, None) => Some(after.inode).filter(|inode| *inode != before.inode),
    }
}


/// The files that came and went between two ticks, which the follower cannot see; read twice because a rotation may be under way.
pub fn unseen_files(path: &Path, before: &Follower, after: &Follower) -> u64 {
    new_successor(before, after).map_or(0, |newer| {
        (0..GAP_READS).map(|_| files_between(path, before.inode, newer)).min().unwrap_or(1)
    })
}


fn log_read(ticked: Ticked, missed: u64) -> LogRead {
    LogRead {
        more: ticked.lines.len() as u64 + ticked.counts.malformed >= CANARY_LINES_PER_TICK as u64,
        oversize: ticked.counts.malformed,
        missed: missed.saturating_add(missed_of(&ticked.counts)),
        skipping: ticked.skipping_bytes > 0,
        cursor: cursor_of(&ticked.follower),
        lines: ticked.lines,
    }
}


/// One bounded tick over the held file, or over the log opened at the saved cursor when none is held; what was lost while down is added to `missed`.
pub fn read_log(reader: &mut LogReader, path: &Path, limits: &Limits, missed: &mut u64) -> Result<LogRead, NdrError> {
    let before = match reader.follower.take() {
        Some(held) => held,
        None => {
            let (opened, counts) = resume(path, reader.saved.as_ref(), limits)?;
            *missed = missed.saturating_add(missed_of(&counts));
            opened
        }
    };
    match follow_tick(path, &before, limits) {
        Ok(ticked) => {
            let unseen = unseen_files(path, &before, &ticked.follower);
            reader.follower = Some(ticked.follower.clone());
            Ok(log_read(ticked, unseen))
        }
        Err(failure) => {
            reader.follower = Some(before);
            Err(failure)
        }
    }
}


pub fn fault_of(error: &NdrError) -> LogFault {
    match error {
        NdrError::EveMissing => LogFault::Absent,
        NdrError::EveNotRegular | NdrError::EveShared => LogFault::Refused,
        _ => LogFault::Unreadable,
    }
}
