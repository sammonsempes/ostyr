//! Repairs a log whose last line was cut: the cut end is kept in a file of its own, or the missing line feed is added, and a record says so.

use crate::error::AuditError;
use crate::log::{
    log_cleanup_failure, names_file, new_log, open_anchored_below, remove_if_same, seal_checked, sync_file, AuditLog, Opener, LOG_FILE_MODE,
};
use crate::model::{Actor, ActorKind, NewEntry, Outcome, Record};
use crate::tenant::AUDIT_TENANT;
use crate::types::{Cutter, FileSyncer, FileWriter, Locker, ParameterMap};
use crate::verify::{check_line, empty_scan, scan, unterminated, Scan, MAX_RECORD_BYTES};
use rustix::fs::{flock, linkat, openat, AtFlags, Dir, FlockOperation, Mode, OFlags, CWD};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use time::OffsetDateTime;


pub const MAX_TORN_FILES: usize = 8;


pub const TORN_ACTION: &str = "audit.torn_tail";


pub const COMPLETED_ACTION: &str = "audit.tail_completed";


pub const REPAIR_ACTOR: &str = "core-audit";


pub const REPAIR_REQUEST: &str = "open";


/// A completed line was written, but its writer died or was told that the write failed.
pub const COMPLETED_NOTE: &str = "kept, although its caller was never told that it was written";


pub const RECORD_START: &[u8] = b"{\"timestamp\":\"";


pub const DIGEST_CHARS_IN_NAME: usize = 16;


const LISTED_DIRECTORY: OFlags = OFlags::DIRECTORY.union(OFlags::CLOEXEC);


const UNNAMED_COPY: OFlags = OFlags::TMPFILE.union(OFlags::WRONLY).union(OFlags::CLOEXEC);


/// The calls of a repair, injected so tests can fail each one and read their order.
#[derive(Debug, Clone, Copy)]
pub struct RepairSteps {
    pub lock: Locker,
    pub write_copy: FileWriter,
    pub sync_copy: FileSyncer,
    pub sync_directory: FileSyncer,
    pub cut: Cutter,
    pub sync_log: FileSyncer,
    pub write_record: FileWriter,
}


pub const SYSTEM_STEPS: RepairSteps = RepairSteps {
    lock: lock_with,
    write_copy: write_whole,
    sync_copy: File::sync_all,
    sync_directory: File::sync_all,
    cut: File::set_len,
    sync_log: File::sync_all,
    write_record: write_whole,
};


pub fn lock_with(file: &File, operation: FlockOperation) -> Result<(), Errno> {
    flock(file, operation)
}


pub fn write_whole(mut file: &File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)
}


/// Where the log lives: its walked directory, its name there, and the path the operator gave (for error texts only).
#[derive(Debug, Clone, Copy)]
pub struct Place<'place> {
    pub parent: &'place OwnedFd,
    pub leaf: &'place OsStr,
    pub path: &'place Path,
    pub opener: &'place Opener,
}


/// Takes the shared lock every writer keeps, verifies the chain once, repairs a cut last line when no one else holds the log, and continues it.
pub fn continue_repaired(place: &Place<'_>, file: File) -> Result<AuditLog<File>, AuditError> {
    lock_shared(&file, place.opener.steps.lock)?;
    let base = (&file).stream_position()?;
    let found = scan(BufReader::new(&file), empty_scan(), MAX_RECORD_BYTES)?;
    let head = if found.rest.is_empty() {
        found.head
    } else {
        repair_alone(place, &file, base, found)?
    };
    Ok(new_log(file, &head, sync_file))
}


/// The same repair for a caller that holds its own exclusive lock on `file` and keeps it: no lock is taken, changed or released here.
pub fn continue_held(place: &Place<'_>, file: File) -> Result<AuditLog<File>, AuditError> {
    if names_file(place.parent, place.leaf, &file).map_err(io::Error::from)? {
        let base = (&file).stream_position()?;
        let found = scan(BufReader::new(&file), empty_scan(), MAX_RECORD_BYTES)?;
        let head = repair_rest(place, &file, base, found)?;
        Ok(new_log(file, &head, sync_file))
    } else {
        Err(AuditError::Replaced)
    }
}


/// Another holder of an exclusive lock refuses the open; a filesystem without locks opens the log as before, and no repair can lock it.
pub fn lock_shared(file: &File, lock: Locker) -> Result<(), AuditError> {
    match lock(file, FlockOperation::NonBlockingLockShared) {
        Ok(()) => Ok(()),
        Err(Errno::WOULDBLOCK) => Err(AuditError::LockedElsewhere),
        Err(errno) => {
            let reason = errno.to_string();
            tracing::warn!(reason, "audit log not locked");
            Ok(())
        }
    }
}


/// Turns the shared lock into an exclusive one, reads everything after the last verified line again under it, repairs, and goes back to shared.
pub fn repair_alone(place: &Place<'_>, mut file: &File, base: u64, before: Scan) -> Result<String, AuditError> {
    let lock = place.opener.steps.lock;
    lock(file, FlockOperation::NonBlockingLockExclusive).map_err(|errno| refuse_repair(errno, &before))?;
    file.seek(SeekFrom::Start(base + before.length))?;
    let start = Scan { rest: Vec::new(), ..before };
    let found = scan(BufReader::new(file), start, MAX_RECORD_BYTES)?;
    let head = repair_rest(place, file, base, found)?;
    lock_shared(file, lock).map(|()| head)
}


/// The head of the chain, after a repair when bytes follow the last line feed; the caller holds the exclusive lock.
pub fn repair_rest(place: &Place<'_>, file: &File, base: u64, found: Scan) -> Result<String, AuditError> {
    if found.rest.is_empty() {
        Ok(found.head)
    } else {
        repair(place, file, base, &found)
    }
}


/// Without a verified record before it, the rest must begin like a record: any other file is left alone.
pub fn begins_like_a_record(rest: &[u8]) -> bool {
    rest.starts_with(RECORD_START) || RECORD_START.starts_with(rest)
}


/// The record the rest holds when only its line feed is missing and the ended line keeps within `max_line`.
pub fn whole_record(found: &Scan, max_line: usize) -> Option<Record> {
    let ended = [found.rest.as_slice(), b"\n"].concat();
    if ended.len() > max_line {
        None
    } else {
        check_line(&ended, &found.head).ok()
    }
}


/// Returns the head of the repaired chain, which ends with the record of the repair.
pub fn repair(place: &Place<'_>, file: &File, base: u64, found: &Scan) -> Result<String, AuditError> {
    let offset = base + found.length;
    if found.records == 0 && !begins_like_a_record(&found.rest) {
        Err(unterminated(found))
    } else if let Some(kept) = whole_record(found, MAX_RECORD_BYTES) {
        let end = offset + found.rest.len() as u64;
        still_ends_at(file, end, found).and_then(|()| complete(place, file, end, &kept))
    } else {
        move_aside(place, file, offset, found)
    }
}


pub fn repair_entry(place: &Place<'_>, action: &str, outcome: Outcome, parameters: ParameterMap) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: REPAIR_ACTOR.to_owned(),
        },
        tenant: AUDIT_TENANT.to_owned(),
        module: REPAIR_ACTOR.to_owned(),
        action: action.to_owned(),
        target: place.leaf.to_string_lossy().into_owned(),
        outcome,
        request_id: REPAIR_REQUEST.to_owned(),
        justification: None,
        parameters,
    }
}


/// Adds the missing line feed and the record in one write; `end` is the length the log has now.
pub fn complete(place: &Place<'_>, file: &File, end: u64, kept: &Record) -> Result<String, AuditError> {
    let parameters = [("record".to_owned(), kept.hash.clone()), ("note".to_owned(), COMPLETED_NOTE.to_owned())];
    let entry = repair_entry(place, COMPLETED_ACTION, Outcome::Success, parameters.into());
    let (record, line) = seal_checked(entry, &kept.hash)?;
    write_or_cut_back(place, file, end, &format!("\n{line}")).map(|()| record.hash)
}


/// Copies the rest, syncs the copy and its directory, cuts the log after its last line feed, syncs it, then writes the record.
pub fn move_aside(place: &Place<'_>, file: &File, offset: u64, found: &Scan) -> Result<String, AuditError> {
    let steps = place.opener.steps;
    let digest = format!("{:x}", Sha256::digest(&found.rest));
    let name = copy_name(place.leaf, offset, &digest);
    let parameters = [
        ("bytes".to_owned(), found.rest.len().to_string()),
        ("sha256".to_owned(), digest),
        ("file".to_owned(), name.to_string_lossy().into_owned()),
    ];
    let entry = repair_entry(place, TORN_ACTION, Outcome::Failure, parameters.into());
    let (record, line) = seal_checked(entry, &found.head)?;
    let directory = open_directory(place, found)?;
    let made = keep_copy(place, &directory, &name, &found.rest)?;
    let end = offset + found.rest.len() as u64;
    let discard = || made.iter().for_each(|copy| remove_copy(place, &name, copy));
    (steps.sync_directory)(&directory)
        .map_err(AuditError::Io)
        .and_then(|()| still_ends_at(file, end, found))
        .inspect_err(|_error| discard())?;
    (steps.cut)(file, offset).inspect_err(|_error| {
        still_ends_at(file, end, found).map(|()| discard()).err().iter().for_each(log_kept_copy);
    })?;
    (steps.sync_log)(file)?;
    write_or_cut_back(place, file, offset, &line).map(|()| record.hash)
}


/// The held directory handle can be neither listed nor synced: it is opened again from itself; a refusal leaves the log as it is.
pub fn open_directory(place: &Place<'_>, found: &Scan) -> Result<File, AuditError> {
    openat(place.parent, ".", LISTED_DIRECTORY, Mode::empty())
        .map(File::from)
        .map_err(|errno| refuse_repair(errno, found))
}


/// No repair is possible: the cause is logged and the refusal is the one of a log nobody repairs.
pub fn refuse_repair(errno: Errno, found: &Scan) -> AuditError {
    let reason = errno.to_string();
    tracing::warn!(reason, "cut audit log not repaired");
    unterminated(found)
}


/// A writer that takes no lock may have gone on since the scan: the log must still end where the scan ended.
pub fn still_ends_at(file: &File, end: u64, found: &Scan) -> Result<(), AuditError> {
    if file.metadata()?.len() == end {
        Ok(())
    } else {
        Err(unterminated(found))
    }
}


/// `<log>.torn-<offset>-<16 hex of the digest>`: the same cut end always gets the same name.
pub fn copy_name(leaf: &OsStr, offset: u64, digest: &str) -> OsString {
    let mut name = torn_prefix(leaf);
    name.push(format!("{offset}-{digest:.DIGEST_CHARS_IN_NAME$}"));
    name
}


pub fn torn_prefix(leaf: &OsStr) -> OsString {
    let mut prefix = leaf.to_os_string();
    prefix.push(".torn-");
    prefix
}


/// How many cut ends lie beside the log, and whether `name` is one of them.
pub fn count_copies(directory: &File, leaf: &OsStr, name: &OsStr) -> io::Result<(usize, bool)> {
    let prefix = torn_prefix(leaf);
    Dir::read_from(directory)?.try_fold((0, false), |(count, present), entry| {
        let held = entry?;
        let bytes = held.file_name().to_bytes();
        let is_copy = bytes.starts_with(prefix.as_encoded_bytes());
        Ok((count + usize::from(is_copy), present || bytes == name.as_encoded_bytes()))
    })
}


/// Keeps the rest under `name`: a copy an earlier start left with the same bytes is used again (`None`), else a new one is made (`Some`).
pub fn keep_copy(place: &Place<'_>, directory: &File, name: &OsStr, rest: &[u8]) -> Result<Option<File>, AuditError> {
    let (count, present) = count_copies(directory, place.leaf, name)?;
    if present {
        same_copy(place, name, rest).map(|()| None)
    } else if count >= MAX_TORN_FILES {
        let absolute = std::path::absolute(place.path)?;
        Err(AuditError::TooManyTornFiles {
            directory: absolute.parent().unwrap_or(&absolute).to_owned(),
            max: MAX_TORN_FILES,
        })
    } else {
        make_copy(place, name, rest).map(Some)
    }
}


/// The file under `name` must be a private regular file that holds exactly the rest.
pub fn same_copy(place: &Place<'_>, name: &OsStr, rest: &[u8]) -> Result<(), AuditError> {
    let shown = name.to_string_lossy().into_owned();
    let copy = open_anchored_below(place.parent, name, OFlags::CLOEXEC, place.opener).map_err(|source| AuditError::TornCopyRefused {
        name: shown.clone(),
        source: Box::new(source),
    })?;
    let mut held = Vec::new();
    (&copy).take(rest.len() as u64 + 1).read_to_end(&mut held)?;
    if held == rest {
        Ok((place.opener.steps.sync_copy)(&copy)?)
    } else {
        Err(AuditError::TornCopyDiffers { name: shown })
    }
}


/// Written and synced without a name, then linked, which never replaces a file: a start killed on the way leaves no half copy.
pub fn make_copy(place: &Place<'_>, name: &OsStr, rest: &[u8]) -> Result<File, AuditError> {
    let steps = place.opener.steps;
    let copy = openat(place.parent, ".", UNNAMED_COPY, Mode::from_raw_mode(LOG_FILE_MODE))
        .map(File::from)
        .map_err(io::Error::from)?;
    (steps.write_copy)(&copy, rest)?;
    (steps.sync_copy)(&copy)?;
    let unnamed = Path::new(place.opener.proc_fd_dir).join(copy.as_raw_fd().to_string());
    linkat(CWD, &unnamed, place.parent, name, AtFlags::SYMLINK_FOLLOW).map_err(io::Error::from)?;
    Ok(copy)
}


pub fn remove_copy(place: &Place<'_>, name: &OsStr, copy: &File) {
    remove_if_same(place.parent, name, copy).err().iter().for_each(log_cleanup_failure);
}


/// A cut that answered an error may have taken effect: the copy is then the only one of the cut end.
pub fn log_kept_copy(error: &AuditError) {
    let reason = error.to_string();
    tracing::warn!(reason, "copy kept after a failed cut");
}


/// Writes and syncs the end of the repair; a failure cuts the log back to `end`, so no half record of ours stays.
pub fn write_or_cut_back(place: &Place<'_>, file: &File, end: u64, text: &str) -> Result<(), AuditError> {
    let steps = place.opener.steps;
    (steps.write_record)(file, text.as_bytes())
        .and_then(|()| (steps.sync_log)(file))
        .inspect_err(|_error| {
            (steps.cut)(file, end)
                .and_then(|()| (steps.sync_log)(file))
                .err()
                .iter()
                .for_each(log_cut_back_failure);
        })?;
    Ok(())
}


pub fn log_cut_back_failure(error: &io::Error) {
    let reason = error.to_string();
    tracing::warn!(reason, "audit repair not undone");
}
