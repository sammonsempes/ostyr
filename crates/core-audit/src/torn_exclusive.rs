//! Repairs a log whose last line was cut where no lock spares the readers: the log is opened again while nobody else can write it, then as before.

use crate::error::{AuditError, BrokenReason};
use crate::log::{continue_log, owner_only, AuditLog};
use crate::tail::{
    begins_like_a_record, completed_record, cut_end, log_cut_back_failure, log_kept_copy, torn_prefix, whole_record, CutEnd, MAX_TORN_FILES,
};
use crate::types::{Cutter, FileSyncer, FileWriter, LogOpener, PathOpener, Renamer};
use crate::verify::{empty_scan, scan, unterminated, Scan, MAX_RECORD_BYTES};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;


/// Windows `ERROR_SHARING_VIOLATION`: another handle can write the file, or does not share it.
pub const SHARING_VIOLATION: i32 = 32;


/// The calls of a repair, injected so tests can fail each one and read their order; `open_alone` neither creates nor appends.
#[derive(Debug, Clone, Copy)]
pub struct ExclusiveSteps {
    pub open_alone: PathOpener,
    pub write_copy: FileWriter,
    pub sync_copy: FileSyncer,
    pub rename: Renamer,
    pub cut: Cutter,
    pub sync_log: FileSyncer,
    pub write_record: FileWriter,
    pub open_again: LogOpener,
}


#[cfg(not(unix))]
pub const SYSTEM_EXCLUSIVE: ExclusiveSteps = ExclusiveSteps {
    open_alone: open_unwritable_by_others,
    write_copy: crate::tail::write_whole,
    sync_copy: File::sync_all,
    rename: rename_file,
    cut: File::set_len,
    sync_log: File::sync_all,
    write_record: crate::tail::write_whole,
    open_again: crate::log::open_existing,
};


/// Refused while anyone holds a handle that can write; while it lives nobody gets one, and readers still can.
#[cfg(not(unix))]
pub fn open_unwritable_by_others(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    std::os::windows::fs::OpenOptionsExt::share_mode(options.read(true).write(true), crate::log::FILE_SHARE_READ);
    options.open(path)
}


pub fn rename_file(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}


/// The log being repaired: its absolute directory and its name there.
#[derive(Debug, Clone, Copy)]
pub struct Site<'site> {
    pub directory: &'site Path,
    pub leaf: &'site OsStr,
    pub steps: &'site ExclusiveSteps,
}


/// Continues the log `open_log` gives; when its last line is cut, that handle is dropped, the log is repaired, then opened and verified again.
pub fn continue_or_repair(path: &Path, open_log: LogOpener, steps: &ExclusiveSteps) -> Result<AuditLog<File>, AuditError> {
    match open_log(path).and_then(continue_log) {
        Err(AuditError::Broken {
            line,
            reason: BrokenReason::Unterminated,
        }) => repair_exclusive(path, line, steps)
            .and_then(|()| (steps.open_again)(path))
            .and_then(continue_log),
        other => other,
    }
}


/// Repairs on a handle nobody else can write beside, closed on return; a log another program holds keeps the refusal of its cut `line`.
pub fn repair_exclusive(path: &Path, line: usize, steps: &ExclusiveSteps) -> Result<(), AuditError> {
    let log = std::path::absolute(path)?;
    let (directory, leaf) = log
        .parent()
        .zip(log.file_name())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let site = Site { directory, leaf, steps };
    match (steps.open_alone)(&log) {
        Err(error) if error.raw_os_error() == Some(SHARING_VIOLATION) => Err(refuse_held(&error, line)),
        opened => repair_held(&site, &opened?),
    }
}


/// Nothing is repaired under a program that holds the log.
pub fn refuse_held(error: &io::Error, line: usize) -> AuditError {
    let reason = error.to_string();
    tracing::warn!(reason, "cut audit log held by a program, not repaired");
    AuditError::Broken {
        line,
        reason: BrokenReason::Unterminated,
    }
}


/// Reads the whole log again on the held handle: only this reading decides what is repaired.
pub fn repair_held(site: &Site<'_>, file: &File) -> Result<(), AuditError> {
    let found = scan(BufReader::new(file), empty_scan(), MAX_RECORD_BYTES)?;
    if found.rest.is_empty() {
        Ok(())
    } else if found.records == 0 && !begins_like_a_record(&found.rest) {
        Err(unterminated(&found))
    } else if let Some(kept) = whole_record(&found, MAX_RECORD_BYTES) {
        let end = found.length + found.rest.len() as u64;
        let (_, line) = completed_record(site.leaf, &kept)?;
        write_or_cut_back(site.steps, file, end, &format!("\n{line}"))
    } else {
        move_aside(site, file, &found)
    }
}


/// Keeps the copy, cuts the log after its last line feed, syncs it, then writes the record; the copy stays whatever fails after it.
pub fn move_aside(site: &Site<'_>, file: &File, found: &Scan) -> Result<(), AuditError> {
    let steps = site.steps;
    let CutEnd { name, line, .. } = cut_end(site.leaf, found.length, found)?;
    keep_copy(site, &name, &found.rest)?;
    (steps.cut)(file, found.length)
        .and_then(|()| (steps.sync_log)(file))
        .map_err(AuditError::Io)
        .inspect_err(log_kept_copy)?;
    write_or_cut_back(steps, file, found.length, &line)
}


/// The name is looked at first, because a rename replaces a file; a copy an earlier start left there is used again if it holds the same bytes.
pub fn keep_copy(site: &Site<'_>, name: &OsStr, rest: &[u8]) -> Result<(), AuditError> {
    let copy = site.directory.join(name);
    if !is_taken(&copy)? {
        refuse_one_too_many(site)?;
        make_copy(site, &copy, rest)?;
    }
    check_copy(site.steps, &copy, name, rest)
}


pub fn is_taken(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}


pub fn refuse_one_too_many(site: &Site<'_>) -> Result<(), AuditError> {
    if count_copies(site.directory, site.leaf)? >= MAX_TORN_FILES {
        Err(AuditError::TooManyTornFiles {
            directory: site.directory.to_owned(),
            max: MAX_TORN_FILES,
        })
    } else {
        Ok(())
    }
}


/// How many cut ends lie beside the log, whatever the case of their names.
pub fn count_copies(directory: &Path, leaf: &OsStr) -> io::Result<usize> {
    let prefix = torn_prefix(leaf);
    let start = prefix.as_encoded_bytes();
    fs::read_dir(directory)?.try_fold(0, |count, entry| {
        let held = entry?.file_name();
        let begin = held.as_encoded_bytes().get(..start.len());
        Ok(count + usize::from(begin.is_some_and(|bytes| bytes.eq_ignore_ascii_case(start))))
    })
}


/// `<log>.part`: where a copy is written before it gets its name.
pub fn part_name(leaf: &OsStr) -> OsString {
    let mut name = leaf.to_os_string();
    name.push(".part");
    name
}


/// Written and synced under another name, then renamed: a start killed on the way leaves no half copy under the name of a copy.
pub fn make_copy(site: &Site<'_>, copy: &Path, rest: &[u8]) -> io::Result<()> {
    let steps = site.steps;
    let part = site.directory.join(part_name(site.leaf));
    let mut options = OpenOptions::new();
    let written = owner_only(options.write(true).create(true).truncate(true)).open(&part)?;
    (steps.write_copy)(&written, rest)?;
    (steps.sync_copy)(&written)?;
    drop(written);
    (steps.rename)(&part, copy)
}


/// The file under `name` must hold exactly the rest; it is opened to write because Windows syncs no other handle.
pub fn check_copy(steps: &ExclusiveSteps, copy: &Path, name: &OsStr, rest: &[u8]) -> Result<(), AuditError> {
    let shown = name.to_string_lossy().into_owned();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(copy)
        .map_err(|error| AuditError::TornCopyRefused {
            name: shown.clone(),
            source: Box::new(AuditError::Io(error)),
        })?;
    let mut held = Vec::new();
    (&file).take(rest.len() as u64 + 1).read_to_end(&mut held)?;
    if held == rest {
        Ok((steps.sync_copy)(&file)?)
    } else {
        Err(AuditError::TornCopyDiffers { name: shown })
    }
}


/// Writes at `end` (the handle does not append) and syncs; a failure cuts the log back to `end`, so no half record of ours stays.
pub fn write_or_cut_back(steps: &ExclusiveSteps, mut file: &File, end: u64, text: &str) -> Result<(), AuditError> {
    file.seek(SeekFrom::Start(end))?;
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
