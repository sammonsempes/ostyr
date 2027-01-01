use crate::canonical::{render_line, restrict_parameters, seal};
use crate::error::AuditError;
use crate::model::{NewEntry, Record, GENESIS_HASH};
#[cfg(unix)]
use crate::torn::{continue_held, continue_repaired, Place, RepairSteps, SYSTEM_STEPS};
#[cfg(not(unix))]
use crate::torn_exclusive::{continue_or_repair, SYSTEM_EXCLUSIVE};
#[cfg(unix)]
use crate::trusted::open_trusted_parent;
use crate::types::Slot;
#[cfg(unix)]
use crate::types::{FactsReader, Reopener, Walked};
use crate::verify::{verify, MAX_RECORD_BYTES};
#[cfg(unix)]
use rustix::fs::{fstat, openat, statat, unlinkat, AtFlags, Mode, OFlags};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};


#[derive(Debug)]
pub struct LogState<Output> {
    pub writer: Output,
    pub head: String,
    pub poisoned: bool,
}


/// Where a queued entry's outcome is left by the group that commits it.
#[derive(Debug, Default)]
pub struct SlotCell {
    pub outcome: Mutex<Option<Result<Record, AuditError>>>,
}


/// An entry waiting for the next group commit, and the slot its caller reads the outcome from.
#[derive(Debug)]
pub struct Pending {
    pub entry: NewEntry,
    pub slot: Slot,
}


/// The entries of the next group commit and whether a leader is committing; both change under the `pending` mutex only.
#[derive(Debug, Default)]
pub struct PendingQueue {
    pub entries: Vec<Pending>,
    pub leader_active: bool,
}


/// One handle per log, shared by reference or `Arc`; `state` serialises writers, `pending` and `wake` elect the leader and carry the answers.
#[derive(Debug)]
pub struct AuditLog<Output> {
    pub state: Mutex<LogState<Output>>,
    pub sync: fn(&mut Output) -> io::Result<()>,
    pub pending: Mutex<PendingQueue>,
    pub wake: Condvar,
    pub writable: AtomicBool,
}


pub fn no_sync<Output>(_writer: &mut Output) -> io::Result<()> {
    Ok(())
}


pub fn sync_file(file: &mut File) -> io::Result<()> {
    file.sync_all()
}


/// A log that starts after `head` (`GENESIS_HASH` for a new log).
pub fn new_log<Output: Write>(writer: Output, head: &str, sync: fn(&mut Output) -> io::Result<()>) -> AuditLog<Output> {
    AuditLog {
        state: Mutex::new(LogState {
            writer,
            head: head.to_owned(),
            poisoned: false,
        }),
        sync,
        pending: Mutex::new(PendingQueue::default()),
        wake: Condvar::new(),
        writable: AtomicBool::new(true),
    }
}


/// False once a write, flush or sync failed or a writer panicked, until a group is written again; takes no lock.
pub fn can_write<Output>(log: &AuditLog<Output>) -> bool {
    log.writable.load(Ordering::Acquire)
}


pub fn genesis_log<Output: Write>(writer: Output) -> AuditLog<Output> {
    new_log(writer, GENESIS_HASH, no_sync)
}


pub const LOG_FILE_MODE: u32 = 0o600;


pub const GROUP_OTHER_MASK: u32 = 0o077;


#[cfg(unix)]
pub fn owner_only(options: &mut OpenOptions) -> &mut OpenOptions {
    options.mode(LOG_FILE_MODE)
}


#[cfg(not(unix))]
pub fn owner_only(options: &mut OpenOptions) -> &mut OpenOptions {
    options
}


pub const FILE_SHARE_READ: u32 = 1;


pub const FILE_SHARE_WRITE: u32 = 2;


/// Windows: share read and write but not delete, so the held file can be neither removed nor renamed.
#[cfg(windows)]
pub fn restrict_sharing(options: &mut OpenOptions) {
    std::os::windows::fs::OpenOptionsExt::share_mode(options, FILE_SHARE_READ | FILE_SHARE_WRITE);
}


#[cfg(not(windows))]
pub fn restrict_sharing(_options: &mut OpenOptions) {}


#[cfg(unix)]
pub fn check_private(file: &File) -> Result<(), AuditError> {
    file.metadata()
        .map_err(AuditError::Io)
        .and_then(|metadata| private_mode(metadata.permissions().mode()))
}


#[cfg(unix)]
pub fn private_mode(mode: u32) -> Result<(), AuditError> {
    if mode & GROUP_OTHER_MASK == 0 {
        Ok(())
    } else {
        Err(AuditError::InsecurePermissions {
            mode: mode & !FILE_TYPE_MASK,
        })
    }
}


#[cfg(not(unix))]
pub fn check_private(_file: &File) -> Result<(), AuditError> {
    Ok(())
}


#[cfg(unix)]
pub const FILE_TYPE_MASK: u32 = 0o170000;


#[cfg(unix)]
#[derive(Debug)]
pub struct HandleFacts {
    pub regular: bool,
    pub owner: u32,
    pub links: u64,
    pub mode: u32,
}


#[cfg(unix)]
pub fn handle_facts(file: &File) -> io::Result<HandleFacts> {
    file.metadata().map(|metadata| HandleFacts {
        regular: metadata.file_type().is_file(),
        owner: metadata.uid(),
        links: metadata.nlink(),
        mode: metadata.mode(),
    })
}


/// The system calls of an open and of a repair, injected so tests can seek the reopened file, fail a call or hide /proc.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub struct Opener {
    pub facts: FactsReader,
    pub reopen: Reopener,
    pub walked: Walked,
    pub proc_fd_dir: &'static str,
    pub steps: RepairSteps,
}


#[cfg(unix)]
pub const PROC_FD_DIR: &str = "/proc/self/fd";


#[cfg(unix)]
pub const SYSTEM_OPENER: Opener = Opener {
    facts: handle_facts,
    reopen: open_with,
    walked: no_pause,
    proc_fd_dir: PROC_FD_DIR,
    steps: SYSTEM_STEPS,
};


#[cfg(unix)]
pub fn judge_opened(file: File, opener: &Opener) -> Result<File, AuditError> {
    judge_borrowed(&file, opener).map(|()| file)
}


/// Judges a handle the caller keeps, so a refusal can still clean up through it.
#[cfg(unix)]
pub fn judge_borrowed(file: &File, opener: &Opener) -> Result<(), AuditError> {
    (opener.facts)(file)
        .map_err(AuditError::Io)
        .and_then(|facts| judge_handle(&facts, rustix::process::geteuid().as_raw()))
}


#[cfg(unix)]
pub fn judge_handle(facts: &HandleFacts, effective_uid: u32) -> Result<(), AuditError> {
    if !facts.regular {
        Err(AuditError::NotRegularFile)
    } else if facts.owner != effective_uid {
        Err(AuditError::ForeignOwner {
            owner: facts.owner,
            expected: effective_uid,
        })
    } else if facts.links != 1 {
        Err(AuditError::LinkedFile { links: facts.links })
    } else if facts.mode & GROUP_OTHER_MASK != 0 {
        Err(AuditError::InsecurePermissions {
            mode: facts.mode & !FILE_TYPE_MASK,
        })
    } else {
        Ok(())
    }
}


#[cfg(unix)]
pub fn open_with(path: &Path, flags: OFlags) -> Result<File, AuditError> {
    Ok(rustix::fs::open(path, flags, Mode::RUSR | Mode::WUSR)
        .map(File::from)
        .map_err(io::Error::from)?)
}


/// Opens `O_PATH` below the held parent (no driver `open` runs), judges the anchor by `fstat`, reopens the file through `/proc/self/fd`, judges again.
#[cfg(unix)]
pub fn open_anchored_below(parent: &OwnedFd, leaf: &OsStr, flags: OFlags, opener: &Opener) -> Result<File, AuditError> {
    let anchor = openat(parent, leaf, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
        .map(File::from)
        .map_err(io::Error::from)?;
    let symlink = anchor.metadata()?.file_type().is_symlink();
    if symlink {
        Err(AuditError::SymlinkRefused)
    } else {
        judge_opened(anchor, opener)
            .and_then(|judged| reopen_through_proc(&judged, flags, opener))
            .and_then(|reopened| judge_opened(reopened, opener))
    }
}


/// Walks the directories above `path` from `/` (judged on their handles), then lets the test hook run; the returned handle is the only way in.
#[cfg(unix)]
pub fn walk_to_parent<'path>(path: &'path Path, opener: &Opener) -> Result<(OwnedFd, &'path OsStr), AuditError> {
    let leaf = path.file_name().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let parent = open_trusted_parent(path, rustix::process::geteuid().as_raw())?;
    (opener.walked)(path)?;
    Ok((parent, leaf))
}


/// Does nothing: the production hook between the walk and the open.
#[cfg(unix)]
pub fn no_pause(_path: &Path) -> io::Result<()> {
    Ok(())
}


/// A missing `/proc` is a fixed error, never a `NotFound` that `open_checked` would take for a missing log.
#[cfg(unix)]
pub fn reopen_through_proc(anchor: &File, flags: OFlags, opener: &Opener) -> Result<File, AuditError> {
    (opener.reopen)(&Path::new(opener.proc_fd_dir).join(anchor.as_raw_fd().to_string()), flags).map_err(|error| match error {
        AuditError::Io(cause) if cause.kind() == io::ErrorKind::NotFound => AuditError::ProcUnavailable,
        other => other,
    })
}


/// Read-only open for verify and export: same anchor, no creation, same judgement of the handle.
#[cfg(unix)]
pub fn open_read_checked(path: &Path) -> Result<File, AuditError> {
    open_read_with(path, &SYSTEM_OPENER)
}


#[cfg(unix)]
pub fn open_read_with(path: &Path, opener: &Opener) -> Result<File, AuditError> {
    let (parent, leaf) = walk_to_parent(path, opener)?;
    open_anchored_below(
        &parent,
        leaf,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        opener,
    )
}


#[cfg(not(unix))]
pub fn open_read_checked(path: &Path) -> Result<File, AuditError> {
    Ok(File::open(path)?)
}


/// Creates a new file exclusively below the walked parent, then reopens and judges it like an existing log.
#[cfg(unix)]
pub fn create_new(path: &Path, opener: &Opener) -> Result<File, AuditError> {
    let (parent, leaf) = walk_to_parent(path, opener)?;
    create_below(&parent, leaf, opener)
}


/// A name ending in `/` or `/.` names a directory: refused before any I/O, so the first and the next start agree.
#[cfg(unix)]
pub fn refuse_directory_form(path: &Path) -> Result<(), AuditError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.ends_with(b"/") || bytes.ends_with(b"/.") {
        Err(AuditError::Io(io::Error::from(io::ErrorKind::InvalidInput)))
    } else {
        Ok(())
    }
}


/// Every failure after the exclusive create removes the new name (below the same held directory) and keeps the first error.
#[cfg(unix)]
pub fn create_below(parent: &OwnedFd, leaf: &OsStr, opener: &Opener) -> Result<File, AuditError> {
    let flags =
        OFlags::RDWR | OFlags::APPEND | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let created = openat(parent, leaf, flags, Mode::RUSR | Mode::WUSR)
        .map(File::from)
        .map_err(io::Error::from)?;
    judge_borrowed(&created, opener)
        .and_then(|()| reopen_created(&created, opener))
        .or_else(|error| first_error(error, remove_if_same(parent, leaf, &created)))
}


/// Reopens the created file through `/proc` and judges the reopened handle.
#[cfg(unix)]
pub fn reopen_created(created: &File, opener: &Opener) -> Result<File, AuditError> {
    reopen_through_proc(
        created,
        OFlags::RDWR | OFlags::APPEND | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        opener,
    )
    .and_then(|reopened| judge_opened(reopened, opener))
}


/// The error that started the cleanup stays the error; a failed cleanup is only logged.
#[cfg(unix)]
pub fn first_error(error: AuditError, cleanup: Result<(), Errno>) -> Result<File, AuditError> {
    cleanup.err().iter().for_each(log_cleanup_failure);
    Err(error)
}


/// Logs that a new log name could not be removed.
#[cfg(unix)]
pub fn log_cleanup_failure(errno: &Errno) {
    let reason = errno.to_string();
    tracing::warn!(reason, "new audit file not removed");
}


/// Whether the name below the held parent still is the inode of the handle.
#[cfg(unix)]
pub fn names_file(parent: &OwnedFd, leaf: &OsStr, file: &File) -> Result<bool, Errno> {
    fstat(file)
        .and_then(|held| statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW).map(|named| (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino)))
}


/// Unlinks the name below the held parent only when it still is the inode of the handle.
#[cfg(unix)]
pub fn remove_if_same(parent: &OwnedFd, leaf: &OsStr, created: &File) -> Result<(), Errno> {
    names_file(parent, leaf, created).and_then(|same| if same { unlinkat(parent, leaf, AtFlags::empty()) } else { Ok(()) })
}


/// A new log is created only where `/proc` is usable, so a host without it fails the same way on the first and the next start.
#[cfg(unix)]
pub fn create_after_proc_check(parent: &OwnedFd, leaf: &OsStr, opener: &Opener) -> Result<File, AuditError> {
    if Path::new(opener.proc_fd_dir).is_dir() {
        create_below(parent, leaf, opener)
    } else {
        Err(AuditError::ProcUnavailable)
    }
}


/// Walks the directories, then opens or creates the log only through the walked handle.
#[cfg(unix)]
pub fn open_checked(path: &Path, opener: &Opener) -> Result<File, AuditError> {
    let (parent, leaf) = walk_to_parent(path, opener)?;
    open_or_create(&parent, leaf, opener)
}


/// A missing log is created below the walked directory.
#[cfg(unix)]
pub fn open_or_create(parent: &OwnedFd, leaf: &OsStr, opener: &Opener) -> Result<File, AuditError> {
    match open_anchored_below(
        parent,
        leaf,
        OFlags::RDWR | OFlags::APPEND | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        opener,
    ) {
        Err(AuditError::Io(error)) if error.kind() == io::ErrorKind::NotFound => create_after_proc_check(parent, leaf, opener),
        other => other,
    }
}


#[cfg(not(unix))]
pub fn open_checked(path: &Path) -> Result<File, AuditError> {
    let mut options = OpenOptions::new();
    owner_only(options.read(true).append(true).create(true));
    restrict_sharing(&mut options);
    Ok(options.open(path)?)
}


/// The open of `open_checked`, a missing log refused.
#[cfg(not(unix))]
pub fn open_existing(path: &Path) -> Result<File, AuditError> {
    let mut options = OpenOptions::new();
    options.read(true).append(true);
    restrict_sharing(&mut options);
    Ok(options.open(path)?)
}


/// Opens (creating if needed) an append-only file without following a link or blocking, judges the handle, verifies its chain, repairs a cut last line and continues it.
#[cfg(unix)]
pub fn open_file_log(path: &Path) -> Result<AuditLog<File>, AuditError> {
    open_file_log_with(path, &SYSTEM_OPENER)
}


#[cfg(unix)]
pub fn open_file_log_with(path: &Path, opener: &Opener) -> Result<AuditLog<File>, AuditError> {
    let (parent, leaf) = walk_to_parent(path, opener)?;
    let place = Place {
        parent: &parent,
        leaf,
        path,
        opener,
    };
    open_or_create(&parent, leaf, opener).and_then(|file| continue_repaired(&place, file))
}


/// Opens (creating if needed), verifies and continues the log; a cut last line is repaired when nobody else can write the file.
#[cfg(not(unix))]
pub fn open_file_log(path: &Path) -> Result<AuditLog<File>, AuditError> {
    continue_or_repair(path, open_checked, &SYSTEM_EXCLUSIVE)
}


/// The same without ever creating the file.
#[cfg(not(unix))]
pub fn open_existing_log(path: &Path) -> Result<AuditLog<File>, AuditError> {
    continue_or_repair(path, open_existing, &SYSTEM_EXCLUSIVE)
}


/// Continues the log at `path`, a cut last line repaired; the caller opens `file` to append and holds its exclusive lock: neither is checked here.
#[cfg(unix)]
pub fn continue_locked_log(path: &Path, file: File) -> Result<AuditLog<File>, AuditError> {
    continue_locked_log_with(path, file, &SYSTEM_OPENER)
}


#[cfg(unix)]
pub fn continue_locked_log_with(path: &Path, file: File, opener: &Opener) -> Result<AuditLog<File>, AuditError> {
    let (parent, leaf) = walk_to_parent(path, opener)?;
    let place = Place {
        parent: &parent,
        leaf,
        path,
        opener,
    };
    continue_held(&place, file)
}


/// Outside Unix a handle the caller holds is never repaired: a cut last line is refused.
#[cfg(not(unix))]
pub fn continue_locked_log(_path: &Path, file: File) -> Result<AuditLog<File>, AuditError> {
    continue_log(file)
}


/// Verifies and continues a log the caller opened; a cut last line is refused, never repaired.
pub fn continue_log(file: File) -> Result<AuditLog<File>, AuditError> {
    let report = verify(BufReader::new(&file), None)?;
    Ok(new_log(file, &report.head, sync_file))
}


pub const MAX_GROUP_RECORDS: usize = 256;


/// Queues the entry; one leader (elected under `pending`) seals, writes and syncs a group once. Returns only after the sync covering this record.
pub fn append<Output: Write>(log: &AuditLog<Output>, entry: NewEntry) -> Result<Record, AuditError> {
    let slot: Slot = Arc::new(SlotCell::default());
    let mut queue = log.pending.lock().map_err(|_| AuditError::LogPoisoned)?;
    let position = queue.entries.len();
    queue.entries.push(Pending {
        entry,
        slot: Arc::clone(&slot),
    });
    if queue.leader_active {
        await_answer(log, queue, &slot)
    } else {
        queue.leader_active = true;
        drop(queue);
        lead(log, &slot, position)
    }
}


/// Waits with no timeout until the slot is answered or no leader is active; in the second case this caller leads.
pub fn await_answer<Output: Write>(log: &AuditLog<Output>, held: MutexGuard<'_, PendingQueue>, slot: &Slot) -> Result<Record, AuditError> {
    let mut queue = log
        .wake
        .wait_while(held, |queue| queue.leader_active && !answered(slot))
        .unwrap_or_else(PoisonError::into_inner);
    if answered(slot) {
        drop(queue);
        take_answer(slot)
    } else {
        queue.leader_active = true;
        let position = queue.entries.iter().position(|pending| Arc::ptr_eq(&pending.slot, slot)).unwrap_or(0);
        drop(queue);
        lead(log, slot, position)
    }
}


/// Commits groups until the leader's own entry, queued at `position` when the lead began, is answered: at most `position / MAX_GROUP_RECORDS + 1` rounds.
pub fn lead<Output: Write>(log: &AuditLog<Output>, own: &Slot, position: usize) -> Result<Record, AuditError> {
    let mut leadership = Leadership { log, group: Vec::new() };
    match log.state.lock() {
        Ok(mut state) => {
            (0..position / MAX_GROUP_RECORDS + 1).any(|_| {
                flush_group(&mut leadership, &mut state);
                answered(own)
            });
        }
        Err(_) => fail_pending(log),
    }
    drop(leadership);
    take_answer(own)
}


/// Ends a leader's turn: clears `leader_active` under `pending` and wakes every waiter; a panic first refuses the group in flight.
pub struct Leadership<'log, Output> {
    pub log: &'log AuditLog<Output>,
    pub group: Vec<Slot>,
}


impl<Output> Drop for Leadership<'_, Output> {
    fn drop(&mut self) {
        let mut queue = self.log.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if std::thread::panicking() {
            self.log.writable.store(false, Ordering::Release);
            self.group.iter().for_each(|slot| leave_outcome(slot, Err(AuditError::LogPoisoned)));
        }
        queue.leader_active = false;
        self.log.wake.notify_all();
    }
}


pub fn answered(slot: &Slot) -> bool {
    slot.outcome.lock().unwrap_or_else(PoisonError::into_inner).is_some()
}


/// The entry's outcome; `LogPoisoned` only when nothing was left for it.
pub fn take_answer(slot: &Slot) -> Result<Record, AuditError> {
    take_outcome(slot).unwrap_or(Err(AuditError::LogPoisoned))
}


pub fn take_outcome(slot: &Slot) -> Option<Result<Record, AuditError>> {
    slot.outcome.lock().unwrap_or_else(PoisonError::into_inner).take()
}


/// Leaves the outcome unless the slot already holds one.
pub fn leave_outcome(slot: &Slot, outcome: Result<Record, AuditError>) {
    slot.outcome.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert(outcome);
}


/// A poisoned writer lock: every queued entry is refused.
pub fn fail_pending<Output>(log: &AuditLog<Output>) {
    log.writable.store(false, Ordering::Release);
    let mut queue = log.pending.lock().unwrap_or_else(PoisonError::into_inner);
    queue
        .entries
        .drain(..)
        .for_each(|pending| leave_outcome(&pending.slot, Err(AuditError::LogPoisoned)));
    log.wake.notify_all();
}


/// Leaves every outcome and wakes the waiters, both under `pending`, so a waiter checking its slot under that mutex never misses one.
pub fn publish<Output>(log: &AuditLog<Output>, outcomes: Vec<(Slot, Result<Record, AuditError>)>) {
    let queue = log.pending.lock().unwrap_or_else(PoisonError::into_inner);
    outcomes.into_iter().for_each(|(slot, outcome)| leave_outcome(&slot, outcome));
    log.wake.notify_all();
    drop(queue);
}


pub fn take_group<Output>(log: &AuditLog<Output>) -> Vec<Pending> {
    let mut queue = log.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let count = queue.entries.len().min(MAX_GROUP_RECORDS);
    queue.entries.drain(..count).collect()
}


/// One group: seals each entry against the file it lands in, writes the lines, syncs once, then publishes.
pub fn flush_group<Output: Write>(leadership: &mut Leadership<'_, Output>, state: &mut LogState<Output>) {
    let group = take_group(leadership.log);
    leadership.group = group.iter().map(|pending| Arc::clone(&pending.slot)).collect();
    let outcomes = if state.poisoned {
        group.into_iter().map(|pending| (pending.slot, Err(AuditError::LogPoisoned))).collect()
    } else {
        commit_group(leadership.log.sync, state, group)
    };
    leadership.log.writable.store(!state.poisoned, Ordering::Release);
    publish(leadership.log, outcomes);
}


pub fn commit_group<Output: Write>(
    sync: fn(&mut Output) -> io::Result<()>,
    state: &mut LogState<Output>,
    group: Vec<Pending>,
) -> Vec<(Slot, Result<Record, AuditError>)> {
    let mut head = state.head.clone();
    let mut written: Vec<(Slot, Record)> = Vec::new();
    let mut outcomes: Vec<(Slot, Result<Record, AuditError>)> = Vec::new();
    let mut failure: Option<io::Error> = None;
    group.into_iter().for_each(|pending| match &failure {
        Some(error) => outcomes.push((pending.slot, Err(group_failure(error)))),
        None => match seal_checked(pending.entry, &head) {
            Err(error) => outcomes.push((pending.slot, Err(error))),
            Ok((record, line)) => match write_line(&mut state.writer, &line) {
                Ok(()) => {
                    head.clone_from(&record.hash);
                    written.push((pending.slot, record));
                }
                Err(error) => {
                    outcomes.push((pending.slot, Err(group_failure(&error))));
                    failure = Some(error);
                }
            },
        },
    });
    let synced = if failure.is_none() && !written.is_empty() {
        sync(&mut state.writer)
    } else {
        Ok(())
    };
    match failure.or(synced.err()) {
        None => {
            state.head = head;
            outcomes.extend(written.into_iter().map(|(slot, record)| (slot, Ok(record))));
        }
        Some(error) => {
            state.poisoned = true;
            outcomes.extend(written.into_iter().map(|(slot, _)| (slot, Err(group_failure(&error)))));
        }
    }
    outcomes
}


pub fn write_line<Output: Write>(writer: &mut Output, line: &str) -> io::Result<()> {
    writer.write_all(line.as_bytes())?;
    writer.flush()
}


/// Every caller of a failed group gets its own error with the failure's kind and text.
pub fn group_failure(error: &io::Error) -> AuditError {
    AuditError::Io(io::Error::new(error.kind(), error.to_string()))
}


/// Seals the entry and refuses a stored line over `MAX_RECORD_BYTES`, which `verify` could not read back.
pub fn seal_checked(entry: NewEntry, head: &str) -> Result<(Record, String), AuditError> {
    let record = seal(entry, head)?;
    let line = render_line(&record);
    if line.len() > MAX_RECORD_BYTES {
        Err(AuditError::RecordTooLarge {
            size: line.len(),
            max: MAX_RECORD_BYTES,
        })
    } else {
        Ok((record, line))
    }
}


pub const MAX_PARAMETERS: usize = 64;


pub const MAX_KEY_BYTES: usize = 128;


/// Undeclared values become `[REDACTED]`; over `MAX_PARAMETERS` parameters or a key over `MAX_KEY_BYTES` is refused.
pub fn append_declared<Output: Write>(log: &AuditLog<Output>, entry: NewEntry, declared: &[&str]) -> Result<Record, AuditError> {
    if entry.parameters.len() > MAX_PARAMETERS {
        Err(AuditError::TooManyParameters {
            count: entry.parameters.len(),
            max: MAX_PARAMETERS,
        })
    } else if let Some(key) = entry.parameters.keys().find(|key| key.len() > MAX_KEY_BYTES) {
        Err(AuditError::KeyTooLong {
            length: key.len(),
            max: MAX_KEY_BYTES,
        })
    } else {
        append_restricted(log, entry, declared)
    }
}


fn append_restricted<Output: Write>(log: &AuditLog<Output>, entry: NewEntry, declared: &[&str]) -> Result<Record, AuditError> {
    let parameters = restrict_parameters(entry.parameters, declared);
    append(log, NewEntry { parameters, ..entry })
}


pub fn head<Output: Write>(log: &AuditLog<Output>) -> String {
    log.state.lock().unwrap_or_else(PoisonError::into_inner).head.clone()
}
