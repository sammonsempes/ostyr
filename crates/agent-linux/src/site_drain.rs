//! Drains the site collectors' outboxes as untrusted input: every line is checked by the core-export contract, stamped and spooled within the collector's small share of the spool.

use crate::blocking::{on_thread, SITE_SITE, SITE_THREAD};
use crate::cursor::{read_cursor, write_cursor};
use crate::error::SourceError;
use crate::lanes::{append_lane, collector_lane, lane_waiting, note_refused};
use crate::model::{Cursor, SourceSettings, StateDir};
use crate::types::{CursorWriteFn, DirectoryJudge, Fault, LockPauseFn, Resolved, SharedSource, SiteHookFn, SpoolLock};
use agent_channel::spool::lock_bounded;
use agent_channel::types::{PauseFn, SpawnFn};
use agent_shell::account::{lookup_in, read_database, PASSWD_PATH};
use core_config::trusted_dir::{open_trusted_dir, TrustedDirError};
use core_export::collector_line::{
    check_collector_line, CollectorEvent, CollectorKind, CollectorLineError, MAX_COLLECTOR_LINE_BYTES, RESERVED_PRODUCER_LABEL,
};
use ecs_normalise::stream::{read_raw_line, RawLine};
use rustix::fs::{fstat, openat, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;


pub const SITE_ROOT: &str = "/var/lib/ostyr-site";


pub const OUTBOX_NAME: &str = "outbox";


pub const EVENTS_NAME: &str = "events";


pub const ACCOUNT_PREFIX: &str = "ostyr-site-";


pub const PRODUCER_PREFIX: &str = "site-collector/";


pub const CURSOR_PREFIX: &str = "site-";


pub const CURSOR_SUFFIX: &str = ".cursor";


pub const ROOT_UID: u32 = 0;


pub const OUTBOX_CAP_BYTES: u64 = 67_108_864;


pub const OUTBOX_BATCH_BYTES: u64 = 1_048_576;


/// The collector keeps 64 MiB (`MAX_AGENT_SPOOL_BYTES`) plus the batch it was writing: a larger `events` is a hostile or broken writer.
pub const MAX_OUTBOX_BYTES: u64 = OUTBOX_CAP_BYTES + OUTBOX_BATCH_BYTES;


pub const MAX_COLLECTOR_LINES_PER_PASS: u64 = 1_024;


pub const COLLECTOR_SPOOL_DIVISOR: u64 = 32;


pub const LOCK_ATTEMPTS: u32 = 3;


pub const LOCK_PAUSE_MILLIS: u64 = 20;


pub const DRAIN_PAUSE_MILLIS: u64 = 1_000;


const OWNER_ONLY_MASK: u32 = 0o077;


const GROUP_OTHER_WRITE: u32 = 0o022;


const NEWLINE: u8 = b'\n';


pub const FAULT_SYMLINK: &str = "symlink";


pub const FAULT_NOT_DIRECTORY: &str = "not_directory";


pub const FAULT_OPEN: &str = "open_failed";


pub const FAULT_WRONG_OWNER: &str = "wrong_owner";


pub const FAULT_DIRECTORY_MODE: &str = "directory_mode";


pub const FAULT_NOT_REGULAR: &str = "not_regular";


pub const FAULT_HARD_LINK: &str = "hard_link";


pub const FAULT_WRITABLE: &str = "writable";


pub const FAULT_UID_RESERVED: &str = "uid_reserved";


pub const FAULT_UID_AGENT: &str = "uid_agent";


pub const FAULT_UID_SHARED: &str = "uid_shared";


pub const FAULT_ACCOUNT: &str = "account_unreadable";


pub const FAULT_PASSWD: &str = "passwd_unreadable";


pub const FAULT_ROOT_UNTRUSTED: &str = "root_untrusted";


pub const FAULT_ROOT_IO: &str = "root_unreadable";


pub const REASON_TOO_LONG: &str = "too_long";


pub const REASON_NOT_UTF8: &str = "not_utf8";


pub const REASON_TOO_DEEP: &str = "too_deep";


pub const REASON_TOO_MANY_LABELS: &str = "too_many_labels";


pub const REASON_TOO_MANY_ITEMS: &str = "too_many_items";


pub const REASON_DUPLICATE_KEY: &str = "duplicate_key";


pub const REASON_KEY_ESCAPE: &str = "key_escape";


pub const REASON_SHAPE: &str = "shape";


pub const REASON_DATASET: &str = "dataset_not_allowed";


pub const REASON_FIELD: &str = "field_not_allowed";


pub const REASON_LABEL_KEY: &str = "label_key";


pub const REASON_RESERVED_LABEL: &str = "reserved_label";


pub const REASON_LINE_LIMIT: &str = "line_limit";


pub const REASON_OUTBOX_OVER_CAP: &str = "outbox_over_cap";


pub const REASON_DEAD_TAIL: &str = "dead_tail";


pub const REASON_OVER_BUDGET: &str = "over_budget";


const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);


const EVENTS_FLAGS: OFlags = OFlags::RDWR
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);


/// Where `site_drain` calls the test hook: after the open of a handle, before it is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    AfterKind,
    AfterOutbox,
    AfterEvents,
    BeforeAppend,
}


#[derive(Debug)]
pub struct SiteKind {
    pub name: &'static str,
    pub kind: CollectorKind,
}


pub static KINDS: [SiteKind; 6] = [
    SiteKind {
        name: "syslog",
        kind: CollectorKind::Syslog,
    },
    SiteKind {
        name: "netflow",
        kind: CollectorKind::Netflow,
    },
    SiteKind {
        name: "snmp-trap",
        kind: CollectorKind::SnmpTrap,
    },
    SiteKind {
        name: "kea",
        kind: CollectorKind::KeaLease,
    },
    SiteKind {
        name: "redfish",
        kind: CollectorKind::RedfishHealth,
    },
    SiteKind {
        name: "canary",
        kind: CollectorKind::Canary,
    },
];


/// Everything a test replaces: the root, the passwd text, the two ids the account rules compare, and the injected steps.
#[derive(Debug, Clone)]
pub struct SiteConfig {
    pub root: PathBuf,
    pub passwd: PathBuf,
    pub agent_uid: u32,
    pub reserved_uid: u32,
    pub hook: SiteHookFn,
    pub write_cursor: CursorWriteFn,
    pub pause: LockPauseFn,
}


#[derive(Debug)]
pub struct SiteEnv {
    pub config: SiteConfig,
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub lock: SpoolLock,
    pub state: Arc<StateDir>,
    pub settings: SharedSource,
    pub line_limit: usize,
    pub spawn: SpawnFn,
}


#[derive(Debug, Default, Clone)]
pub struct KindMemory {
    pub fault: Option<Fault>,
    pub paused: bool,
    pub busy: bool,
}


/// What one pass remembers for the next, so a state is logged on its transitions only.
#[derive(Debug, Default)]
pub struct SiteMemory {
    pub kinds: BTreeMap<&'static str, KindMemory>,
    pub root_fault: Option<Fault>,
    pub round: usize,
}


#[derive(Debug, Default, PartialEq, Eq)]
pub struct Refusals {
    pub counts: BTreeMap<&'static str, u64>,
    pub first_offset: Option<u64>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStop {
    Running,
    Eof,
    Partial,
    Capped,
    Paused,
}


#[derive(Debug)]
pub struct Reading {
    pub lines: Vec<String>,
    pub bytes: u64,
    pub offset: u64,
    pub refusals: Refusals,
    pub stop: ReadStop,
}


#[derive(Debug, Clone, Copy)]
pub struct ReadContext<'a> {
    pub kind: CollectorKind,
    pub producer: &'a str,
    pub line_limit: usize,
    pub budget: u64,
    pub room: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tail {
    Clean,
    Dead,
    Live,
    Dropped,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    Truncated(Tail),
    Busy,
    NotCaughtUp,
}


pub fn production_site_config() -> SiteConfig {
    SiteConfig {
        root: PathBuf::from(SITE_ROOT),
        passwd: PathBuf::from(PASSWD_PATH),
        agent_uid: geteuid().as_raw(),
        reserved_uid: ROOT_UID,
        hook: no_hook,
        write_cursor,
        pause: lock_pause,
    }
}


pub fn no_hook(_root: &Path, _stage: Stage) {}


pub fn lock_pause() {
    std::thread::sleep(Duration::from_millis(LOCK_PAUSE_MILLIS));
}


pub fn cursor_path(site: &SiteKind) -> PathBuf {
    PathBuf::from(format!("{CURSOR_PREFIX}{}{CURSOR_SUFFIX}", site.name))
}


pub fn open_failure(errno: Errno) -> Fault {
    match errno {
        Errno::LOOP => FAULT_SYMLINK,
        Errno::NOTDIR => FAULT_NOT_DIRECTORY,
        _ => FAULT_OPEN,
    }
}


/// A directory of the chain must belong to the collector's account and be closed to group and others.
pub fn directory_fault(owner: u32, mode: u32, account_uid: u32) -> Option<Fault> {
    if owner != account_uid {
        Some(FAULT_WRONG_OWNER)
    } else if mode & OWNER_ONLY_MASK != 0 {
        Some(FAULT_DIRECTORY_MODE)
    } else {
        None
    }
}


/// `<kind>` must belong to root (the unit's `StateDirectory` leaves are the collector's, never their parent) and be closed to group and other writes.
pub fn kind_directory_fault(owner: u32, mode: u32, _account_uid: u32) -> Option<Fault> {
    if owner != ROOT_UID {
        Some(FAULT_WRONG_OWNER)
    } else if mode & GROUP_OTHER_WRITE != 0 {
        Some(FAULT_DIRECTORY_MODE)
    } else {
        None
    }
}


/// `events` must be a regular file of the collector's account with one name and no group or other write.
pub fn events_fault(is_regular: bool, owner: u32, links: u64, mode: u32, account_uid: u32) -> Option<Fault> {
    if !is_regular {
        Some(FAULT_NOT_REGULAR)
    } else if owner != account_uid {
        Some(FAULT_WRONG_OWNER)
    } else if links != 1 {
        Some(FAULT_HARD_LINK)
    } else if mode & GROUP_OTHER_WRITE != 0 {
        Some(FAULT_WRITABLE)
    } else {
        None
    }
}


/// The account's uid is refused when it is root's, the agent's own, or shared with another kind.
pub fn account_fault(uid: u32, holders: usize, agent_uid: u32, reserved_uid: u32) -> Option<Fault> {
    if uid == reserved_uid {
        Some(FAULT_UID_RESERVED)
    } else if uid == agent_uid {
        Some(FAULT_UID_AGENT)
    } else if holders > 1 {
        Some(FAULT_UID_SHARED)
    } else {
        None
    }
}


pub fn account_uid(passwd: &str, site: &SiteKind) -> Result<Option<u32>, Fault> {
    lookup_in(passwd, &format!("{ACCOUNT_PREFIX}{}", site.name))
        .map(|entry| entry.map(|account| account.uid))
        .map_err(|_| FAULT_ACCOUNT)
}


/// The uid of each kind's account (`None`: no account, the kind is skipped), or the fault that refuses it.
pub fn resolve_accounts(passwd: &str, config: &SiteConfig) -> Vec<Resolved> {
    let found: Vec<Resolved> = KINDS.iter().map(|site| (site, account_uid(passwd, site))).collect();
    let uids: Vec<u32> = found.iter().filter_map(|(_, result)| result.as_ref().ok().copied().flatten()).collect();
    found
        .into_iter()
        .map(|(site, result)| {
            let judged = result.and_then(|uid| {
                uid.map_or(Ok(None), |account| {
                    let holders = uids.iter().filter(|other| **other == account).count();
                    account_fault(account, holders, config.agent_uid, config.reserved_uid).map_or(Ok(Some(account)), Err)
                })
            });
            (site, judged)
        })
        .collect()
}


pub fn open_directory(parent: &OwnedFd, name: &str, account_uid: u32, hook: &dyn Fn(), judge: DirectoryJudge) -> Result<Option<OwnedFd>, Fault> {
    match openat(parent, name, DIRECTORY_FLAGS, Mode::empty()) {
        Ok(directory) => {
            hook();
            let stat = fstat(&directory).map_err(open_failure)?;
            judge(stat.st_uid, stat.st_mode, account_uid).map_or(Ok(Some(directory)), Err)
        }
        Err(errno) if errno == Errno::NOENT => Ok(None),
        Err(errno) => Err(open_failure(errno)),
    }
}


pub fn open_events_file(config: &SiteConfig, outbox: &OwnedFd, account_uid: u32) -> Result<Option<File>, Fault> {
    match openat(outbox, EVENTS_NAME, EVENTS_FLAGS, Mode::empty()) {
        Ok(events) => {
            (config.hook)(&config.root, Stage::AfterEvents);
            let stat = fstat(&events).map_err(open_failure)?;
            let is_regular = FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile;
            events_fault(is_regular, stat.st_uid, stat.st_nlink, stat.st_mode, account_uid).map_or(Ok(Some(File::from(events))), Err)
        }
        Err(errno) if errno == Errno::NOENT => Ok(None),
        Err(errno) => Err(open_failure(errno)),
    }
}


/// The chain root, `<kind>`, `outbox`, `events`: each opened from the handle before it without following a link and judged on its own handle; a missing one is `None`.
pub fn open_events(config: &SiteConfig, site: &SiteKind, account_uid: u32, root: &OwnedFd) -> Result<Option<File>, Fault> {
    let after_kind = || (config.hook)(&config.root, Stage::AfterKind);
    let after_outbox = || (config.hook)(&config.root, Stage::AfterOutbox);
    match open_directory(root, site.name, account_uid, &after_kind, kind_directory_fault)? {
        None => Ok(None),
        Some(kind_directory) => match open_directory(&kind_directory, OUTBOX_NAME, account_uid, &after_outbox, directory_fault)? {
            None => Ok(None),
            Some(outbox) => open_events_file(config, &outbox, account_uid),
        },
    }
}


pub fn reason_word(error: &CollectorLineError) -> &'static str {
    match error {
        CollectorLineError::TooLong => REASON_TOO_LONG,
        CollectorLineError::NotUtf8 { .. } => REASON_NOT_UTF8,
        CollectorLineError::TooDeep => REASON_TOO_DEEP,
        CollectorLineError::TooManyLabels => REASON_TOO_MANY_LABELS,
        CollectorLineError::TooManyItems => REASON_TOO_MANY_ITEMS,
        CollectorLineError::DuplicateKey => REASON_DUPLICATE_KEY,
        CollectorLineError::KeyEscape => REASON_KEY_ESCAPE,
        CollectorLineError::Shape { .. } => REASON_SHAPE,
        CollectorLineError::DatasetNotAllowed => REASON_DATASET,
        CollectorLineError::FieldNotAllowed => REASON_FIELD,
        CollectorLineError::LabelKey => REASON_LABEL_KEY,
        CollectorLineError::ReservedLabel => REASON_RESERVED_LABEL,
    }
}


/// The checked event with the agent's own producer label, re-serialised from the struct: nothing of the collector's text is copied.
pub fn stamp_line(mut event: CollectorEvent, producer: &str) -> io::Result<String> {
    event.labels.insert(RESERVED_PRODUCER_LABEL.to_owned(), producer.to_owned());
    serde_json::to_string(&event).map_err(io::Error::from)
}


pub fn line_verdict(raw: RawLine, context: &ReadContext) -> io::Result<Result<String, &'static str>> {
    match raw {
        RawLine::TooLong => Ok(Err(REASON_TOO_LONG)),
        RawLine::Text(bytes) => match check_collector_line(context.kind, &bytes) {
            Err(error) => Ok(Err(reason_word(&error))),
            Ok(event) => stamp_line(event, context.producer).map(|json| {
                if json.len() <= context.line_limit {
                    Ok(json)
                } else {
                    Err(REASON_LINE_LIMIT)
                }
            }),
        },
    }
}


pub fn refuse(refusals: Refusals, reason: &'static str, offset: u64) -> Refusals {
    let mut counts = refusals.counts;
    let count = counts.entry(reason).or_insert(0);
    *count += 1;
    Refusals {
        counts,
        first_offset: refusals.first_offset.or(Some(offset)),
    }
}


/// True when the byte before `end` is a newline.
pub fn ends_with_newline(file: &File, end: u64) -> io::Result<bool> {
    let mut last = [0; 1];
    file.read_exact_at(&mut last, end.saturating_sub(1)).map(|()| last == [NEWLINE])
}


pub fn consume(reading: Reading, raw: RawLine, end: u64, context: &ReadContext) -> io::Result<Reading> {
    let start = reading.offset;
    match line_verdict(raw, context)? {
        Ok(json) if json.len() as u64 + 1 > context.budget => Ok(Reading {
            refusals: refuse(reading.refusals, REASON_OVER_BUDGET, start),
            offset: end,
            ..reading
        }),
        Ok(json) if reading.bytes + json.len() as u64 + 1 > context.room => Ok(Reading {
            stop: ReadStop::Paused,
            ..reading
        }),
        Ok(json) => {
            let added = json.len() as u64 + 1;
            let mut lines = reading.lines;
            lines.push(json);
            Ok(Reading {
                lines,
                bytes: reading.bytes + added,
                offset: end,
                ..reading
            })
        }
        Err(reason) => Ok(Reading {
            refusals: refuse(reading.refusals, reason, start),
            offset: end,
            ..reading
        }),
    }
}


/// One complete line: read through the line cap (the rest of a longer line is skipped, never stored), judged, consumed; an unterminated tail waits.
pub fn read_step(reader: &mut BufReader<&File>, file: &File, context: &ReadContext, reading: Reading) -> io::Result<Reading> {
    if reading.stop != ReadStop::Running {
        Ok(reading)
    } else {
        match read_raw_line(reader, MAX_COLLECTOR_LINE_BYTES as u64)? {
            None => Ok(Reading {
                stop: ReadStop::Eof,
                ..reading
            }),
            Some(raw) => {
                let end = reader.stream_position()?;
                if ends_with_newline(file, end)? {
                    consume(reading, raw, end, context)
                } else {
                    Ok(Reading {
                        stop: ReadStop::Partial,
                        ..reading
                    })
                }
            }
        }
    }
}


pub fn read_file(file: &File, start: u64, context: &ReadContext) -> io::Result<Reading> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(start))?;
    let initial = Reading {
        lines: Vec::new(),
        bytes: 0,
        offset: start,
        refusals: Refusals::default(),
        stop: ReadStop::Running,
    };
    (0..MAX_COLLECTOR_LINES_PER_PASS)
        .try_fold(initial, |reading, _| read_step(&mut reader, file, context, reading))
        .map(|done| match done.stop {
            ReadStop::Running => Reading {
                stop: ReadStop::Capped,
                ..done
            },
            _ => done,
        })
}


/// The persisted offset when it names this very file and lies within it, else the start (a replaced or shortened file).
pub fn resume_offset(persisted: Cursor, ident: (u64, u64), length: u64) -> u64 {
    if (persisted.dev, persisted.ino) == ident && persisted.offset <= length {
        persisted.offset
    } else {
        0
    }
}


/// True when a newline lies between `from` and the end of the file.
pub fn remainder_has_newline(file: &File, from: u64) -> io::Result<bool> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(from))?;
    let skipped = reader.skip_until(NEWLINE)?;
    ends_with_newline(file, from + skipped as u64)
}


/// What the bytes after `offset` are, judged under the lock: nothing, a dead unterminated tail, a complete line the pass has not read, or an outbox to drop.
pub fn tail_state(file: &File, offset: u64, length: u64, force: bool) -> io::Result<Tail> {
    if force {
        Ok(Tail::Dropped)
    } else if length <= offset {
        Ok(Tail::Clean)
    } else if remainder_has_newline(file, offset)? {
        Ok(Tail::Live)
    } else {
        Ok(Tail::Dead)
    }
}


/// Under a non-blocking lock of the outbox: the cursor is written for offset 0 first, then the same handle is truncated; a crash between only duplicates.
pub fn truncate_locked(env: &SiteEnv, site: &SiteKind, file: &File, ident: (u64, u64), offset: u64, force: bool) -> Result<Settled, SourceError> {
    let length = file.metadata()?.len();
    let tail = tail_state(file, offset, length, force)?;
    if tail == Tail::Live {
        Ok(Settled::NotCaughtUp)
    } else {
        let restart = Cursor {
            dev: ident.0,
            ino: ident.1,
            offset: 0,
            skipping: false,
        };
        (env.config.write_cursor)(&env.state, &cursor_path(site), restart)?;
        file.set_len(0)?;
        Ok(Settled::Truncated(tail))
    }
}


pub fn settle_outbox(env: &SiteEnv, site: &SiteKind, file: &File, ident: (u64, u64), offset: u64, force: bool) -> Result<Settled, SourceError> {
    let locked = lock_bounded(LOCK_ATTEMPTS, &mut || file.try_lock(), &mut || (env.config.pause)());
    match locked {
        Err(_) => Ok(Settled::Busy),
        Ok(()) => {
            let settled = truncate_locked(env, site, file, ident, offset, force);
            file.unlock()?;
            settled
        }
    }
}


pub fn refusal_summary(refusals: &Refusals) -> String {
    format!("{:?}", refusals.counts)
}


pub fn log_refusals(site: &SiteKind, refusals: &Refusals) {
    if let Some(first) = refusals.first_offset {
        let reasons = refusal_summary(refusals);
        tracing::warn!(kind = site.name, first_offset = first, %reasons, "site collector lines refused");
    }
}


pub fn note_fault(site: &SiteKind, before: Option<Fault>, after: Option<Fault>) {
    if before != after {
        let word = after.unwrap_or("none");
        tracing::warn!(kind = site.name, fault = word, "site collector outbox state changed");
    }
}


pub fn note_flag(site: &SiteKind, before: bool, after: bool, what: &'static str) {
    if before != after {
        tracing::info!(kind = site.name, active = after, what, "site collector drain state changed");
    }
}


/// The outbox is over its cap: loudly dropped under the lock and counted, never read.
pub fn drop_oversized(
    env: &SiteEnv,
    site: &SiteKind,
    file: &File,
    ident: (u64, u64),
    length: u64,
    memory: KindMemory,
) -> Result<KindMemory, SourceError> {
    let refusals = refuse(Refusals::default(), REASON_OUTBOX_OVER_CAP, length);
    log_refusals(site, &refusals);
    let settled = settle_outbox(env, site, file, ident, 0, true)?;
    note_flag(site, memory.busy, settled == Settled::Busy, "outbox_lock_held");
    Ok(KindMemory {
        busy: settled == Settled::Busy,
        ..memory
    })
}


pub fn read_persisted(env: &SiteEnv, site: &SiteKind) -> Cursor {
    read_cursor(&env.state, &cursor_path(site)).unwrap_or_else(|error| {
        tracing::warn!(kind = site.name, %error, "site cursor unreadable, restarting from the start");
        Cursor::default()
    })
}


/// The share of each kind: what its lane may hold.
pub fn collector_budget(max_spool_bytes: u64) -> u64 {
    max_spool_bytes / COLLECTOR_SPOOL_DIVISOR
}


/// Bytes a kind may still add: its budget less what waits in its lane.
pub fn collector_room(env: &SiteEnv, site: &SiteKind, budget: u64, max_spool_bytes: u64) -> io::Result<u64> {
    let waiting = lane_waiting(&env.lock, &env.spool, &collector_lane(site.name), max_spool_bytes)?;
    Ok(budget.saturating_sub(waiting))
}


/// Reads the complete lines after the cursor, appends them within the collector's budget, moves the cursor, and truncates the outbox when caught up.
pub fn read_and_append(
    env: &SiteEnv,
    site: &SiteKind,
    file: &File,
    ident: (u64, u64),
    length: u64,
    memory: KindMemory,
) -> Result<KindMemory, SourceError> {
    let persisted = read_persisted(env, site);
    let start = resume_offset(persisted, ident, length);
    if start == 0 && persisted.offset != 0 {
        tracing::info!(kind = site.name, "site outbox replaced or shortened, reading from the start");
    }
    let producer = format!("{PRODUCER_PREFIX}{}", site.name);
    let settings: Arc<SourceSettings> = env.settings.load_full();
    let budget = collector_budget(settings.max_spool_bytes);
    let room = collector_room(env, site, budget, settings.max_spool_bytes)?;
    let blocked = room == 0 && length > start;
    let context = ReadContext {
        kind: site.kind,
        producer: &producer,
        line_limit: env.line_limit,
        budget,
        room,
    };
    let reading = if blocked {
        Reading {
            lines: Vec::new(),
            bytes: 0,
            offset: start,
            refusals: Refusals::default(),
            stop: ReadStop::Paused,
        }
    } else {
        read_file(file, start, &context)?
    };
    log_refusals(site, &reading.refusals);
    (env.config.hook)(&env.config.root, Stage::BeforeAppend);
    let lane = collector_lane(site.name);
    let fitted = append_lane(&env.lock, &env.spool, &env.sending, &lane, budget, &reading.lines)?;
    let paused = !fitted || reading.stop == ReadStop::Paused;
    if fitted && paused {
        note_refused(&env.lock, &env.spool, &lane)?;
    }
    note_flag(site, memory.paused, paused, "spool_budget_paused");
    if fitted {
        let moved = Cursor {
            dev: ident.0,
            ino: ident.1,
            offset: reading.offset,
            skipping: false,
        };
        if !blocked {
            (env.config.write_cursor)(&env.state, &cursor_path(site), moved)?;
        }
        let caught_up = matches!(reading.stop, ReadStop::Eof | ReadStop::Partial) && file.metadata()?.len() > 0;
        let settled = if caught_up {
            Some(settle_outbox(env, site, file, ident, reading.offset, false)?)
        } else {
            None
        };
        let busy = settled == Some(Settled::Busy);
        note_flag(site, memory.busy, busy, "outbox_lock_held");
        if settled == Some(Settled::Truncated(Tail::Dead)) {
            log_refusals(site, &refuse(Refusals::default(), REASON_DEAD_TAIL, reading.offset));
        }
        Ok(KindMemory { paused, busy, ..memory })
    } else {
        Ok(KindMemory { paused: true, ..memory })
    }
}


pub fn drain_file(env: &SiteEnv, site: &SiteKind, file: &File, memory: KindMemory) -> Result<KindMemory, SourceError> {
    let metadata = file.metadata()?;
    let ident = (metadata.dev(), metadata.ino());
    if metadata.len() > MAX_OUTBOX_BYTES {
        drop_oversized(env, site, file, ident, metadata.len(), memory)
    } else {
        read_and_append(env, site, file, ident, metadata.len(), memory)
    }
}


pub fn drain_kind(env: &SiteEnv, root: &OwnedFd, memory: SiteMemory, resolved: Resolved) -> Result<SiteMemory, SourceError> {
    let (site, account) = resolved;
    let mut kinds = memory.kinds;
    let before = kinds.remove(site.name).unwrap_or(KindMemory {
        fault: None,
        paused: false,
        busy: false,
    });
    let opened = account.and_then(|uid| uid.map_or(Ok(None), |account_uid| open_events(&env.config, site, account_uid, root)));
    let fault = opened.as_ref().err().copied();
    note_fault(site, before.fault, fault);
    let after = match opened {
        Err(_) => KindMemory { fault, ..before },
        Ok(None) => KindMemory { fault: None, ..before },
        Ok(Some(file)) => drain_file(env, site, &file, KindMemory { fault: None, ..before })?,
    };
    kinds.insert(site.name, after);
    Ok(SiteMemory { kinds, ..memory })
}


pub fn root_fault(error: &TrustedDirError) -> Option<Fault> {
    match error {
        TrustedDirError::Io(source) if source.kind() == io::ErrorKind::NotFound => None,
        TrustedDirError::Io(_) => Some(FAULT_ROOT_IO),
        TrustedDirError::Refused(_) => Some(FAULT_ROOT_UNTRUSTED),
    }
}


/// The kinds in the order of one round: the list turns by one each round, so a kind that lost the room in a round is first in the next.
pub fn kind_order(mut accounts: Vec<Resolved>, round: usize) -> Vec<Resolved> {
    accounts.rotate_left(round % KINDS.len());
    accounts
}


pub fn drain_all(env: &SiteEnv, root: &OwnedFd, memory: SiteMemory, passwd: &str) -> Result<SiteMemory, SourceError> {
    let accounts = kind_order(resolve_accounts(passwd, &env.config), memory.round);
    let round = memory.round.wrapping_add(1);
    let drained = accounts
        .into_iter()
        .try_fold(memory, |held, resolved| drain_kind(env, root, held, resolved))?;
    Ok(SiteMemory { round, ..drained })
}


/// One pass over every kind: the site root (judged like every trusted directory), the passwd text, then each kind in a rotating order.
pub fn site_pass(env: &SiteEnv, memory: SiteMemory) -> Result<SiteMemory, SourceError> {
    let opened = open_trusted_dir(&env.config.root, geteuid().as_raw());
    let fault = opened.as_ref().err().and_then(root_fault);
    let note = if memory.root_fault == fault {
        None
    } else {
        Some(fault.unwrap_or("none"))
    };
    if let Some(word) = note {
        tracing::warn!(fault = word, "site collector root state changed");
    }
    let held = SiteMemory { root_fault: fault, ..memory };
    match (opened, read_database(&env.config.passwd)) {
        (Ok(root), Ok(passwd)) => drain_all(env, &root, held, &passwd),
        (Ok(_), Err(error)) => {
            tracing::warn!(%error, fault = FAULT_PASSWD, "site collector accounts cannot be read, nothing drained");
            Ok(held)
        }
        (Err(_), _) => Ok(held),
    }
}


/// The drain task: one round per `DRAIN_PAUSE_MILLIS`, each on its own named thread; a refused start is a skipped round, a failing spool or cursor write ends the agent.
pub async fn run_site_drain(env: Arc<SiteEnv>, max_polls: u64, pause: &PauseFn) -> Result<(), SourceError> {
    let mut memory = SiteMemory::default();
    for _ in 0..max_polls {
        let shared = Arc::clone(&env);
        let held = std::mem::take(&mut memory);
        let finished = on_thread(env.spawn, SITE_SITE, SITE_THREAD, move || site_pass(&shared, held)).await;
        memory = match finished {
            Ok(outcome) => outcome?,
            Err(error) => {
                tracing::warn!(%error, "site collector drain could not start, skipping this round");
                SiteMemory::default()
            }
        };
        pause(Duration::from_millis(DRAIN_PAUSE_MILLIS)).await;
    }
    Ok(())
}
