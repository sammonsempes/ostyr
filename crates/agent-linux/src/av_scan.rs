//! The `AvScan` executor: one file, judged on its handle, streamed to the local clamd on a thread of its own.

use crate::clamd::{scan_stream_noted, ScanVerdict};
use crate::dispatch::{note_lost_outcome, publish_outcome};
use crate::error::ClamdError;
use crate::exec_events::{now_text, with_host};
use crate::model::{ClamavSettings, OutcomeSink, OutcomeTicket, StateDir};
use crate::policy_change::{monotonic_millis, SlotGuard, MILLIS_PER_SECOND};
use crate::quarantine::{
    build_protected, check_filesystem, command_entry, fault, identity_of, judge_pin, open_fault, pin, split_path, unavailable_fault, walk, Fault,
    QuarantineEnv, Step, WORD_CHANGED, WORD_IO, WORD_MOUNT_POINT, WORD_NOT_REGULAR, WORD_PROTECTED,
};
use crate::spool::append_within;
use crate::types::{FileId, PeerUidFn, PolicyClockFn, SharedClamav};
use agent_channel::model::CommandKind;
use agent_channel::outcome::{kind_word, outcome_line};
use agent_command::action::valid_agent_path;
use agent_command::model::KeyClass;
use agent_shell::account::{lookup_in, read_database, PASSWD_PATH};
use core_audit::ecs::ECS_VERSION;
use core_audit::model::{NewEntry, Outcome};
use core_config::trusted_dir::{open_readable_dir, TrustedDirError};
use core_config::types::SharedAuditFn;
use rustix::fs::{fstat, FileType, Stat};
use rustix::io::{retry_on_intr, Errno};
use rustix::net::sockopt::{set_socket_timeout, socket_peercred, Timeout};
use rustix::net::{connect, socket_with, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;


pub const AV_SCAN_THREAD: &str = "av-scan";


pub const AV_WATCH_THREAD: &str = "av-scan-watch";


/// The account of the daemon in the Debian and Ubuntu packages, never a setting.
pub const CLAMAV_ACCOUNT: &str = "clamav";


pub const ROOT_UID: u32 = 0;


pub const DATASET_CLAMAV: &str = "ostyr.clamav";


pub const SCAN_ENGINE: &str = "clamav";


pub const ACTION_DETECTED: &str = "malware_detected";


/// A detection may use half of the spool, more than the share of any flooding producer, so a flood of theirs does not refuse it.
pub const SCAN_SPOOL_DIVISOR: u64 = 2;


/// How long a full backlog of clamd is waited for.
pub const CONNECT_SECONDS: u64 = 5;


/// How often the watch looks at the clock and at the stop flag.
pub const WATCH_SLICE_MILLIS: u64 = 200;


pub const STOP_POLL_MILLIS: u64 = 50;


/// Ten seconds: longer than a connect and a watch slice together.
pub const MAX_STOP_POLLS: u64 = 200;


pub const OTHER_WRITE: u32 = 0o002;


pub const WORD_AV_DISABLED: &str = "av_disabled";


pub const WORD_PATH_FORM: &str = "unsupported_path_form";


pub const WORD_SCAN_BUSY: &str = "scan_busy";


pub const WORD_THREAT_FOUND: &str = "threat_found";


pub const WORD_SCAN_INCOMPLETE: &str = "scan_incomplete";


pub const WORD_TOO_LARGE: &str = "too_large";


pub const WORD_DIRECTORY: &str = "directory_not_supported";


pub const WORD_UNAVAILABLE: &str = "clamd_unavailable";


pub const WORD_SOCKET_UNTRUSTED: &str = "clamd_socket_untrusted";


pub const WORD_TIMEOUT: &str = "timeout";


pub const WORD_INTERRUPTED: &str = "interrupted";


pub const WORD_FAILED: &str = "failed";


pub const WORD_SPOOL_FULL: &str = "spool_full";


pub const WORD_APPEND_FAILED: &str = "append_failed";


/// What the audit says of the one success: never that the file is clean.
pub const NO_THREAT_TEXT: &str = "no threat found, files skipped or read in part: 0";


/// One order as the thread owns it; the path reaches the audit and the event only, never a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvScanOrder {
    pub sequence: u64,
    pub key_class: KeyClass,
    pub issued_at: u64,
    pub path: String,
}


/// What the scan thread needs; every handle is shared, so the thread outlives the admin worker's borrow.
pub struct AvScanEnv {
    pub settings: SharedClamav,
    pub files: QuarantineEnv,
    pub state: StateDir,
    pub tenant: String,
    pub audit: Arc<SharedAuditFn>,
    pub sink: Arc<OutcomeSink>,
    pub host: Option<String>,
    pub passwd: PathBuf,
    pub peer: PeerUidFn,
    pub clock: PolicyClockFn,
    pub slot: Arc<AtomicBool>,
    pub stop: AtomicBool,
}


/// What clamd was given and what it said: the digest covers exactly the bytes sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanned {
    pub verdict: ScanVerdict,
    pub cut: Option<&'static str>,
    pub sha256: String,
    pub size: u64,
}


/// The result word of an order and what the audit adds to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled {
    pub result: Result<(), &'static str>,
    pub note: Option<String>,
    pub details: Vec<(&'static str, String)>,
}


pub fn production_av_scan_env(
    settings: SharedClamav,
    files: QuarantineEnv,
    state: StateDir,
    tenant: String,
    audit: Arc<SharedAuditFn>,
    sink: Arc<OutcomeSink>,
    host: Option<String>,
) -> AvScanEnv {
    AvScanEnv {
        settings,
        files,
        state,
        tenant,
        audit,
        sink,
        host,
        passwd: PathBuf::from(PASSWD_PATH),
        peer: peer_uid,
        clock: Box::new(monotonic_millis),
        slot: Arc::new(AtomicBool::new(false)),
        stop: AtomicBool::new(false),
    }
}


/// The uid the kernel recorded when the other side started to listen (PID 1 under socket activation).
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    Ok(socket_peercred(stream)?.uid.as_raw())
}


/// The facts of the opened file: hard links are not judged, any user could add one to hide a file from the scan.
pub fn judge_scan_leaf(stat: &Stat, parent_device: u64, protected: &[FileId], max_bytes: u64) -> Result<u64, Fault> {
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if stat.st_dev != parent_device {
        Err(fault(WORD_MOUNT_POINT))
    } else if protected.contains(&identity_of(stat)) {
        Err(fault(WORD_PROTECTED))
    } else if size > max_bytes {
        Err(fault(WORD_TOO_LARGE))
    } else {
        Ok(size)
    }
}


/// Tells a directory from the other files that are not regular.
pub fn directory_fault(pinned: &OwnedFd, failed: Fault) -> Fault {
    let directory = fstat(pinned).is_ok_and(|found| FileType::from_raw_mode(found.st_mode) == FileType::Directory);
    if failed.word == WORD_NOT_REGULAR && directory {
        fault(WORD_DIRECTORY)
    } else {
        failed
    }
}


/// Opens the file as a quarantine does, without its rules on links and on a declared size; the size returned is the handle's.
pub fn open_scanned(env: &AvScanEnv, path: &str, max_bytes: u64) -> Result<(File, u64), Fault> {
    let files = &env.files;
    let protected = build_protected(files, &env.state)?;
    let (directories, leaf) = split_path(path)?;
    let (parent, parent_id, parent_mount) = walk(files.mount_type, &directories, &protected.directories)?;
    let pinned = pin(&parent, leaf)?;
    let pinned_id = judge_pin(files, &pinned, parent_mount).map_err(|failed| directory_fault(&pinned, failed))?;
    (files.step)(Step::AfterPin, &parent, leaf);
    let file = File::from((files.open_leaf)(&parent, leaf).map_err(open_fault)?);
    let opened = fstat(&file)?;
    if identity_of(&opened) != pinned_id {
        Err(fault(WORD_CHANGED))?;
    }
    check_filesystem(&file)?;
    let size = judge_scan_leaf(&opened, parent_id.0, &protected.files, max_bytes)?;
    Ok((file, size))
}


pub fn errno_fault(word: &'static str, errno: Errno) -> Fault {
    Fault {
        errno: Some(errno.raw_os_error()),
        ..fault(word)
    }
}


/// A missing directory is an absent clamd; any other refusal of it is an untrusted socket.
pub fn directory_refusal(error: TrustedDirError) -> Fault {
    match error {
        TrustedDirError::Io(cause) if cause.kind() == ErrorKind::NotFound => fault(WORD_UNAVAILABLE),
        _ => fault(WORD_SOCKET_UNTRUSTED),
    }
}


/// The uid of the clamav account, or root when the host has none; an unreadable database trusts nobody.
pub fn clamav_uid(passwd: &Path) -> Result<u32, Fault> {
    read_database(passwd)
        .and_then(|text| lookup_in(&text, CLAMAV_ACCOUNT))
        .map(|found| found.map_or(ROOT_UID, |account| account.uid))
        .map_err(|error| {
            let kind = error.kind();
            tracing::error!(?kind, "account database unreadable, clamd not trusted");
            fault(WORD_SOCKET_UNTRUSTED)
        })
}


pub fn trusted_uid(uid: u32, clamav: u32) -> bool {
    uid == ROOT_UID || uid == clamav
}


/// The pinned name is a socket of root or clamav, closed to writes by others.
pub fn judge_socket(stat: &Stat, clamav: u32) -> Result<(), Fault> {
    let socket = FileType::from_raw_mode(stat.st_mode) == FileType::Socket;
    if socket && trusted_uid(stat.st_uid, clamav) && stat.st_mode & OTHER_WRITE == 0 {
        Ok(())
    } else {
        Err(fault(WORD_SOCKET_UNTRUSTED))
    }
}


/// Connects to the very socket that was judged, through its handle; the send timeout also bounds the wait for a full backlog.
pub fn dial(pinned: &OwnedFd) -> Result<UnixStream, Errno> {
    let socket = socket_with(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None)?;
    set_socket_timeout(&socket, Timeout::Send, Some(Duration::from_secs(CONNECT_SECONDS)))?;
    let address = SocketAddrUnix::new(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    retry_on_intr(|| connect(&socket, &address))?;
    Ok(UnixStream::from(socket))
}


/// A connection to clamd: the directory, the socket and the listening process are each judged before a byte is sent.
pub fn connect_clamd(env: &AvScanEnv, settings: &ClamavSettings) -> Result<UnixStream, Fault> {
    let clamav = clamav_uid(&env.passwd)?;
    let (directory, name) = settings
        .socket
        .parent()
        .zip(settings.socket.file_name().and_then(|text| text.to_str()))
        .ok_or(fault(WORD_SOCKET_UNTRUSTED))?;
    let parent = open_readable_dir(directory, clamav).map_err(directory_refusal)?;
    let pinned = pin(&parent, name).map_err(|failed| Fault {
        word: WORD_UNAVAILABLE,
        ..failed
    })?;
    judge_socket(&fstat(&pinned)?, clamav)?;
    let stream = dial(&pinned).map_err(|errno| errno_fault(WORD_UNAVAILABLE, errno))?;
    let peer = (env.peer)(&stream).map_err(|_unknown| fault(WORD_SOCKET_UNTRUSTED))?;
    if trusted_uid(peer, clamav) {
        let limit = Some(Duration::from_secs(settings.deadline_seconds));
        stream.set_read_timeout(limit)?;
        stream.set_write_timeout(limit)?;
        Ok(stream)
    } else {
        tracing::error!(peer, "clamd socket served by an untrusted account");
        Err(fault(WORD_SOCKET_UNTRUSTED))
    }
}


/// Why a scan must end now, if it must.
pub fn cut_reason(stopping: bool, elapsed: u64, deadline: u64) -> Option<&'static str> {
    if stopping {
        Some(WORD_INTERRUPTED)
    } else {
        (elapsed >= deadline).then_some(WORD_TIMEOUT)
    }
}


/// Looks at the stop flag and at the clock until the scan ends (`done` is dropped); the reason of a cut, which also ends a clock that never moves.
pub fn watch(env: &AvScanEnv, started: u64, deadline: u64, done: &Receiver<()>) -> Option<&'static str> {
    let slice = Duration::from_millis(WATCH_SLICE_MILLIS);
    (0..=deadline / WATCH_SLICE_MILLIS)
        .find_map(|_| {
            let elapsed = (env.clock)().saturating_sub(started);
            cut_reason(env.stop.load(Ordering::SeqCst), elapsed, deadline)
                .map(Some)
                .or_else(|| (done.recv_timeout(slice) == Err(RecvTimeoutError::Disconnected)).then_some(None))
        })
        .unwrap_or(Some(WORD_TIMEOUT))
}


/// Shuts the connection of a scan that must end: its next read or write returns at once.
pub fn cut_connection(socket: &UnixStream, cut: Option<&'static str>) -> Option<&'static str> {
    cut.inspect(|_word| {
        socket
            .shutdown(Shutdown::Both)
            .inspect_err(|error| tracing::warn!(%error, "clamd connection already closed"))
            .ok();
    })
}


/// A scan without its watch would have no total deadline: it does not start.
pub fn watch_refused(error: io::Error) -> Fault {
    unavailable_fault(&error)
}


/// Runs one exchange on the connection under the total deadline that counts from `started`: what it gave, and why it was cut if it was.
pub fn under_watch<Output>(
    env: &AvScanEnv,
    stream: UnixStream,
    started: u64,
    deadline: u64,
    exchange: impl FnOnce(UnixStream) -> Output,
) -> Result<(Output, Option<&'static str>), Fault> {
    let socket = stream.try_clone()?;
    let (running, done) = channel::<()>();
    std::thread::scope(|scope| {
        let watcher = std::thread::Builder::new()
            .name(AV_WATCH_THREAD.to_owned())
            .spawn_scoped(scope, move || cut_connection(&socket, watch(env, started, deadline, &done)))
            .map_err(watch_refused)?;
        let given = exchange(stream);
        drop(running);
        Ok((given, watcher.join().unwrap_or(Some(WORD_FAILED))))
    })
}


/// Streams the file once, digesting what is sent, under the total deadline that counts from `started`.
pub fn stream_file(env: &AvScanEnv, stream: UnixStream, mut file: File, size: u64, started: u64, deadline: u64) -> Result<Scanned, Fault> {
    let mut digest = Sha256::new();
    let exchange = under_watch(env, stream, started, deadline, |connection| {
        scan_stream_noted(connection, &mut file, size, &mut |piece| digest.update(piece))
    });
    let (verdict, cut) = exchange?;
    Ok(Scanned {
        verdict,
        cut,
        sha256: format!("{:x}", digest.finalize()),
        size,
    })
}


/// The file is judged first, so a refused one never opens a connection.
pub fn scan_file(env: &AvScanEnv, settings: &ClamavSettings, path: &str) -> Result<Scanned, Fault> {
    let started = (env.clock)();
    let (file, size) = open_scanned(env, path, settings.max_scan_bytes)?;
    let stream = connect_clamd(env, settings)?;
    let deadline = settings.deadline_seconds.saturating_mul(MILLIS_PER_SECOND);
    stream_file(env, stream, file, size, started, deadline)
}


fn exchange_word(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => WORD_TIMEOUT,
        _ => WORD_FAILED,
    }
}


pub fn error_word(error: ClamdError) -> &'static str {
    match error {
        ClamdError::TooLarge | ClamdError::SizeLimit => WORD_TOO_LARGE,
        ClamdError::SizeChanged => WORD_CHANGED,
        ClamdError::Source(_) => WORD_IO,
        ClamdError::Write(kind) | ClamdError::Read(kind) => exchange_word(kind),
        ClamdError::ReplyTooLong | ClamdError::ReplyCut | ClamdError::Clamd | ClamdError::Unrecognised | ClamdError::UnreadableDate => WORD_FAILED,
    }
}


/// Only a whole scan without a finding is a success; a detection stands even when the scan was cut meanwhile.
pub fn verdict_result(verdict: &ScanVerdict, cut: Option<&'static str>) -> Result<(), &'static str> {
    match (verdict, cut) {
        (ScanVerdict::Found(_), _) => Err(WORD_THREAT_FOUND),
        (_, Some(word)) => Err(word),
        (ScanVerdict::Clean, None) => Ok(()),
        (ScanVerdict::Incomplete(_), None) => Err(WORD_SCAN_INCOMPLETE),
        (ScanVerdict::Error(error), None) => Err(error_word(*error)),
    }
}


/// The detection event; the signature is of the client's grammar, the path of the command's, the digest is of the bytes sent.
pub fn malware_line(signature: &str, path: &str, scanned: &Scanned, timestamp: &str, host: Option<&str>) -> String {
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {
                "kind": "alert",
                "category": ["malware"],
                "type": ["info"],
                "action": ACTION_DETECTED,
                "dataset": DATASET_CLAMAV,
            },
            "file": {"path": path, "size": scanned.size, "hash": {"sha256": scanned.sha256}},
            "ostyr": {"malware": {"name": signature}, "scan": {"engine": SCAN_ENGINE}},
        }),
        host,
    )
    .to_string()
}


/// Appends one line within `max_bytes` of the spool; the word of what kept it out.
pub fn append_line(sink: &OutcomeSink, max_bytes: u64, line: String) -> Result<(), &'static str> {
    match append_within(&sink.lock, &sink.spool, &sink.sending, max_bytes, &[line]) {
        Ok(true) => Ok(()),
        Ok(false) => Err(WORD_SPOOL_FULL),
        Err(_) => Err(WORD_APPEND_FAILED),
    }
}


/// The word of a scan that ran; a detection is spooled first, and one that cannot be is `spool_full` or `append_failed`, its finding kept in the audit.
pub fn settle_scanned(env: &AvScanEnv, path: &str, scanned: &Scanned) -> Settled {
    let result = verdict_result(&scanned.verdict, scanned.cut);
    match &scanned.verdict {
        ScanVerdict::Found(signature) => {
            let line = malware_line(signature, path, scanned, &now_text(), env.host.as_deref());
            let share = env.sink.settings.load().max_spool_bytes / SCAN_SPOOL_DIVISOR;
            let digest = &scanned.sha256;
            let size = scanned.size;
            Settled {
                result: append_line(&env.sink, share, line).and(result),
                note: Some(format!("{WORD_THREAT_FOUND} signature={signature} sha256={digest} size={size}")),
                details: Vec::new(),
            }
        }
        ScanVerdict::Incomplete(limit) => Settled {
            result,
            note: Some(format!("{WORD_SCAN_INCOMPLETE} limit={limit}")),
            details: Vec::new(),
        },
        ScanVerdict::Clean | ScanVerdict::Error(_) => Settled {
            result,
            note: result.is_ok().then(|| NO_THREAT_TEXT.to_owned()),
            details: Vec::new(),
        },
    }
}


pub fn refused(failed: &Fault) -> Settled {
    let details = failed
        .errno
        .map(|code| ("errno", code.to_string()))
        .into_iter()
        .chain(failed.magic.map(|magic| ("fs_magic", format!("{magic:x}"))))
        .chain(failed.fs_type.clone().map(|kind| ("fs_type", kind)))
        .collect();
    Settled {
        result: Err(failed.word),
        note: None,
        details,
    }
}


/// The one record of an order: fixed words and numbers, the path through the audit's own escaping, as for a quarantine.
pub fn scan_record(tenant: &str, sequence: u64, path: &str, settled: &Settled) -> NewEntry {
    let (outcome, verdict) = match settled.result {
        Ok(()) => (Outcome::Success, "ok"),
        Err(_) => (Outcome::Failure, "failed"),
    };
    let parameters = std::iter::once(("result", verdict.to_owned()))
        .chain(settled.result.err().map(|word| ("reason", word.to_owned())))
        .chain(settled.details.iter().cloned())
        .chain(std::iter::once(("path", path.to_owned())))
        .collect();
    command_entry(tenant, sequence, "command.av_scan", outcome, settled.note.clone(), parameters)
}


fn audit_logged(env: &AvScanEnv, order: &AvScanOrder, settled: &Settled) {
    (env.audit)(scan_record(&env.tenant, order.sequence, &order.path, settled))
        .inspect_err(|error| tracing::error!(%error, "command audit failed"))
        .ok();
}


/// What the scan thread runs: the scan, its event, the audit record, then the outcome line.
pub fn run_scan_order(env: &AvScanEnv, settings: &ClamavSettings, order: &AvScanOrder) {
    let settled = match scan_file(env, settings, &order.path) {
        Ok(scanned) => settle_scanned(env, &order.path, &scanned),
        Err(failed) => refused(&failed),
    };
    let sequence = order.sequence;
    let word = settled.result.map_or_else(|reason| reason, |()| "ok");
    tracing::info!(sequence, word, "av_scan settled");
    audit_logged(env, order, &settled);
    let sink = &env.sink;
    let kind = CommandKind::AvScan;
    let line = outcome_line(kind, order.key_class, sequence, order.issued_at, settled.result, (sink.now)());
    let whole = sink.settings.load().max_spool_bytes;
    let lost = append_line(sink, whole, line).err();
    lost.iter().for_each(|why| note_lost_outcome(sink, kind_word(kind), sequence, why));
}


/// The slot of an order that may start: the scan is on, the path is a Linux one and no other scan runs.
pub fn admit(env: &AvScanEnv, settings: &ClamavSettings, path: &str) -> Result<SlotGuard, &'static str> {
    if !settings.enabled {
        Err(WORD_AV_DISABLED)
    } else if !valid_agent_path(path) {
        Err(WORD_PATH_FORM)
    } else {
        env.slot
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map(|_free| SlotGuard(Arc::clone(&env.slot)))
            .map_err(|_held| WORD_SCAN_BUSY)
    }
}


/// Moves the order, its settings and the slot into the scan thread; a refused start frees the slot.
fn start_scan(env: &Arc<AvScanEnv>, settings: Arc<ClamavSettings>, order: AvScanOrder, guard: SlotGuard) -> Result<(), &'static str> {
    let worker = Arc::clone(env);
    let job = Box::new(move || {
        run_scan_order(&worker, &settings, &order);
        drop(guard);
    });
    (env.sink.spawn)(AV_SCAN_THREAD, job).map_err(|error| unavailable_fault(&error).word)
}


/// The admin worker's part: takes the slot, starts the scan thread and returns; a refused order is settled here.
pub async fn settle_av_scan(env: &Arc<AvScanEnv>, order: AvScanOrder, ticket: &OutcomeTicket<'_>) {
    let settings = env.settings.load_full();
    let started = admit(env, &settings, &order.path).and_then(|guard| start_scan(env, settings, order.clone(), guard));
    if let Err(word) = started {
        let sequence = order.sequence;
        tracing::warn!(sequence, word, "av_scan refused");
        audit_logged(env, &order, &refused(&fault(word)));
        publish_outcome(ticket, Err(word)).await;
    }
}


/// Waits, for a bounded time, for the scan in flight to be settled at the end of the agent; on a stop the scan is cut first.
pub async fn end_av_scan(env: &AvScanEnv, stopping: bool) {
    env.stop.store(stopping, Ordering::SeqCst);
    let mut polls = 0;
    while env.slot.load(Ordering::SeqCst) && polls < MAX_STOP_POLLS {
        polls += 1;
        tokio::time::sleep(Duration::from_millis(STOP_POLL_MILLIS)).await;
    }
    if env.slot.load(Ordering::SeqCst) {
        tracing::warn!("av_scan still running at the end of the agent, its outcome may be lost");
    }
}
