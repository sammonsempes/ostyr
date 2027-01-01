use crate::types::{NamespaceFn, OpenPidfdFn, PathSwapFn, PollPidfdFn, ReadBootIdFn, ReadProcFn, ReadSelfCgroupFn, SendKillFn};
use agent_command::action::valid_boot_id;
use agent_command::model::{BOOT_ID_LENGTH, MAX_SESSION_ID_BYTES};
use agent_shell::cgroup::{parse_self_cgroup, SESSION_PREFIX};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::fs::{fstat, open, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
use rustix::time::Timespec;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;
use time::OffsetDateTime;


/// The refusal text of a read of something other than a regular file.
pub const NOT_REGULAR_FILE: &str = "not a regular file";


pub const KILL_MODULE: &str = "agent_linux_command";


/// The pid an order carries when the command's pid does not fit an `i32`.
pub const INVALID_PID: i32 = -1;


/// How long the agent waits for a signalled process to be gone.
pub const KILL_WAIT_SECONDS: u64 = 5;


/// The pause between two polls of the pidfd, in milliseconds.
pub const KILL_POLL_MILLIS: u64 = 100;


const MILLIS_PER_SECOND: u64 = 1000;


/// The number of polls of the pidfd after a signal.
pub const KILL_POLLS: u64 = KILL_WAIT_SECONDS * MILLIS_PER_SECOND / KILL_POLL_MILLIS;


/// The inode of the initial pid namespace (`PROC_PID_INIT_INO`).
pub const INIT_PID_NAMESPACE_INODE: u64 = 4_026_531_836;


pub const PID_NAMESPACE_PATH: &str = "/proc/self/ns/pid";


pub const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";


pub const SELF_CGROUP_PATH: &str = "/proc/self/cgroup";


/// `PF_KTHREAD` of `include/linux/sched.h`.
pub const PF_KTHREAD: u64 = 0x0020_0000;


/// The boot id file is 36 characters and a newline.
pub const MAX_BOOT_ID_BYTES: usize = 37;


/// `/proc/<pid>/stat` is a few hundred bytes; `comm` is at most 16.
pub const MAX_STAT_BYTES: usize = 4096;


pub const PATH_MAX: usize = 4096;


/// `0::`, a path of at most `PATH_MAX` bytes and the newline.
pub const MAX_CGROUP_BYTES: usize = PATH_MAX + 4;


const FLAGS_TOKEN: usize = 6;


const START_TICKS_TOKEN: usize = 19;


const SPACE_FOR_SESSION_PATH: usize = 2;


const CGROUP_PREFIX: &[u8] = b"0::";


const STAT_FILE: &str = "stat";


const CGROUP_FILE: &str = "cgroup";


pub const WORD_KILLED: &str = "killed";


pub const WORD_NOT_EXITED: &str = "signalled_not_exited";


pub const WORD_INVALID_PID: &str = "invalid_pid";


pub const WORD_PROTECTED_PID: &str = "protected_pid";


pub const WORD_BOOT_UNKNOWN: &str = "boot_id_unknown";


pub const WORD_BOOT_CHANGED: &str = "boot_changed";


pub const WORD_NAMESPACE: &str = "not_initial_pid_namespace";


pub const WORD_NO_PROCESS: &str = "no_such_process";


pub const WORD_NOT_A_PROCESS: &str = "not_a_process";


pub const WORD_PIDFD_UNSUPPORTED: &str = "pidfd_unsupported";


pub const WORD_PIDFD_FAILED: &str = "pidfd_failed";


pub const WORD_STAT_UNREADABLE: &str = "stat_unreadable";


pub const WORD_GONE: &str = "gone_before";


pub const WORD_CGROUP_UNKNOWN: &str = "cgroup_unknown";


pub const WORD_WAIT_FAILED: &str = "wait_failed";


pub const WORD_KERNEL_THREAD: &str = "kernel_thread";


pub const WORD_AGENT_PROCESS: &str = "agent_process";


pub const WORD_CHANGED: &str = "process_changed";


pub const WORD_SIGNAL_FAILED: &str = "signal_failed";


pub const NOTE_NAME_TOO_LONG: &str = "name_too_long";


/// What a kill refuses on: a fixed word and, when a system call failed, its errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub word: &'static str,
    pub errno: Option<i32>,
}


/// What the process looked like when read, for the audit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KillNotes {
    pub start_ticks: Option<u64>,
    pub cgroup: Option<&'static str>,
}


/// The target of one kill as the command named it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KillTarget {
    pub pid: i32,
    pub start_ticks: u64,
    pub boot_id: [u8; BOOT_ID_LENGTH],
}


/// The injected system calls and the agent's own cgroup (none: unknown, every kill is refused).
pub struct KillEnv {
    pub read_boot_id: ReadBootIdFn,
    pub namespace: NamespaceFn,
    pub open: OpenPidfdFn,
    pub read_proc: ReadProcFn,
    pub readable: PollPidfdFn,
    pub send: SendKillFn,
    pub own_cgroup: Option<String>,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatFields {
    pub flags: u64,
    pub start_ticks: u64,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcError {
    Gone,
    NameTooLong,
    Unreadable,
}


pub fn refusal(word: &'static str) -> Refusal {
    Refusal { word, errno: None }
}


pub fn refusal_with(word: &'static str, errno: Errno) -> Refusal {
    Refusal {
        word,
        errno: Some(errno.raw_os_error()),
    }
}


/// Reads at most `cap` + 1 bytes of a regular file: anchored with `O_PATH | O_NOFOLLOW` and judged by `fstat` before any read `open`, then reopened and checked to be the anchored file.
pub fn read_capped(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    read_capped_between(path, cap, no_swap)
}


pub fn no_swap(_path: &Path) -> io::Result<()> {
    Ok(())
}


/// `read_capped` with a step run between the anchor and the reopen; a test double swaps the file there.
pub fn read_capped_between(path: &Path, cap: usize, between: PathSwapFn) -> io::Result<Vec<u8>> {
    let anchor = open(path, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).map_err(io::Error::from)?;
    let stat = fstat(&anchor).map_err(io::Error::from)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        Err(io::Error::new(io::ErrorKind::InvalidInput, NOT_REGULAR_FILE))
    } else {
        between(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)?;
        let reopened = file.metadata()?;
        same_file((stat.st_dev, stat.st_ino), (reopened.dev(), reopened.ino()))?;
        let mut bytes = Vec::new();
        file.take(cap as u64 + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}


/// The handle reopened by path must be the file the anchor pinned.
pub fn same_file(anchor: (u64, u64), reopened: (u64, u64)) -> io::Result<()> {
    (anchor == reopened)
        .then_some(())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, NOT_REGULAR_FILE))
}


pub fn read_boot_id_file(cap: usize) -> io::Result<Vec<u8>> {
    read_capped(Path::new(BOOT_ID_PATH), cap)
}


pub fn read_proc_file(pid: Pid, name: &str, cap: usize) -> io::Result<Vec<u8>> {
    read_capped(&Path::new("/proc").join(pid.as_raw_nonzero().to_string()).join(name), cap)
}


pub fn read_self_cgroup_file() -> io::Result<Vec<u8>> {
    read_capped(Path::new(SELF_CGROUP_PATH), MAX_CGROUP_BYTES)
}


pub fn pid_namespace_inode() -> io::Result<u64> {
    Ok(std::fs::metadata(PID_NAMESPACE_PATH)?.ino())
}


pub fn open_pidfd(pid: Pid) -> Result<OwnedFd, Errno> {
    pidfd_open(pid, PidfdFlags::empty())
}


pub fn send_kill(pidfd: &OwnedFd) -> Result<(), Errno> {
    pidfd_send_signal(pidfd, Signal::KILL)
}


/// True when the pidfd is readable now: the process has exited, a zombie included.
pub fn pidfd_readable(pidfd: &OwnedFd) -> Result<bool, Errno> {
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    let ready = poll(&mut fds, Some(&Timespec { tv_sec: 0, tv_nsec: 0 }))?;
    Ok(ready > 0)
}


/// The production system calls with the agent's own cgroup read once.
pub fn production_kill_env(read_self_cgroup: ReadSelfCgroupFn) -> KillEnv {
    KillEnv {
        read_boot_id: read_boot_id_file,
        namespace: pid_namespace_inode,
        open: open_pidfd,
        read_proc: read_proc_file,
        readable: Box::new(pidfd_readable),
        send: send_kill,
        own_cgroup: load_own_cgroup(read_self_cgroup),
    }
}


/// The agent's own cgroup path, none (logged) when unreadable, not a single `0::` line, or too long for a session path below it.
pub fn load_own_cgroup(read: ReadSelfCgroupFn) -> Option<String> {
    let loaded = read()
        .map_err(|error| error.to_string())
        .and_then(|bytes| String::from_utf8(bytes).map_err(|_not_utf8| "not UTF-8".to_owned()))
        .and_then(|text| parse_self_cgroup(&text).map_err(|error| error.to_string()))
        .and_then(|path| {
            if path.len() + SESSION_PREFIX.len() + MAX_SESSION_ID_BYTES + SPACE_FOR_SESSION_PATH < PATH_MAX {
                Ok(path)
            } else {
                Err("too long for a session path".to_owned())
            }
        });
    loaded
        .inspect_err(|reason| tracing::warn!(reason, "own cgroup unknown, every kill is refused"))
        .ok()
}


/// The pid of an order: below zero is an unconvertible pid, 0 and 1 are protected.
pub fn checked_pid(pid: i32) -> Result<Pid, Refusal> {
    if pid < 0 {
        Err(refusal(WORD_INVALID_PID))
    } else {
        Pid::from_raw(pid)
            .filter(|candidate| *candidate != Pid::INIT)
            .ok_or(refusal(WORD_PROTECTED_PID))
    }
}


/// The host boot id equals the command's; a read failure, an over-long file or a bad form is unknown.
pub fn check_boot_id(env: &KillEnv, expected: &[u8; BOOT_ID_LENGTH]) -> Result<(), Refusal> {
    let bytes = (env.read_boot_id)(MAX_BOOT_ID_BYTES)
        .ok()
        .filter(|read| read.len() <= MAX_BOOT_ID_BYTES)
        .ok_or(refusal(WORD_BOOT_UNKNOWN))?;
    let text = std::str::from_utf8(bytes.strip_suffix(b"\n").unwrap_or(&bytes))
        .ok()
        .filter(|candidate| valid_boot_id(candidate))
        .ok_or(refusal(WORD_BOOT_UNKNOWN))?;
    if text.as_bytes() == expected {
        Ok(())
    } else {
        Err(refusal(WORD_BOOT_CHANGED))
    }
}


pub fn check_namespace(env: &KillEnv) -> Result<(), Refusal> {
    match (env.namespace)() {
        Ok(INIT_PID_NAMESPACE_INODE) => Ok(()),
        Ok(_) | Err(_) => Err(refusal(WORD_NAMESPACE)),
    }
}


pub fn open_target(env: &KillEnv, pid: Pid) -> Result<OwnedFd, Refusal> {
    (env.open)(pid).map_err(|errno| match errno {
        Errno::SRCH => refusal(WORD_NO_PROCESS),
        Errno::INVAL | Errno::NOENT => refusal(WORD_NOT_A_PROCESS),
        Errno::NOSYS => refusal(WORD_PIDFD_UNSUPPORTED),
        other => refusal_with(WORD_PIDFD_FAILED, other),
    })
}


pub fn classify(error: &io::Error) -> ProcError {
    match error.raw_os_error() {
        Some(code) if code == Errno::NOENT.raw_os_error() || code == Errno::SRCH.raw_os_error() => ProcError::Gone,
        Some(code) if code == Errno::NAMETOOLONG.raw_os_error() => ProcError::NameTooLong,
        _ => ProcError::Unreadable,
    }
}


/// One capped read of a `/proc/<pid>` file; more than `cap` bytes is unreadable.
pub fn fetch(env: &KillEnv, pid: Pid, name: &str, cap: usize) -> Result<Vec<u8>, ProcError> {
    let bytes = (env.read_proc)(pid, name, cap).map_err(|error| classify(&error))?;
    if bytes.len() > cap {
        Err(ProcError::Unreadable)
    } else {
        Ok(bytes)
    }
}


/// The `flags` and `starttime` fields, counted after the last `)` of the bytes so a `comm` holding `)` or non-UTF-8 never moves them.
pub fn parse_stat(bytes: &[u8]) -> Option<StatFields> {
    let after = bytes.iter().rposition(|byte| *byte == b')').and_then(|index| bytes.get(index + 1..))?;
    let mut tokens = std::str::from_utf8(after).ok()?.split_ascii_whitespace();
    let flags = tokens.nth(FLAGS_TOKEN)?.parse().ok()?;
    let start_ticks = tokens.nth(START_TICKS_TOKEN - FLAGS_TOKEN - 1)?.parse().ok()?;
    Some(StatFields { flags, start_ticks })
}


pub fn read_stat(env: &KillEnv, pid: Pid) -> Result<StatFields, Refusal> {
    let bytes = fetch(env, pid, STAT_FILE, MAX_STAT_BYTES).map_err(|error| match error {
        ProcError::Gone => refusal(WORD_GONE),
        ProcError::NameTooLong | ProcError::Unreadable => refusal(WORD_STAT_UNREADABLE),
    })?;
    parse_stat(&bytes).ok_or(refusal(WORD_STAT_UNREADABLE))
}


/// The path of the one `0::` line, none when the file is not exactly that.
pub fn parse_cgroup(bytes: &[u8]) -> Option<&[u8]> {
    let path = bytes.strip_suffix(b"\n")?.strip_prefix(CGROUP_PREFIX)?;
    if path.starts_with(b"/") && !path.contains(&b'\n') {
        Some(path)
    } else {
        None
    }
}


/// The target's cgroup path; none when the kernel says the name is too long (outside the agent's subtree, noted).
pub fn read_cgroup(env: &KillEnv, pid: Pid, notes: &mut KillNotes) -> Result<Option<Vec<u8>>, Refusal> {
    match fetch(env, pid, CGROUP_FILE, MAX_CGROUP_BYTES) {
        Ok(bytes) => parse_cgroup(&bytes).map(|path| Some(path.to_vec())).ok_or(refusal(WORD_CGROUP_UNKNOWN)),
        Err(ProcError::NameTooLong) => {
            notes.cgroup = Some(NOTE_NAME_TOO_LONG);
            Ok(None)
        }
        Err(ProcError::Gone) => Err(refusal(WORD_GONE)),
        Err(ProcError::Unreadable) => Err(refusal(WORD_CGROUP_UNKNOWN)),
    }
}


pub fn components(path: &[u8]) -> Vec<&[u8]> {
    path.split(|byte| *byte == b'/').filter(|component| !component.is_empty()).collect()
}


/// True when `path` is `own` or below it, compared by `/` component as bytes.
pub fn within(path: &[u8], own: &[u8]) -> bool {
    components(path).starts_with(&components(own))
}


pub fn ensure_running(env: &KillEnv, pidfd: &OwnedFd) -> Result<(), Refusal> {
    match (env.readable)(pidfd) {
        Ok(false) => Ok(()),
        Ok(true) => Err(refusal(WORD_GONE)),
        Err(errno) => Err(refusal_with(WORD_WAIT_FAILED, errno)),
    }
}


/// The judgement of a target that was read from the pidfd's own process: kernel thread, the agent's cgroup, a changed start time.
pub fn judge(env: &KillEnv, stat: &StatFields, cgroup: Option<&[u8]>, expected_ticks: u64) -> Result<(), Refusal> {
    if stat.flags & PF_KTHREAD != 0 {
        Err(refusal(WORD_KERNEL_THREAD))
    } else {
        let own = env.own_cgroup.as_deref().ok_or(refusal(WORD_CGROUP_UNKNOWN))?;
        if cgroup.is_some_and(|path| within(path, own.as_bytes())) {
            Err(refusal(WORD_AGENT_PROCESS))
        } else if stat.start_ticks != expected_ticks {
            Err(refusal(WORD_CHANGED))
        } else {
            Ok(())
        }
    }
}


/// Polls the pidfd at most `KILL_POLLS` times, pausing between polls, never blocking the runtime; false when it never became readable.
pub async fn exited_within(env: &KillEnv, pidfd: &OwnedFd) -> Result<bool, Refusal> {
    let mut exited = false;
    let mut polls = 0;
    while !exited && polls < KILL_POLLS {
        exited = (env.readable)(pidfd).map_err(|errno| refusal_with(WORD_WAIT_FAILED, errno))?;
        polls += 1;
        if !exited && polls < KILL_POLLS {
            tokio::time::sleep(Duration::from_millis(KILL_POLL_MILLIS)).await;
        }
    }
    Ok(exited)
}


/// Sends SIGKILL through the pidfd and waits for the exit; `killed` only when the pidfd was seen readable.
pub async fn deliver(env: &KillEnv, pidfd: OwnedFd) -> Result<&'static str, Refusal> {
    (env.send)(&pidfd).map_err(|errno| match errno {
        Errno::SRCH => refusal(WORD_GONE),
        other => refusal_with(WORD_SIGNAL_FAILED, other),
    })?;
    let exited = exited_within(env, &pidfd).await?;
    Ok(if exited { WORD_KILLED } else { WORD_NOT_EXITED })
}


/// The whole kill, in the prescribed order; the first refusal ends it.
pub async fn attempt(env: &KillEnv, target: &KillTarget, notes: &mut KillNotes) -> Result<&'static str, Refusal> {
    let pid = checked_pid(target.pid)?;
    check_boot_id(env, &target.boot_id)?;
    check_namespace(env)?;
    let pidfd = open_target(env, pid)?;
    let stat = read_stat(env, pid)?;
    notes.start_ticks = Some(stat.start_ticks);
    let cgroup = read_cgroup(env, pid, notes)?;
    ensure_running(env, &pidfd)?;
    judge(env, &stat, cgroup.as_deref(), target.start_ticks)?;
    deliver(env, pidfd).await
}


/// The audit record of one kill: success only for `killed`, the pid as justification, fixed words and numbers only.
pub fn kill_entry(tenant: &str, sequence: u64, target: &KillTarget, result: &Result<&'static str, Refusal>, notes: &KillNotes) -> NewEntry {
    let (outcome, word, errno) = match result {
        Ok(WORD_KILLED) => (Outcome::Success, WORD_KILLED, None),
        Ok(other) => (Outcome::Failure, *other, None),
        Err(refused) => (Outcome::Failure, refused.word, refused.errno),
    };
    let result_word = if outcome == Outcome::Success { WORD_KILLED } else { "failed" };
    let reason = (outcome != Outcome::Success).then_some(word);
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: KILL_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: KILL_MODULE.to_owned(),
        action: "command.kill".to_owned(),
        target: format!("sequence {sequence}"),
        outcome,
        request_id: format!("command-kill-{sequence}"),
        justification: Some(target.pid.to_string()),
        parameters: std::iter::once(("result", result_word.to_owned()))
            .chain(reason.map(|fixed| ("reason", fixed.to_owned())))
            .chain(notes.start_ticks.map(|ticks| ("start_ticks", ticks.to_string())))
            .chain(notes.cgroup.map(|note| ("cgroup", note.to_owned())))
            .chain(errno.map(|code| ("errno", code.to_string())))
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    }
}
