//! Runs one request in a child under address-space and stack limits, with a total deadline and a bounded reply; the rules are in the crate notes.

use crate::error::ChildError;
use crate::request::{encode_frame, Reply, Request};
use core_config::trusted_program::open_trusted_program;
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::process::{geteuid, kill_process_group, waitid, Pid, Signal, WaitId, WaitIdOptions};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::ops::ControlFlow;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tracing::{debug, warn};
use zeroize::Zeroizing;


pub const CHILD_ARGUMENT: &str = "--ostyr-ad-export-child";


pub const PRLIMIT_PROGRAM: &str = "/usr/bin/prlimit";


pub const CHILD_AS_BYTES: u64 = 268_435_456;


pub const CHILD_STACK_BYTES: u64 = 8_388_608;


pub const REPLY_MAX_BYTES: usize = 1_048_576;


pub const DEADLINE_MILLIS: u64 = 60_000;


pub const READ_CHUNK_BYTES: usize = 8_192;


pub const EXIT_POLL_MILLIS: u64 = 10;


pub const PROC_STATUS: &str = "/proc/self/status";


pub const MAX_STATUS_BYTES: u64 = 1_048_576;


pub const SIGCHLD_NUMBER: u32 = 17;


pub const HEX_RADIX: u32 = 16;


const SIGIGN_PREFIX: &str = "SigIgn:";


const NEW_PROCESS_GROUP: i32 = 0;


const PROFILE_VARIABLE: &str = "LLVM_PROFILE_FILE";


/// The total deadline of one child (spawn to reap) and the most reply bytes read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub deadline: Duration,
    pub reply_bytes: usize,
}


impl Default for Limits {
    fn default() -> Self {
        Self {
            deadline: Duration::from_millis(DEADLINE_MILLIS),
            reply_bytes: REPLY_MAX_BYTES,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Isolation {
    pub prlimit: PathBuf,
    pub program: PathBuf,
}


/// Owns a running child: dropping it unreaped kills its process group and the child and reaps it.
#[derive(Debug)]
pub struct ChildGuard {
    pub child: Child,
    pub reaped: bool,
    pub writer: Option<JoinHandle<()>>,
}


impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !self.reaped {
            let status = reap(self);
            let outcome = format!("{:?}", status.as_ref().err().map(io::Error::kind));
            debug!(outcome, "a child was reaped on drop");
        }
    }
}


/// The production isolation: `/usr/bin/prlimit` and the running executable.
pub fn default_isolation() -> Result<Isolation, ChildError> {
    default_isolation_from(std::env::current_exe())
}


/// `default_isolation` with the executable path injected, so a failing lookup is testable.
pub fn default_isolation_from(current: io::Result<PathBuf>) -> Result<Isolation, ChildError> {
    let program = current.or(Err(ChildError::Program))?;
    Ok(Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program,
    })
}


pub fn check_programs(isolation: &Isolation) -> Result<(), ChildError> {
    let uid = geteuid().as_raw();
    let prlimit = open_trusted_program(&isolation.prlimit, uid).map(|_handle| ());
    let program = open_trusted_program(&isolation.program, uid).map(|_handle| ());
    prlimit.and(program).map_err(|error| {
        let reason = error.to_string();
        warn!(reason, "an isolation program is not trusted");
        ChildError::Program
    })
}


/// `prlimit --as=N --stack=N --core=0 -- <program> <child argument>`: the limits bind from the first instruction, no `pre_exec`.
pub fn child_command(isolation: &Isolation) -> Command {
    let mut command = Command::new(&isolation.prlimit);
    command
        .arg(format!("--as={CHILD_AS_BYTES}"))
        .arg(format!("--stack={CHILD_STACK_BYTES}"))
        .arg("--core=0")
        .arg("--")
        .arg(&isolation.program)
        .arg(CHILD_ARGUMENT);
    command
}


/// Kills the child's process group while the leader is still unreaped (a zombie keeps its pgid), then the leader, then reaps it.
pub fn reap(guard: &mut ChildGuard) -> io::Result<ExitStatus> {
    let group = kill_process_group(Pid::from_child(&guard.child), Signal::KILL);
    let group_outcome = format!("{group:?}");
    debug!(group_outcome, "the child group was swept");
    let killed = guard.child.kill();
    let kill_outcome = format!("{:?}", killed.as_ref().err().map(io::Error::kind));
    debug!(kill_outcome, "the child was killed");
    let waited = guard.child.wait();
    guard.reaped = true;
    guard.writer.take().into_iter().for_each(|writer| {
        let panicked = writer.join().is_err();
        debug!(panicked, "the request writer ended");
    });
    waited
}


fn write_frame(pipe: &mut dyn Write, frame: &[u8]) {
    let written = pipe.write_all(frame);
    let outcome = format!("{:?}", written.as_ref().err().map(io::Error::kind));
    debug!(outcome, "the request was written");
}


/// Starts the child with the frame on its stdin only, written by a thread so a child that never reads cannot block the caller (the kill ends the write).
pub fn spawn_child(isolation: &Isolation, frame: &[u8]) -> Result<(ChildGuard, Option<ChildStdout>), ChildError> {
    check_programs(isolation)?;
    let profile: Option<(OsString, OsString)> = std::env::var_os(PROFILE_VARIABLE).map(|value| (OsString::from(PROFILE_VARIABLE), value));
    let mut command = child_command(isolation);
    command
        .env_clear()
        .envs(profile)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(NEW_PROCESS_GROUP);
    let mut child = command.spawn().map_err(|error| {
        let kind = format!("{:?}", error.kind());
        warn!(kind, "the child did not start");
        ChildError::Failed
    })?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let owned = Zeroizing::new(frame.to_vec());
    let writer = stdin.map(|mut pipe| thread::spawn(move || write_frame(&mut pipe, &owned)));
    let guard = ChildGuard {
        child,
        reaped: false,
        writer,
    };
    Ok((guard, stdout))
}


fn readable(pipe: &ChildStdout, remaining: Duration) -> bool {
    let timeout = Timespec {
        tv_sec: remaining.as_secs() as i64,
        tv_nsec: i64::from(remaining.subsec_nanos()),
    };
    let mut fds = [PollFd::new(pipe, PollFlags::IN)];
    let ready = poll(&mut fds, Some(&timeout));
    let outcome = format!("{:?}", ready.as_ref().err());
    debug!(outcome, "the child output was polled");
    ready.unwrap_or(0) > 0
}


fn read_chunk(pipe: &mut ChildStdout, chunk: &mut [u8]) -> usize {
    let read = pipe.read(chunk);
    let outcome = format!("{:?}", read.as_ref().err().map(io::Error::kind));
    debug!(outcome, "the child output was read");
    read.unwrap_or(0)
}


fn read_step(pipe: &mut ChildStdout, deadline: Instant, buffers: (&mut Vec<u8>, &mut [u8]), cap: usize) -> ControlFlow<Result<(), ChildError>> {
    let (bytes, chunk) = buffers;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        ControlFlow::Break(Err(ChildError::Timeout))
    } else if !readable(pipe, remaining) {
        ControlFlow::Continue(())
    } else {
        let count = read_chunk(pipe, chunk);
        bytes.extend(chunk.iter().take(count));
        if count == 0 {
            ControlFlow::Break(Ok(()))
        } else if bytes.len() > cap {
            ControlFlow::Break(Err(ChildError::Failed))
        } else {
            ControlFlow::Continue(())
        }
    }
}


/// Reads to end of file, at most `cap` bytes (the child is not read past `cap` plus one chunk), before `deadline`.
pub fn read_to_end_capped(pipe: &mut ChildStdout, deadline: Instant, cap: usize) -> Result<Vec<u8>, ChildError> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    (0..=cap)
        .try_for_each(|_| read_step(pipe, deadline, (&mut bytes, &mut chunk), cap))
        .break_value()
        .unwrap_or(Err(ChildError::Failed))
        .map(|()| bytes)
}


fn exited_or_sleep(pid: Pid) -> bool {
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    let state = waitid(WaitId::Pid(pid), options);
    let outcome = format!("{:?}", state.as_ref().err());
    debug!(outcome, "the child exit was polled");
    let exited = matches!(state, Ok(Some(_)));
    if !exited {
        thread::sleep(Duration::from_millis(EXIT_POLL_MILLIS));
    }
    exited
}


/// Waits for the exit without reaping (the zombie keeps its pid and group); `Timeout` when the child still runs at `deadline`.
pub fn await_exit(guard: &ChildGuard, deadline: Instant) -> Result<(), ChildError> {
    let pid = Pid::from_child(&guard.child);
    let remaining = deadline.saturating_duration_since(Instant::now());
    let polls = remaining.as_millis() as u64 / EXIT_POLL_MILLIS + 1;
    (0..polls).any(|_| exited_or_sleep(pid)).then_some(()).ok_or(ChildError::Timeout)
}


/// A reply that is not one JSON `Reply` is `Failed`; only the error's category, line and column are logged.
pub fn parse_reply(bytes: &[u8]) -> Result<Reply, ChildError> {
    serde_json::from_slice(bytes).map_err(|error| {
        let detail = format!("{:?} line {} column {}", error.classify(), error.line(), error.column());
        warn!(detail, "the child reply is not a reply");
        ChildError::Failed
    })
}


/// A clean exit; a signal, a non-zero exit or a missing status is `Failed`.
pub fn exit_clean(exit: io::Result<ExitStatus>) -> Result<(), ChildError> {
    let status = exit.map_err(|error| {
        let kind = format!("{:?}", error.kind());
        warn!(kind, "the child could not be reaped");
        ChildError::Failed
    })?;
    status.success().then_some(()).ok_or(ChildError::Failed)
}


/// The verdict on a reaped child: a clean exit with a parsable reply, else `Failed` (signal, non-zero exit, no status, garbage).
pub fn decide(exit: io::Result<ExitStatus>, bytes: &[u8]) -> Result<Reply, ChildError> {
    exit_clean(exit)?;
    parse_reply(bytes)
}


/// True when the `SigIgn` mask of the status file at `status` has SIGCHLD set; a file or mask that cannot be read is `Unwaitable`.
pub fn sigchld_ignored(status: &Path) -> Result<bool, ChildError> {
    let mut text = String::new();
    File::open(status)
        .and_then(|file| file.take(MAX_STATUS_BYTES).read_to_string(&mut text))
        .or(Err(ChildError::Unwaitable))?;
    let mask = text
        .lines()
        .find_map(|line| line.strip_prefix(SIGIGN_PREFIX))
        .ok_or(ChildError::Unwaitable)?;
    let bits = u64::from_str_radix(mask.trim(), HEX_RADIX).or(Err(ChildError::Unwaitable))?;
    Ok(bits & (1 << (SIGCHLD_NUMBER - 1)) != 0)
}


/// Refuses to run when SIGCHLD is ignored: the kernel would reap the leader and `reap` would signal a group that may be reused.
pub fn require_waitable(status: &Path) -> Result<(), ChildError> {
    let ignored = sigchld_ignored(status)?;
    debug!(ignored, "the SIGCHLD disposition was read");
    (!ignored).then_some(()).ok_or(ChildError::Unwaitable)
}


/// Runs one frame in a child: the outcome is a reply, `Failed`, `Timeout` or `Program`; the child is always killed and reaped before returning.
pub fn run_frame(isolation: &Isolation, limits: &Limits, frame: &[u8]) -> Result<Reply, ChildError> {
    run_frame_with(Path::new(PROC_STATUS), isolation, limits, frame)
}


/// `run_frame` with the status file that tells whether SIGCHLD is ignored injected.
pub fn run_frame_with(status: &Path, isolation: &Isolation, limits: &Limits, frame: &[u8]) -> Result<Reply, ChildError> {
    run_bytes_with(status, isolation, limits, frame).and_then(|bytes| parse_reply(&bytes))
}


/// Runs one frame in a child and returns everything it wrote (at most `limits.reply_bytes`) after a clean exit.
pub fn run_frame_bytes(isolation: &Isolation, limits: &Limits, frame: &[u8]) -> Result<Vec<u8>, ChildError> {
    run_bytes_with(Path::new(PROC_STATUS), isolation, limits, frame)
}


pub fn run_bytes_with(status: &Path, isolation: &Isolation, limits: &Limits, frame: &[u8]) -> Result<Vec<u8>, ChildError> {
    require_waitable(status)?;
    let deadline = Instant::now() + limits.deadline;
    let (mut guard, stdout) = spawn_child(isolation, frame)?;
    let outcome = stdout
        .into_iter()
        .map(|mut pipe| read_to_end_capped(&mut pipe, deadline, limits.reply_bytes))
        .next()
        .unwrap_or(Err(ChildError::Failed))
        .and_then(|bytes| await_exit(&guard, deadline).map(|()| bytes));
    let exit = reap(&mut guard);
    outcome.and_then(|bytes| exit_clean(exit).map(|()| bytes))
}


/// One request in, one reply out, run by a child under the address-space and stack limits.
pub fn run_isolated(isolation: &Isolation, limits: &Limits, request: &Request) -> Result<Reply, ChildError> {
    let frame = encode_frame(request, serde_json::to_vec)?;
    run_frame(isolation, limits, &frame)
}
