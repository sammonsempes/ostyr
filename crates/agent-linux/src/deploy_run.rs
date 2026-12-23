//! Runs one step of a software deployment: a judged program, its exit code, a bounded capture, and no kill at the cap of a mutating step.
use crate::error::DeployRunError;
use crate::osquery::check_file;
use crate::policy_change::monotonic_millis;
use crate::trusted::ROOT_UID;
use crate::types::{KillFn, PolicyClockFn};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
use secrecy::SecretSlice;
use std::ffi::OsString;
use std::io::{self, ErrorKind, PipeReader, Read};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;


/// Deadline of the package manager run that installs.
pub const DEPLOY_INSTALL_SECONDS: u64 = 900;


/// How long apt itself waits for the dpkg lock.
pub const APT_LOCK_TIMEOUT_SECONDS: u64 = 120;


/// Deadline of a run that only reads.
pub const PROBE_DEADLINE_SECONDS: u64 = 30;


/// How long the pipe is still read once the child has exited.
pub const DRAIN_GRACE_SECONDS: u64 = 5;


pub const PROBE_CAP_BYTES: usize = 65_536;


pub const MUTATING_CAP_BYTES: usize = 65_536;


const MILLIS_PER_SECOND: u64 = 1_000;


const DRAIN_GRACE_MILLIS: u64 = DRAIN_GRACE_SECONDS * MILLIS_PER_SECOND;


const READ_CHUNK_BYTES: usize = 65_536;


/// The longest wait for output before the child and the clock are looked at again.
const WAIT_SLICE: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 20_000_000,
};


/// Far more steps than any deadline allows; reaching it ends the run as a deadline.
const MAX_STEPS: u64 = 1 << 40;


/// One command: a program path fixed at compile time, never a setting nor a `PATH` search, and everything the child is given.
#[derive(Clone, Debug)]
pub struct DeploySpec {
    pub program: &'static str,
    pub arguments: Vec<OsString>,
    pub environment: &'static [(&'static str, &'static str)],
    pub directory: PathBuf,
    pub deadline: Duration,
}


/// What happens at the cap: a probe is killed and refused, a mutating step keeps its first bytes and runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    Probe(usize),
    Mutating(usize),
}


/// The child's own exit code and the head of its output; `Debug` hides the bytes. With `pipe_held` the output may be cut short.
#[derive(Debug)]
pub struct StepResult {
    pub exit: i32,
    pub head: SecretSlice<u8>,
    pub dropped: u64,
    pub pipe_held: bool,
}


/// What a test replaces: the group kill, the monotonic clock in milliseconds and the owner the program must have.
pub struct DeployRunEnv {
    pub kill: KillFn,
    pub clock: PolicyClockFn,
    pub trusted_uid: u32,
}


/// The output read so far; `open` until the end of the pipe.
#[derive(Clone, PartialEq, Eq)]
pub struct Capture {
    pub head: Vec<u8>,
    pub dropped: u64,
    pub open: bool,
}


/// Why the reading of a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepEnd {
    Exited { pipe_held: bool },
    Deadline,
    TooLarge,
}


/// The production runner: the real monotonic clock, a program owned by root.
pub fn run_deploy_step(spec: &DeploySpec, mode: CaptureMode, kill: KillFn) -> Result<StepResult, DeployRunError> {
    let env = DeployRunEnv {
        kill,
        clock: Box::new(monotonic_millis),
        trusted_uid: ROOT_UID,
    };
    run_deploy_step_with(spec, mode, &env)
}


/// Judges the program, starts the clock, runs it in its own process group, reads until the child ends, then kills what is left of the group and reaps last.
pub fn run_deploy_step_with(spec: &DeploySpec, mode: CaptureMode, env: &DeployRunEnv) -> Result<StepResult, DeployRunError> {
    check_file(Path::new(spec.program), env.trusted_uid).map_err(DeployRunError::Program)?;
    let started = (env.clock)();
    let (mut child, mut reader) = spawn_step(spec)?;
    let group = Pid::from_child(&child);
    let (end, capture) = follow(group, &mut reader, mode, started, spec.deadline, &env.clock);
    let status = end_group(&mut child, group, env.kill)?;
    match end {
        StepEnd::Deadline => Err(DeployRunError::Deadline),
        StepEnd::TooLarge => Err(DeployRunError::TooLarge(cap_of(mode))),
        StepEnd::Exited { pipe_held } => step_result(status, capture, pipe_held),
    }
}


pub fn cap_of(mode: CaptureMode) -> usize {
    match mode {
        CaptureMode::Probe(cap) | CaptureMode::Mutating(cap) => cap,
    }
}


pub fn pipe_error(error: io::Error) -> DeployRunError {
    DeployRunError::Pipe(error.kind())
}


pub fn wait_error(error: io::Error) -> DeployRunError {
    DeployRunError::Wait(error.kind())
}


/// Starts the child with exactly the environment and directory of the spec, its two outputs on one pipe; no write end stays in this process.
fn spawn_step(spec: &DeploySpec) -> Result<(Child, PipeReader), DeployRunError> {
    let (reader, output) = io::pipe().map_err(pipe_error)?;
    let errors = output.try_clone().map_err(pipe_error)?;
    let child = Command::new(spec.program)
        .args(&spec.arguments)
        .env_clear()
        .envs(spec.environment.iter().copied())
        .current_dir(&spec.directory)
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(errors)
        .process_group(0)
        .spawn()
        .map_err(|error| DeployRunError::Spawn(error.kind()))?;
    Ok((child, reader))
}


/// Reads the pipe and watches the child together until `end_of_step` decides; the child is never reaped here.
fn follow(child: Pid, reader: &mut PipeReader, mode: CaptureMode, started: u64, deadline: Duration, clock: &PolicyClockFn) -> (StepEnd, Capture) {
    let limit = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX);
    let mut buffer = vec![0; READ_CHUNK_BYTES];
    let mut exited_at = None;
    let mut capture = Capture {
        head: Vec::new(),
        dropped: 0,
        open: true,
    };
    let end = (0..MAX_STEPS)
        .find_map(|_| {
            if output_waits(reader, capture.open) {
                let read = reader.read(&mut buffer);
                take_read(&mut capture, cap_of(mode), &buffer, read);
            }
            let now = clock();
            exited_at = exited_at.or_else(|| has_exited(child).then_some(now));
            let since_exit = exited_at.map(|at| now.saturating_sub(at));
            end_of_step(mode, &capture, now.saturating_sub(started), since_exit, limit)
        })
        .unwrap_or(StepEnd::Deadline);
    (end, capture)
}


/// Waits at most `WAIT_SLICE` for output or the end of the pipe; once the pipe has ended it only waits.
pub fn output_waits(reader: &PipeReader, open: bool) -> bool {
    let mut watched: Vec<PollFd<'_>> = open.then(|| PollFd::new(reader, PollFlags::IN)).into_iter().collect();
    is_ready(poll(&mut watched, Some(&WAIT_SLICE)))
}


/// True when the poll found something; an interrupted one is only looked at again.
pub fn is_ready(polled: Result<usize, Errno>) -> bool {
    polled
        .inspect_err(|errno| tracing::debug!(%errno, "deploy output wait interrupted"))
        .is_ok_and(|count| count > 0)
}


/// Books one read: the end of the pipe, bytes, an interrupted read (tried again) or a failed one, which ends the capture and never the child.
pub fn take_read(capture: &mut Capture, cap: usize, buffer: &[u8], read: io::Result<usize>) {
    match read {
        Ok(0) => capture.open = false,
        Ok(count) => keep_head(capture, cap, buffer.get(..count).unwrap_or(buffer)),
        Err(error) if error.kind() == ErrorKind::Interrupted => {}
        Err(error) => {
            tracing::warn!(kind = ?error.kind(), "deploy output lost");
            capture.open = false;
        }
    }
}


/// Keeps the bytes that fit under the cap and counts the others.
fn keep_head(capture: &mut Capture, cap: usize, bytes: &[u8]) {
    let room = cap.saturating_sub(capture.head.len()).min(bytes.len());
    capture.head.extend(bytes.iter().take(room));
    let dropped = u64::try_from(bytes.len() - room).unwrap_or(u64::MAX);
    capture.dropped = capture.dropped.saturating_add(dropped);
}


/// True once the child has ended; `WNOWAIT` leaves it a zombie, so its group number stays reserved.
fn has_exited(child: Pid) -> bool {
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    !matches!(waitid(WaitId::Pid(child), options), Ok(None))
}


/// Decides after each look, in milliseconds: a probe over its cap, an ended child (pipe ended, or grace spent), then the deadline of a child still running.
pub fn end_of_step(mode: CaptureMode, capture: &Capture, elapsed: u64, since_exit: Option<u64>, deadline: u64) -> Option<StepEnd> {
    match since_exit {
        _ if matches!(mode, CaptureMode::Probe(_)) && capture.dropped > 0 => Some(StepEnd::TooLarge),
        Some(_) if !capture.open => Some(StepEnd::Exited { pipe_held: false }),
        Some(waited) if waited >= DRAIN_GRACE_MILLIS => Some(StepEnd::Exited { pipe_held: true }),
        None if elapsed >= deadline => Some(StepEnd::Deadline),
        _ => None,
    }
}


/// Kills the group, then the child itself (a failed group kill must not leave the wait below without an end), and only then reaps: no signal follows the reap.
fn end_group(child: &mut Child, group: Pid, kill: KillFn) -> Result<ExitStatus, DeployRunError> {
    kill(group)
        .inspect_err(|errno| tracing::warn!(%errno, "deploy process group not killed"))
        .ok();
    child.kill().and_then(|()| child.wait()).map_err(wait_error)
}


fn step_result(status: ExitStatus, capture: Capture, pipe_held: bool) -> Result<StepResult, DeployRunError> {
    match status.code() {
        Some(exit) => Ok(StepResult {
            exit,
            head: SecretSlice::from(capture.head),
            dropped: capture.dropped,
            pipe_held,
        }),
        None => Err(DeployRunError::Signalled(status.signal().unwrap_or(0))),
    }
}
