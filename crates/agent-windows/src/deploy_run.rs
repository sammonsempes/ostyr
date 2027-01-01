//! Runs one winget step of a software deployment: its exact environment, its `u32` exit code, a bounded head, and no kill at the cap of a mutating step.

use crate::error::DeployRunError;
#[cfg(windows)]
use crate::job_run::stop_job;
use crate::model::STOP_POLL_MILLIS;
#[cfg(windows)]
use crate::model::{READ_CHUNK_BYTES, WORKING_DIRECTORY};
#[cfg(windows)]
use crate::serve::{error_line, monotonic_millis};
use crate::types::{DeployExitFn, DeployReadFn, DeployTreeFn};
use crate::winget::{PATH_NAME, SYSTEM_ROOT_PAIR};
use secrecy::SecretSlice;
use std::sync::atomic::AtomicBool;
#[cfg(windows)]
use std::sync::atomic::Ordering;
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;
#[cfg(windows)]
use sys_windows::job_output::{read_output, ChildOutput, OutputRead};
#[cfg(windows)]
use sys_windows::job_spawn::{child_process_ids, spawn_in_job, wait_for_exit, JobChild, JobOutput, MAX_WAIT_MILLIS};
use sys_windows::types::ConsoleError;
use tracing::warn;


/// Deadline of the winget run that installs or uninstalls.
pub const DEPLOY_INSTALL_SECONDS: u64 = 900;


/// Deadline of a winget run that only reads.
pub const WINGET_PROBE_SECONDS: u64 = 60;


/// How long the pipe is still read once the child has exited.
pub const DRAIN_GRACE_SECONDS: u64 = 5;


/// How long after its program a mutating step lets the rest of the tree work: an uninstaller goes on from a copy of itself once winget has ended.
pub const DEPLOY_TREE_SECONDS: u64 = 120;


/// More than this between two looks at the clock is time asleep, not work: no wait of a step is longer than `STOP_POLL_MILLIS`.
pub const SLEEP_JUMP_MILLIS: u64 = 30_000;


/// The sleeps taken out of one step; from there all time counts, so a step always ends.
pub const MAX_SLEEP_JUMPS: u32 = 16;


pub const PROBE_CAP_BYTES: usize = 65_536;


pub const MUTATING_CAP_BYTES: usize = 65_536;


/// Writable by SYSTEM and Administrators only; never `C:\Windows\Temp`, where a standard user can plant a DLL beside the downloaded installer.
pub const DEPLOY_TEMP: &str = r"C:\Windows\SystemTemp";


/// Everything a deploy child is given beside `PATH`: without `windir` every uninstall hangs, without `SystemDrive` installers write under a literal `%SystemDrive%` directory of System32.
pub const DEPLOY_ENVIRONMENT: [(&str, &str); 5] = [
    SYSTEM_ROOT_PAIR,
    ("windir", r"C:\Windows"),
    ("SystemDrive", "C:"),
    ("TEMP", DEPLOY_TEMP),
    ("TMP", DEPLOY_TEMP),
];


pub const DEPLOY_ENVIRONMENT_PAIRS: usize = 6;


const MILLIS_PER_SECOND: u64 = 1_000;


/// Far more steps than any deadline allows; reaching it ends the run as a deadline.
const MAX_STEPS: u64 = 1 << 40;


/// One winget run: the program found, its arguments, the only `PATH` entry of the child and the deadline that ends its job.
#[derive(Clone, Debug)]
pub struct DeployStep<'a> {
    pub program: &'a str,
    pub arguments: &'a [String],
    pub vclibs_dir: &'a str,
    pub deadline_seconds: u64,
}


/// What happens at the cap: a probe is ended and refused, a mutating step keeps its first bytes and runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureMode {
    Probe(usize),
    Mutating(usize),
}


/// The child's own exit code and the head of its output; `Debug` hides the bytes. With `pipe_held` the output may be cut short; with `tree_running` a mutating step left a process at work, which its end cuts; `sleeps` counts the times the machine slept.
#[derive(Debug)]
pub struct StepResult {
    pub exit: u32,
    pub head: SecretSlice<u8>,
    pub dropped: u64,
    pub pipe_held: bool,
    pub tree_running: bool,
    pub sleeps: u32,
}


/// The output read so far; `open` until the end of the pipe.
#[derive(Clone, PartialEq, Eq)]
pub struct Capture {
    pub head: Vec<u8>,
    pub dropped: u64,
    pub open: bool,
}


/// What one look at the pipe found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Bytes(usize),
    End,
    Idle,
}


/// Why the reading of a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepEnd {
    Exited { exit: u32, pipe_held: bool },
    Deadline,
    Stopped,
    TooLarge,
}


/// A followed run: why it ended, its output, whether a mutating step still had a process at its bound, and the sleeps taken out.
pub struct Followed {
    pub end: StepEnd,
    pub capture: Capture,
    pub tree_running: bool,
    pub sleeps: u32,
}


/// The time a step has worked: the last look at the raw clock, the sleeps taken out and how many milliseconds they lasted. One for the whole step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkTime {
    pub last: u64,
    pub jumps: u32,
    pub asleep: u64,
}


/// The child as the loop sees it: a read and a look at its exit of at most the given wait, how many processes its job holds, a pause, a monotonic clock in milliseconds, the stop flag.
pub struct StepWatch<'a> {
    pub read: &'a mut DeployReadFn<'a>,
    pub exited: &'a mut DeployExitFn<'a>,
    pub tree: &'a DeployTreeFn<'a>,
    pub pause: &'a dyn Fn(Duration),
    pub clock: &'a dyn Fn() -> u64,
    pub stopped: &'a dyn Fn() -> bool,
}


/// Books one look at the raw clock and gives the working time, which never goes back; a sleep is taken out whole.
pub fn working_millis(work: &mut WorkTime, now: u64) -> u64 {
    let gap = now.saturating_sub(work.last);
    if gap > SLEEP_JUMP_MILLIS && work.jumps < MAX_SLEEP_JUMPS {
        work.jumps += 1;
        work.asleep = work.asleep.saturating_add(gap);
    }
    work.last = work.last.max(now);
    work.last.saturating_sub(work.asleep)
}


/// Exactly the `PATH` of the VCLibs directory and `DEPLOY_ENVIRONMENT`: nothing is inherited.
pub fn deploy_environment(vclibs_dir: &str) -> [(&str, &str); DEPLOY_ENVIRONMENT_PAIRS] {
    let [system_root, windir, system_drive, temp, tmp] = DEPLOY_ENVIRONMENT;
    [(PATH_NAME, vclibs_dir), system_root, windir, system_drive, temp, tmp]
}


pub fn cap_of(mode: CaptureMode) -> usize {
    match mode {
        CaptureMode::Probe(cap) | CaptureMode::Mutating(cap) => cap,
    }
}


/// Keeps the bytes that fit under the cap and counts the others.
pub fn keep_head(capture: &mut Capture, cap: usize, bytes: &[u8]) {
    let room = cap.saturating_sub(capture.head.len()).min(bytes.len());
    capture.head.extend(bytes.iter().take(room));
    let dropped = u64::try_from(bytes.len() - room).unwrap_or(u64::MAX);
    capture.dropped = capture.dropped.saturating_add(dropped);
}


/// Books one look; a failed one is logged once per run and tried again, and never ends the child.
pub fn take_look(capture: &mut Capture, cap: usize, buffer: &[u8], look: Result<Look, ConsoleError>, lost: &mut bool) {
    match look {
        Ok(Look::Bytes(count)) => keep_head(capture, cap, buffer.get(..count).unwrap_or(buffer)),
        Ok(Look::End) => capture.open = false,
        Ok(Look::Idle) => {}
        Err(error) => {
            if !*lost {
                warn!(%error, "deploy output read failed, tried again");
            }
            *lost = true;
        }
    }
}


/// Decides after each look, in milliseconds of work: a probe over its cap, an ended child (pipe ended, or grace spent), then the stop, then the deadline of a child still running.
pub fn end_of_step(mode: CaptureMode, capture: &Capture, exited: Option<(u32, u64)>, stopped: bool, late: bool) -> Option<StepEnd> {
    match exited {
        _ if matches!(mode, CaptureMode::Probe(_)) && capture.dropped > 0 => Some(StepEnd::TooLarge),
        Some((exit, _)) if !capture.open => Some(StepEnd::Exited { exit, pipe_held: false }),
        _ if stopped => Some(StepEnd::Stopped),
        Some((exit, waited)) if waited >= DRAIN_GRACE_SECONDS * MILLIS_PER_SECOND => Some(StepEnd::Exited { exit, pipe_held: true }),
        None if late => Some(StepEnd::Deadline),
        _ => None,
    }
}


/// How long the look at the exit waits: nothing after a read that may have waited itself, one slice once the pipe has ended or a read failed.
pub fn exit_wait(read_waited: bool, slice: Duration) -> Duration {
    if read_waited {
        Duration::ZERO
    } else {
        slice
    }
}


/// Whether the job still holds a process; a look that fails is logged once per run and never read as an empty job.
pub fn tree_runs(look: Result<usize, ConsoleError>, blind: &mut bool) -> bool {
    match look {
        Ok(processes) => processes > 0,
        Err(error) => {
            if !*blind {
                warn!(%error, "deploy job not readable, taken as running");
            }
            *blind = true;
            true
        }
    }
}


/// Waits until the job holds no process, at most `DEPLOY_TREE_SECONDS` from the exit of the program, the step's deadline or the stop, all in working time; a pipe still open is read meanwhile, so nobody blocks on it.
pub fn tree_left(
    watch: &mut StepWatch<'_>,
    buffer: &mut [u8],
    output: (&mut Capture, usize, &mut bool),
    work: &mut WorkTime,
    exited_at: u64,
    deadline_at: u64,
) -> bool {
    let (capture, cap, lost) = output;
    let until = exited_at.saturating_add(DEPLOY_TREE_SECONDS * MILLIS_PER_SECOND).min(deadline_at);
    let mut blind = false;
    (0..MAX_STEPS)
        .find_map(|_| {
            let runs = tree_runs((watch.tree)(), &mut blind);
            let left = until.saturating_sub(working_millis(work, (watch.clock)()));
            if !runs {
                Some(false)
            } else if left == 0 || (watch.stopped)() {
                Some(true)
            } else {
                let slice = Duration::from_millis(left.min(STOP_POLL_MILLIS));
                let look = capture.open.then(|| (watch.read)(buffer, slice));
                if !matches!(look, Some(Ok(_))) {
                    (watch.pause)(slice);
                }
                look.into_iter().for_each(|found| take_look(capture, cap, buffer, found, lost));
                None
            }
        })
        .unwrap_or(true)
}


/// Reads the pipe and watches the child together until `end_of_step` decides, then lets the tree of a mutating step finish; the caller ends the job.
pub fn follow(
    watch: &mut StepWatch<'_>,
    buffer: &mut [u8],
    mode: CaptureMode,
    started: u64,
    deadline_seconds: u64,
) -> Result<Followed, ConsoleError> {
    let limit = deadline_seconds.saturating_mul(MILLIS_PER_SECOND);
    let mut first_exit: Option<(u32, u64)> = None;
    let mut lost = false;
    let mut work = WorkTime {
        last: started,
        jumps: 0,
        asleep: 0,
    };
    let mut capture = Capture {
        head: Vec::new(),
        dropped: 0,
        open: true,
    };
    let end = (0..MAX_STEPS)
        .find_map(|_| {
            let elapsed = working_millis(&mut work, (watch.clock)()).saturating_sub(started);
            let slice = Duration::from_millis(limit.saturating_sub(elapsed).clamp(1, STOP_POLL_MILLIS));
            let look = capture.open.then(|| (watch.read)(buffer, slice));
            let read_waited = matches!(look, Some(Ok(_)));
            look.into_iter()
                .for_each(|found| take_look(&mut capture, cap_of(mode), buffer, found, &mut lost));
            let seen = match first_exit {
                Some((exit, _)) => Ok(Some(exit)),
                None => (watch.exited)(exit_wait(read_waited, slice)),
            };
            let now = working_millis(&mut work, (watch.clock)());
            seen.map(|code| {
                first_exit = first_exit.or(code.map(|exit| (exit, now)));
                let exited = first_exit.map(|(exit, at)| (exit, now.saturating_sub(at)));
                end_of_step(mode, &capture, exited, (watch.stopped)(), now.saturating_sub(started) >= limit)
            })
            .transpose()
        })
        .unwrap_or(Ok(StepEnd::Deadline))?;
    let tree_running = match (mode, end, first_exit) {
        (CaptureMode::Mutating(cap), StepEnd::Exited { .. }, Some((_, exited_at))) => {
            let deadline_at = started.saturating_add(limit);
            tree_left(watch, buffer, (&mut capture, cap, &mut lost), &mut work, exited_at, deadline_at)
        }
        _ => false,
    };
    Ok(Followed {
        end,
        capture,
        tree_running,
        sleeps: work.jumps,
    })
}


/// The result of an ended run: an exit code only when the child ended by itself.
pub fn step_result(mode: CaptureMode, followed: Followed) -> Result<StepResult, DeployRunError> {
    let Followed {
        end,
        capture,
        tree_running,
        sleeps,
    } = followed;
    match end {
        StepEnd::Exited { exit, pipe_held } => Ok(StepResult {
            exit,
            head: SecretSlice::from(capture.head),
            dropped: capture.dropped,
            pipe_held,
            tree_running,
            sleeps,
        }),
        StepEnd::Deadline => Err(DeployRunError::Deadline(sleeps)),
        StepEnd::Stopped => Err(DeployRunError::Stopped),
        StepEnd::TooLarge => Err(DeployRunError::TooLarge(cap_of(mode))),
    }
}


#[cfg(windows)]
pub fn look_at(output: &ChildOutput, buffer: &mut [u8], wait: Duration) -> Result<Look, ConsoleError> {
    read_output(output, buffer, Instant::now() + wait).map(|read| match read {
        OutputRead::Bytes(count) => Look::Bytes(count),
        OutputRead::End => Look::End,
        OutputRead::DeadlinePassed => Look::Idle,
    })
}


/// Ends the whole tree of a run that did not end by itself and waits for it; a failure is logged and never replaces the end (closing the job right after ends the tree too).
#[cfg(windows)]
pub fn end_job(child: &JobChild, output: &ChildOutput, end: StepEnd) {
    if !matches!(end, StepEnd::Exited { .. }) {
        if let Err(error) = stop_job(child, output) {
            let failure = error_line(&error);
            warn!(failure, "deploy job not ended cleanly");
        }
    }
}


/// The production runner: the real monotonic clock.
#[cfg(windows)]
pub fn run_deploy_step(step: &DeployStep<'_>, mode: CaptureMode, stop: &AtomicBool) -> Result<StepResult, DeployRunError> {
    run_deploy_step_with(step, mode, stop, &monotonic_millis)
}


/// Off Windows there is no winget: a fixed refusal.
#[cfg(not(windows))]
pub fn run_deploy_step(_step: &DeployStep<'_>, _mode: CaptureMode, _stop: &AtomicBool) -> Result<StepResult, DeployRunError> {
    Err(DeployRunError::Job(ConsoleError::Io {
        operation: "start winget",
        kind: std::io::ErrorKind::Unsupported,
    }))
}


/// Runs the step in a kill-on-close job; once the stop flag is set nothing is started. Every return closes the job, so nothing of the tree outlives the step.
#[cfg(windows)]
pub fn run_deploy_step_with(
    step: &DeployStep<'_>,
    mode: CaptureMode,
    stop: &AtomicBool,
    clock: &dyn Fn() -> u64,
) -> Result<StepResult, DeployRunError> {
    let stopped = || stop.load(Ordering::SeqCst);
    if stopped() {
        Err(DeployRunError::Stopped)
    } else {
        let started = clock();
        let arguments: Vec<&str> = step.arguments.iter().map(String::as_str).collect();
        let JobOutput { child, output } = spawn_in_job(step.program, &arguments, &deploy_environment(step.vclibs_dir), WORKING_DIRECTORY)?;
        let mut buffer = vec![0; READ_CHUNK_BYTES];
        let mut watch = StepWatch {
            read: &mut |chunk, wait| look_at(&output, chunk, wait),
            exited: &mut |wait| wait_for_exit(&child, u32::try_from(wait.as_millis()).unwrap_or(MAX_WAIT_MILLIS)),
            tree: &|| child_process_ids(&child).map(|ids| ids.len()),
            pause: &std::thread::sleep,
            clock,
            stopped: &stopped,
        };
        let followed = follow(&mut watch, &mut buffer, mode, started, step.deadline_seconds)?;
        end_job(&child, &output, followed.end);
        step_result(mode, followed)
    }
}
