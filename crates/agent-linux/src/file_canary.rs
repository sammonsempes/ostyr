use crate::file_events::{state_name, FileHealth, FileState, OwnProcess};
use crate::model::StateDir;
use crate::types::CanarySpawnFn;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, RecursionMisses};
use ebpf_probes::record::FileRecord;
use ebpf_probes::shape::{EXEC_PROBE, FILE_PROBE};
use rustix::fs::{openat, Mode, OFlags};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::Sender;


/// The seconds between two canary rounds, counted from the start of a round.
pub const FILE_CANARY_SECONDS: u64 = 60;


/// The drains a round waits for the child's open before it gives its verdict.
pub const FILE_CANARY_DRAINS: u32 = 40;


pub const TOUCH_PATH: &str = "/usr/bin/touch";


pub const CANARY_FILE_NAME: &str = "file-probe-canary";


pub const CANARY_CHILD_PATH: &str = "/usr/bin:/bin";


pub const CANARY_CHILD_LOCALE: &str = "C";


pub const CANARY_MODE: u32 = 0o600;


pub const CANARY_OTHER_BITS: u32 = 0o077;


pub const REASON_LOSS: &str = "loss";


pub const REASON_SPAWN: &str = "canary_spawn";


pub const REASON_EXIT: &str = "canary_exit";


pub const REASON_TIMEOUT: &str = "canary_timeout";


pub const REASON_NAMESPACE: &str = "pid_namespace";


pub const REASON_UNAVAILABLE: &str = "canary_unavailable";


pub const REASON_UNSEEN: &str = "canary_unseen";


/// The canary file: its path (given to the child) and its inode (read from the handle the agent created it with; the device is never compared, because on btrfs `s_dev` differs from `st_dev`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanaryTarget {
    pub path: PathBuf,
    pub inode: u64,
}


/// The canary of a probe thread: the file (none when it could not be created), the path given to the child without it (for the exec check) and the injected child spawn.
#[derive(Clone, Debug)]
pub struct CanaryEnv {
    pub target: Option<CanaryTarget>,
    pub fallback: Option<PathBuf>,
    pub spawn: CanarySpawnFn,
}


/// The child in flight; dropping it kills and reaps it.
#[derive(Debug)]
pub struct CanaryChild {
    pub child: Child,
}


/// One round: the child, the drains seen since it started, and for each probe whether the child was seen and whether anything was lost meanwhile.
#[derive(Debug)]
pub struct CanaryRound {
    pub child: CanaryChild,
    pub drains: u32,
    pub matched: bool,
    pub loss: bool,
    pub exec: Evidence,
}


/// What one probe showed of the child: seen, and whether records were lost meanwhile.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Evidence {
    pub matched: bool,
    pub loss: bool,
}


/// The drains of one poll that the round reads: the file drain, whether the file probe runs at all, and the exec drain.
#[derive(Clone, Copy, Debug)]
pub struct CanaryPoll<'drains> {
    pub file: &'drains Drained<FileRecord>,
    pub file_available: bool,
    pub exec: Option<&'drains Drained>,
}


/// A changed verdict on its way to the controller, which audits it under the name of its probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateChange {
    pub probe: &'static str,
    pub health: FileHealth,
}


/// What the probe thread keeps of the canary: the round in flight, the monotonic second the next one may start, and for each probe the last verdict and the last one reported.
#[derive(Debug, Default)]
pub struct CanaryState {
    pub round: Option<CanaryRound>,
    pub next_round: u64,
    pub health: Option<FileHealth>,
    pub published: Option<FileHealth>,
    pub exec_health: Option<FileHealth>,
    pub exec_published: Option<FileHealth>,
}


/// What a child did by the end of its round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildOutcome {
    Succeeded,
    Failed,
    Running,
}


impl Drop for CanaryChild {
    fn drop(&mut self) {
        kill_and_reap(&mut self.child);
    }
}


/// Logs a failed step of the child's end; `true` when it went through.
pub fn note_failure(result: io::Result<()>, step: &str) -> bool {
    result
        .inspect_err(|error| tracing::warn!(%error, step, "file probe canary child"))
        .is_ok()
}


/// Kills the child and reaps it, whatever state it is in.
pub fn kill_and_reap(child: &mut Child) {
    note_failure(child.kill(), "kill");
    note_failure(child.wait().map(drop), "wait");
}


/// Starts `touch -- <path>` without waiting: cleared environment, streams to null, its own process group, never read from.
pub fn spawn_touch(path: &Path) -> io::Result<Child> {
    Command::new(TOUCH_PATH)
        .arg("--")
        .arg(path)
        .env_clear()
        .env("LC_ALL", CANARY_CHILD_LOCALE)
        .env("PATH", CANARY_CHILD_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
}


/// The canary file is not a regular file of the process user that no other user can touch.
pub fn canary_fault(is_file: bool, owner: u32, process_uid: u32, mode: u32) -> bool {
    !is_file || owner != process_uid || mode & CANARY_OTHER_BITS != 0
}


/// Creates or opens the canary in the state directory (`O_CREAT`, no symlink, no blocking on a FIFO, 0600) and judges the handle; none, logged, when it cannot be used.
pub fn open_canary(state: &StateDir, cursor_file: &Path) -> Option<CanaryTarget> {
    let opened = openat(
        &state.handle,
        CANARY_FILE_NAME,
        OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(CANARY_MODE),
    )
    .map_err(io::Error::from)
    .and_then(|fd| std::fs::File::from(fd).metadata());
    match opened {
        Ok(metadata)
            if canary_fault(
                metadata.is_file(),
                metadata.uid(),
                rustix::process::geteuid().as_raw(),
                metadata.permissions().mode(),
            ) =>
        {
            tracing::warn!("file probe canary file refused: not a private regular file");
            None
        }
        Ok(metadata) => Some(CanaryTarget {
            path: cursor_file.with_file_name(CANARY_FILE_NAME),
            inode: metadata.ino(),
        }),
        Err(error) => {
            tracing::warn!(%error, "file probe canary file not created");
            None
        }
    }
}


/// What a child did, from `try_wait`: a failing wait reads as failed.
pub fn child_outcome(waited: io::Result<Option<ExitStatus>>) -> ChildOutcome {
    match waited {
        Ok(Some(status)) if status.success() => ChildOutcome::Succeeded,
        Ok(Some(_)) => ChildOutcome::Failed,
        Ok(None) => ChildOutcome::Running,
        Err(error) => {
            tracing::warn!(%error, "file probe canary child wait failed");
            ChildOutcome::Failed
        }
    }
}


/// An `unconfirmed` health with its fixed reason word.
pub fn unconfirmed(reason: &'static str) -> FileHealth {
    FileHealth {
        state: FileState::Unconfirmed,
        reason: Some(reason),
    }
}


/// The verdict of a round: seen is `attached`; else a loss, a failed child or a child still running make it `unconfirmed`; only a silent window with a clean child and no loss is `stalled`.
pub fn verdict(matched: bool, loss: bool, outcome: ChildOutcome) -> FileHealth {
    if matched {
        FileHealth {
            state: FileState::Attached,
            reason: None,
        }
    } else if loss {
        unconfirmed(REASON_LOSS)
    } else {
        match outcome {
            ChildOutcome::Failed => unconfirmed(REASON_EXIT),
            ChildOutcome::Running => unconfirmed(REASON_TIMEOUT),
            ChildOutcome::Succeeded => FileHealth {
                state: FileState::Stalled,
                reason: Some(REASON_UNSEEN),
            },
        }
    }
}


/// The exec verdict of a round: seen is `attached`; else a loss makes it `unconfirmed`, else `stalled` whatever became of the child, because a started child is an exec.
pub fn exec_verdict(seen: Evidence) -> FileHealth {
    if seen.matched {
        FileHealth {
            state: FileState::Attached,
            reason: None,
        }
    } else if seen.loss {
        unconfirmed(REASON_LOSS)
    } else {
        FileHealth {
            state: FileState::Stalled,
            reason: Some(REASON_UNSEEN),
        }
    }
}


/// Whether an exec drain holds the child (by its pid only) and whether it lost anything; a poll without an exec drain is a loss.
pub fn exec_evidence(exec: Option<&Drained>, pid: Option<u32>) -> Evidence {
    exec.map_or(Evidence { matched: false, loss: true }, |drained| Evidence {
        matched: drained.records.iter().any(|record| Some(record.pid) == pid),
        loss: window_loss(&drained.report),
    })
}


/// Whether a drain lost anything: records limited or refused, a kernel drop count above zero or unreadable, recursion misses above zero or unreadable.
pub fn window_loss(report: &DrainReport) -> bool {
    report.limited > 0
        || report.refused > 0
        || !matches!(report.kernel_dropped, KernelDropped::Counted(0))
        || !matches!(report.recursion_misses, RecursionMisses::Counted(0) | RecursionMisses::Unsupported)
}


/// The file state that holds whatever the round: not the initial pid namespace (no spawn), or no canary file.
pub fn static_health(env: &CanaryEnv, own: &OwnProcess) -> Option<FileHealth> {
    if !own.initial_namespace {
        Some(unconfirmed(REASON_NAMESPACE))
    } else if env.target.is_none() {
        Some(unconfirmed(REASON_UNAVAILABLE))
    } else {
        None
    }
}


/// The path given to the child: the canary file, else the fallback in the state directory.
pub fn child_path(env: &CanaryEnv) -> Option<&PathBuf> {
    env.target.as_ref().map(|target| &target.path).or(env.fallback.as_ref())
}


/// The exec state that holds whatever the round: not the initial pid namespace, or no path to give to a child.
pub fn exec_static_health(env: &CanaryEnv, own: &OwnProcess) -> Option<FileHealth> {
    if !own.initial_namespace {
        Some(unconfirmed(REASON_NAMESPACE))
    } else if child_path(env).is_none() {
        Some(unconfirmed(REASON_UNAVAILABLE))
    } else {
        None
    }
}


/// The drain without the canary's own open (the child's pid and the canary inode, nothing else), and how many records that was.
pub fn split_canary(drained: &Drained<FileRecord>, pid: Option<u32>, inode: u64) -> (Drained<FileRecord>, u64) {
    let (canary, others): (Vec<FileRecord>, Vec<FileRecord>) = drained
        .records
        .iter()
        .cloned()
        .partition(|record| Some(record.pid) == pid && record.inode == inode);
    let seen = u64::try_from(canary.len()).unwrap_or(u64::MAX);
    (
        Drained {
            records: others,
            report: drained.report,
        },
        seen,
    )
}


/// Counts one poll into the round, and gives both verdicts when the window is over (the child is then killed and reaped by its drop).
pub fn count_round(state: CanaryState, seen: u64, report: &DrainReport, exec: Evidence) -> CanaryState {
    match state.round {
        Some(round) => {
            let counted = CanaryRound {
                drains: round.drains.saturating_add(1),
                matched: round.matched || seen > 0,
                loss: round.loss || window_loss(report),
                exec: Evidence {
                    matched: round.exec.matched || exec.matched,
                    loss: round.exec.loss || exec.loss,
                },
                ..round
            };
            if counted.drains >= FILE_CANARY_DRAINS {
                let mut child = counted.child;
                let health = verdict(counted.matched, counted.loss, child_outcome(child.child.try_wait()));
                CanaryState {
                    round: None,
                    health: Some(health),
                    exec_health: Some(exec_verdict(counted.exec)),
                    ..state
                }
            } else {
                CanaryState {
                    round: Some(counted),
                    ..state
                }
            }
        }
        None => state,
    }
}


/// Starts a round when none is in flight and the next one is due: a spawn error is the verdict `canary_spawn` of both probes, and the next try waits a full period.
pub fn start_round(state: CanaryState, env: &CanaryEnv, now: u64) -> CanaryState {
    let due = state.round.is_none() && now >= state.next_round;
    let spawned = child_path(env).filter(|_| due).map(|path| (env.spawn)(path));
    let next_round = if due {
        now.saturating_add(FILE_CANARY_SECONDS)
    } else {
        state.next_round
    };
    match spawned {
        Some(Ok(child)) => CanaryState {
            round: Some(CanaryRound {
                child: CanaryChild { child },
                drains: 0,
                matched: false,
                loss: false,
                exec: Evidence::default(),
            }),
            next_round,
            ..state
        },
        Some(Err(error)) => {
            tracing::warn!(%error, "file probe canary child not started");
            CanaryState {
                health: Some(unconfirmed(REASON_SPAWN)),
                exec_health: Some(unconfirmed(REASON_SPAWN)),
                next_round,
                ..state
            }
        }
        None => CanaryState { next_round, ..state },
    }
}


/// One poll through the round: the file drain without the canary's own open and that record count, and the state after the verdicts or the new round; an unavailable file probe gets no verdict and the exec probe keeps its own.
pub fn canary_drain(state: CanaryState, env: &CanaryEnv, own: &OwnProcess, now: u64, poll: &CanaryPoll) -> (CanaryState, Drained<FileRecord>, u64) {
    let pid = state.round.as_ref().map(|round| round.child.child.id());
    let canary = env.target.as_ref().filter(|_| own.initial_namespace && poll.file_available);
    let (others, seen) = canary.map_or_else(|| (poll.file.clone(), 0), |target| split_canary(poll.file, pid, target.inode));
    let advanced = if own.initial_namespace {
        start_round(count_round(state, seen, &poll.file.report, exec_evidence(poll.exec, pid)), env, now)
    } else {
        CanaryState { round: None, ..state }
    };
    (
        CanaryState {
            health: static_health(env, own).or(advanced.health).filter(|_| poll.file_available),
            exec_health: exec_static_health(env, own).or(advanced.exec_health),
            ..advanced
        },
        others,
        seen,
    )
}


/// Reports a change of either verdict once: one warn and one message to the controller (which audits it).
pub fn publish_transition(state: CanaryState, states: &Sender<StateChange>) -> CanaryState {
    [
        (FILE_PROBE.name, state.health, state.published),
        (EXEC_PROBE.name, state.exec_health, state.exec_published),
    ]
    .into_iter()
    .filter(|(_, health, published)| health != published)
    .filter_map(|(probe, changed, _)| changed.map(|health| StateChange { probe, health }))
    .for_each(|change| {
        let (probe, name, reason) = (change.probe, state_name(change.health.state), change.health.reason.unwrap_or(""));
        tracing::warn!(probe, state = name, reason, "probe state changed");
        states.send(change).inspect_err(|_| tracing::warn!("the controller is gone")).ok();
    });
    CanaryState {
        published: state.health,
        exec_published: state.exec_health,
        ..state
    }
}
