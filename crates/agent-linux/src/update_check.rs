//! The `rollback-check` mode of the previous binary: `start` (`ExecStartPre`) counts the start, `timer` (the 60 s unit) never does; only a run holding the one-update lock rolls back.

use crate::cursor::open_state_directory;
use crate::model::{StateDir, AGENT_UNIT_NAME, HEALTH_DEADLINE_SECONDS, MAX_PENDING_STARTS, RESTART_MARGIN_SECONDS, SYSTEMCTL_PATH};
use crate::policy_change::WORD_BUSY;
use crate::sensor::run_update_command;
use crate::types::CheckRunFn;
use crate::update_confirm::{count_start, digest_bounded};
use crate::update_install::{read_pending, take_update_lock_with, PendingMarker, BIN_DIR, PRODUCTION_INSTALL_ROOT};
use crate::update_rollback::{booted_since, reason_word, roll_back_with_lock, RollbackOutcome, RollbackReason};
use crate::update_stage::{io_word, sub_if_present, wall_seconds, UPDATE_DIR};
use crate::update_swap::{install_error, open_install_directory, production_hooks, InstallHooks, EXE_NAME, WORD_UNEXPECTED_LOCATION};
use crate::updates::command;
use agent_command::model::MAX_PACKAGE_BYTES;
use rustix::fs::{openat, Mode, OFlags};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;


/// The first of the three arguments of the mode.
pub const ROLLBACK_CHECK_WORD: &str = "rollback-check";


/// The `ExecStartPre` form: this run is a start attempt of the new binary.
pub const START_WORD: &str = "start";


/// The timer form: never counts, decides on wall age alone.
pub const TIMER_WORD: &str = "timer";


pub const KILL_SIGNAL_ARGUMENT: &str = "--signal=SIGKILL";


pub const KILL_DEADLINE_SECONDS: u64 = 5;


/// `systemctl kill` prints nothing; a larger answer is refused.
pub const MAX_KILL_OUTPUT_BYTES: u64 = 4096;


pub const LINE_PREFIX: &str = "ostyr-agent-linux: rollback-check";


/// Which of the two units runs the check; the word comes from the root-owned unit text only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckMode {
    Start,
    Timer,
}


/// What one run found and did on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    NoMarker,
    Incomplete,
    Busy,
    Waiting,
    RolledBack { reason: &'static str, kill: bool },
    KillOnly,
    Impossible(&'static str),
    Failed(&'static str),
    Refused(&'static str),
}


/// What happened to the `systemctl kill` of the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillState {
    NotNeeded,
    Sent,
    Failed,
}


/// The outcome of one run and its kill.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckReport {
    pub outcome: CheckOutcome,
    pub kill: KillState,
}


/// Everything the mode touches outside the state directory, so a test names each one.
pub struct CheckEnv {
    pub root: PathBuf,
    pub hooks: InstallHooks,
    pub now: fn() -> u64,
    pub run: CheckRunFn,
}


pub enum Found {
    Absent,
    Incomplete,
    Complete(PendingMarker),
}


pub fn mode_of_word(word: &str) -> Option<CheckMode> {
    match word {
        START_WORD => Some(CheckMode::Start),
        TIMER_WORD => Some(CheckMode::Timer),
        _ => None,
    }
}


pub fn production_check_env() -> CheckEnv {
    CheckEnv {
        root: PathBuf::from(PRODUCTION_INSTALL_ROOT),
        hooks: production_hooks(),
        now: wall_seconds,
        run: Box::new(run_update_command),
    }
}


/// The installed executable opened by name in its trusted directory handle, never through `/proc/self/exe` (that is the previous binary here).
pub fn open_installed(bin: &StateDir) -> io::Result<File> {
    let descriptor = openat(
        &bin.handle,
        EXE_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let file = File::from(descriptor);
    file.metadata().and_then(|metadata| {
        metadata
            .is_file()
            .then_some(file)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the installed executable is not a regular file"))
    })
}


/// The SHA-256 of the installed executable, at most `MAX_PACKAGE_BYTES` + 1 bytes read.
pub fn installed_digest(root: &Path) -> Result<String, &'static str> {
    let bin = open_install_directory(root, BIN_DIR, WORD_UNEXPECTED_LOCATION)?;
    let file = open_installed(&bin).map_err(install_error)?;
    digest_bounded(file, MAX_PACKAGE_BYTES).map_err(install_error)
}


/// The marker, if any, and whether the install it records reached its rename.
pub fn find_marker(update: &StateDir, root: &Path) -> Result<Found, &'static str> {
    match read_pending(Some(update))? {
        None => Ok(Found::Absent),
        Some(marker) => installed_digest(root).map(|digest| {
            if digest == marker.new_sha256 {
                Found::Complete(marker)
            } else {
                Found::Incomplete
            }
        }),
    }
}


/// Why this run rolls back: the cap of counted starts (the `start` form only) or a marker older than the window and the margin; a clock set back reads as age zero.
pub fn check_reason(marker: &PendingMarker, mode: CheckMode, now: u64, uptime: Option<u64>) -> Option<RollbackReason> {
    let aged = now.saturating_sub(marker.created) > HEALTH_DEADLINE_SECONDS.saturating_add(RESTART_MARGIN_SECONDS);
    let capped = mode == CheckMode::Start && marker.starts >= MAX_PENDING_STARTS;
    if capped {
        Some(RollbackReason::Starts {
            booted: booted_since(marker.created, now, uptime),
        })
    } else if aged {
        Some(RollbackReason::Age)
    } else {
        None
    }
}


/// The `start` form counts and flushes this start first; the `timer` form never writes the marker.
pub fn counted(update: &StateDir, hooks: &InstallHooks, mode: CheckMode, marker: PendingMarker) -> Result<PendingMarker, &'static str> {
    match mode {
        CheckMode::Start => count_start(update, &marker, hooks),
        CheckMode::Timer => Ok(marker),
    }
}


/// The rollback's result as the run's outcome; the `timer` form then restarts the hung service, only after a finished rollback.
pub fn rolled(outcome: RollbackOutcome, reason: &'static str, mode: CheckMode) -> CheckOutcome {
    match outcome {
        RollbackOutcome::RolledBack => CheckOutcome::RolledBack {
            reason,
            kill: mode == CheckMode::Timer,
        },
        RollbackOutcome::Impossible(word) => CheckOutcome::Impossible(word),
        RollbackOutcome::Failed(word) => CheckOutcome::Failed(word),
    }
}


/// With the one-update lock held: read the uptime beside the clock, before anything slow, decide and, when due, roll back; `roll_back_with_lock` takes the handle and drops it before this returns.
pub fn locked_check(update: &StateDir, root: &Path, hooks: &InstallHooks, mode: CheckMode, now: u64, lock: OwnedFd) -> CheckOutcome {
    let uptime = (hooks.uptime)();
    match find_marker(update, root) {
        Err(word) => CheckOutcome::Refused(word),
        Ok(Found::Absent) => CheckOutcome::NoMarker,
        Ok(Found::Incomplete) => CheckOutcome::Incomplete,
        Ok(Found::Complete(marker)) => {
            counted(update, hooks, mode, marker).map_or_else(CheckOutcome::Refused, |current| match check_reason(&current, mode, now, uptime) {
                None => CheckOutcome::Waiting,
                Some(reason) => rolled(
                    roll_back_with_lock(hooks, root, update, &current, reason, Some(lock)),
                    reason_word(reason),
                    mode,
                ),
            })
        }
    }
}


/// The lock is held elsewhere: the `start` form does nothing; the `timer` form reads the marker without the lock (it is only ever replaced by rename) and may only send the kill.
pub fn busy_check(update: &StateDir, root: &Path, mode: CheckMode, now: u64) -> CheckOutcome {
    match mode {
        CheckMode::Start => CheckOutcome::Busy,
        CheckMode::Timer => match find_marker(update, root) {
            Err(word) => CheckOutcome::Refused(word),
            Ok(Found::Absent) => CheckOutcome::NoMarker,
            Ok(Found::Incomplete) => CheckOutcome::Incomplete,
            Ok(Found::Complete(marker)) => match check_reason(&marker, mode, now, None) {
                None => CheckOutcome::Waiting,
                Some(_reason) => CheckOutcome::KillOnly,
            },
        },
    }
}


/// One run of the mode over the opened state directory.
pub fn rollback_check(state: &StateDir, root: &Path, hooks: &InstallHooks, mode: CheckMode, now: u64) -> CheckOutcome {
    match sub_if_present(state, UPDATE_DIR) {
        Err(error) => CheckOutcome::Refused(io_word(error)),
        Ok(None) => CheckOutcome::NoMarker,
        Ok(Some(update)) => match take_update_lock_with(&update, hooks.lock) {
            Ok(lock) => locked_check(&update, root, hooks, mode, now, lock),
            Err(WORD_BUSY) => busy_check(&update, root, mode, now),
            Err(word) => CheckOutcome::Refused(word),
        },
    }
}


pub fn needs_kill(outcome: &CheckOutcome) -> bool {
    matches!(outcome, CheckOutcome::RolledBack { kill: true, .. } | CheckOutcome::KillOnly)
}


/// `systemctl kill --signal=SIGKILL ostyr-agent-linux.service` under its deadline: `RefuseManualStop` refuses stop and restart, not kill, and `Restart=always` restarts after it.
pub async fn kill_service(run: &CheckRunFn) -> KillState {
    let spec = command(
        SYSTEMCTL_PATH,
        &["kill", KILL_SIGNAL_ARGUMENT, AGENT_UNIT_NAME],
        &[0],
        MAX_KILL_OUTPUT_BYTES,
    );
    match run(spec, Duration::from_secs(KILL_DEADLINE_SECONDS)).await {
        Ok(_output) => KillState::Sent,
        Err(error) => {
            tracing::warn!(%error, "service kill failed");
            KillState::Failed
        }
    }
}


/// The run and, when its outcome asks for it, the kill; the lock is gone before the kill is sent.
pub async fn run_check(state: &StateDir, env: &CheckEnv, mode: CheckMode) -> CheckReport {
    let outcome = rollback_check(state, &env.root, &env.hooks, mode, (env.now)());
    let kill = if needs_kill(&outcome) {
        kill_service(&env.run).await
    } else {
        KillState::NotNeeded
    };
    CheckReport { outcome, kill }
}


fn kill_text(kill: KillState) -> &'static str {
    match kill {
        KillState::NotNeeded => "",
        KillState::Sent => ", service killed",
        KillState::Failed => ", service kill failed",
    }
}


/// The one stderr line of a run, closed words only; a run that found nothing to do has none.
pub fn report_line(report: &CheckReport) -> Option<String> {
    let kill = kill_text(report.kill);
    match &report.outcome {
        CheckOutcome::NoMarker | CheckOutcome::Incomplete | CheckOutcome::Busy | CheckOutcome::Waiting => None,
        CheckOutcome::RolledBack { reason, .. } => Some(format!("{LINE_PREFIX}: rolled back ({reason}){kill}")),
        CheckOutcome::KillOnly => Some(format!("{LINE_PREFIX}: over age with the update lock held elsewhere{kill}")),
        CheckOutcome::Impossible(word) => Some(format!("{LINE_PREFIX}: rollback impossible ({word})")),
        CheckOutcome::Failed(word) => Some(format!("{LINE_PREFIX}: rollback failed ({word})")),
        CheckOutcome::Refused(word) => Some(format!("{LINE_PREFIX}: refused ({word})")),
    }
}


/// The whole mode: always exit 0 (the unit uses `ExecStartPre=-`), at most one line on `err`.
pub async fn check_main(state_dir: &Path, mode: CheckMode, env: &CheckEnv, err: &mut impl Write) -> ExitCode {
    let line = match open_state_directory(state_dir) {
        Err(error) => Some(format!("{LINE_PREFIX}: state directory refused: {error}")),
        Ok(state) => report_line(&run_check(&state, env, mode).await),
    };
    line.iter().for_each(|text| {
        writeln!(err, "{text}")
            .inspect_err(|error| tracing::error!(%error, "rollback-check line not written"))
            .ok();
    });
    ExitCode::SUCCESS
}
