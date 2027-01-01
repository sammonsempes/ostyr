//! The start side of a Windows update (W13B4a): the start is counted, a bad install is rolled back to the previous image by two renames; the confirm side (W13B4b): the watchdog thread.

use crate::envelope::{own_line, run_stamp, OwnLine};
use crate::install::PROGRAM_PATH;
use crate::lock::open_lock_file;
use crate::model::LOCK_ATTEMPTS;
use crate::policy::WORD_STATE_UNREADABLE;
use crate::serve::judged_directory;
use crate::types::{OpenFn, OpenImageFn, OpenLockFn, ProtectFn, SpoolLine, SwapFn};
use crate::update_install::{
    abandon_pending, image_digest, location_matches, open_current_image, read_pending, write_pending, write_state, HeldImage, PendingMarker,
    StateFiles, PREVIOUS_FILE, WORD_STATE_UNWRITABLE, WORD_UPDATE_ABORTED,
};
use crate::update_stage::{
    entry_exists, keep_until_end, parse_rolled_back, read_capped, remove_if_present, wall_seconds, SlotGuard, StageEnv, MAX_ROLLED_BACK,
    MAX_ROLLED_BACK_BYTES, PENDING_FILE, PROTECT_FN, ROLLED_BACK_FILE, UPDATE_DIR,
};
use crate::update_swap::{production_swap, SwapEnv, PROGRAM_FILE, WORD_INSTALL_FAILED, WORD_PROGRAM_REFUSED};
use agent_channel::spool::{append_locked, pause_between_lock_attempts};
use serde_json::{json, Map, Value};
use std::io;
use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;
use sys_windows::host_metrics::uptime_seconds;
use tracing::{error, info, warn};


/// Starts of a pending install allowed before the next one rolls back.
pub const MAX_PENDING_STARTS: u32 = 3;


/// The window an installed image has to prove itself healthy (the confirm of W13B4b), in seconds.
pub const HEALTH_DEADLINE_SECONDS: u64 = 300;


/// Added to the window for the pause the service manager leaves between a failure and the restart; never below `RESTART_DELAY_MILLIS`.
pub const RESTART_MARGIN_SECONDS: u64 = 120;


/// How far after the install the PC must have booted to count as a boot in between, in seconds.
pub const BOOT_MARGIN_SECONDS: u64 = 5;


/// The failed image's name while a rollback is in flight, beside the program; reaped at every start.
pub const FAILED_FILE: &str = ".ostyr-agent-windows.failed";


pub const REASON_VERSION_MISMATCH: &str = "version_mismatch";


pub const REASON_WATCHDOG: &str = "watchdog";


pub const STATE_CONFIRMED: &str = "update_confirmed";


/// The thread that waits for the first answered heartbeat.
pub const WATCH_THREAD: &str = "update-watch";


pub const REASON_STARTS: &str = "starts";


pub const REASON_AGE: &str = "age";


pub const WORD_NO_PREVIOUS: &str = "no_previous";


pub const WORD_PREVIOUS_CHANGED: &str = "previous_changed";


pub const STATE_ROLLED_BACK: &str = "update_rolled_back";


pub const STATE_ROLLBACK_FAILED: &str = "rollback_failed";


pub const STATE_ROLLBACK_BROKEN: &str = "rollback_broken";


pub const STATE_ROLLBACK_IMPOSSIBLE: &str = "update_rollback_impossible";


pub const STATE_UNWRITABLE: &str = "update_state_unwritable";


/// The judged open of this platform: the Windows judge, a plain open off Windows.
#[cfg(unix)]
pub const TRUSTED_OPEN: OpenFn = crate::agent_file::open_plain;


#[cfg(not(unix))]
pub const TRUSTED_OPEN: OpenFn = sys_windows::native::open_judged_trusted;


/// Milliseconds since the PC booted; a sleep counts in them.
#[cfg(windows)]
pub const UPTIME_FN: fn() -> u64 = sys_windows::host_metrics_native::uptime_milliseconds;


/// Off Windows no boot is ever seen, so a third start always forbids the version.
#[cfg(not(windows))]
pub fn uptime_unknown() -> u64 {
    u64::MAX
}


#[cfg(not(windows))]
pub const UPTIME_FN: fn() -> u64 = uptime_unknown;


/// What the start gate calls, as function pointers so a test replaces each.
#[derive(Clone, Copy)]
pub struct ConfirmOps {
    pub lock: OpenLockFn,
    pub image: OpenImageFn,
    pub open: OpenFn,
    pub protect: ProtectFn,
    pub swap: SwapFn,
    pub now: fn() -> u64,
    pub uptime: fn() -> u64,
    pub program: &'static str,
}


pub const PRODUCTION_CONFIRM: ConfirmOps = ConfirmOps {
    lock: open_lock_file,
    image: open_current_image,
    open: TRUSTED_OPEN,
    protect: PROTECT_FN,
    swap: production_swap,
    now: wall_seconds,
    uptime: UPTIME_FN,
    program: PROGRAM_PATH,
};


/// The start goes on, or the service ends so that the service manager starts the restored image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Go,
    Restart,
}


/// How a rollback ended: the previous image is in place, there was nothing to restore, a step failed with the current image kept, or no image is in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackOutcome {
    RolledBack,
    Impossible(&'static str),
    Failed(&'static str),
    Broken,
}


/// What the early read of the marker found; an installed update keeps the update directory held for the rest of the gate.
pub enum Early {
    Clear,
    Aborted,
    Installed(sys_windows::types::ProtectedDir, PendingMarker),
}


/// Why an installed image is rolled back; a third start says whether the PC booted since the install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackReason {
    Starts { booted: bool },
    Age,
    StateUnwritable,
    VersionMismatch,
    Watchdog,
}


/// The fixed word of a reason, in the spool line.
pub fn reason_word(reason: RollbackReason) -> &'static str {
    match reason {
        RollbackReason::Starts { .. } => REASON_STARTS,
        RollbackReason::Age => REASON_AGE,
        RollbackReason::StateUnwritable => WORD_STATE_UNWRITABLE,
        RollbackReason::VersionMismatch => REASON_VERSION_MISMATCH,
        RollbackReason::Watchdog => REASON_WATCHDOG,
    }
}


/// True when the version is refused for ever after this rollback: the image is at fault, not the power, the network or a wait.
pub fn forbids_version(reason: RollbackReason) -> bool {
    match reason {
        RollbackReason::Starts { booted } => !booted,
        RollbackReason::Age => false,
        RollbackReason::StateUnwritable => true,
        RollbackReason::VersionMismatch => true,
        RollbackReason::Watchdog => false,
    }
}


/// True when the PC booted after the install, by more than the margin; a clock behind the install reads as not booted.
pub fn booted_since(created: u64, now: u64, uptime_milliseconds: u64) -> bool {
    now.saturating_sub(uptime_seconds(uptime_milliseconds)) > created.saturating_add(BOOT_MARGIN_SECONDS)
}


/// The reason to roll back at once: the cap of starts, or a marker older than the window plus the restart margin (a clock set back reads as age zero).
pub fn start_trigger(marker: &PendingMarker, now: u64, uptime_milliseconds: u64) -> Option<RollbackReason> {
    let age = now.saturating_sub(marker.created);
    if marker.starts >= MAX_PENDING_STARTS {
        Some(RollbackReason::Starts {
            booted: booted_since(marker.created, now, uptime_milliseconds),
        })
    } else if age > HEALTH_DEADLINE_SECONDS.saturating_add(RESTART_MARGIN_SECONDS) {
        Some(RollbackReason::Age)
    } else {
        None
    }
}


/// The fields of an update state, fixed names only.
pub fn detail_fields(state: &str, fields: &[(&str, &str)]) -> Map<String, Value> {
    let detail: Map<String, Value> = fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), Value::from(*value)))
        .chain(std::iter::once(("state".to_owned(), Value::from(state))))
        .collect();
    Map::from_iter([("agent".to_owned(), json!({"update": detail}))])
}


fn spool_state(spool_line: SpoolLine<'_>, state: &str, fields: &[(&str, &str)]) {
    if let Err(failure) = spool_line(OwnLine::AgentUpdate, detail_fields(state, fields)) {
        error!(kind = ?failure.kind(), state, "update state line not spooled");
    }
}


/// Adds the refused version to `rolled_back`, dropping the oldest line when the list is full.
pub fn record_rolled_back(files: &StateFiles<'_>, open: OpenFn, version: &str) -> Result<(), &'static str> {
    let known = match read_capped(open, &files.directory.join(ROLLED_BACK_FILE), MAX_ROLLED_BACK_BYTES)? {
        None => Vec::new(),
        Some(bytes) => String::from_utf8(bytes)
            .map_err(|_failure| WORD_STATE_UNREADABLE)
            .and_then(|text| parse_rolled_back(&text))?,
    };
    let listed = known.iter().any(|line| line == version);
    let appended: Vec<String> = known.into_iter().chain((!listed).then(|| version.to_owned())).collect();
    let excess = appended.len().saturating_sub(usize::try_from(MAX_ROLLED_BACK).unwrap_or(usize::MAX));
    let text: String = appended.iter().skip(excess).map(|line| format!("{line}\n")).collect();
    write_state(files, ROLLED_BACK_FILE, &text)
}


/// The previous image opened shared for read and delete, no link followed; `None` when it is absent or not a regular file.
pub fn open_previous(swap: &SwapEnv) -> io::Result<Option<std::fs::File>> {
    match (swap.reopen_program)(&swap.program_dir.join(PREVIOUS_FILE)) {
        Ok(file) => file.metadata().map(|metadata| metadata.is_file().then_some(file)),
        Err(failure) if failure.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(failure) => Err(failure),
    }
}


/// The program directory judged again, the running image's identity checked, the previous image opened and hashed on that same handle.
pub fn verified_previous(swap: &SwapEnv, marker: &PendingMarker) -> Result<(sys_windows::types::ProtectedDir, std::fs::File), RollbackOutcome> {
    let program = (swap.judge)(&swap.program_dir).map_err(|failure| {
        warn!(%failure, "the program directory is refused for a rollback");
        RollbackOutcome::Failed(WORD_PROGRAM_REFUSED)
    })?;
    crate::update_install::check_same_image(&swap.image, &swap.program_path, (swap.identity, swap.reopen_program))
        .map_err(RollbackOutcome::Failed)?;
    let previous = open_previous(swap)
        .map_err(|failure| {
            warn!(kind = ?failure.kind(), "the previous image cannot be opened");
            RollbackOutcome::Failed(WORD_INSTALL_FAILED)
        })?
        .ok_or(RollbackOutcome::Impossible(WORD_NO_PREVIOUS))?;
    let digest = image_digest(&previous).map_err(RollbackOutcome::Failed)?;
    (digest == marker.previous_sha256)
        .then_some((program, previous))
        .ok_or(RollbackOutcome::Impossible(WORD_PREVIOUS_CHANGED))
}


/// The two renames: the running image aside, the previous one into its place; a failure of the second puts the first back.
pub fn rename_images(swap: &SwapEnv, program: &sys_windows::types::ProtectedDir) -> RollbackOutcome {
    let rename = swap.rename;
    match rename(program, PROGRAM_FILE, FAILED_FILE) {
        Err(failure) => {
            warn!(kind = ?failure.kind(), "the running image could not be renamed aside");
            RollbackOutcome::Failed(WORD_INSTALL_FAILED)
        }
        Ok(()) => match rename(program, PREVIOUS_FILE, PROGRAM_FILE) {
            Ok(()) => RollbackOutcome::RolledBack,
            Err(failure) => {
                warn!(kind = ?failure.kind(), "the previous image could not be renamed into place");
                match rename(program, FAILED_FILE, PROGRAM_FILE) {
                    Ok(()) => RollbackOutcome::Failed(STATE_ROLLBACK_FAILED),
                    Err(second) => {
                        error!(kind = ?second.kind(), "the running image could not be put back, no image is in place");
                        RollbackOutcome::Broken
                    }
                }
            }
        },
    }
}


/// One rollback: the previous image verified on its handle, `rolled_back` written when the reason forbids the version, the two renames, then `highest` and the marker.
pub fn roll_back(swap: &SwapEnv, open: OpenFn, files: &StateFiles<'_>, marker: &PendingMarker, reason: RollbackReason) -> RollbackOutcome {
    match verified_previous(swap, marker) {
        Err(outcome) => outcome,
        Ok((program, _previous)) => {
            let listed = if forbids_version(reason) {
                record_rolled_back(files, open, &marker.version)
            } else {
                Ok(())
            };
            let outcome = listed.map_or_else(RollbackOutcome::Failed, |()| rename_images(swap, &program));
            if outcome == RollbackOutcome::RolledBack {
                if let Err(word) = abandon_pending(files, open, marker) {
                    error!(word, "the rollback record was not cleared, the restored image settles it at its start");
                }
            }
            outcome
        }
    }
}


/// Removes only the marker: nothing can be restored, so `highest` and the running image stay.
pub fn clear_marker(files: &StateFiles<'_>) {
    if let Err(failure) = remove_if_present(&files.directory.join(PENDING_FILE)) {
        error!(kind = ?failure.kind(), "the pending marker was not cleared");
    }
}


/// A rollback and its spool line; only a finished rollback is `Restart`, anything else keeps the service running.
pub fn settle_rollback(
    swap: &SwapEnv,
    open: OpenFn,
    files: &StateFiles<'_>,
    marker: &PendingMarker,
    reason: RollbackReason,
    spool_line: SpoolLine<'_>,
) -> Gate {
    let version = marker.version.as_str();
    let word = reason_word(reason);
    match roll_back(swap, open, files, marker, reason) {
        RollbackOutcome::RolledBack => {
            spool_state(spool_line, STATE_ROLLED_BACK, &[("reason", word), ("version", version)]);
            Gate::Restart
        }
        RollbackOutcome::Impossible(detail) => {
            clear_marker(files);
            spool_state(
                spool_line,
                STATE_ROLLBACK_IMPOSSIBLE,
                &[("reason", word), ("detail", detail), ("version", version)],
            );
            Gate::Go
        }
        RollbackOutcome::Failed(detail) => {
            spool_state(
                spool_line,
                STATE_ROLLBACK_FAILED,
                &[("reason", word), ("detail", detail), ("version", version)],
            );
            Gate::Go
        }
        RollbackOutcome::Broken => {
            spool_state(spool_line, STATE_ROLLBACK_BROKEN, &[("reason", word), ("version", version)]);
            Gate::Go
        }
    }
}


/// The marker and the running image compared: no marker, an install that never happened (undone), or an installed one (the directory stays held).
pub fn early_state(ops: &ConfirmOps, swap: &SwapEnv, update: &Path) -> Result<Early, &'static str> {
    let held = (ops.protect)(update).map_err(|failure| {
        warn!(%failure, "the update directory is refused");
        WORD_STATE_UNREADABLE
    })?;
    match read_pending(ops.open, &held.path)? {
        None => Ok(Early::Clear),
        Some(pending) => {
            if image_digest(&swap.image.file)? == pending.new_sha256 {
                Ok(Early::Installed(held, pending))
            } else {
                let rename = |from: &str, to: &str| (swap.rename)(&held, from, to);
                let files = StateFiles {
                    directory: &held.path,
                    rename: &rename,
                };
                abandon_pending(&files, ops.open, &pending).map(|()| Early::Aborted)
            }
        }
    }
}


/// Counts this start in the marker, then decides: a trigger rolls back, an unwritable count rolls back too (or is named when that cannot be done).
pub fn count_and_decide(
    ops: &ConfirmOps,
    swap: &SwapEnv,
    held: &sys_windows::types::ProtectedDir,
    marker: &PendingMarker,
    spool_line: SpoolLine<'_>,
) -> Gate {
    let rename = |from: &str, to: &str| (swap.rename)(held, from, to);
    let files = StateFiles {
        directory: &held.path,
        rename: &rename,
    };
    let counted = PendingMarker {
        starts: marker.starts.saturating_add(1),
        ..marker.clone()
    };
    match write_pending(&files, &counted) {
        Ok(()) => match start_trigger(&counted, (ops.now)(), (ops.uptime)()) {
            None => Gate::Go,
            Some(reason) => settle_rollback(swap, ops.open, &files, &counted, reason, spool_line),
        },
        Err(word) => {
            error!(word, "the start could not be counted, rolling back");
            let gate = settle_rollback(swap, ops.open, &files, marker, RollbackReason::StateUnwritable, spool_line);
            if gate == Gate::Go {
                spool_state(spool_line, STATE_UNWRITABLE, &[("version", marker.version.as_str())]);
            }
            gate
        }
    }
}


/// The failed image of an earlier rollback is removed at every start under the lock.
pub fn reap_failed(program: &str) -> usize {
    Path::new(program)
        .parent()
        .map_or(0, |directory| match remove_if_present(&directory.join(FAILED_FILE)) {
            Ok(removed) => usize::from(removed),
            Err(failure) => {
                warn!(kind = ?failure.kind(), "the failed image of a rollback was not removed");
                0
            }
        })
}


/// The gate of one installed image: only the image at the installed program path decides, so a console run from elsewhere never touches an install.
pub fn gate_image(ops: &ConfirmOps, state_dir: &Path, image: HeldImage, spool_line: SpoolLine<'_>) -> Gate {
    let update = state_dir.join(UPDATE_DIR);
    match entry_exists(&update.join(PENDING_FILE)) {
        Ok(true) if location_matches(&image.path, ops.program) => {
            let swap = (ops.swap)(Arc::new(image));
            match early_state(ops, &swap, &update) {
                Ok(Early::Installed(held, marker)) => count_and_decide(ops, &swap, &held, &marker, spool_line),
                Ok(Early::Aborted) => {
                    info!("an update that never installed was undone at start");
                    spool_state(spool_line, WORD_UPDATE_ABORTED, &[]);
                    Gate::Go
                }
                Ok(Early::Clear) => Gate::Go,
                Err(word) => {
                    warn!(word, "the pending update is settled by the later start step");
                    Gate::Go
                }
            }
        }
        Ok(_) => Gate::Go,
        Err(failure) => {
            warn!(kind = ?failure.kind(), "the pending marker cannot be looked up");
            Gate::Go
        }
    }
}


/// The start gate, under the agent lock and before anything else of the service: the failed image reaped, then the pending install counted and judged.
pub fn start_gate(ops: &ConfirmOps, state_dir: &Path, spool_line: SpoolLine<'_>) -> Gate {
    reap_failed(ops.program);
    match (ops.image)() {
        Ok(image) => gate_image(ops, state_dir, image, spool_line),
        Err(failure) => {
            warn!(kind = ?failure.kind(), "the running image cannot be opened, the start step refuses it later");
            Gate::Go
        }
    }
}


/// What the confirm decides: the new image is healthy, or it is rolled back for a reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Confirm,
    Rollback(RollbackReason),
}


/// One state line into the spool, under the spool directory judge and the spool lock.
pub fn append_state_line(spool: &Path, line: String) -> io::Result<bool> {
    judged_directory(spool)
        .map_err(io::Error::other)
        .and_then(|_handle| append_locked(std::iter::once(Ok(line)), spool, LOCK_ATTEMPTS, &mut pause_between_lock_attempts))
}


/// The update directory held and the marker of an install this very image has to confirm; anything else (no marker, another image, a refusal) is no watch.
pub fn watched_marker(stage: &StageEnv) -> Option<(sys_windows::types::ProtectedDir, PendingMarker)> {
    let swap = &stage.swap;
    let program = swap.program_path.to_str().filter(|program| location_matches(&swap.image.path, program))?;
    let held = (stage.protect)(&stage.state_dir.join(UPDATE_DIR))
        .inspect_err(|failure| warn!(%failure, program, "the update directory is refused, no watch"))
        .ok()?;
    let marker = read_pending(stage.open, &held.path)
        .inspect_err(|word| warn!(word, "the pending marker is unreadable, no watch"))
        .ok()
        .flatten()?;
    let digest = image_digest(&swap.image.file)
        .inspect_err(|word| warn!(word, "the running image cannot be hashed, no watch"))
        .ok()?;
    (digest == marker.new_sha256).then_some((held, marker))
}


/// A version that is not the marker's is rolled back at once; else the first answered heartbeat confirms and the deadline rolls back. `None`: the service ended first.
pub fn watch_verdict(receiver: &Receiver<()>, early: Option<RollbackReason>, deadline: Duration) -> Option<Verdict> {
    match early {
        Some(reason) => Some(Verdict::Rollback(reason)),
        None => match receiver.recv_timeout(deadline) {
            Ok(()) => Some(Verdict::Confirm),
            Err(RecvTimeoutError::Timeout) => Some(Verdict::Rollback(RollbackReason::Watchdog)),
            Err(RecvTimeoutError::Disconnected) => None,
        },
    }
}


/// The verdict applied: a confirm removes the marker (`highest` and the new image stay), a rollback is `settle_rollback`.
pub fn settle_verdict(
    stage: &StageEnv,
    held: &sys_windows::types::ProtectedDir,
    marker: &PendingMarker,
    verdict: Verdict,
    spool_line: SpoolLine<'_>,
) -> Gate {
    let rename = |from: &str, to: &str| (stage.swap.rename)(held, from, to);
    let files = StateFiles {
        directory: &held.path,
        rename: &rename,
    };
    match verdict {
        Verdict::Confirm => {
            match remove_if_present(&files.directory.join(PENDING_FILE)) {
                Ok(_removed) => spool_state(spool_line, STATE_CONFIRMED, &[("version", marker.version.as_str())]),
                Err(failure) => error!(kind = ?failure.kind(), "the pending marker was not cleared at the confirm"),
            }
            Gate::Go
        }
        Verdict::Rollback(reason) => settle_rollback(&stage.swap, stage.open, &files, marker, reason, spool_line),
    }
}


/// The watch of one installed image: wait for the verdict, apply it, and ask the service to end when the previous image is back.
pub fn run_watch(
    stage: &StageEnv,
    spool: &Path,
    held: sys_windows::types::ProtectedDir,
    marker: PendingMarker,
    receiver: Receiver<()>,
) -> Option<Gate> {
    let early = (marker.version != stage.version).then_some(RollbackReason::VersionMismatch);
    watch_verdict(&receiver, early, stage.health_deadline).map(|verdict| {
        let mut spool_line = |kind: OwnLine, fields: Map<String, Value>| append_state_line(spool, own_line(kind, run_stamp((stage.now)()), fields));
        let gate = settle_verdict(stage, &held, &marker, verdict, &mut spool_line);
        if gate == Gate::Restart {
            stage.end.notify_one();
        }
        gate
    })
}


/// The body of the watch thread: the slot is freed by every end but a finished rollback, after which the service ends.
pub fn watch_job(
    stage: Arc<StageEnv>,
    spool: std::path::PathBuf,
    held: sys_windows::types::ProtectedDir,
    marker: PendingMarker,
    receiver: Receiver<()>,
    guard: SlotGuard,
) {
    let ended = run_watch(&stage, &spool, held, marker, receiver);
    info!(?ended, "the update watch ended");
    if ended == Some(Gate::Restart) {
        keep_until_end(guard);
    }
}
