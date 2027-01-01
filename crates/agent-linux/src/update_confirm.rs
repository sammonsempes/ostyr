//! The start side of an update, first slice: read the marker, count the start, judge the running executable against it.

use crate::blocking::on_thread;
use crate::deploy_slot::{claim_slot, keep_until_end, DeploySlot, DeploySlotGuard};
use crate::exec_events::now_text;
use crate::model::{EndHandles, EndReason, StateDir, HEALTH_DEADLINE_SECONDS, MAX_PENDING_STARTS, RESTART_MARGIN_SECONDS};
use crate::policy_change::WORD_BUSY;
use crate::spool::append_locked;
use crate::stop::request_end;
use crate::types::SpoolLock;
use crate::update_install::{
    abandon_pending, read_pending, reap_temps_locked, take_update_lock, take_update_lock_with, write_pending, PendingMarker,
};
use crate::update_rollback::{booted_since, clear_marker, reason_word, roll_back_with_lock, RollbackOutcome, RollbackReason};
use crate::update_stage::{io_word, open_sub, sub_if_present, UPDATE_DIR};
use crate::update_swap::{install_error, InstallHooks};
use agent_channel::types::SpawnFn;
use agent_command::model::MAX_PACKAGE_BYTES;
use core_audit::ecs::ECS_VERSION;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;


pub const STATE_ABORTED: &str = "update_aborted";


pub const STATE_CORRUPT: &str = "update_state_corrupt";


/// What the start found: no update in flight, a lock held elsewhere, an update state that cannot be judged, a pending install of the running binary (its marker already counts this start) or an install that never happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    NoUpdate,
    Busy,
    Corrupt(&'static str),
    Pending(PendingMarker),
    Aborted(PendingMarker),
}


/// The SHA-256 of at most `limit` bytes of a reader; a reader that holds more gives the digest of `limit + 1` bytes, which no signed digest equals.
pub fn digest_bounded(reader: impl Read, limit: u64) -> io::Result<String> {
    let mut hasher = Sha256::new();
    io::copy(&mut reader.take(limit.saturating_add(1)), &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}


/// The running executable, read once through its own handle and never through a path.
pub fn running_digest(hooks: &InstallHooks, root: &Path) -> Result<String, &'static str> {
    let exe = (hooks.open_exe)(root).map_err(install_error)?;
    digest_bounded(exe, MAX_PACKAGE_BYTES).map_err(install_error)
}


/// This start is counted and flushed before anything else is judged.
pub fn count_start(update: &StateDir, marker: &PendingMarker, hooks: &InstallHooks) -> Result<PendingMarker, &'static str> {
    let counted = PendingMarker {
        starts: marker.starts.saturating_add(1),
        ..marker.clone()
    };
    write_pending(update, &counted, hooks.write)?;
    (hooks.sync_dir)(update).map_err(io_word)?;
    Ok(counted)
}


/// A marker whose `new_sha256` is not the running executable's: the rename never happened (or was overwritten); `highest` goes back and the marker goes.
pub fn abandon_install(update: &StateDir, marker: PendingMarker, hooks: &InstallHooks) -> StartOutcome {
    abandon_pending(update, &marker)
        .and_then(|()| (hooks.sync_dir)(update).map_err(io_word))
        .map_or_else(StartOutcome::Corrupt, |()| StartOutcome::Aborted(marker))
}


/// Judges a counted marker against the running executable.
pub fn judge_running(update: &StateDir, root: &Path, hooks: &InstallHooks, marker: PendingMarker) -> StartOutcome {
    match running_digest(hooks, root) {
        Err(word) => StartOutcome::Corrupt(word),
        Ok(digest) if digest == marker.new_sha256 => StartOutcome::Pending(marker),
        Ok(_) => abandon_install(update, marker, hooks),
    }
}


/// The marker under the held lock: unreadable is `Corrupt` (nothing is deleted), absent is no update.
pub fn judge_marker(update: &StateDir, root: &Path, hooks: &InstallHooks) -> StartOutcome {
    match read_pending(Some(update)) {
        Err(word) => StartOutcome::Corrupt(word),
        Ok(None) => StartOutcome::NoUpdate,
        Ok(Some(marker)) => {
            count_start(update, &marker, hooks).map_or_else(StartOutcome::Corrupt, |counted| judge_running(update, root, hooks, counted))
        }
    }
}


/// At every start, under the one-update lock: the marker is read, this start counted, the running executable judged.
pub fn check_start(state: &StateDir, root: &Path, hooks: &InstallHooks) -> StartOutcome {
    check_start_held(state, root, hooks).0
}


/// `check_start` that first removes the install temporary files under the same lock, and hands back that lock when the install is pending: the settlement reuses that very handle, because reopening the lock file can be refused by a child another thread forked while it was open (the child keeps the lock until its exec).
pub fn check_start_held(state: &StateDir, root: &Path, hooks: &InstallHooks) -> (StartOutcome, Option<OwnedFd>) {
    match sub_if_present(state, UPDATE_DIR) {
        Err(error) => (StartOutcome::Corrupt(io_word(error)), None),
        Ok(None) => (StartOutcome::NoUpdate, None),
        Ok(Some(update)) => match take_update_lock_with(&update, hooks.lock) {
            Err(WORD_BUSY) => (StartOutcome::Busy, None),
            Err(word) => (StartOutcome::Corrupt(word), None),
            Ok(lock) => {
                let reaped = reap_temps_locked(root);
                tracing::debug!(reaped, "install temporary files removed at start");
                let outcome = judge_marker(&update, root, hooks);
                let held = matches!(outcome, StartOutcome::Pending(_)).then_some(lock);
                (outcome, held)
            }
        },
    }
}


/// The slot of a pending install, taken before any order is: no deployment runs while the agent may still end on its verdict.
pub fn claim_pending(outcome: &StartOutcome, slot: &DeploySlot) -> Option<DeploySlotGuard> {
    matches!(outcome, StartOutcome::Pending(_)).then(|| claim_slot(slot)).flatten()
}


/// The agent update event of one state, in the shape every spooled line has.
pub fn update_line(update: serde_json::Value, timestamp: &str) -> String {
    json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "agent.update"},
        "agent": {"update": update},
    })
    .to_string()
}


/// The spool line of an outcome, if it has one: `update_aborted` with the marker's version, `update_state_corrupt` with the closed word.
pub fn start_line(outcome: &StartOutcome, timestamp: &str) -> Option<String> {
    let state = match outcome {
        StartOutcome::Aborted(marker) => Some(json!({"state": STATE_ABORTED, "version": marker.version})),
        StartOutcome::Corrupt(word) => Some(json!({"state": STATE_CORRUPT, "reason": word})),
        StartOutcome::NoUpdate | StartOutcome::Busy | StartOutcome::Pending(_) => None,
    };
    state.map(|update| update_line(update, timestamp))
}


/// Spools one line; a failed append is logged and never stops the agent.
pub fn spool_line(line: &str, spool: &Path, lock: &SpoolLock) {
    append_locked(lock, std::iter::once(Ok(line.to_owned())), spool)
        .inspect_err(|error| tracing::error!(%error, "update line not spooled"))
        .ok();
}


/// Logs the outcome and spools its line; a failed append is logged and never stops the agent.
pub fn announce_start(outcome: &StartOutcome, spool: &Path, lock: &SpoolLock, timestamp: &str) {
    let described = format!("{outcome:?}");
    tracing::info!(described, "update state at start");
    start_line(outcome, timestamp).iter().for_each(|line| spool_line(line, spool, lock));
}


pub const STATE_CONFIRMED: &str = "update_confirmed";


pub const STATE_ROLLED_BACK: &str = "update_rolled_back";


pub const STATE_ROLLBACK_FAILED: &str = "update_rollback_failed";


pub const STATE_ROLLBACK_IMPOSSIBLE: &str = "update_rollback_impossible";


pub const SETTLE_SITE: &str = "update_settle";


pub const SETTLE_THREAD: &str = "update-settle";


/// What the health window decided: the new binary is confirmed, or rolled back for a named reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Confirm,
    Rollback(RollbackReason),
}


/// How the decision ended on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settled {
    Confirmed(String),
    Corrupt(&'static str),
    RolledBack {
        version: String,
        reason: &'static str,
    },
    Impossible {
        version: String,
        reason: &'static str,
        word: &'static str,
    },
    Failed {
        version: String,
        reason: &'static str,
        word: &'static str,
    },
}


/// What the watchdog needs: the held state directory (the `update` directory is opened under it on the settling thread), the injected clock and deadline, the spool and the end handles.
pub struct WatchEnv<'a> {
    pub state: Arc<StateDir>,
    pub root: PathBuf,
    pub hooks: InstallHooks,
    pub spool: PathBuf,
    pub lock: SpoolLock,
    pub healthy: &'a Notify,
    pub deadline: Duration,
    pub now: fn() -> u64,
    pub version: &'static str,
    pub end: EndHandles,
    pub spawn: SpawnFn,
}


/// The reason to roll back at once, if the start already shows one: a version that is not the marker's, the cap of starts, a marker older than the window and a restart margin (a clock set back reads as age zero).
pub fn start_verdict(marker: &PendingMarker, now: u64, uptime: Option<u64>, running_version: &str) -> Option<RollbackReason> {
    let age = now.saturating_sub(marker.created);
    if marker.version != running_version {
        Some(RollbackReason::VersionMismatch)
    } else if marker.starts >= MAX_PENDING_STARTS {
        Some(RollbackReason::Starts {
            booted: booted_since(marker.created, now, uptime),
        })
    } else if age > HEALTH_DEADLINE_SECONDS.saturating_add(RESTART_MARGIN_SECONDS) {
        Some(RollbackReason::Age)
    } else {
        None
    }
}


/// Confirmed by the channel's answered heartbeat, or rolled back when the deadline passes first.
pub async fn wait_healthy(healthy: &Notify, deadline: Duration) -> Verdict {
    tokio::select! {
        biased;
        () = healthy.notified() => Verdict::Confirm,
        () = tokio::time::sleep(deadline) => Verdict::Rollback(RollbackReason::Watchdog),
    }
}


/// The marker goes, under the lock: `highest` and the new executable stay.
pub fn confirm(hooks: &InstallHooks, update: &StateDir, marker: &PendingMarker) -> Settled {
    confirm_with_lock(hooks, update, marker, None)
}


/// `confirm` under a lock already held (the start's), or one taken here when `held` is `None`.
pub fn confirm_with_lock(hooks: &InstallHooks, update: &StateDir, marker: &PendingMarker, held: Option<OwnedFd>) -> Settled {
    held.map_or_else(|| take_update_lock(update), Ok)
        .and_then(|_lock| clear_marker(update, hooks))
        .map_or_else(Settled::Corrupt, |()| Settled::Confirmed(marker.version.clone()))
}


/// The verdict applied on disk.
pub fn settle_verdict(hooks: &InstallHooks, root: &Path, update: &StateDir, marker: &PendingMarker, verdict: Verdict) -> Settled {
    settle_with_lock(hooks, root, update, marker, verdict, None)
}


/// `settle_verdict` under the start's lock when it was kept.
pub fn settle_with_lock(
    hooks: &InstallHooks,
    root: &Path,
    update: &StateDir,
    marker: &PendingMarker,
    verdict: Verdict,
    held: Option<OwnedFd>,
) -> Settled {
    match verdict {
        Verdict::Confirm => confirm_with_lock(hooks, update, marker, held),
        Verdict::Rollback(cause) => {
            let (version, reason) = (marker.version.clone(), reason_word(cause));
            match roll_back_with_lock(hooks, root, update, marker, cause, held) {
                RollbackOutcome::RolledBack => Settled::RolledBack { version, reason },
                RollbackOutcome::Impossible(word) => Settled::Impossible { version, reason, word },
                RollbackOutcome::Failed(word) => Settled::Failed { version, reason, word },
            }
        }
    }
}


/// The spool line of a settled update.
pub fn settled_line(settled: &Settled, timestamp: &str) -> String {
    let update = match settled {
        Settled::Confirmed(version) => json!({"state": STATE_CONFIRMED, "version": version}),
        Settled::Corrupt(word) => json!({"state": STATE_CORRUPT, "reason": word}),
        Settled::RolledBack { version, reason } => json!({"state": STATE_ROLLED_BACK, "version": version, "reason": reason}),
        Settled::Impossible { version, reason, word } => {
            json!({"state": STATE_ROLLBACK_IMPOSSIBLE, "version": version, "reason": reason, "detail": word})
        }
        Settled::Failed { version, reason, word } => json!({"state": STATE_ROLLBACK_FAILED, "version": version, "reason": reason, "detail": word}),
    };
    update_line(update, timestamp)
}


/// The line is spooled first; a finished rollback then ends the agent through the authorised-end path, so the unit starts the restored binary.
pub fn finish(env: &WatchEnv<'_>, settled: &Settled) {
    let described = format!("{settled:?}");
    tracing::info!(described, "update settled");
    spool_line(&settled_line(settled, &now_text()), &env.spool, &env.lock);
    if matches!(settled, Settled::RolledBack { .. }) {
        request_end(&env.end.reason, &env.end.requested, EndReason::Update);
    }
}


/// Applies a verdict on a named thread (a rollback copies a whole executable) and finishes with its result; none when the thread gave none.
pub async fn run_verdict(env: &WatchEnv<'_>, marker: &PendingMarker, verdict: Verdict, held: Option<OwnedFd>) -> Option<Settled> {
    let (hooks, root, state, owned) = (env.hooks, env.root.clone(), Arc::clone(&env.state), marker.clone());
    on_thread(env.spawn, SETTLE_SITE, SETTLE_THREAD, move || {
        open_sub(&state, UPDATE_DIR)
            .map_err(io_word)
            .map_or_else(Settled::Corrupt, |update| settle_with_lock(&hooks, &root, &update, &owned, verdict, held))
    })
    .await
    .inspect_err(|error| tracing::error!(%error, "update verdict not applied"))
    .ok()
    .inspect(|settled| finish(env, settled))
}


/// After the start check: a pending install is rolled back at once for a start-time reason, else the watchdog waits for the first answered heartbeat. The claim is freed by every end but a rollback, after which the process ends.
pub async fn settle_start(env: &WatchEnv<'_>, outcome: &StartOutcome, held: Option<OwnedFd>, claim: Option<DeploySlotGuard>) {
    match outcome {
        StartOutcome::Pending(marker) => {
            let verdict = match start_verdict(marker, (env.now)(), (env.hooks.uptime)(), env.version) {
                Some(reason) => Verdict::Rollback(reason),
                None => wait_healthy(env.healthy, env.deadline).await,
            };
            let settled = run_verdict(env, marker, verdict, held).await;
            claim
                .filter(|_guard| matches!(settled, Some(Settled::RolledBack { .. })))
                .into_iter()
                .for_each(keep_until_end);
        }
        StartOutcome::NoUpdate | StartOutcome::Busy | StartOutcome::Corrupt(_) | StartOutcome::Aborted(_) => {}
    }
}
