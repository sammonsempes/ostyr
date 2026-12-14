//! The start side of an update, first slice: read the marker, count the start, judge the running executable against it.

use crate::model::StateDir;
use crate::policy_change::WORD_BUSY;
use crate::spool::append_locked;
use crate::types::SpoolLock;
use crate::update_install::{abandon_pending, read_pending, take_update_lock, write_pending, PendingMarker};
use crate::update_stage::{io_word, sub_if_present, UPDATE_DIR};
use crate::update_swap::{install_error, InstallHooks};
use agent_command::model::MAX_PACKAGE_BYTES;
use core_audit::ecs::ECS_VERSION;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::path::Path;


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
    match sub_if_present(state, UPDATE_DIR) {
        Err(error) => StartOutcome::Corrupt(io_word(error)),
        Ok(None) => StartOutcome::NoUpdate,
        Ok(Some(update)) => match take_update_lock(&update) {
            Err(WORD_BUSY) => StartOutcome::Busy,
            Err(word) => StartOutcome::Corrupt(word),
            Ok(_lock) => judge_marker(&update, root, hooks),
        },
    }
}


/// The spool line of an outcome, if it has one: `update_aborted` with the marker's version, `update_state_corrupt` with the closed word.
pub fn start_line(outcome: &StartOutcome, timestamp: &str) -> Option<String> {
    let state = match outcome {
        StartOutcome::Aborted(marker) => Some(json!({"state": STATE_ABORTED, "version": marker.version})),
        StartOutcome::Corrupt(word) => Some(json!({"state": STATE_CORRUPT, "reason": word})),
        StartOutcome::NoUpdate | StartOutcome::Busy | StartOutcome::Pending(_) => None,
    };
    state.map(|update| {
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "agent.update"},
            "agent": {"update": update},
        })
        .to_string()
    })
}


/// Logs the outcome and spools its line; a failed append is logged and never stops the agent.
pub fn announce_start(outcome: &StartOutcome, spool: &Path, lock: &SpoolLock, timestamp: &str) {
    let described = format!("{outcome:?}");
    tracing::info!(described, "update state at start");
    start_line(outcome, timestamp).iter().for_each(|line| {
        append_locked(lock, std::iter::once(Ok(line.clone())), spool)
            .inspect_err(|error| tracing::error!(%error, "update start line not spooled"))
            .ok();
    });
}
