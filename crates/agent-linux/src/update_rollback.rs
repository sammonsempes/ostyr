//! The rollback of an update: the previous executable, copied through its own handle and verified, renamed over the new one.

use crate::capabilities::{read_bounded, read_text, MAX_SMALL_BYTES};
use crate::hostmetrics::{parse_uptime, UPTIME_FILE};
use crate::model::StateDir;
use crate::types::ReadFn;
use crate::update_install::{
    abandon_pending, remove_temp, take_update_lock, PendingMarker, BIN_DIR, INSTALL_TEMP_NAME, PREVIOUS_DIR, PRODUCTION_INSTALL_ROOT,
};
use crate::update_stage::{io_word, read_rolled_back, remove_in, source_word, MAX_ROLLED_BACK, PENDING_FILE, ROLLED_BACK_FILE};
use crate::update_swap::{
    clear_leftover, copy_hashing, create_temp, install_error, open_install_directory, seal, InstallHooks, EXE_NAME, PREVIOUS_NAME,
    WORD_PREVIOUS_DIR_MISSING, WORD_UNEXPECTED_LOCATION,
};
use agent_command::model::MAX_PACKAGE_BYTES;
use rustix::fs::{openat, Mode, OFlags};
use rustix::io::Errno;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;


pub const WORD_NO_PREVIOUS: &str = "no_previous";


pub const WORD_PREVIOUS_CHANGED: &str = "previous_changed";


pub const REASON_VERSION_MISMATCH: &str = "version_mismatch";


pub const REASON_STARTS: &str = "starts";


pub const REASON_AGE: &str = "age";


pub const REASON_WATCHDOG: &str = "watchdog";


/// A boot is counted as later than the install only beyond this margin, which covers the whole seconds of the three clocks.
pub const BOOT_MARGIN_SECONDS: u64 = 5;


/// Why an update is taken back; `booted` says whether the machine booted since the install, so that its starts may not be crashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollbackReason {
    VersionMismatch,
    Starts { booted: bool },
    Age,
    Watchdog,
}


/// The closed word of a reason, the one every line carries.
pub fn reason_word(reason: RollbackReason) -> &'static str {
    match reason {
        RollbackReason::VersionMismatch => REASON_VERSION_MISMATCH,
        RollbackReason::Starts { .. } => REASON_STARTS,
        RollbackReason::Age => REASON_AGE,
        RollbackReason::Watchdog => REASON_WATCHDOG,
    }
}


/// Whether the version is refused from now on: only when the image is at fault, never for a cut network or a machine switched off.
pub fn forbids_version(reason: RollbackReason) -> bool {
    match reason {
        RollbackReason::VersionMismatch => true,
        RollbackReason::Starts { booted } => !booted,
        RollbackReason::Age => false,
        RollbackReason::Watchdog => false,
    }
}


/// Whether the machine booted after the install; an unknown uptime or a clock behind the install is no boot, so the version is refused.
pub fn booted_since(created: u64, now: u64, uptime: Option<u64>) -> bool {
    uptime.is_some_and(|seconds| now.saturating_sub(seconds) > created.saturating_add(BOOT_MARGIN_SECONDS))
}


/// The whole seconds of `proc/uptime` under the root, through the capped read; anything unusable is `None`, logged.
pub fn uptime_under(root: &Path, read: ReadFn) -> Option<u64> {
    let seconds = read_text(root, UPTIME_FILE, read, MAX_SMALL_BYTES).as_deref().and_then(parse_uptime)?;
    Duration::try_from_secs_f64(seconds)
        .inspect_err(|error| tracing::warn!(%error, "uptime refused"))
        .ok()
        .map(|elapsed| elapsed.as_secs())
}


/// The production uptime.
pub fn system_uptime() -> Option<u64> {
    uptime_under(Path::new(PRODUCTION_INSTALL_ROOT), read_bounded)
}


/// How a rollback ended: the previous executable is in place (the process must end), nothing could be restored and the marker is cleared (the agent stays on the new binary), or a step failed and the marker is kept for the next start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RollbackOutcome {
    RolledBack,
    Impossible(&'static str),
    Failed(&'static str),
}


/// The previous executable opened relative to its directory handle, never through a link; `None` when it is absent, a link or not a regular file.
pub fn open_previous(previous: &StateDir) -> io::Result<Option<File>> {
    match openat(
        &previous.handle,
        PREVIOUS_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(Errno::NOENT | Errno::LOOP) => Ok(None),
        Err(errno) => Err(io::Error::from(errno)),
        Ok(descriptor) => {
            let file = File::from(descriptor);
            let regular = file.metadata()?.is_file();
            Ok(regular.then_some(file))
        }
    }
}


/// The previous executable copied from the handle to the update temporary name next to the executable, hashed as it is written; true when the copy is the marker's digest and sealed.
pub fn copy_previous(hooks: &InstallHooks, source: &mut File, bin: &StateDir, expected: &str) -> Result<bool, &'static str> {
    clear_leftover(bin, INSTALL_TEMP_NAME)?;
    let mut temp = create_temp(bin, INSTALL_TEMP_NAME).map_err(install_error)?;
    let copied = copy_hashing(source, MAX_PACKAGE_BYTES.saturating_add(1), &mut temp, hooks.chunk).map_err(install_error);
    let sealed = copied.and_then(|(length, digest)| {
        if length <= MAX_PACKAGE_BYTES && digest == expected {
            seal(temp).map(|()| true).map_err(install_error)
        } else {
            Ok(false)
        }
    });
    match sealed {
        Ok(true) => Ok(true),
        other => {
            remove_temp(bin, INSTALL_TEMP_NAME);
            other
        }
    }
}


/// Adds the refused version to `rolled_back`, dropping the oldest line when the list is full; the file and its directory are flushed.
pub fn record_rolled_back(update: &StateDir, version: &str, hooks: &InstallHooks) -> Result<(), &'static str> {
    let known = read_rolled_back(Some(update))?;
    let listed = known.iter().any(|line| line == version);
    let appended: Vec<String> = known.into_iter().chain((!listed).then(|| version.to_owned())).collect();
    let excess = appended.len().saturating_sub(MAX_ROLLED_BACK);
    let text: String = appended.iter().skip(excess).map(|line| format!("{line}\n")).collect();
    (hooks.write)(update, Path::new(ROLLED_BACK_FILE), &text).map_err(source_word)?;
    (hooks.sync_dir)(update).map_err(io_word)
}


/// The order of a rollback: `rolled_back` when the reason forbids the version, the rename over the executable and its directory flush, then `highest` and the marker. A failure before the rename keeps the marker.
pub fn swap_previous_in(
    hooks: &InstallHooks,
    update: &StateDir,
    bin: &StateDir,
    marker: &PendingMarker,
    reason: RollbackReason,
) -> Result<(), &'static str> {
    if forbids_version(reason) {
        record_rolled_back(update, &marker.version, hooks).inspect_err(|_word| {
            remove_temp(bin, INSTALL_TEMP_NAME);
        })?;
    }
    (hooks.rename)(bin, INSTALL_TEMP_NAME, bin, EXE_NAME)
        .map_err(install_error)
        .inspect_err(|_word| {
            remove_temp(bin, INSTALL_TEMP_NAME);
        })?;
    (hooks.sync_dir)(bin)
        .inspect_err(|error| tracing::error!(%error, "executable directory not flushed after the rollback"))
        .ok();
    abandon_pending(update, marker)
        .and_then(|()| (hooks.sync_dir)(update).map_err(io_word))
        .inspect_err(|word| tracing::error!(word, "rollback record not cleared"))
        .ok();
    Ok(())
}


/// The marker alone is cleared when nothing can be restored: `highest` stays, the new binary stays.
pub fn clear_marker(update: &StateDir, hooks: &InstallHooks) -> Result<(), &'static str> {
    remove_in(update, PENDING_FILE)
        .map_err(io_word)
        .and_then(|()| (hooks.sync_dir)(update).map_err(io_word))
}


/// The directories, the previous handle, the verified copy, then the swap.
pub fn restore_previous(
    hooks: &InstallHooks,
    root: &Path,
    update: &StateDir,
    marker: &PendingMarker,
    reason: RollbackReason,
) -> Result<RollbackOutcome, &'static str> {
    let bin = open_install_directory(root, BIN_DIR, WORD_UNEXPECTED_LOCATION)?;
    match open_install_directory(root, PREVIOUS_DIR, WORD_PREVIOUS_DIR_MISSING) {
        Err(WORD_PREVIOUS_DIR_MISSING) => Ok(RollbackOutcome::Impossible(WORD_NO_PREVIOUS)),
        Err(word) => Err(word),
        Ok(previous) => match open_previous(&previous).map_err(install_error)? {
            None => Ok(RollbackOutcome::Impossible(WORD_NO_PREVIOUS)),
            Some(mut file) => match copy_previous(hooks, &mut file, &bin, &marker.previous_sha256)? {
                false => Ok(RollbackOutcome::Impossible(WORD_PREVIOUS_CHANGED)),
                true => swap_previous_in(hooks, update, &bin, marker, reason).map(|()| RollbackOutcome::RolledBack),
            },
        },
    }
}


/// One rollback under the one-update lock; a refusal is `Failed` with the marker kept, except when there is nothing to restore.
pub fn roll_back_update(hooks: &InstallHooks, root: &Path, update: &StateDir, marker: &PendingMarker, reason: RollbackReason) -> RollbackOutcome {
    roll_back_with_lock(hooks, root, update, marker, reason, None)
}


/// `roll_back_update` under a lock already held (the start's), or one taken here when `held` is `None`.
pub fn roll_back_with_lock(
    hooks: &InstallHooks,
    root: &Path,
    update: &StateDir,
    marker: &PendingMarker,
    reason: RollbackReason,
    held: Option<OwnedFd>,
) -> RollbackOutcome {
    let outcome = held
        .map_or_else(|| take_update_lock(update), Ok)
        .and_then(|_lock| restore_previous(hooks, root, update, marker, reason))
        .and_then(|restored| match restored {
            RollbackOutcome::Impossible(word) => clear_marker(update, hooks).map(|()| RollbackOutcome::Impossible(word)),
            other => Ok(other),
        });
    outcome.unwrap_or_else(RollbackOutcome::Failed)
}
