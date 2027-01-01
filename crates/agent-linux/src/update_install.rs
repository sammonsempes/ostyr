//! The install side of an update, first slice: the one-update lock, the pending marker, the bin-directory temporary files.

use crate::cursor::write_state_text;
use crate::error::OsqueryError;
use crate::model::StateDir;
use crate::osquery::{lock_fault, open_regular};
use crate::policy_change::WORD_BUSY;
use crate::types::{LockFn, StateWriteFn};
use crate::update_stage::{
    entry_exists, io_word, read_floor, release_version_key, remove_in, source_word, sub_if_present, unreadable, HIGHEST_FILE, MAX_VERSION_FILE_BYTES,
    PENDING_FILE, UPDATE_DIR,
};
use core_config::trusted_dir::{open_trusted_dir, TrustedDirError};
use rustix::fs::{flock, fstat, FlockOperation};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};


/// The root every install path is read under; tests give a fake one.
pub const PRODUCTION_INSTALL_ROOT: &str = "/";


/// The directory of the running executable.
pub const BIN_DIR: &str = "/usr/local/bin";


/// The root-owned directory of the previous executable, created by the installer.
pub const PREVIOUS_DIR: &str = "/usr/local/lib/ostyr";


/// The temporary name of the new executable, in its own directory (never `.ostyr-agent-linux.new`, which is install.sh's).
pub const INSTALL_TEMP_NAME: &str = ".ostyr-agent-linux.update";


/// The temporary name of the previous copy, in the previous directory.
pub const PREVIOUS_TEMP_NAME: &str = ".ostyr-agent-linux.previous.update";


pub const LOCK_FILE: &str = "lock";


pub const LOCK_NOT_REGULAR: &str = "update lock is not a regular file";


/// The most a marker can hold: six short lines.
pub const MAX_PENDING_BYTES: usize = 512;


pub const SHA256_HEX_LEN: usize = 64;


pub const NO_PRIOR_HIGHEST: &str = "none";


/// `update/pending`: what an install in flight must let the next start decide on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingMarker {
    pub version: String,
    pub previous_sha256: String,
    pub new_sha256: String,
    pub starts: u32,
    pub created: u64,
    pub prior_highest: Option<String>,
}


/// The path of an absolute install directory under the injected root.
pub fn rooted(root: &Path, absolute: &str) -> PathBuf {
    root.join(absolute.trim_start_matches('/'))
}


fn lock_word(error: OsqueryError) -> &'static str {
    unreadable(&error)
}


/// The production non-blocking exclusive `flock`.
pub fn flock_exclusive(file: &OwnedFd) -> Result<(), Errno> {
    flock(file, FlockOperation::NonBlockingLockExclusive)
}


/// `<state>/update/lock`: opened like osquery's lock (0600, never through a link, judged on the handle), then a non-blocking exclusive `flock`; held until the returned handle is dropped.
pub fn take_update_lock_with(update: &StateDir, lock: LockFn) -> Result<OwnedFd, &'static str> {
    let directory = OwnedFd::from(update.handle.try_clone().map_err(io_word)?);
    let file = open_regular(&directory, LOCK_FILE, LOCK_NOT_REGULAR).map_err(lock_word)?;
    let stat = fstat(&file).map_err(io::Error::from).map_err(io_word)?;
    lock_fault(stat.st_mode, stat.st_uid, geteuid().as_raw()).map_or(Ok(()), |reason| Err(unreadable(&reason)))?;
    match lock(&file) {
        Ok(()) => Ok(file),
        Err(Errno::WOULDBLOCK) => Err(WORD_BUSY),
        Err(errno) => Err(io_word(io::Error::from(errno))),
    }
}


pub fn take_update_lock(update: &StateDir) -> Result<OwnedFd, &'static str> {
    take_update_lock_with(update, flock_exclusive)
}


/// The marker text: six `key value` lines, in this order.
pub fn render_pending(marker: &PendingMarker) -> String {
    format!(
        "version {}\nprevious_sha256 {}\nnew_sha256 {}\nstarts {}\ncreated {}\nprior_highest {}\n",
        marker.version,
        marker.previous_sha256,
        marker.new_sha256,
        marker.starts,
        marker.created,
        marker.prior_highest.as_deref().unwrap_or(NO_PRIOR_HIGHEST)
    )
}


fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key).and_then(|rest| rest.strip_prefix(' '))
}


fn lower_hex(text: &str) -> bool {
    text.len() == SHA256_HEX_LEN && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// The marker of a text that is exactly what `render_pending` writes (so no sign, no leading zero, no extra line); anything else is `None`.
pub fn parse_pending(text: &str) -> Option<PendingMarker> {
    let lines: Vec<&str> = text.split_terminator('\n').collect();
    match lines.as_slice() {
        [version, previous, new, starts, created, prior] => {
            let prior_text = field(prior, "prior_highest")?;
            let prior_highest = match prior_text {
                NO_PRIOR_HIGHEST => None,
                other => Some(release_version_key(other).map(|_key| other.to_owned())?),
            };
            let marker = PendingMarker {
                version: field(version, "version")
                    .filter(|candidate| release_version_key(candidate).is_some())?
                    .to_owned(),
                previous_sha256: field(previous, "previous_sha256").filter(|candidate| lower_hex(candidate))?.to_owned(),
                new_sha256: field(new, "new_sha256").filter(|candidate| lower_hex(candidate))?.to_owned(),
                starts: field(starts, "starts")?.parse().ok()?,
                created: field(created, "created")?.parse().ok()?,
                prior_highest,
            };
            let below_version = marker
                .prior_highest
                .as_deref()
                .is_none_or(|earlier| release_version_key(earlier) < release_version_key(&marker.version));
            (below_version && render_pending(&marker) == text).then_some(marker)
        }
        _ => None,
    }
}


/// `update/pending`: absent is no install in flight; anything that is not a marker is `state_unreadable`.
pub fn read_pending(update: Option<&StateDir>) -> Result<Option<PendingMarker>, &'static str> {
    read_floor(update, PENDING_FILE, MAX_PENDING_BYTES)?
        .map(|text| parse_pending(&text).ok_or_else(|| unreadable(&"pending marker is not a marker")))
        .transpose()
}


pub fn write_pending(update: &StateDir, marker: &PendingMarker, write: StateWriteFn) -> Result<(), &'static str> {
    write(update, Path::new(PENDING_FILE), &render_pending(marker)).map_err(source_word)
}


pub fn write_highest(update: &StateDir, version: &str, write: StateWriteFn) -> Result<(), &'static str> {
    write(update, Path::new(HIGHEST_FILE), &format!("{version}\n")).map_err(source_word)
}


/// Puts `highest` back to what it was before the install began: the prior version, or no file.
pub fn restore_highest(update: &StateDir, prior: Option<&str>) -> Result<(), &'static str> {
    match prior {
        Some(version) => write_highest(update, version, write_state_text),
        None => remove_in(update, HIGHEST_FILE).map_err(io_word),
    }
}


/// Drops an install that did not reach its rename: `highest` first and only while it still holds the marker's version (a forged marker never lowers the floor), then the marker.
pub fn abandon_pending(update: &StateDir, marker: &PendingMarker) -> Result<(), &'static str> {
    let current = read_floor(Some(update), HIGHEST_FILE, MAX_VERSION_FILE_BYTES)?;
    if current.is_some_and(|text| text == format!("{}\n", marker.version)) {
        restore_highest(update, marker.prior_highest.as_deref())?;
    }
    remove_in(update, PENDING_FILE).map_err(io_word)
}


/// Writes the marker, then raises `highest`; a failure of either undoes both, so a disk error never blocks the signed version as `not_newer`.
pub fn record_install(update: &StateDir, marker: &PendingMarker, write: StateWriteFn) -> Result<(), &'static str> {
    let written = write_pending(update, marker, write).and_then(|()| write_highest(update, &marker.version, write));
    written.inspect_err(|_word| {
        abandon_pending(update, marker)
            .inspect_err(|word| tracing::error!(word, "install record not undone"))
            .ok();
    })
}


/// Removes one temporary name of an open directory; the count removed, a failure logged.
pub fn remove_temp(directory: &StateDir, name: &str) -> usize {
    entry_exists(directory, name)
        .and_then(|present| if present { remove_in(directory, name).map(|()| 1) } else { Ok(0) })
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "install temporary file not reaped");
            0
        })
}


/// Reaps one temporary name in one install directory; a missing directory is nothing to reap, an untrusted one is logged.
pub fn reap_in(root: &Path, directory: &str, name: &str) -> usize {
    match open_trusted_dir(&rooted(root, directory), 0) {
        Ok(handle) => remove_temp(&StateDir { handle: File::from(handle) }, name),
        Err(TrustedDirError::Io(error)) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => {
            tracing::warn!(%error, "install directory not trusted, temporary file left");
            0
        }
    }
}


/// The removal itself, for a caller that already holds the one-update lock.
pub fn reap_temps_locked(root: &Path) -> usize {
    reap_in(root, BIN_DIR, INSTALL_TEMP_NAME) + reap_in(root, PREVIOUS_DIR, PREVIOUS_TEMP_NAME)
}


/// At every start, under the one-update lock and whatever the marker says: both temporary files of an install are removed. A held lock is `busy`.
pub fn reap_install_temps(state: &StateDir, root: &Path) -> Result<usize, &'static str> {
    match sub_if_present(state, UPDATE_DIR).map_err(io_word)? {
        None => Ok(0),
        Some(update) => {
            let _lock = take_update_lock(&update)?;
            Ok(reap_temps_locked(root))
        }
    }
}
