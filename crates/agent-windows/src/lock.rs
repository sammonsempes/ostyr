//! The one lock file of the state directory: the service holds it from its start to its exit, `isolation release` takes it too, so two writers never fork the audit chain.

use crate::types::{LockFn, OpenLockFn};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use thiserror::Error;


pub const LOCK_FILE_NAME: &str = "agent.lock";


#[derive(Debug, Error)]
pub enum LockError {
    #[error("agent_running")]
    AgentRunning,
    #[error("not elevated: the lock file in the state directory cannot be opened for writing")]
    NotElevated(#[source] std::io::Error),
    #[error("cannot take the agent lock")]
    Io(#[source] std::io::Error),
}


pub fn lock_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LOCK_FILE_NAME)
}


pub const FILE_SHARE_READ: u32 = 1;


pub const FILE_SHARE_WRITE: u32 = 2;


/// Windows: share read and write but not delete, so the held lock file can be neither removed nor renamed.
#[cfg(windows)]
pub fn restrict_sharing(options: &mut OpenOptions) {
    std::os::windows::fs::OpenOptionsExt::share_mode(options, FILE_SHARE_READ | FILE_SHARE_WRITE);
}


#[cfg(not(windows))]
pub fn restrict_sharing(_options: &mut OpenOptions) {}


/// The production open: read and write, created when absent, never truncated, no delete sharing on Windows.
pub fn open_lock_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    restrict_sharing(&mut options);
    options.open(path)
}


/// The release open: the same options and sharing, but the file must already exist (a missing one is `NotFound`, nothing is created).
pub fn open_existing_lock_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(false);
    restrict_sharing(&mut options);
    options.open(path)
}


/// The production lock: exclusive, never waiting.
pub fn try_lock_exclusive(file: &File) -> Result<(), TryLockError> {
    file.try_lock()
}


/// Opens the lock file (an access refusal means the caller is not elevated: the state directory is writable by SYSTEM and Administrators only) and takes it exclusively without waiting.
pub fn take_lock_with(path: &Path, open: OpenLockFn, lock: LockFn) -> Result<File, LockError> {
    let file = open(path).map_err(|failure| match failure.kind() {
        ErrorKind::PermissionDenied => LockError::NotElevated(failure),
        _ => LockError::Io(failure),
    })?;
    match lock(&file) {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(LockError::AgentRunning),
        Err(TryLockError::Error(failure)) => Err(LockError::Io(failure)),
    }
}


/// The lock of the state directory as production takes it.
pub fn take_lock(state_dir: &Path) -> Result<File, LockError> {
    take_lock_with(&lock_path(state_dir), open_lock_file, try_lock_exclusive)
}
