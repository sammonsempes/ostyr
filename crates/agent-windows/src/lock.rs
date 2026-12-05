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


/// The production open: read and write, created when absent, never truncated.
pub fn open_lock_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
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
