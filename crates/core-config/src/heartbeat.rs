#[cfg(unix)]
use crate::types::{InspectFn, OpenFn};
#[cfg(unix)]
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::path::Path;
use std::time::SystemTime;
use thiserror::Error;
use tracing::{info, warn};


/// The longest accepted heartbeat path, in bytes.
pub const MAX_HEARTBEAT_PATH_BYTES: usize = 4096;


/// The cadence of a service's heartbeat tick, whatever its live interval.
pub const HEARTBEAT_PERIOD_SECONDS: u64 = 60;


/// A refusal or failure of the heartbeat file, in fixed words: never an OS message, never a path.
#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum HeartbeatError {
    #[error("heartbeat file io failed: {kind}")]
    Io { kind: io::ErrorKind },
    #[error("heartbeat path is not a regular file")]
    NotRegular,
    #[error("heartbeat file is not owned by the process user")]
    Owner,
    #[error("heartbeat file has more than one hard link")]
    Links,
    #[error("heartbeat file is not empty")]
    NotEmpty,
    #[error("heartbeat files are not supported on this platform")]
    Unsupported,
}


/// Whether the last touch failed, and how many have failed in all; carried by the service loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeartbeatState {
    pub failing: bool,
    pub failures: u64,
}


pub fn io_error(source: io::Error) -> HeartbeatError {
    HeartbeatError::Io { kind: source.kind() }
}


/// The checks on the opened handle: a regular, empty file of the process user with one link.
pub fn judge_heartbeat(is_file: bool, owner: u32, process_user: u32, links: u64, size: u64) -> Result<(), HeartbeatError> {
    if !is_file {
        Err(HeartbeatError::NotRegular)
    } else if owner != process_user {
        Err(HeartbeatError::Owner)
    } else if links != 1 {
        Err(HeartbeatError::Links)
    } else if size != 0 {
        Err(HeartbeatError::NotEmpty)
    } else {
        Ok(())
    }
}


/// Create-or-open for write only, never following a final symlink, never blocking on a FIFO, never truncating.
#[cfg(unix)]
pub fn open_heartbeat(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(HEARTBEAT_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}


#[cfg(unix)]
pub const HEARTBEAT_MODE: u32 = 0o600;


#[cfg(unix)]
pub fn inspect_handle(handle: &File) -> io::Result<Metadata> {
    handle.metadata()
}


/// Open, judge on the handle, then set the modification time on the same handle; nothing is written.
#[cfg(unix)]
pub fn touch_with(path: &Path, now: SystemTime, open: OpenFn, inspect: InspectFn) -> Result<(), HeartbeatError> {
    use std::os::unix::fs::MetadataExt;
    let handle = open(path).map_err(io_error)?;
    let metadata = inspect(&handle).map_err(io_error)?;
    judge_heartbeat(
        metadata.is_file(),
        metadata.uid(),
        rustix::process::geteuid().as_raw(),
        metadata.nlink(),
        metadata.len(),
    )?;
    handle.set_modified(now).map_err(io_error)
}


#[cfg(unix)]
pub fn touch(path: &Path, now: SystemTime) -> Result<(), HeartbeatError> {
    touch_with(path, now, open_heartbeat, inspect_handle)
}


#[cfg(not(unix))]
pub fn touch(_path: &Path, _now: SystemTime) -> Result<(), HeartbeatError> {
    Err(HeartbeatError::Unsupported)
}


/// Unlinks the file without following a symlink; an absent file is fine.
pub fn remove_stale(path: &Path) -> Result<(), HeartbeatError> {
    match std::fs::remove_file(path) {
        Err(source) if source.kind() != io::ErrorKind::NotFound => Err(io_error(source)),
        Ok(()) | Err(_) => Ok(()),
    }
}


/// The next state after a touch result: one line per change (ok to failing, failing to ok), failures counted.
pub fn next_state(state: HeartbeatState, outcome: Result<(), HeartbeatError>) -> HeartbeatState {
    let failures = state.failures + u64::from(outcome.is_err());
    let next = HeartbeatState {
        failing: outcome.is_err(),
        failures,
    };
    match outcome {
        Err(failure) if !state.failing => {
            let reason = failure.to_string();
            warn!(reason, failures, "heartbeat touch failing");
        }
        Ok(()) if state.failing => info!(failures, "heartbeat touch recovered"),
        Ok(()) | Err(_) => {}
    }
    next
}


/// One touch of the heartbeat file; a failure never stops the service.
pub fn beat(path: &Path, now: SystemTime, state: HeartbeatState) -> HeartbeatState {
    next_state(state, touch(path, now))
}


/// The path rules of a `heartbeat_file` setting: absolute, bounded, and none of the files the service reads or appends to.
pub fn check_heartbeat_path(path: &Path, others: &[&Path]) -> Result<(), &'static str> {
    if !path.is_absolute() {
        Err("must be an absolute path")
    } else if path.as_os_str().len() > MAX_HEARTBEAT_PATH_BYTES {
        Err("is too long")
    } else if others.contains(&path) {
        Err("must differ from the settings, pg_settings and audit_file paths")
    } else {
        Ok(())
    }
}
