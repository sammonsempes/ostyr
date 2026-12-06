#[cfg(unix)]
use crate::types::{FileIdentity, InspectFn, UnlinkFn};
use core_audit::error::AuditError;
#[cfg(unix)]
use core_audit::log::{create_below, open_anchored_below, walk_to_parent, Opener, SYSTEM_OPENER};
#[cfg(unix)]
use rustix::fs::{openat, unlinkat, AtFlags, Mode, OFlags};
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::fs::{File, Metadata};
use std::io;
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path};
use std::time::SystemTime;
use thiserror::Error;
use tracing::{info, warn};


/// The longest accepted heartbeat path, in bytes.
pub const MAX_HEARTBEAT_PATH_BYTES: usize = 4096;


/// The cadence of a service's heartbeat tick, whatever its live interval.
pub const HEARTBEAT_PERIOD_SECONDS: u64 = 60;


/// The mode bits that grant access to group or others.
pub const GROUP_OTHER_MASK: u32 = 0o077;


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
    #[error("heartbeat file grants access to group or others")]
    LooseMode,
    #[error("heartbeat file is a symbolic link")]
    Symlink,
    #[error("a directory above the heartbeat file is not trusted")]
    Untrusted,
    #[error("/proc is not available to reopen the heartbeat file")]
    ProcUnavailable,
    #[error("heartbeat file is the same file as another file of the service")]
    Shared,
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


/// Each audit refusal in fixed words: no path, uid or mode.
pub fn from_audit(error: AuditError) -> HeartbeatError {
    match error {
        AuditError::Io(source) => io_error(source),
        AuditError::NotRegularFile => HeartbeatError::NotRegular,
        AuditError::SymlinkRefused => HeartbeatError::Symlink,
        AuditError::UntrustedDirectory { .. } => HeartbeatError::Untrusted,
        AuditError::ProcUnavailable => HeartbeatError::ProcUnavailable,
        AuditError::ForeignOwner { .. } => HeartbeatError::Owner,
        AuditError::LinkedFile { .. } => HeartbeatError::Links,
        AuditError::InsecurePermissions { .. } => HeartbeatError::LooseMode,
        _ => HeartbeatError::Io { kind: io::ErrorKind::Other },
    }
}


/// The checks on a heartbeat file: regular, owned by the process user, one link, private, empty.
pub fn judge_heartbeat(is_file: bool, owner: u32, process_user: u32, links: u64, mode: u32, size: u64) -> Result<(), HeartbeatError> {
    if !is_file {
        Err(HeartbeatError::NotRegular)
    } else if owner != process_user {
        Err(HeartbeatError::Owner)
    } else if links != 1 {
        Err(HeartbeatError::Links)
    } else if mode & GROUP_OTHER_MASK != 0 {
        Err(HeartbeatError::LooseMode)
    } else if size != 0 {
        Err(HeartbeatError::NotEmpty)
    } else {
        Ok(())
    }
}


/// The flags of the reopen through `/proc`: pinned by a test, because the anchor already refuses a device.
#[cfg(unix)]
pub const HEARTBEAT_WRITE_FLAGS: OFlags = OFlags::WRONLY.union(OFlags::NONBLOCK).union(OFlags::NOCTTY).union(OFlags::CLOEXEC);


#[cfg(unix)]
pub const ANCHOR_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);


/// The two system calls after the anchored open, injected so tests can fail them.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub struct Calls {
    pub inspect: InspectFn,
    pub unlink: UnlinkFn,
}


#[cfg(unix)]
pub const SYSTEM_CALLS: Calls = Calls {
    inspect: inspect_handle,
    unlink: unlink_name,
};


#[cfg(unix)]
pub fn inspect_handle(handle: &File) -> io::Result<Metadata> {
    handle.metadata()
}


#[cfg(unix)]
pub fn unlink_name(parent: &OwnedFd, leaf: &OsStr) -> rustix::io::Result<()> {
    unlinkat(parent, leaf, AtFlags::empty())
}


/// Opens the existing file through the anchored open, or creates it exclusively when the anchor finds nothing.
#[cfg(unix)]
pub fn open_or_create(parent: &OwnedFd, leaf: &OsStr, opener: &Opener) -> Result<File, AuditError> {
    match open_anchored_below(parent, leaf, HEARTBEAT_WRITE_FLAGS, opener) {
        Err(AuditError::Io(source)) if source.kind() == io::ErrorKind::NotFound => create_below(parent, leaf, opener),
        other => other,
    }
}


/// Walk the trusted parent, open or create below it, judge the handle, then set the modification time on it; nothing is written.
#[cfg(unix)]
pub fn touch_with(path: &Path, now: SystemTime, opener: &Opener, calls: &Calls) -> Result<(), HeartbeatError> {
    let (parent, leaf) = walk_to_parent(path, opener).map_err(from_audit)?;
    let handle = open_or_create(&parent, leaf, opener).map_err(from_audit)?;
    let metadata = (calls.inspect)(&handle).map_err(io_error)?;
    judge_heartbeat(
        metadata.is_file(),
        metadata.uid(),
        rustix::process::geteuid().as_raw(),
        metadata.nlink(),
        metadata.mode(),
        metadata.len(),
    )?;
    handle.set_modified(now).map_err(io_error)
}


#[cfg(unix)]
pub fn touch(path: &Path, now: SystemTime) -> Result<(), HeartbeatError> {
    touch_with(path, now, &SYSTEM_OPENER, &SYSTEM_CALLS)
}


#[cfg(not(unix))]
pub fn touch(_path: &Path, _now: SystemTime) -> Result<(), HeartbeatError> {
    Err(HeartbeatError::Unsupported)
}


/// The device and inode of a file the service reads or appends to; an absent file has none.
#[cfg(unix)]
pub fn identity_of(path: &Path) -> Result<Option<FileIdentity>, HeartbeatError> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(io_error(source)),
    }
}


#[cfg(unix)]
pub fn other_identities(others: &[&Path]) -> Result<Vec<FileIdentity>, HeartbeatError> {
    let found = others.iter().map(|other| identity_of(other)).collect::<Result<Vec<_>, _>>()?;
    Ok(found.into_iter().flatten().collect())
}


/// A leaf may be unlinked when it is a link, a FIFO or a socket, or an empty private file of the process user with one link.
#[cfg(unix)]
pub fn judge_stale(metadata: &Metadata, process_user: u32, identities: &[FileIdentity]) -> Result<(), HeartbeatError> {
    let kind = metadata.file_type();
    if identities.contains(&(metadata.dev(), metadata.ino())) {
        Err(HeartbeatError::Shared)
    } else if kind.is_symlink() || kind.is_fifo() || kind.is_socket() {
        Ok(())
    } else {
        judge_heartbeat(
            kind.is_file(),
            metadata.uid(),
            process_user,
            metadata.nlink(),
            metadata.mode(),
            metadata.len(),
        )
    }
}


#[cfg(unix)]
pub fn errno_error(errno: rustix::io::Errno) -> HeartbeatError {
    io_error(io::Error::from(errno))
}


/// Judges the leaf through an `O_PATH` handle (no driver runs), then unlinks the name below the same held parent.
#[cfg(unix)]
pub fn remove_leaf(parent: &OwnedFd, leaf: &OsStr, identities: &[FileIdentity], calls: &Calls) -> Result<(), HeartbeatError> {
    match openat(parent, leaf, ANCHOR_FLAGS, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(errno) => Err(errno_error(errno)),
        Ok(anchor) => {
            let metadata = (calls.inspect)(&File::from(anchor)).map_err(io_error)?;
            judge_stale(&metadata, rustix::process::geteuid().as_raw(), identities)?;
            (calls.unlink)(parent, leaf).map_err(errno_error)
        }
    }
}


/// Removes a stale heartbeat below the trusted parent; an absent file is fine, anything that is not a heartbeat is refused and kept.
#[cfg(unix)]
pub fn remove_stale_with(path: &Path, others: &[&Path], opener: &Opener, calls: &Calls) -> Result<(), HeartbeatError> {
    let identities = other_identities(others)?;
    match walk_to_parent(path, opener) {
        Err(AuditError::Io(source)) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(refused) => Err(from_audit(refused)),
        Ok((parent, leaf)) => remove_leaf(&parent, leaf, &identities, calls),
    }
}


#[cfg(unix)]
pub fn remove_stale(path: &Path, others: &[&Path]) -> Result<(), HeartbeatError> {
    remove_stale_with(path, others, &SYSTEM_OPENER, &SYSTEM_CALLS)
}


#[cfg(not(unix))]
pub fn remove_stale(_path: &Path, _others: &[&Path]) -> Result<(), HeartbeatError> {
    Err(HeartbeatError::Unsupported)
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


/// The path rules of a `heartbeat_file` setting: absolute, bounded, no `..`, and neither the settings file nor a file the service reads or appends to.
pub fn check_heartbeat_path(path: &Path, settings: &Path, others: &[&Path]) -> Result<(), &'static str> {
    if !path.is_absolute() {
        Err("must be an absolute path")
    } else if path.as_os_str().len() > MAX_HEARTBEAT_PATH_BYTES {
        Err("is too long")
    } else if path.components().any(|part| part == Component::ParentDir) {
        Err("must not contain a .. component")
    } else if path == settings || others.contains(&path) {
        Err("must differ from the settings, pg_settings and audit_file paths")
    } else {
        Ok(())
    }
}
