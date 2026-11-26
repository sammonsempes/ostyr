//! Judges every directory above an audit file: only root and the effective user may own one, none may be group or other writable, none may be a link.

use crate::error::AuditError;
use crate::log::refuse_directory_form;
use rustix::fs::{fstat, openat, Mode, OFlags};
use std::ffi::OsStr;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path};


pub const GROUP_OTHER_WRITE: u32 = 0o022;


pub const STICKY_BIT: u32 = 0o1000;


pub const NOT_OWNED: &str = "a directory above the audit log is not owned by root or the service user";


pub const WRITABLE: &str = "a directory above the audit log is writable by group or others";


const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);


/// An ancestor may be group or other writable when sticky (`/tmp`); the directory holding the log may not.
pub fn judge_directory(owner: u32, mode: u32, expected_uid: u32, ancestor: bool) -> Result<(), AuditError> {
    let sticky_exempt = ancestor && mode & STICKY_BIT != 0;
    if owner != 0 && owner != expected_uid {
        Err(AuditError::UntrustedDirectory { reason: NOT_OWNED })
    } else if mode & GROUP_OTHER_WRITE != 0 && !sticky_exempt {
        Err(AuditError::UntrustedDirectory { reason: WRITABLE })
    } else {
        Ok(())
    }
}


pub fn judge_handle_directory(handle: &OwnedFd, expected_uid: u32, ancestor: bool) -> Result<(), AuditError> {
    let stat = fstat(handle).map_err(io::Error::from)?;
    judge_directory(stat.st_uid, stat.st_mode, expected_uid, ancestor)
}


/// A `..` is opened like a name: the directory it reaches is judged on its handle, so it cannot lead past the checks.
pub fn name_of(part: Component<'_>) -> Option<&OsStr> {
    match part {
        Component::Normal(name) => Some(name),
        Component::ParentDir => Some(OsStr::new("..")),
        _ => None,
    }
}


/// Opens the parent of `path` from `/` one name at a time without following a link, judging each directory on its handle.
pub fn open_trusted_parent(path: &Path, expected_uid: u32) -> Result<OwnedFd, AuditError> {
    refuse_directory_form(path)?;
    let absolute = std::path::absolute(path)?;
    let names: Vec<&OsStr> = absolute.components().filter_map(name_of).collect();
    let above_leaf = names.len().saturating_sub(1);
    let start = openat(rustix::fs::CWD, "/", DIRECTORY_FLAGS, Mode::empty()).map_err(io::Error::from)?;
    let directory = names.into_iter().take(above_leaf).try_fold(start, |held, name| {
        judge_handle_directory(&held, expected_uid, true)?;
        Ok::<OwnedFd, AuditError>(openat(&held, name, DIRECTORY_FLAGS, Mode::empty()).map_err(io::Error::from)?)
    })?;
    judge_handle_directory(&directory, expected_uid, false).map(|()| directory)
}
