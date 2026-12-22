#[cfg(unix)]
use crate::recording_files_model::RECORDING_FILE_MODE;
use crate::recording_files_model::{DirFault, FilesError, RecordingDir, FORBIDDEN_DIR_MODE, RECORDING_SUFFIX};
use crate::request::valid_request_id;
#[cfg(unix)]
use crate::types::OpenAtFn;
#[cfg(unix)]
use rustix::fs::{Mode, OFlags};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::path::Path;


/// The one place a file name is built from a session id: the register's grammar admits `/`, so every caller passes here.
pub fn recording_name(session_id: &str) -> Result<String, FilesError> {
    if valid_request_id(session_id) {
        Ok(format!("{session_id}{RECORDING_SUFFIX}"))
    } else {
        Err(FilesError::BadSessionId)
    }
}


/// Judges the opened directory by its owner and mode; the owner must be the effective user of the process.
pub fn dir_fault(owner: u32, effective_user: u32, mode: u32) -> Option<DirFault> {
    if owner != effective_user {
        Some(DirFault::ForeignOwner)
    } else {
        (mode & FORBIDDEN_DIR_MODE != 0).then_some(DirFault::OpenToOthers)
    }
}


pub fn open_dir_fault(error: &io::Error) -> DirFault {
    match error.kind() {
        ErrorKind::NotFound => DirFault::Missing,
        ErrorKind::NotADirectory => DirFault::NotADirectory,
        kind => DirFault::Unreadable(kind),
    }
}


pub fn create_fault(error: &io::Error) -> FilesError {
    match error.kind() {
        ErrorKind::AlreadyExists => FilesError::AlreadyRecorded,
        kind => FilesError::Create(kind),
    }
}


/// The answer of every file call on a system without `openat`.
pub fn unsupported() -> FilesError {
    FilesError::Unsupported
}


/// Opens the directory without following a link and judges the handle. The path is rebuilt from its components first: with a trailing `/` the kernel follows the link.
#[cfg(unix)]
pub fn open_recording_dir(path: &Path) -> Result<RecordingDir, FilesError> {
    use std::os::unix::fs::MetadataExt;
    let refused = |reason: DirFault| FilesError::DirUnsafe { reason };
    let plain: std::path::PathBuf = path.components().collect();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let (handle, metadata) = rustix::fs::open(&plain, flags, Mode::empty())
        .map_err(io::Error::from)
        .map(File::from)
        .and_then(|handle| handle.metadata().map(|metadata| (handle, metadata)))
        .map_err(|error| refused(open_dir_fault(&error)))?;
    match dir_fault(metadata.uid(), rustix::process::geteuid().as_raw(), metadata.mode()) {
        Some(reason) => Err(refused(reason)),
        None => Ok(RecordingDir {
            handle: std::sync::Arc::new(handle),
        }),
    }
}


#[cfg(not(unix))]
pub fn open_recording_dir(_path: &Path) -> Result<RecordingDir, FilesError> {
    Err(unsupported())
}


#[cfg(unix)]
pub fn open_at(dir: &File, name: &str, flags: OFlags, mode: Mode) -> io::Result<File> {
    Ok(File::from(rustix::fs::openat(dir, name, flags, mode)?))
}


/// `O_EXCL` refuses any existing entry, a link included; the name is checked before the call.
#[cfg(unix)]
pub fn create_recording_with(open: OpenAtFn, dir: &RecordingDir, session_id: &str) -> Result<File, FilesError> {
    let name = recording_name(session_id)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    open(&dir.handle, &name, flags, Mode::from_raw_mode(RECORDING_FILE_MODE)).map_err(|error| create_fault(&error))
}


#[cfg(unix)]
pub fn create_recording(dir: &RecordingDir, session_id: &str) -> Result<File, FilesError> {
    create_recording_with(open_at, dir, session_id)
}


#[cfg(not(unix))]
pub fn create_recording(_dir: &RecordingDir, _session_id: &str) -> Result<File, FilesError> {
    Err(unsupported())
}


/// Removes the entry itself, never what a link points at.
#[cfg(unix)]
pub fn remove_recording(dir: &RecordingDir, session_id: &str) -> Result<(), FilesError> {
    let name = recording_name(session_id)?;
    rustix::fs::unlinkat(&*dir.handle, &name, rustix::fs::AtFlags::empty()).map_err(|error| FilesError::Remove(error.kind()))
}


/// Takes back the empty file of a session whose recorder did not start; a failure is logged and the file stays.
#[cfg(unix)]
pub fn discard_empty(dir: &RecordingDir, session_id: &str) {
    if let Err(error) = remove_recording(dir, session_id) {
        let cause = error.to_string();
        tracing::warn!(empty_recording_kept = cause);
    }
}


#[cfg(not(unix))]
pub fn discard_empty(_dir: &RecordingDir, _session_id: &str) {}
