use crate::error::FetchError;
use crate::model::{FetchPlatform, StagingDir, StagingFault, STAGED_FILE_MODE, STAGING_DIR_FORBIDDEN_BITS};
use crate::packages::valid_digest;
use rustix::fs::{fstat, fstatvfs, openat, unlinkat, AtFlags, Mode, OFlags, CWD};
use rustix::io::Errno;
use std::fs::File;
use std::io;
use std::path::Path;


/// The Linux form: the directory is opened with `O_DIRECTORY | O_NOFOLLOW`, files are created with `O_EXCL | O_NOFOLLOW` relative to that handle.
pub fn unix_platform() -> FetchPlatform {
    FetchPlatform {
        open_dir: open_staging_dir,
        create_file: create_staged_file,
        free_bytes: free_bytes_of,
        remove_file: remove_staged_file,
    }
}


/// The reason a staging directory is not trusted: owned by the process user alone, with no group or other access.
pub fn staging_dir_fault(owner: u32, process_uid: u32, mode: u32) -> Option<StagingFault> {
    if owner != process_uid {
        Some(StagingFault::WrongOwner)
    } else if mode & STAGING_DIR_FORBIDDEN_BITS != 0 {
        Some(StagingFault::TooOpen)
    } else {
        None
    }
}


pub fn open_fault(errno: Errno) -> FetchError {
    match errno {
        Errno::NOENT => FetchError::StagingDir(StagingFault::Missing),
        Errno::NOTDIR | Errno::LOOP => FetchError::StagingDir(StagingFault::NotDirectory),
        other => FetchError::Io(other.into()),
    }
}


/// Opens the directory once without following a symbolic link and judges that same handle.
pub fn open_staging_dir(path: &Path) -> Result<StagingDir, FetchError> {
    let descriptor = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(open_fault)?;
    let status = fstat(&descriptor).map_err(io::Error::from)?;
    match staging_dir_fault(status.st_uid, rustix::process::geteuid().as_raw(), status.st_mode) {
        None => Ok(StagingDir {
            handle: File::from(descriptor),
            path: path.to_path_buf(),
        }),
        Some(fault) => Err(FetchError::StagingDir(fault)),
    }
}


pub fn create_fault(errno: Errno) -> FetchError {
    match errno {
        Errno::EXIST => FetchError::Exists,
        other => FetchError::Io(other.into()),
    }
}


/// A new 0600 file named after a package digest, relative to the directory handle; an existing name or a link at it is refused.
pub fn create_staged_file(dir: &StagingDir, name: &str) -> Result<File, FetchError> {
    if valid_digest(name) {
        openat(
            &dir.handle,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(STAGED_FILE_MODE),
        )
        .map(File::from)
        .map_err(create_fault)
    } else {
        Err(FetchError::BadDigest)
    }
}


pub fn free_bytes_of(dir: &StagingDir) -> io::Result<u64> {
    let status = fstatvfs(&dir.handle)?;
    Ok(status.f_bavail.saturating_mul(status.f_frsize))
}


pub fn remove_staged_file(dir: &StagingDir, name: &str) -> io::Result<()> {
    unlinkat(&dir.handle, name, AtFlags::empty()).map_err(io::Error::from)
}
