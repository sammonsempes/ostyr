//! One trusted-file read: judged directory, no-follow regular file, owner, mode and link count judged on the handle that is read (Unix only).

use crate::trusted_dir::{open_readable_dir, TrustedDirError, GROUP_OTHER_WRITE};
use rustix::fs::{fstat, openat, FileType, Mode, OFlags, RawMode};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::Path;
use thiserror::Error;


pub const ROOT_USER: u32 = 0;


pub const NO_FILE_NAME: &str = "path has no file name";


/// A refusal names its category and never a path; `Io` keeps the errno or read error.
#[derive(Debug, Error)]
pub enum TrustedFileError {
    #[error("directory: {0}")]
    Directory(#[source] TrustedDirError),
    #[error("symlink")]
    Symlink,
    #[error("not_regular")]
    NotRegular,
    #[error("owner")]
    Owner,
    #[error("mode")]
    Mode,
    #[error("links")]
    Links,
    #[error("too_large")]
    TooLarge,
    #[error("not_utf8")]
    NotUtf8 { valid_up_to: usize },
    #[error("io: {0}")]
    Io(#[source] io::Error),
}


/// A regular file with one link, owned by root or the process user, that group and others cannot write.
pub fn judge_trusted_file(mode: RawMode, owner: u32, links: impl Into<u64>, process_user: u32) -> Result<(), TrustedFileError> {
    if FileType::from_raw_mode(mode) != FileType::RegularFile {
        Err(TrustedFileError::NotRegular)
    } else if owner != process_user && owner != ROOT_USER {
        Err(TrustedFileError::Owner)
    } else if mode & GROUP_OTHER_WRITE != 0 {
        Err(TrustedFileError::Mode)
    } else if links.into() != 1 {
        Err(TrustedFileError::Links)
    } else {
        Ok(())
    }
}


impl From<Errno> for TrustedFileError {
    fn from(errno: Errno) -> Self {
        Self::Io(io::Error::from(errno))
    }
}


/// The open errno as a category: a symlink under `O_NOFOLLOW` is `ELOOP`.
pub fn open_failure(errno: Errno) -> TrustedFileError {
    if errno == Errno::LOOP {
        TrustedFileError::Symlink
    } else {
        TrustedFileError::from(errno)
    }
}


/// At most `max` bytes; one byte more is `TooLarge`.
pub fn read_capped(reader: &mut dyn Read, max: u64) -> Result<Vec<u8>, TrustedFileError> {
    let mut bytes = Vec::new();
    Read::take(reader, max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(TrustedFileError::Io)?;
    if bytes.len() as u64 > max {
        Err(TrustedFileError::TooLarge)
    } else {
        Ok(bytes)
    }
}


/// The file below an already judged directory, opened with `O_NOFOLLOW | O_NONBLOCK`, judged and read on that one handle.
pub fn read_trusted_in(directory: &OwnedFd, name: &OsStr, max_bytes: u64) -> Result<Vec<u8>, TrustedFileError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let mut handle = File::from(openat(directory, name, flags, Mode::empty()).map_err(open_failure)?);
    let stat = fstat(&handle)?;
    judge_trusted_file(stat.st_mode, stat.st_uid, stat.st_nlink, geteuid().as_raw())?;
    read_capped(&mut handle, max_bytes)
}


/// The parent is opened from `/` by `open_readable_dir`, then the file is read by `read_trusted_in`.
pub fn read_trusted_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, TrustedFileError> {
    let (parent, name) = path
        .parent()
        .zip(path.file_name())
        .ok_or(TrustedFileError::Directory(TrustedDirError::Refused(NO_FILE_NAME)))?;
    let directory = open_readable_dir(parent, geteuid().as_raw()).map_err(TrustedFileError::Directory)?;
    read_trusted_in(&directory, name, max_bytes)
}


/// Bytes that must be UTF-8 text.
pub fn utf8_text(bytes: Vec<u8>) -> Result<String, TrustedFileError> {
    String::from_utf8(bytes).map_err(|error| TrustedFileError::NotUtf8 {
        valid_up_to: error.utf8_error().valid_up_to(),
    })
}


/// `read_trusted_file` whose bytes must be UTF-8 text.
pub fn read_trusted_utf8(path: &Path, max_bytes: u64) -> Result<String, TrustedFileError> {
    utf8_text(read_trusted_file(path, max_bytes)?)
}
