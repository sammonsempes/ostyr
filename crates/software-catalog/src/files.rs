//! Opens one inventory file under a directory handle: no symlink, no FIFO, no blocking.

use crate::types::Directory;
use std::fs::File;
use std::io::{Error, ErrorKind, Result};
use std::path::Path;


#[cfg(unix)]
pub fn open_directory(path: &Path) -> Result<Directory> {
    rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(Error::from)
}


#[cfg(not(unix))]
pub fn open_directory(path: &Path) -> Result<Directory> {
    path.is_dir()
        .then(|| path.to_path_buf())
        .ok_or_else(|| Error::new(ErrorKind::NotFound, "not a directory"))
}


#[cfg(unix)]
pub fn open_beneath(directory: &Directory, name: &str) -> Result<File> {
    rustix::fs::openat(
        directory,
        name,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
    .map_err(Error::from)
}


#[cfg(not(unix))]
pub fn open_beneath(directory: &Directory, name: &str) -> Result<File> {
    File::open(directory.join(name))
}


/// `None` when the file does not exist; any other failure, and a file that is not regular (judged on the handle), is an error.
pub fn open_inventory(directory: &Directory, name: &str) -> Result<Option<File>> {
    match open_beneath(directory, name) {
        Ok(file) if file.metadata()?.is_file() => Ok(Some(file)),
        Ok(_other) => Err(Error::new(ErrorKind::InvalidInput, "not a regular file")),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
