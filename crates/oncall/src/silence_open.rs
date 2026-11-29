use crate::types::FileIdentity;
use core_config::error::ConfigError;
use core_config::strict::refuse;
use std::fs::File;
use std::path::Path;


pub const OPEN_LABEL: &str = "oncall-silences";


pub const NOT_REGULAR: &str = "the silence file is not a regular file";


#[cfg(target_os = "linux")]
pub const OPEN_FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::RDONLY
    .union(rustix::fs::OFlags::CLOEXEC)
    .union(rustix::fs::OFlags::NONBLOCK)
    .union(rustix::fs::OFlags::NOCTTY);


#[cfg(target_os = "linux")]
pub const RESOLVE_FLAGS: rustix::fs::ResolveFlags = rustix::fs::ResolveFlags::NO_SYMLINKS.union(rustix::fs::ResolveFlags::NO_MAGICLINKS);


/// An I/O failure on the silence file: the error text holds the errno only, never a path.
pub fn io_refusal(source: std::io::Error) -> ConfigError {
    ConfigError::Io {
        file: OPEN_LABEL.to_owned(),
        source,
    }
}


/// Opens with `openat2` refusing every symlink and magic link on the whole path, then judges the handle: a regular file, with its device and inode.
#[cfg(target_os = "linux")]
pub fn open_silence_file(path: &Path) -> Result<(File, FileIdentity), ConfigError> {
    use std::os::unix::fs::MetadataExt;
    let descriptor = rustix::fs::openat2(rustix::fs::CWD, path, OPEN_FLAGS, rustix::fs::Mode::empty(), RESOLVE_FLAGS)
        .map_err(std::io::Error::from)
        .map_err(io_refusal)?;
    let handle = File::from(descriptor);
    let metadata = handle.metadata().map_err(io_refusal)?;
    metadata
        .is_file()
        .then_some(())
        .ok_or_else(|| refuse(OPEN_LABEL, NOT_REGULAR.to_owned()))?;
    Ok((handle, (metadata.dev(), metadata.ino())))
}


/// The device and inode of the path itself (`lstat`: a symlink is its own file), read without opening it.
#[cfg(target_os = "linux")]
pub fn identity_of_path(path: &Path) -> std::io::Result<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).map(|metadata| (metadata.dev(), metadata.ino()))
}


#[cfg(not(target_os = "linux"))]
pub fn open_silence_file(_path: &Path) -> Result<(File, FileIdentity), ConfigError> {
    Err(refuse(OPEN_LABEL, "silence files are read on Linux only".to_owned()))
}


#[cfg(not(target_os = "linux"))]
pub fn identity_of_path(_path: &Path) -> std::io::Result<FileIdentity> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}
