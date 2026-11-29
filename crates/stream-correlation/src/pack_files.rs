#[cfg(unix)]
use crate::pack::shown_id;
use crate::pack::{named_files, refused, Manifest, PackError, MAX_PACK_BYTES, MAX_PACK_FILE_BYTES};
use crate::types::{PackDir, PackFiles};
#[cfg(unix)]
use core_config::error::ConfigError;
#[cfg(unix)]
use core_config::trusted_dir::open_trusted_dir;
#[cfg(unix)]
use rustix::fs::{fstat, openat, FileType, Mode, OFlags, Stat};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
use std::path::Path;


#[cfg(unix)]
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);


/// The pack directory is opened once, owned by the process user and out of reach of anyone who could swap it; every file is read relative to this handle.
#[cfg(unix)]
pub fn open_pack_dir(path: &Path) -> Result<PackDir, PackError> {
    Ok(open_trusted_dir(path, rustix::process::geteuid().as_raw())?)
}


#[cfg(not(unix))]
pub fn open_pack_dir(_path: &Path) -> Result<PackDir, PackError> {
    Err(PackError::Platform)
}


#[cfg(unix)]
pub fn io_failure(name: &str, source: std::io::Error) -> PackError {
    PackError::Config(ConfigError::Io {
        file: shown_id(name),
        source,
    })
}


/// At most `max` bytes from the reader; one more is refused, a failing read keeps its cause.
#[cfg(unix)]
pub fn read_capped(reader: &mut dyn Read, name: &str, max: u64) -> Result<Vec<u8>, PackError> {
    let mut bytes = Vec::new();
    Read::take(reader, max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| io_failure(name, source))?;
    if bytes.len() as u64 > max {
        Err(PackError::Config(ConfigError::TooLarge { file: shown_id(name), max }))
    } else {
        Ok(bytes)
    }
}


/// One file relative to the directory handle, opened without following a link or blocking, regular on the handle, at most `max` bytes (one more is refused).
#[cfg(unix)]
pub fn read_pack_file(dir: &PackDir, name: &str, max: u64) -> Result<Vec<u8>, PackError> {
    read_pack_file_with(dir, name, max, stat_handle)
}


#[cfg(unix)]
pub fn stat_handle(handle: &PackDir) -> rustix::io::Result<Stat> {
    fstat(handle)
}


/// Same with the `fstat` step injected, so its failure is testable.
#[cfg(unix)]
pub fn read_pack_file_with(dir: &PackDir, name: &str, max: u64, stat_of: fn(&PackDir) -> rustix::io::Result<Stat>) -> Result<Vec<u8>, PackError> {
    let handle = openat(dir, name, FILE_FLAGS, Mode::empty()).map_err(|errno| io_failure(name, errno.into()))?;
    let stat = stat_of(&handle).map_err(|errno| io_failure(name, errno.into()))?;
    (FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile)
        .then_some(())
        .ok_or_else(|| refused(name, "not a regular file"))?;
    read_capped(&mut File::from(handle), name, max)
}


#[cfg(not(unix))]
pub fn read_pack_file(_dir: &PackDir, _name: &str, _max: u64) -> Result<Vec<u8>, PackError> {
    Err(PackError::Platform)
}


/// Every file the manifest names, read once each; the total is bounded as the files come in.
pub fn read_named_files(dir: &PackDir, manifest: &Manifest, manifest_bytes: u64) -> Result<PackFiles, PackError> {
    named_files(manifest)
        .into_iter()
        .try_fold((PackFiles::new(), manifest_bytes), |(mut files, used), name| {
            let bytes = read_pack_file(dir, name, MAX_PACK_FILE_BYTES)?;
            let total = used.saturating_add(bytes.len() as u64);
            files.insert(name.to_string(), bytes);
            (total <= MAX_PACK_BYTES)
                .then_some((files, total))
                .ok_or_else(|| refused(name, "the pack is larger than the total allowed"))
        })
        .map(|(files, _)| files)
}
