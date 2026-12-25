//! The free space of the disks the platform writes to: one `statvfs` for each, nothing is opened.

use crate::error::FileFault;
#[cfg(unix)]
use crate::stack_files::read_fault;
use crate::stack_model::{DiskView, WatchedDisk};
use crate::types::FreeFn;
#[cfg(unix)]
use rustix::fs::{statvfs, StatVfs};
use std::path::Path;


/// What an ordinary process can still write: the blocks reserved for root are not counted.
#[cfg(unix)]
pub fn available_bytes(figures: &StatVfs) -> u64 {
    figures.f_bavail.saturating_mul(figures.f_frsize)
}


/// A link is followed: the path is the owner's.
#[cfg(unix)]
pub fn free_space(path: &Path) -> Result<u64, FileFault> {
    statvfs(path)
        .map(|figures| available_bytes(&figures))
        .map_err(|error| read_fault(error.into()))
}


#[cfg(not(unix))]
pub fn free_space(_path: &Path) -> Result<u64, FileFault> {
    Err(FileFault::Read {
        kind: std::io::ErrorKind::Unsupported,
    })
}


pub fn read_disk(disk: &WatchedDisk, free: FreeFn) -> DiskView {
    DiskView {
        name: disk.name.clone(),
        path: disk.path.clone(),
        min_free_bytes: disk.min_free_bytes,
        free: free(Path::new(&disk.path)),
    }
}


pub fn read_disks(disks: &[WatchedDisk], free: FreeFn) -> Vec<DiskView> {
    disks.iter().map(|disk| read_disk(disk, free)).collect()
}
