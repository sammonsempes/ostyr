#![cfg(target_os = "linux")]
//! Resolves the decoy paths of the agent to the kernel's `(device, inode)` identity through handles it keeps open.

use crate::decoy::{decoy_key, device_of_mount, kernel_device, parse_mount_id, path_grammar_ok, MAX_DECOYS};
use crate::fdinfo::MAX_FDINFO_READ;
use crate::object::{open_error, real_open, walk_parent, Meta, ObjectError};
use crate::types::{DecoyKey, OpenFn, ReadFn, StatfsFn};
use rustix::fs::{fstatfs, FileType, OFlags};
use rustix::io::Errno;
use std::fmt;
use std::fs::File;
use std::io::{Error, ErrorKind, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;


pub const OVERLAYFS_MAGIC: i64 = 0x794c_7630;


pub const MOUNTINFO_PATH: &str = "/proc/self/mountinfo";


pub const MAX_MOUNTINFO_BYTES: u64 = 4 * 1024 * 1024;


pub const PATH_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecoyError {
    TooMany,
    Grammar,
    Walk(ObjectError),
    NotRegular,
    NotRoot,
    Overlay,
    Statfs { errno: i32 },
    MountId,
    MountInfo,
    Device,
}


impl fmt::Display for DecoyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecoyError::TooMany => write!(formatter, "more than {MAX_DECOYS} decoys"),
            DecoyError::Grammar => write!(formatter, "decoy path is outside the grammar"),
            DecoyError::Walk(error) => write!(formatter, "decoy path refused: {error}"),
            DecoyError::NotRegular => write!(formatter, "decoy is not a regular file"),
            DecoyError::NotRoot => write!(formatter, "decoy is not owned by root"),
            DecoyError::Overlay => write!(formatter, "decoy is on an overlay filesystem"),
            DecoyError::Statfs { errno } => write!(formatter, "decoy filesystem cannot be read (errno {errno})"),
            DecoyError::MountId => write!(formatter, "decoy mount id cannot be read"),
            DecoyError::MountInfo => write!(formatter, "decoy mount has no single mountinfo line"),
            DecoyError::Device => write!(formatter, "decoy device does not fit the kernel encoding"),
        }
    }
}


impl std::error::Error for DecoyError {}


impl From<ObjectError> for DecoyError {
    fn from(error: ObjectError) -> Self {
        DecoyError::Walk(error)
    }
}


/// The functions the resolution calls on the host, injected so a test fails each one.
#[derive(Clone, Copy, Debug)]
pub struct Host {
    pub open: OpenFn,
    pub statfs: StatfsFn,
    pub read: ReadFn,
}


/// One resolved decoy: its place in the settings list, its map key and the `O_PATH` handle that keeps its inode from being reused.
#[derive(Debug)]
pub struct DecoyFile {
    pub index: usize,
    pub key: DecoyKey,
    pub handle: OwnedFd,
}


/// The decoys of one snapshot: the resolved ones, each refused index with its reason, and how many entries named an inode already held.
#[derive(Debug, Default)]
pub struct DecoySet {
    pub files: Vec<DecoyFile>,
    pub refused: Vec<(usize, DecoyError)>,
    pub duplicates: usize,
}


pub const REAL_HOST: Host = Host {
    open: real_open,
    statfs: real_statfs,
    read: real_read,
};


/// The filesystem magic of a handle.
pub fn real_statfs(handle: BorrowedFd<'_>) -> Result<i64, Errno> {
    fstatfs(handle).map(|stat| stat.f_type)
}


/// At most `max` bytes of a file, opened once; one more byte is an error.
pub fn real_read(path: &str, max: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    let fits = u64::try_from(bytes.len()).is_ok_and(|length| length <= max);
    fits.then_some(bytes).ok_or_else(|| Error::from(ErrorKind::InvalidData))
}


/// The ancestors walked as the exec object is (root-owned, no group or other write bit, no link followed), then the last name opened `O_PATH|O_NOFOLLOW` and judged by `fstat` on that handle.
pub fn walk_decoy(path: &Path, open: OpenFn) -> Result<(OwnedFd, Meta), DecoyError> {
    let (parent, name, depth) = walk_parent(path, open)?;
    open(parent.as_fd(), &name, PATH_FLAGS).map_err(|errno| DecoyError::from(open_error(depth, errno)))
}


fn check_decoy(meta: &Meta) -> Result<(), DecoyError> {
    let regular = FileType::from_raw_mode(meta.mode) == FileType::RegularFile;
    regular.then_some(()).ok_or(DecoyError::NotRegular)?;
    (meta.uid == 0).then_some(()).ok_or(DecoyError::NotRoot)
}


/// One path to its identity: grammar, walk, regular and root-owned on the handle, not an overlay, and the device of the handle's mount in the kernel's encoding.
pub fn resolve_one(index: usize, path: &str, host: &Host) -> Result<DecoyFile, DecoyError> {
    path_grammar_ok(path).then_some(()).ok_or(DecoyError::Grammar)?;
    let (handle, meta) = walk_decoy(Path::new(path), host.open)?;
    check_decoy(&meta)?;
    let magic = (host.statfs)(handle.as_fd()).map_err(|errno| DecoyError::Statfs { errno: errno.raw_os_error() })?;
    (magic != OVERLAYFS_MAGIC).then_some(()).ok_or(DecoyError::Overlay)?;
    let fdinfo = (host.read)(&format!("/proc/self/fdinfo/{}", handle.as_raw_fd()), MAX_FDINFO_READ).map_err(|_| DecoyError::MountId)?;
    let mount_id = parse_mount_id(&fdinfo).ok_or(DecoyError::MountId)?;
    let mountinfo = (host.read)(MOUNTINFO_PATH, MAX_MOUNTINFO_BYTES).map_err(|_| DecoyError::MountInfo)?;
    let (major, minor) = device_of_mount(&mountinfo, mount_id).ok_or(DecoyError::MountInfo)?;
    let device = kernel_device(major, minor).ok_or(DecoyError::Device)?;
    Ok(DecoyFile {
        index,
        key: decoy_key(device, meta.ino),
        handle,
    })
}


/// Every path of a snapshot: more than `MAX_DECOYS` refuses the whole snapshot, a path that fails is refused alone with its index, and two paths to one inode count once.
pub fn resolve_all(paths: &[String], host: &Host) -> Result<DecoySet, DecoyError> {
    (paths.len() <= MAX_DECOYS).then_some(()).ok_or(DecoyError::TooMany)?;
    let resolved = paths.iter().enumerate().map(|(index, path)| (index, resolve_one(index, path, host)));
    Ok(resolved.fold(DecoySet::default(), |set, (index, result)| match result {
        Ok(file) if set.files.iter().any(|held| held.key == file.key) => DecoySet {
            duplicates: set.duplicates + 1,
            ..set
        },
        Ok(file) => DecoySet {
            files: set.files.into_iter().chain(std::iter::once(file)).collect(),
            ..set
        },
        Err(error) => DecoySet {
            refused: set.refused.into_iter().chain(std::iter::once((index, error))).collect(),
            ..set
        },
    }))
}


/// The map keys of a set, in settings order.
pub fn keys_of(set: &DecoySet) -> Vec<DecoyKey> {
    set.files.iter().map(|file| file.key).collect()
}


/// A fixed word for a refusal, for a log line and a counter; never a path, an errno or an object text.
pub fn reason_word(error: &DecoyError) -> &'static str {
    match error {
        DecoyError::TooMany => "too_many",
        DecoyError::Grammar => "grammar",
        DecoyError::Walk(ObjectError::Open { errno, .. }) if *errno == Errno::NOENT.raw_os_error() => "missing",
        DecoyError::Walk(_) => "walk",
        DecoyError::NotRegular => "not_regular",
        DecoyError::NotRoot => "not_root",
        DecoyError::Overlay => "overlay",
        DecoyError::Statfs { .. } => "statfs",
        DecoyError::MountId => "mount_id",
        DecoyError::MountInfo => "mount_info",
        DecoyError::Device => "device",
    }
}
