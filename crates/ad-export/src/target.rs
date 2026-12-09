//! Where one tenant's snapshot goes: the trusted parent directory, the leaf, and the identity checks between tenants and protected files.

use crate::error::WriteError;
use crate::settings::AdExportSettings;
use core_config::trusted_dir::{open_trusted_dir, TrustedDirError};
use rustix::fs::{fstat, stat, statat, AtFlags, FileType};
use rustix::io::Errno;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;


pub const MAX_LEAF_BYTES: usize = 200;


/// A file's identity on its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub device: u64,
    pub inode: u64,
}


/// The directory handle, opened for this write, and the group the snapshot file must carry.
#[derive(Debug)]
pub struct Dir {
    pub fd: OwnedFd,
    pub gid: u32,
}


/// One tenant's destination: the checked directory, the leaf, the directory's identity and the identity of the file now at the leaf.
#[derive(Debug)]
pub struct Target {
    pub dir: Dir,
    pub leaf: String,
    pub dir_id: FileId,
    pub existing: Option<FileId>,
}


/// A leaf is valid UTF-8, does not start with `.` (temporary names do) and is at most `MAX_LEAF_BYTES`.
pub fn leaf_of(path: &Path) -> Result<&str, WriteError> {
    let leaf = path.file_name().and_then(|name| name.to_str()).ok_or(WriteError::BadTarget)?;
    (!leaf.starts_with('.') && leaf.len() <= MAX_LEAF_BYTES)
        .then_some(leaf)
        .ok_or(WriteError::BadTarget)
}


/// ENOENT or a regular file (any link count) is accepted; a symlink, directory, FIFO, socket or device is `bad_target`.
pub fn target_id(dir: &OwnedFd, leaf: &str) -> Result<Option<FileId>, WriteError> {
    match statat(dir, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(found) => (FileType::from_raw_mode(found.st_mode) == FileType::RegularFile)
            .then_some(Some(FileId {
                device: found.st_dev,
                inode: found.st_ino,
            }))
            .ok_or(WriteError::BadTarget),
        Err(errno) if errno == Errno::NOENT => Ok(None),
        Err(_) => Err(WriteError::BadTarget),
    }
}


pub fn dir_errno(errno: Errno) -> WriteError {
    WriteError::DirFailed(io::Error::from(errno).kind())
}


pub fn dir_error(error: TrustedDirError) -> WriteError {
    match error {
        TrustedDirError::Refused(reason) => WriteError::DirRefused(reason),
        TrustedDirError::Io(source) => WriteError::DirFailed(source.kind()),
    }
}


/// The parent opened from `/` without following a link and judged, the leaf checked on that handle.
pub fn open_target(path: &Path, euid: u32) -> Result<Target, WriteError> {
    let leaf = leaf_of(path)?;
    let parent = path.parent().unwrap_or(path);
    let fd = open_trusted_dir(parent, euid).map_err(dir_error)?;
    let facts = fstat(&fd).map_err(dir_errno)?;
    let existing = target_id(&fd, leaf)?;
    Ok(Target {
        dir: Dir { fd, gid: facts.st_gid },
        leaf: leaf.to_owned(),
        dir_id: FileId {
            device: facts.st_dev,
            inode: facts.st_ino,
        },
        existing,
    })
}


/// Same directory and leaf, or the same existing file (a hard link, a case-folding directory).
pub fn same_destination(first: &Target, second: &Target) -> bool {
    (first.dir_id == second.dir_id && first.leaf == second.leaf) || (first.existing.is_some() && first.existing == second.existing)
}


/// The identity of a file the exporter must never overwrite; one that cannot be read is logged and protects nothing.
pub fn protected_id(path: &str) -> Option<FileId> {
    match stat(path) {
        Ok(found) => Some(FileId {
            device: found.st_dev,
            inode: found.st_ino,
        }),
        Err(errno) => {
            let kind = io::Error::from(errno).kind();
            tracing::debug!(?kind, "a protected file cannot be read, nothing to compare");
            None
        }
    }
}


/// Every file a snapshot must not replace: each tenant's CA, the audit log, the age key and the settings file.
pub fn protected_ids(settings: &AdExportSettings, settings_file: &Path) -> Vec<FileId> {
    settings
        .tenants
        .iter()
        .map(|tenant| tenant.ca_file.as_str())
        .chain([settings.audit_file.as_str(), settings.age_key_file.as_str()])
        .chain(settings_file.to_str())
        .filter_map(protected_id)
        .collect()
}


/// One result per tenant, in order: each directory opened again now, then the identities compared across the whole round.
pub fn plan_targets(settings: &AdExportSettings, settings_file: &Path, euid: u32) -> Vec<Result<Target, WriteError>> {
    let opened: Vec<Result<Target, WriteError>> = settings
        .tenants
        .iter()
        .map(|tenant| open_target(Path::new(&tenant.snapshot_file), euid))
        .collect();
    let protected = protected_ids(settings, settings_file);
    let collides: Vec<bool> = opened
        .iter()
        .enumerate()
        .map(|(index, result)| {
            result.as_ref().is_ok_and(|target| {
                opened
                    .iter()
                    .enumerate()
                    .any(|(other, rival)| other != index && rival.as_ref().is_ok_and(|candidate| same_destination(target, candidate)))
                    || target.existing.is_some_and(|id| protected.contains(&id))
            })
        })
        .collect();
    opened
        .into_iter()
        .zip(collides)
        .enumerate()
        .map(|(index, (result, collided))| result.and_then(|target| (!collided).then_some(target).ok_or(WriteError::Collision(index))))
        .collect()
}
