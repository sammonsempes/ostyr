//! The atomic replace: a fixed-name temporary file in the checked directory, written, synced, renamed over the final name on the same handle.

use crate::collect::Collected;
use crate::document::build_with;
use crate::error::WriteError;
use crate::target::{check_rivals, id_at, target_id, temp_guard, FileId, Target};
use ad_posture::limits::Limits;
use rustix::fs::{fchmod, fchown, fstat, fsync, openat, renameat, unlinkat, AtFlags, Gid, Mode, OFlags};
use rustix::io::Errno;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use time::OffsetDateTime;


pub const TEMP_PREFIX: &str = ".";


pub const TEMP_SUFFIX: &str = ".ostyr-tmp";


pub const CREATE_MODE: u32 = 0o600;


pub const SNAPSHOT_MODE: u32 = 0o640;


/// The I/O of one write as function pointers: production passes `REAL_STEPS`, tests pass doubles that fail one step.
#[derive(Clone, Copy)]
pub struct Steps {
    pub unlink: fn(&OwnedFd, &str) -> io::Result<()>,
    pub create: fn(&OwnedFd, &str) -> io::Result<File>,
    pub chmod: fn(&File, Option<u32>) -> io::Result<()>,
    pub write: fn(&mut File, &[u8]) -> io::Result<()>,
    pub sync: fn(&File) -> io::Result<()>,
    pub rename: fn(&OwnedFd, &str, &str) -> io::Result<()>,
    pub sync_dir: fn(&OwnedFd) -> io::Result<()>,
}


/// What a successful write reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    pub bytes: u64,
}


pub fn unlink_temp(dir: &OwnedFd, name: &str) -> io::Result<()> {
    unlinkat(dir, name, AtFlags::empty()).map_err(io::Error::from)
}


pub fn create_temp(dir: &OwnedFd, name: &str) -> io::Result<File> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(dir, name, flags, Mode::from_raw_mode(CREATE_MODE))
        .map(File::from)
        .map_err(io::Error::from)
}


/// The directory's group first (when the file's differs), then mode 0640.
pub fn fix_mode(file: &File, group: Option<u32>) -> io::Result<()> {
    let chowned = group.map_or(Ok(()), |gid| fchown(file, None, Some(Gid::from_raw(gid))));
    chowned
        .and_then(|()| fchmod(file, Mode::from_raw_mode(SNAPSHOT_MODE)))
        .map_err(io::Error::from)
}


pub fn write_bytes(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)
}


pub fn sync_file(file: &File) -> io::Result<()> {
    file.sync_all()
}


pub fn rename_temp(dir: &OwnedFd, from: &str, to: &str) -> io::Result<()> {
    renameat(dir, from, dir, to).map_err(io::Error::from)
}


pub fn sync_directory(dir: &OwnedFd) -> io::Result<()> {
    fsync(dir).map_err(io::Error::from)
}


pub const REAL_STEPS: Steps = Steps {
    unlink: unlink_temp,
    create: create_temp,
    chmod: fix_mode,
    write: write_bytes,
    sync: sync_file,
    rename: rename_temp,
    sync_dir: sync_directory,
};


/// `.<leaf>.ostyr-tmp`: always starts with a dot, which no accepted leaf does.
pub fn temp_name(leaf: &str) -> String {
    format!("{TEMP_PREFIX}{leaf}{TEMP_SUFFIX}")
}


/// A temporary left by a killed run is removed; absent is fine, anything else (a directory included) is `temp_refused`.
pub fn clear_temp(target: &Target, temp: &str, steps: &Steps) -> Result<(), WriteError> {
    match (steps.unlink)(&target.dir.fd, temp) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(WriteError::TempRefused(error.kind())),
        _ => Ok(()),
    }
}


/// The group to give the temporary file, `None` when it already has the directory's.
pub fn group_fix(file_gid: u32, dir_gid: u32) -> Option<u32> {
    (file_gid != dir_gid).then_some(dir_gid)
}


pub fn mode_errno(errno: Errno) -> WriteError {
    WriteError::ModeFailed(io::Error::from(errno).kind())
}


/// Mode and group, content, sync: the steps after the create, before the rename.
pub fn fill(target: &Target, file: &mut File, bytes: &[u8], steps: &Steps) -> Result<(), WriteError> {
    let file_gid = fstat(&*file).map_err(mode_errno)?.st_gid;
    (steps.chmod)(file, group_fix(file_gid, target.dir.gid)).map_err(|error| WriteError::ModeFailed(error.kind()))?;
    (steps.write)(file, bytes).map_err(|error| WriteError::WriteFailed(error.kind()))?;
    (steps.sync)(file).map_err(|error| WriteError::SyncFailed(error.kind()))
}


/// Removes the temporary after a failure; a failed removal is logged and the next write clears it.
pub fn remove_after_failure(target: &Target, temp: &str, steps: &Steps) {
    if let Err(error) = (steps.unlink)(&target.dir.fd, temp) {
        let kind = error.kind();
        tracing::warn!(?kind, "temp_left: the temporary snapshot file stays until the next write");
    }
}


/// Just before the rename: the name still holds the file we wrote (device and inode of the fd against the directory entry), and no rival tenant's leaf resolves to it.
pub fn confirm(target: &Target, file: &File, temp: &str) -> Result<(), WriteError> {
    let facts = fstat(file).map_err(mode_errno)?;
    let own = FileId {
        device: facts.st_dev,
        inode: facts.st_ino,
    };
    (id_at(&target.dir.fd, temp)? == Some(own)).then_some(()).ok_or(WriteError::TempSwapped)?;
    check_rivals(target, own)
}


/// create, mode, write, sync, rename, directory sync. Before and at the rename a failure removes the temporary and leaves the old file.
pub fn publish(target: &Target, bytes: &[u8], steps: &Steps) -> Result<(), WriteError> {
    let temp = temp_name(&target.leaf);
    temp_guard(&target.dir.fd, &target.leaf, &target.protected)?;
    clear_temp(target, &temp, steps)?;
    let mut file = (steps.create)(&target.dir.fd, &temp).map_err(|error| WriteError::TempRefused(error.kind()))?;
    let placed = fill(target, &mut file, bytes, steps)
        .and_then(|()| confirm(target, &file, &temp))
        .and_then(|()| (steps.rename)(&target.dir.fd, &temp, &target.leaf).map_err(|error| WriteError::RenameFailed(error.kind())));
    placed.inspect_err(|_| remove_after_failure(target, &temp, steps))?;
    (steps.sync_dir)(&target.dir.fd).map_err(|error| {
        let kind = error.kind();
        tracing::warn!(?kind, "dir_sync_failed: the new snapshot is in place");
        WriteError::DirSyncFailed(kind)
    })
}


/// The write with the steps and the byte cap injected: the document is built and capped before any file exists.
pub fn write_with(collected: &Collected, now: OffsetDateTime, target: &Target, steps: &Steps, max_bytes: u64) -> Result<Written, WriteError> {
    let document = build_with(collected, now, max_bytes)?;
    target_id(&target.dir.fd, &target.leaf)?;
    publish(target, &document, steps)?;
    Ok(Written {
        bytes: document.len() as u64,
    })
}


/// Writes one tenant's complete snapshot over its file, atomically.
pub fn write_snapshot(collected: &Collected, now: OffsetDateTime, target: &Target) -> Result<Written, WriteError> {
    write_with(collected, now, target, &REAL_STEPS, Limits::default().max_bytes)
}
