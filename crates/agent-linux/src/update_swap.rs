//! The install side of an update, second slice: back up the running executable, copy the staged one next to it, write the marker, swap by rename.

use crate::model::StateDir;
use crate::types::{ChunkFn, FlushDirFn, LockFn, OpenExeFn, RenameFn, SpaceFn, StateWriteFn, UptimeFn};
use crate::update_install::{abandon_pending, rooted, PendingMarker, INSTALL_TEMP_NAME, PREVIOUS_TEMP_NAME};
use crate::update_stage::{
    io_word, open_staged, open_sub, read_floor, release_version_key, remove_in, unreadable, UpdateOrder, HIGHEST_FILE, MAX_VERSION_FILE_BYTES,
    STAGE_DIR, WORD_DIGEST_MISMATCH, WORD_NO_SPACE,
};
use agent_command::model::MAX_PACKAGE_BYTES;
use core_config::trusted_dir::{open_trusted_dir, TrustedDirError};
use rustix::fs::{fchmod, fstatvfs, openat, renameat, statat, AtFlags, Mode, OFlags, RawMode};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;


pub const EXE_NAME: &str = "ostyr-agent-linux";


pub const PREVIOUS_NAME: &str = "ostyr-agent-linux.previous";


pub const PROC_SELF_EXE: &str = "/proc/self/exe";


/// Free space kept on top of the bytes copied, on each filesystem written.
pub const FREE_SPACE_MARGIN_BYTES: u64 = 16_777_216;


pub const CHUNK_BYTES: u64 = 65_536;


pub const TEMP_MODE: RawMode = 0o700;


pub const EXECUTABLE_MODE: RawMode = 0o755;


pub const WORD_UNEXPECTED_LOCATION: &str = "unexpected_location";


pub const WORD_PREVIOUS_DIR_MISSING: &str = "previous_dir_missing";


pub const WORD_INSTALL_FAILED: &str = "install_failed";


pub const WORD_PERMISSION: &str = "permission";


pub const WORD_INSTALLING: &str = "installing";


pub const NO_SPACE_ERRNOS: [i32; 2] = [libc::ENOSPC, libc::EDQUOT];


pub const PERMISSION_ERRNOS: [i32; 2] = [libc::EACCES, libc::EPERM];


/// Every step of the install that touches the system, so a test can fail or watch each one.
#[derive(Clone, Copy)]
pub struct InstallHooks {
    pub lock: LockFn,
    pub write: StateWriteFn,
    pub open_exe: OpenExeFn,
    pub space: SpaceFn,
    pub chunk: ChunkFn,
    pub rename: RenameFn,
    pub sync_dir: FlushDirFn,
    pub uptime: UptimeFn,
}


/// The running executable, through its own handle and never through a path.
pub fn open_self_exe(_root: &Path) -> io::Result<File> {
    File::open(PROC_SELF_EXE)
}


/// What a writer may still use on the filesystem of the directory.
pub fn available_bytes(directory: &StateDir) -> io::Result<u64> {
    let stat = fstatvfs(&directory.handle).map_err(io::Error::from)?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}


pub fn write_chunk(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)
}


pub fn rename_in(from_directory: &StateDir, from: &str, to_directory: &StateDir, to: &str) -> io::Result<()> {
    renameat(&from_directory.handle, from, &to_directory.handle, to).map_err(io::Error::from)
}


pub fn sync_directory(directory: &StateDir) -> io::Result<()> {
    directory.handle.sync_all()
}


pub fn production_hooks() -> InstallHooks {
    InstallHooks {
        lock: crate::update_install::flock_exclusive,
        write: crate::cursor::write_state_text,
        open_exe: open_self_exe,
        space: available_bytes,
        chunk: write_chunk,
        rename: rename_in,
        sync_dir: sync_directory,
        uptime: crate::update_rollback::system_uptime,
    }
}


/// The closed word of a failed system step, logged: a full disk or quota, a refused permission, anything else.
pub fn install_word(error: &io::Error) -> &'static str {
    tracing::warn!(%error, "update install step failed");
    let code = error.raw_os_error();
    if code.is_some_and(|errno| NO_SPACE_ERRNOS.contains(&errno)) {
        WORD_NO_SPACE
    } else if code.is_some_and(|errno| PERMISSION_ERRNOS.contains(&errno)) {
        WORD_PERMISSION
    } else {
        WORD_INSTALL_FAILED
    }
}


/// `install_word` for a taken error, so a `map_err` takes a function rather than a closure.
pub fn install_error(error: io::Error) -> &'static str {
    install_word(&error)
}


/// An install directory opened once through the trusted walk; a missing one gives `missing`, an untrusted one `permission`.
pub fn open_install_directory(root: &Path, directory: &str, missing: &'static str) -> Result<StateDir, &'static str> {
    match open_trusted_dir(&rooted(root, directory), 0) {
        Ok(handle) => Ok(StateDir { handle: File::from(handle) }),
        Err(TrustedDirError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Err(missing),
        Err(TrustedDirError::Io(error)) => Err(install_word(&error)),
        Err(TrustedDirError::Refused(reason)) => {
            tracing::warn!(reason, "install directory refused");
            Err(WORD_PERMISSION)
        }
    }
}


/// The running executable must be the file installed under the executable name, by `(st_dev, st_ino)`; its length on success.
pub fn check_location(bin: &StateDir, exe: &File, name: &str) -> Result<u64, &'static str> {
    let running = exe.metadata().map_err(install_error)?;
    let installed = statat(&bin.handle, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| match errno {
        Errno::NOENT => WORD_UNEXPECTED_LOCATION,
        other => install_word(&io::Error::from(other)),
    })?;
    (running.dev() == installed.st_dev && running.ino() == installed.st_ino)
        .then_some(running.len())
        .ok_or(WORD_UNEXPECTED_LOCATION)
}


/// The directory must keep `needed` bytes and the margin free.
pub fn check_space(hooks: &InstallHooks, directory: &StateDir, needed: u64) -> Result<(), &'static str> {
    let available = (hooks.space)(directory).map_err(install_error)?;
    (available >= needed.saturating_add(FREE_SPACE_MARGIN_BYTES))
        .then_some(())
        .ok_or(WORD_NO_SPACE)
}


/// Copies at most `limit` bytes of `source` into `destination` chunk by chunk, hashing what it copies; the count and the digest.
pub fn copy_hashing(source: &mut impl Read, limit: u64, destination: &mut File, chunk: ChunkFn) -> io::Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut limited = source.take(limit);
    std::iter::repeat_with(|| {
        let mut piece = Vec::new();
        (&mut limited).take(CHUNK_BYTES).read_to_end(&mut piece).map(|_count| piece)
    })
    .take_while(|piece| piece.as_ref().map_or(true, |bytes| !bytes.is_empty()))
    .try_for_each(|piece| {
        let bytes = piece?;
        hasher.update(&bytes);
        total = total.saturating_add(bytes.len() as u64);
        chunk(destination, &bytes)
    })?;
    Ok((total, format!("{:x}", hasher.finalize())))
}


/// Removes what a dead run left at a temporary name, unread; only for a caller that holds the one-update lock, right before `create_temp`.
pub fn clear_leftover(directory: &StateDir, name: &str) -> Result<(), &'static str> {
    remove_in(directory, name)
        .inspect_err(|error| tracing::warn!(%error, "leftover of an interrupted copy not removed"))
        .map_err(install_error)
}


/// A new file of the directory: never an existing one, never through a link, private until it is sealed.
pub fn create_temp(directory: &StateDir, name: &str) -> io::Result<File> {
    openat(
        &directory.handle,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::from_raw_mode(TEMP_MODE),
    )
    .map(File::from)
    .map_err(io::Error::from)
}


/// Flushes the bytes, makes the file executable through its handle, flushes again and closes it (a rename never sees a writer).
pub fn seal(file: File) -> io::Result<()> {
    file.sync_all()?;
    fchmod(&file, Mode::from_raw_mode(EXECUTABLE_MODE)).map_err(io::Error::from)?;
    file.sync_all()
}


/// Removes a temporary name after a failed step; a failure of the removal is logged.
pub fn discard(directory: &StateDir, name: &str) {
    remove_in(directory, name)
        .inspect_err(|error| tracing::error!(%error, "install temporary file not removed"))
        .ok();
}


/// The running executable copied from its own handle to the previous name: the bytes are hashed as they are written; the digest.
pub fn back_up(hooks: &InstallHooks, exe: &mut File, previous: &StateDir) -> Result<String, &'static str> {
    clear_leftover(previous, PREVIOUS_TEMP_NAME)?;
    let mut temp = create_temp(previous, PREVIOUS_TEMP_NAME).map_err(install_error)?;
    let copied = copy_hashing(exe, MAX_PACKAGE_BYTES.saturating_add(1), &mut temp, hooks.chunk)
        .map_err(install_error)
        .and_then(|(length, digest)| (length <= MAX_PACKAGE_BYTES).then_some(digest).ok_or(WORD_INSTALL_FAILED))
        .and_then(|digest| seal(temp).map(|()| digest).map_err(install_error));
    let digest = copied.inspect_err(|_word| discard(previous, PREVIOUS_TEMP_NAME))?;
    (hooks.rename)(previous, PREVIOUS_TEMP_NAME, previous, PREVIOUS_NAME)
        .map_err(install_error)
        .inspect_err(|_word| discard(previous, PREVIOUS_TEMP_NAME))?;
    (hooks.sync_dir)(previous).map_err(install_error)?;
    Ok(digest)
}


/// The staged bytes copied from the one staged handle next to the executable, hashed again as they are written against the signed digest.
pub fn copy_new(hooks: &InstallHooks, staged: &mut File, order: &UpdateOrder, bin: &StateDir) -> Result<(), &'static str> {
    clear_leftover(bin, INSTALL_TEMP_NAME)?;
    let mut temp = create_temp(bin, INSTALL_TEMP_NAME).map_err(install_error)?;
    let copied = copy_hashing(staged, order.size.saturating_add(1), &mut temp, hooks.chunk)
        .map_err(install_error)
        .and_then(|(length, digest)| (length == order.size && digest == order.sha256).then_some(()).ok_or(WORD_DIGEST_MISMATCH))
        .and_then(|()| seal(temp).map_err(install_error));
    copied.inspect_err(|_word| discard(bin, INSTALL_TEMP_NAME))
}


/// `update/highest` as it is now: the version, or `None` when there is no file; anything that is not a version line is `state_unreadable`.
pub fn prior_highest(update: &StateDir) -> Result<Option<String>, &'static str> {
    read_floor(Some(update), HIGHEST_FILE, MAX_VERSION_FILE_BYTES)?
        .map(|text| {
            text.strip_suffix('\n')
                .filter(|version| release_version_key(version).is_some())
                .map(str::to_owned)
                .ok_or_else(|| unreadable(&"highest is not a version line"))
        })
        .transpose()
}


/// The marker, then `highest`, then the rename over the executable; a failure before the rename undoes the record, and the caller removes the temporary file.
pub fn swap_in(
    hooks: &InstallHooks,
    order: &UpdateOrder,
    update: &StateDir,
    bin: &StateDir,
    previous_sha256: String,
    created: u64,
) -> Result<(), &'static str> {
    let marker = PendingMarker {
        version: order.version.clone(),
        previous_sha256,
        new_sha256: order.sha256.clone(),
        starts: 0,
        created,
        prior_highest: prior_highest(update)?,
    };
    crate::update_install::record_install(update, &marker, hooks.write)?;
    (hooks.sync_dir)(update)
        .and_then(|()| (hooks.rename)(bin, INSTALL_TEMP_NAME, bin, EXE_NAME))
        .map_err(install_error)
        .inspect_err(|_word| {
            abandon_pending(update, &marker)
                .inspect_err(|word| tracing::error!(word, "install record not undone"))
                .ok();
        })
}


/// The steps of the install in order; nothing after the rename can fail it.
pub fn install_steps(hooks: &InstallHooks, root: &Path, order: &UpdateOrder, update: &StateDir, created: u64) -> Result<(), &'static str> {
    let bin = open_install_directory(root, crate::update_install::BIN_DIR, WORD_UNEXPECTED_LOCATION)?;
    let previous = open_install_directory(root, crate::update_install::PREVIOUS_DIR, WORD_PREVIOUS_DIR_MISSING)?;
    let mut exe = (hooks.open_exe)(root).map_err(install_error)?;
    let running_length = check_location(&bin, &exe, EXE_NAME)?;
    check_space(hooks, &bin, order.size)?;
    check_space(hooks, &previous, running_length)?;
    let stage = open_sub(update, STAGE_DIR).map_err(io_word)?;
    let mut staged = open_staged(&stage, &order.sha256, order.size)
        .map_err(install_error)?
        .ok_or(WORD_DIGEST_MISMATCH)?;
    let previous_sha256 = back_up(hooks, &mut exe, &previous)?;
    copy_new(hooks, &mut staged, order, &bin)?;
    swap_in(hooks, order, update, &bin, previous_sha256, created).inspect_err(|_word| discard(&bin, INSTALL_TEMP_NAME))?;
    (hooks.sync_dir)(&bin)
        .inspect_err(|error| tracing::error!(%error, "executable directory not flushed after the swap"))
        .ok();
    remove_in(&stage, &order.sha256)
        .inspect_err(|error| tracing::error!(%error, "staged update not removed after the swap"))
        .ok();
    Ok(())
}


/// Removes the staged file of a refused install, so the next order is not `busy` until a restart; a failure is logged.
pub fn discard_staged(update: &StateDir, sha256: &str) {
    open_sub(update, STAGE_DIR)
        .and_then(|stage| remove_in(&stage, sha256))
        .inspect_err(|error| tracing::error!(%error, "staged update not removed after a refused install"))
        .ok();
}


/// Everything after the lock is held: directories, location, space, backup, copy, marker, rename; a refusal leaves no staged file.
pub fn install_locked(hooks: &InstallHooks, root: &Path, order: &UpdateOrder, update: &StateDir, created: u64) -> Result<(), &'static str> {
    install_steps(hooks, root, order, update, created).inspect_err(|_word| discard_staged(update, &order.sha256))
}
