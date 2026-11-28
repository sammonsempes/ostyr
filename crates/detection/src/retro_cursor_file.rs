//! The retro cursor file inside the held state directory: every open is relative to the handle, never follows a link, and the new file is exclusive.

use crate::error::CursorError;
use crate::retro_cursor::{check_entry_count, parse_cursors, write_cursors, RetroCursors};
use crate::types::{FileSyncFn, RenameAtFn, StateDir, SyncDirAtFn};
use rustix::fs::{fsync, openat, renameat, unlinkat, AtFlags, Mode, OFlags};
use rustix::io::Errno;
use std::fs::File;
use std::io;


pub const CURSOR_FILE: &str = "retro-cursors.json";


pub const NEW_SUFFIX: &str = ".new";


pub const NEW_FILE_MODE: u32 = 0o600;


const NEW_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);


const READ_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);


pub fn new_name(name: &str) -> String {
    format!("{name}{NEW_SUFFIX}")
}


/// Unlinks a stale `<name>` (a planted link is removed itself, never followed); a missing one is fine.
pub fn remove_stale(dir: &StateDir, name: &str) -> io::Result<()> {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}


/// A fresh empty file `<name>` in the directory: owner only, exclusive, no link followed.
pub fn open_new_at(dir: &StateDir, name: &str) -> io::Result<File> {
    remove_stale(dir, name)?;
    let handle = openat(dir, name, NEW_FLAGS, Mode::from_raw_mode(NEW_FILE_MODE))?;
    Ok(File::from(handle))
}


pub fn rename_at(dir: &StateDir, from: &str, to: &str) -> io::Result<()> {
    renameat(dir, from, dir, to).map_err(io::Error::from)
}


pub fn sync_dir_at(dir: &StateDir) -> io::Result<()> {
    fsync(dir).map_err(io::Error::from)
}


/// Writes `<name>.new`, syncs it, renames it over `<name>`, then syncs the directory: a crash leaves the old or the new file, never a half one.
pub fn save_cursors_with(
    dir: &StateDir,
    name: &str,
    cursors: &RetroCursors,
    sync_file: FileSyncFn,
    (rename, sync_dir): (RenameAtFn, SyncDirAtFn),
) -> Result<(), CursorError> {
    let temporary = new_name(name);
    let mut file = open_new_at(dir, &temporary).map_err(CursorError::Write)?;
    write_cursors(&mut file, cursors)?;
    sync_file(&file).map_err(CursorError::Write)?;
    rename(dir, &temporary, name).map_err(CursorError::Write)?;
    sync_dir(dir).map_err(CursorError::Write)
}


pub fn save_cursors_at(dir: &StateDir, name: &str, cursors: &RetroCursors) -> Result<(), CursorError> {
    save_cursors_with(dir, name, cursors, File::sync_all, (rename_at, sync_dir_at))
}


/// An absent file is no cursor yet; a link, a file over the cap, one that does not parse, another version or too many entries is an error.
pub fn load_cursors_at(dir: &StateDir, name: &str, max_entries: usize) -> Result<RetroCursors, CursorError> {
    match openat(dir, name, READ_FLAGS, Mode::empty()) {
        Err(Errno::NOENT) => Ok(RetroCursors::default()),
        Err(errno) => Err(CursorError::Read(errno.into())),
        Ok(handle) => {
            let cursors = parse_cursors(&mut File::from(handle))?;
            check_entry_count(&cursors, max_entries).map(|()| cursors)
        }
    }
}
