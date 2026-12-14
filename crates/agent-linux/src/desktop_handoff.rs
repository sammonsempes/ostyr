use crate::error::HandoffError;
use crate::types::{ChownFn, HandoffReadFn, HandoffStatFn, UnlinkFn};
use agent_command::action::valid_desktop_session_id;
use agent_command::desktop_claim::{valid_grant_password, valid_grant_token, Grant, GRANT_PASSWORD_BYTES, MAX_GRANT_TOKEN_BYTES};
use agent_command::model::DESKTOP_SESSION_ID_HEX;
use rustix::fs::{fchown, fstat, openat, unlinkat, AtFlags, FileType, Mode, OFlags, Uid};
use rustix::io::Errno;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;


pub const RUNTIME_ROOT: &str = "/run/user";


pub const HANDOFF_NAME: &str = "ostyr-rd-handoff";


pub const HANDOFF_LINES: usize = 3;


pub const MAX_HANDOFF_BYTES: usize = DESKTOP_SESSION_ID_HEX + MAX_GRANT_TOKEN_BYTES + GRANT_PASSWORD_BYTES + HANDOFF_LINES;


pub const SESSION_LINE_BYTES: u64 = DESKTOP_SESSION_ID_HEX as u64 + 1;


pub const HANDOFF_EXPIRY_SECONDS: u64 = 65;


pub const DIRECTORY_MODE: u32 = 0o700;


pub const FILE_MODE: u32 = 0o600;


pub const MODE_BITS: u32 = 0o7777;


/// The system calls a test replaces; production uses `PRODUCTION_HOOKS`.
#[derive(Clone, Copy)]
pub struct Hooks {
    pub chown: ChownFn,
    pub stat: HandoffStatFn,
    pub unlink: UnlinkFn,
    pub read: HandoffReadFn,
}


pub const PRODUCTION_HOOKS: Hooks = Hooks {
    chown: chown_file,
    stat: stat_fd,
    unlink: unlink_entry,
    read: read_session_line,
};


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Removed,
    Absent,
    OtherSession,
}


/// Changes the owner of the open file, leaving the group alone.
pub fn chown_file(file: &File, uid: u32) -> Result<(), HandoffError> {
    if uid == u32::MAX {
        Err(HandoffError::Uid)
    } else {
        Ok(fchown(file, Some(Uid::from_raw(uid)), None)?)
    }
}


pub fn stat_fd(fd: BorrowedFd<'_>) -> Result<rustix::fs::Stat, Errno> {
    fstat(fd)
}


pub fn unlink_entry(directory: &OwnedFd) -> Result<(), Errno> {
    unlinkat(directory, HANDOFF_NAME, AtFlags::empty())
}


pub fn read_session_line(file: File) -> io::Result<Vec<u8>> {
    let mut first = Vec::new();
    file.take(SESSION_LINE_BYTES).read_to_end(&mut first)?;
    Ok(first)
}


pub fn valid_handoff_uid(uid: u32) -> bool {
    (1..u32::MAX).contains(&uid)
}


/// Opens `<root>/<uid>` by handle and requires (O_DIRECTORY, so a directory) that user and mode exactly 0700.
pub fn open_user_directory(root: &Path, uid: u32, stat: HandoffStatFn) -> Result<OwnedFd, HandoffError> {
    let opened = rustix::fs::open(
        root.join(uid.to_string()),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    );
    let directory = match opened {
        Err(Errno::NOENT) => Err(HandoffError::NoSession),
        Err(Errno::NOTDIR | Errno::LOOP) => Err(HandoffError::Directory),
        other => other.map_err(HandoffError::from),
    }?;
    let found = stat(directory.as_fd())?;
    let fit = found.st_uid == uid && found.st_mode & MODE_BITS == DIRECTORY_MODE;
    fit.then_some(directory).ok_or(HandoffError::Directory)
}


/// Writes the three lines; the secrets are written straight from their wiped strings, never copied.
pub fn write_lines<Sink: Write>(out: &mut Sink, session_id: &str, grant: &Grant) -> Result<(), HandoffError> {
    out.write_all(session_id.as_bytes())?;
    out.write_all(b"\n")?;
    out.write_all(grant.device_token.as_bytes())?;
    out.write_all(b"\n")?;
    out.write_all(grant.password.as_bytes())?;
    out.write_all(b"\n")?;
    Ok(())
}


/// Hands the new file to the user before any byte is written, then writes and syncs it.
pub fn finish_handoff(file: &File, uid: u32, session_id: &str, grant: &Grant, chown: ChownFn) -> Result<(), HandoffError> {
    chown(file, uid)?;
    let mut sink = file;
    write_lines(&mut sink, session_id, grant)?;
    Ok(file.sync_all()?)
}


/// Creates the entry at 0600 as the current user; an existing entry of any kind is `Busy`.
pub fn create_handoff(directory: &OwnedFd) -> Result<File, HandoffError> {
    let created = openat(
        directory,
        HANDOFF_NAME,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(FILE_MODE),
    );
    match created {
        Err(Errno::EXIST) => Err(HandoffError::Busy),
        other => Ok(File::from(other?)),
    }
}


pub fn write_handoff_with(root: &Path, uid: u32, session_id: &str, grant: &Grant, hooks: &Hooks) -> Result<(), HandoffError> {
    let fields_fit = valid_desktop_session_id(session_id) && valid_grant_token(&grant.device_token) && valid_grant_password(&grant.password);
    if !fields_fit {
        Err(HandoffError::Field)
    } else {
        let directory = open_user_directory(root, uid, hooks.stat)?;
        let file = create_handoff(&directory)?;
        let finished = finish_handoff(&file, uid, session_id, grant, hooks.chown);
        if finished.is_err() {
            if let Err(errno) = (hooks.unlink)(&directory) {
                let cause = errno.to_string();
                tracing::warn!(uid, "handoff cleanup failed: {cause}");
            }
        }
        finished
    }
}


/// Creates `<root>/<uid>/ostyr-rd-handoff` for the endpoint of that user: `<session id>`, `<token>`, `<password>`, one per line.
pub fn write_handoff(root: &Path, uid: u32, session_id: &str, grant: &Grant) -> Result<(), HandoffError> {
    if valid_handoff_uid(uid) {
        write_handoff_with(root, uid, session_id, grant, &PRODUCTION_HOOKS)
    } else {
        Err(HandoffError::Uid)
    }
}


/// Reads the first `SESSION_LINE_BYTES` of an opened entry that is a regular, single-link file of the user.
pub fn read_first_line(directory: &OwnedFd, uid: u32, hooks: &Hooks) -> Result<Option<Vec<u8>>, HandoffError> {
    let opened = openat(
        directory,
        HANDOFF_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    );
    match opened {
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP) => Err(HandoffError::NotOurs),
        other => {
            let file = File::from(other?);
            let found = (hooks.stat)(file.as_fd())?;
            let ours = FileType::from_raw_mode(found.st_mode) == FileType::RegularFile && found.st_uid == uid && found.st_nlink == 1;
            if ours {
                Ok(Some((hooks.read)(file)?))
            } else {
                Err(HandoffError::NotOurs)
            }
        }
    }
}


/// Removes an unread handoff of that session; a file of another session, or none, is left alone.
pub fn expire_handoff(root: &Path, uid: u32, session_id: &str) -> Result<Expiry, HandoffError> {
    if valid_handoff_uid(uid) {
        expire_unread(root, uid, session_id, &PRODUCTION_HOOKS)
    } else {
        Err(HandoffError::Uid)
    }
}


pub fn expire_unread(root: &Path, uid: u32, session_id: &str, hooks: &Hooks) -> Result<Expiry, HandoffError> {
    if !valid_desktop_session_id(session_id) {
        Err(HandoffError::Field)
    } else {
        let directory = open_user_directory(root, uid, hooks.stat)?;
        let expected = format!("{session_id}\n");
        match read_first_line(&directory, uid, hooks)? {
            None => Ok(Expiry::Absent),
            Some(first) if first == expected.as_bytes() => match (hooks.unlink)(&directory) {
                Ok(()) => Ok(Expiry::Removed),
                Err(Errno::NOENT) => Ok(Expiry::Absent),
                Err(errno) => {
                    let cause = errno.to_string();
                    tracing::warn!(uid, session_id, "handoff unlink failed: {cause}");
                    Err(HandoffError::from(errno))
                }
            },
            Some(_) => Ok(Expiry::OtherSession),
        }
    }
}
