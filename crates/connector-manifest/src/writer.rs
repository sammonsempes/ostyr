use crate::code_dir::{restore_owner_bits, CodeDir, CREATE_MODE, ENTRY_MODE};
use crate::error::ConnectorError;
use crate::model::FileDigest;
use crate::package::{digest_bytes, io_at};
use crate::run::log_reaping;
use crate::scan::errno_error;
use crate::types::WriterFn;
use rustix::fs::{fchmod, fstat, openat, statat, AtFlags, FileType, Mode, OFlags};
use script_library::launch::wait_deadline;
use std::fs::File;
use std::io::{self, PipeReader, PipeWriter, Write};
use std::num::TryFromIntError;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;


pub const DD_PATH: &str = "/usr/bin/dd";


pub const WRITER_DEADLINE_SECONDS: u64 = 30;


pub const DD_ARGUMENTS: [&str; 4] = ["conv=nocreat,notrunc", "oflag=nofollow", "status=none", "bs=65536"];


pub const SINGLE_LINK: u64 = 1;


/// The program that writes a native entry (the runner never holds a write handle on it), how it is built and how long it may run.
#[derive(Debug, Clone)]
pub struct WriterHost {
    pub command: WriterFn,
    pub program: PathBuf,
    pub deadline: Duration,
}


/// `dd` with separate arguments: it opens the pre-created entry of the working directory for writing, never creating or truncating it.
pub fn dd_command(program: &Path, _directory: &Path, name: &str) -> Command {
    let mut command = Command::new(program);
    command.arg(format!("of={name}")).args(DD_ARGUMENTS);
    command
}


pub fn system_writer() -> WriterHost {
    WriterHost {
        command: dd_command,
        program: PathBuf::from(DD_PATH),
        deadline: Duration::from_secs(WRITER_DEADLINE_SECONDS),
    }
}


/// Created read-only (a read-only open is never a writer), `O_EXCL | O_NOFOLLOW`, and raised to 0600 only when the umask cut an owner bit.
pub fn create_private_entry(code: &mut CodeDir, name: &str) -> Result<OwnedFd, ConnectorError> {
    code.files.push(name.to_owned());
    let flags = OFlags::RDONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let held = openat(code.handle.as_fd(), name, flags, Mode::from_bits_truncate(CREATE_MODE)).map_err(errno_error(name))?;
    restore_owner_bits(held.as_fd(), CREATE_MODE, name)?;
    Ok(held)
}


/// Kills and reaps its child when dropped, so no path leaves a writer behind.
pub struct ChildGuard {
    pub child: Child,
}


impl Drop for ChildGuard {
    fn drop(&mut self) {
        let killed = self.child.kill();
        log_reaping(killed, self.child.wait());
    }
}


pub fn feed(mut sink: PipeWriter, bytes: &[u8]) {
    if let Err(error) = sink.write_all(bytes) {
        log::warn!("the entry writer did not take its input: {:?}", error.kind());
    }
}


/// The child is built and spawned here, so the parent's copy of the stdin read end is dropped when this returns.
pub fn spawn_writer(host: &WriterHost, directory: &Path, name: &str, input: PipeReader) -> Result<ChildGuard, ConnectorError> {
    let mut command = (host.command)(&host.program, directory, name);
    command
        .env_clear()
        .current_dir(directory)
        .stdin(input)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.spawn().map(|child| ChildGuard { child }).map_err(ConnectorError::Launch)
}


/// The guard lives inside the scope closure, so the child is killed and reaped before the scope joins the feeding thread: no thread outlives the call.
pub fn run_writer(host: &WriterHost, directory: &Path, name: &str, bytes: &[u8]) -> Result<(), ConnectorError> {
    let (reader, writer) = io::pipe().map_err(ConnectorError::Pipe)?;
    thread::scope(|scope| {
        let mut guard = spawn_writer(host, directory, name, reader)?;
        scope.spawn(move || feed(writer, bytes));
        match wait_deadline(&mut guard.child, host.deadline).map_err(ConnectorError::Pipe)? {
            Some(status) if status.success() => Ok(()),
            Some(_) => Err(ConnectorError::EntryWrite {
                reason: "the writer did not succeed",
            }),
            None => Err(ConnectorError::EntryWrite {
                reason: "the writer did not end before its deadline",
            }),
        }
    })
}


/// A size that does not fit the address space is refused with fixed text.
pub fn not_addressable(_refused: TryFromIntError) -> ConnectorError {
    ConnectorError::EntryWrite {
        reason: "the entry size is not addressable",
    }
}


/// After the writer is reaped: the held handle is a regular file with one link and the signed size, the name still leads to that inode, and its bytes hash to the signed digest.
pub fn verify_entry(code: &CodeDir, held: &OwnedFd, name: &str, expected: &FileDigest) -> Result<(), ConnectorError> {
    let stat = fstat(held).map_err(errno_error(name))?;
    (FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile)
        .then_some(())
        .ok_or(ConnectorError::EntryWrite {
            reason: "the entry is not a regular file",
        })?;
    (stat.st_nlink == SINGLE_LINK).then_some(()).ok_or(ConnectorError::EntryWrite {
        reason: "the entry has more than one link",
    })?;
    (u64::try_from(stat.st_size).ok() == Some(expected.size))
        .then_some(())
        .ok_or(ConnectorError::EntryWrite {
            reason: "the entry has not the signed size",
        })?;
    let named = statat(code.handle.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW).map_err(errno_error(name))?;
    ((named.st_dev, named.st_ino) == (stat.st_dev, stat.st_ino))
        .then_some(())
        .ok_or(ConnectorError::EntryWrite {
            reason: "the entry name leads to another file",
        })?;
    let file = File::from(held.try_clone().map_err(io_at(name))?);
    let length = usize::try_from(expected.size).map_err(not_addressable)?;
    let mut content = vec![0; length];
    file.read_exact_at(&mut content, 0).map_err(io_at(name))?;
    (digest_bytes(&content) == *expected).then_some(()).ok_or(ConnectorError::EntryWrite {
        reason: "the entry has not the signed bytes",
    })
}


/// Pre-create, write through the child, check the same handle and the name, and only then make the entry executable.
pub fn write_entry(code: &mut CodeDir, name: &str, bytes: &[u8], expected: &FileDigest, host: &WriterHost) -> Result<(), ConnectorError> {
    let held = create_private_entry(code, name)?;
    run_writer(host, &code.path, name, bytes)?;
    verify_entry(code, &held, name, expected)?;
    fchmod(held.as_fd(), Mode::from_bits_truncate(ENTRY_MODE)).map_err(errno_error(name))
}
