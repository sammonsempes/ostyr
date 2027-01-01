//! Opens a SOPS file below the secrets directory without following a link and reads it once (Linux only).

use crate::sops::SopsFailure;
use crate::trusted_dir::{check_ancestor, open_trusted_dir, TrustedDirError, GROUP_OTHER_WRITE, STICKY_BIT};
use rustix::fs::{fstat, openat, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::Path;
use zeroize::Zeroizing;


pub const MAX_SOPS_FILE_BYTES: usize = 1_048_576;


pub const ROOT_UID: u32 = 0;


pub const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);


pub const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);


pub const STICKY_PARENT: &str = "directory holding the file is sticky";


pub const LINK_REASON: &str = "path has a symlink or a non-directory component";


/// The bytes read and whether the source held more than `max`; the buffer is zeroed on drop.
pub fn read_capped(reader: &mut dyn Read, max: usize) -> io::Result<(Zeroizing<Vec<u8>>, bool)> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(max.saturating_add(1)));
    let limit = u64::try_from(max).map_or(u64::MAX, |value| value.saturating_add(1));
    Read::take(&mut *reader, limit).read_to_end(&mut buffer)?;
    let over = buffer.len() > max;
    Ok((buffer, over))
}


/// `read_capped` with a refusal that names the step and keeps only the error kind.
pub fn read_step(reader: &mut dyn Read, max: usize, step: &'static str) -> Result<(Zeroizing<Vec<u8>>, bool), SopsFailure> {
    read_capped(reader, max).map_err(|source| SopsFailure::Io { step, kind: source.kind() })
}


/// The file kind, owner and mode of the opened handle, judged; a failed `fstat` is named.
pub fn judge_stat(stat_result: Result<Stat, Errno>, service_uid: u32) -> Result<(), SopsFailure> {
    let stat = stat_result.map_err(errno_failure)?;
    judge_file(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
        stat.st_uid,
        stat.st_mode,
        service_uid,
    )
}


pub fn directory_failure(error: TrustedDirError) -> SopsFailure {
    match error {
        TrustedDirError::Refused(reason) => SopsFailure::File(reason),
        TrustedDirError::Io(source) => SopsFailure::Io {
            step: "secrets directory",
            kind: source.kind(),
        },
    }
}


pub fn errno_failure(errno: Errno) -> SopsFailure {
    match errno {
        Errno::LOOP | Errno::NOTDIR => SopsFailure::File(LINK_REASON),
        other => SopsFailure::Io {
            step: "sops file",
            kind: io::Error::from(other).kind(),
        },
    }
}


/// The checks on the opened handle: a regular file, owned by root or the service uid, no group or other write bit.
pub fn judge_file(is_file: bool, owner: u32, mode: u32, service_uid: u32) -> Result<(), SopsFailure> {
    if !is_file {
        Err(SopsFailure::File("not a regular file"))
    } else if owner != ROOT_UID && owner != service_uid {
        Err(SopsFailure::File("owned by neither root nor the service user"))
    } else if mode & GROUP_OTHER_WRITE != 0 {
        Err(SopsFailure::File("writable by group or others"))
    } else {
        Ok(())
    }
}


/// Each sub-directory is opened `O_NOFOLLOW` from the previous handle and judged like an ancestor.
pub fn descend(start: OwnedFd, directories: &str, service_uid: u32) -> Result<OwnedFd, SopsFailure> {
    Some(directories)
        .filter(|text| !text.is_empty())
        .into_iter()
        .flat_map(|text| text.split('/'))
        .try_fold(start, |parent, name| {
            let child = openat(&parent, name, DIRECTORY_FLAGS, Mode::empty()).map_err(errno_failure)?;
            check_ancestor(&child, service_uid).map_err(directory_failure)?;
            Ok(child)
        })
}


/// The directory holding the leaf is never sticky: a sticky bit excuses write bits for an ancestor only (aligned with `trusted_file`).
pub fn refuse_sticky(parent: &OwnedFd) -> Result<(), SopsFailure> {
    let stat = fstat(parent).map_err(errno_failure)?;
    if stat.st_mode & STICKY_BIT == 0 {
        Ok(())
    } else {
        Err(SopsFailure::File(STICKY_PARENT))
    }
}


/// Reads `file` (already through the grammar) below `secrets_dir` once: the same buffer is judged, parsed and fed to SOPS.
pub fn read_sops_file(secrets_dir: &Path, file: &str) -> Result<Zeroizing<Vec<u8>>, SopsFailure> {
    let service_uid = rustix::process::geteuid().as_raw();
    let root = open_trusted_dir(secrets_dir, service_uid).map_err(directory_failure)?;
    let (directories, leaf) = file.rsplit_once('/').unwrap_or(("", file));
    let parent = descend(root, directories, service_uid)?;
    refuse_sticky(&parent)?;
    let handle = openat(&parent, leaf, FILE_FLAGS, Mode::empty()).map_err(errno_failure)?;
    judge_stat(fstat(&handle), service_uid)?;
    let (bytes, over) = read_step(&mut File::from(handle), MAX_SOPS_FILE_BYTES, "sops file")?;
    if over {
        Err(SopsFailure::TooLarge)
    } else {
        Ok(bytes)
    }
}
