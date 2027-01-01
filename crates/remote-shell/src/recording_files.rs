#[cfg(unix)]
use crate::recording::{recording_header, RecordingError};
#[cfg(unix)]
use crate::recording_files_model::RECORDING_FILE_MODE;
use crate::recording_files_model::{DirEntries, DirFault, EntryState, FilesError, HeldEntry, RecordingDir, FORBIDDEN_DIR_MODE, RECORDING_SUFFIX};
use crate::request::valid_request_id;
use crate::types::Seconds;
#[cfg(unix)]
use crate::types::{AskMountFn, OpenAtFn};
#[cfg(unix)]
use rustix::fs::{AtFlags, Mode, OFlags, Statx, StatxAttributes, StatxFlags};
#[cfg(unix)]
use rustix::io::Errno;
use std::fs::File;
#[cfg(unix)]
use std::fs::Metadata;
use std::io::{self, ErrorKind};
use std::path::Path;


/// The one place a file name is built from a session id: the register's grammar admits `/`, so every caller passes here.
pub fn recording_name(session_id: &str) -> Result<String, FilesError> {
    if valid_request_id(session_id) {
        Ok(format!("{session_id}{RECORDING_SUFFIX}"))
    } else {
        Err(FilesError::BadSessionId)
    }
}


/// Judges the opened directory by its owner and mode; the owner must be the effective user of the process.
pub fn dir_fault(owner: u32, effective_user: u32, mode: u32) -> Option<DirFault> {
    if owner != effective_user {
        Some(DirFault::ForeignOwner)
    } else {
        (mode & FORBIDDEN_DIR_MODE != 0).then_some(DirFault::OpenToOthers)
    }
}


pub fn open_dir_fault(error: &io::Error) -> DirFault {
    match error.kind() {
        ErrorKind::NotFound => DirFault::Missing,
        ErrorKind::NotADirectory => DirFault::NotADirectory,
        kind => DirFault::Unreadable(kind),
    }
}


pub fn create_fault(error: &io::Error) -> FilesError {
    match error.kind() {
        ErrorKind::AlreadyExists => FilesError::AlreadyRecorded,
        kind => FilesError::Create(kind),
    }
}


/// The answer of every file call on a system without `openat`.
pub fn unsupported() -> FilesError {
    FilesError::Unsupported
}


/// Opens the directory without following a link and judges the handle. The path is rebuilt from its components first: with a trailing `/` the kernel follows the link.
#[cfg(unix)]
pub fn open_recording_dir(path: &Path) -> Result<RecordingDir, FilesError> {
    use std::os::unix::fs::MetadataExt;
    let refused = |reason: DirFault| FilesError::DirUnsafe { reason };
    let plain: std::path::PathBuf = path.components().collect();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let (handle, metadata) = rustix::fs::open(&plain, flags, Mode::empty())
        .map_err(io::Error::from)
        .map(File::from)
        .and_then(|handle| handle.metadata().map(|metadata| (handle, metadata)))
        .map_err(|error| refused(open_dir_fault(&error)))?;
    match dir_fault(metadata.uid(), rustix::process::geteuid().as_raw(), metadata.mode()) {
        Some(reason) => Err(refused(reason)),
        None => Ok(RecordingDir {
            handle: std::sync::Arc::new(handle),
        }),
    }
}


#[cfg(not(unix))]
pub fn open_recording_dir(_path: &Path) -> Result<RecordingDir, FilesError> {
    Err(unsupported())
}


#[cfg(unix)]
pub fn open_at(dir: &File, name: &str, flags: OFlags, mode: Mode) -> io::Result<File> {
    Ok(File::from(rustix::fs::openat(dir, name, flags, mode)?))
}


/// `O_EXCL` refuses any existing entry, a link included; the name is checked before the call.
#[cfg(unix)]
pub fn create_recording_with(open: OpenAtFn, dir: &RecordingDir, session_id: &str) -> Result<File, FilesError> {
    let name = recording_name(session_id)?;
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    open(&dir.handle, &name, flags, Mode::from_raw_mode(RECORDING_FILE_MODE)).map_err(|error| create_fault(&error))
}


#[cfg(unix)]
pub fn create_recording(dir: &RecordingDir, session_id: &str) -> Result<File, FilesError> {
    create_recording_with(open_at, dir, session_id)
}


#[cfg(not(unix))]
pub fn create_recording(_dir: &RecordingDir, _session_id: &str) -> Result<File, FilesError> {
    Err(unsupported())
}


/// Removes the entry itself, never what a link points at.
#[cfg(unix)]
pub fn remove_recording(dir: &RecordingDir, session_id: &str) -> Result<(), FilesError> {
    let name = recording_name(session_id)?;
    rustix::fs::unlinkat(&*dir.handle, &name, AtFlags::empty()).map_err(|error| FilesError::Remove(error.kind()))
}


#[cfg(not(unix))]
pub fn remove_recording(_dir: &RecordingDir, _session_id: &str) -> Result<(), FilesError> {
    Err(unsupported())
}


/// The file's own time must be before the cutoff: a register row alone never makes a file old enough to delete.
pub fn aged(state: EntryState, file_time: Seconds, cutoff: Seconds) -> EntryState {
    if file_time < cutoff {
        state
    } else {
        EntryState::TooRecent
    }
}


/// Opens what stands under the session's name; no link is followed, and a pipe or a socket never blocks.
#[cfg(unix)]
pub fn open_entry(dir: &RecordingDir, session_id: &str) -> Result<HeldEntry, FilesError> {
    let name = recording_name(session_id)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    match rustix::fs::openat(&*dir.handle, &name, flags, Mode::empty()) {
        Ok(handle) => {
            let file = File::from(handle);
            let metadata = file.metadata().map_err(|error| FilesError::Read(error.kind()))?;
            Ok(HeldEntry::Opened(file, metadata))
        }
        Err(Errno::NOENT) => Ok(HeldEntry::Absent),
        Err(Errno::LOOP | Errno::NXIO) => Ok(HeldEntry::NotRegular),
        Err(error) => Err(FilesError::Read(error.kind())),
    }
}


#[cfg(not(unix))]
pub fn open_entry(_dir: &RecordingDir, _session_id: &str) -> Result<HeldEntry, FilesError> {
    Err(unsupported())
}


/// As `open_entry`, judged on the handle: only a regular file stays `Opened`.
pub fn open_regular(dir: &RecordingDir, session_id: &str) -> Result<HeldEntry, FilesError> {
    Ok(match open_entry(dir, session_id)? {
        HeldEntry::Opened(_other, metadata) if !metadata.is_file() => HeldEntry::NotRegular,
        held => held,
    })
}


/// The held file is judged, never its name: a directory cannot be unlinked and is an error, any other thing that is no file is `NotRegular`.
#[cfg(unix)]
pub fn judge_opened(mut file: File, metadata: &Metadata, tenant: &str, session_id: &str, cutoff: Seconds) -> Result<EntryState, FilesError> {
    use std::os::unix::fs::MetadataExt;
    let kind = metadata.file_type();
    if kind.is_dir() {
        Err(FilesError::Remove(ErrorKind::IsADirectory))
    } else if kind.is_file() {
        match recording_header(&mut file) {
            Ok(header) if header.tenant == tenant && header.session_id == session_id => Ok(aged(EntryState::Own, header.opened_at, cutoff)),
            Ok(_other) => Ok(EntryState::Foreign),
            Err(RecordingError::Read { source, .. }) => Err(FilesError::Read(source.kind())),
            Err(_invalid) => Ok(aged(EntryState::NoHeader, metadata.mtime(), cutoff)),
        }
    } else {
        Ok(EntryState::NotRegular)
    }
}


/// Whose file stands under the session's name, and whether it proves its own age.
#[cfg(unix)]
pub fn judge_recording(dir: &RecordingDir, tenant: &str, session_id: &str, cutoff: Seconds) -> Result<EntryState, FilesError> {
    match open_entry(dir, session_id)? {
        HeldEntry::Opened(file, metadata) => judge_opened(file, &metadata, tenant, session_id, cutoff),
        HeldEntry::Absent => Ok(EntryState::Absent),
        HeldEntry::NotRegular => Ok(EntryState::NotRegular),
    }
}


#[cfg(not(unix))]
pub fn judge_recording(_dir: &RecordingDir, _tenant: &str, _session_id: &str, _cutoff: Seconds) -> Result<EntryState, FilesError> {
    Err(unsupported())
}


/// Makes an unlink last: without it a host crash brings back a file whose row is already marked deleted.
pub fn sync_directory(dir: &RecordingDir) -> Result<(), FilesError> {
    dir.handle.sync_all().map_err(|error| FilesError::Sync(error.kind()))
}


/// Asks the kernel about the handle itself, with no path and no wait for a remote disk; the attributes come with every answer.
#[cfg(unix)]
pub fn ask_mount(dir: &File) -> io::Result<Statx> {
    let flags = AtFlags::EMPTY_PATH.union(AtFlags::STATX_DONT_SYNC);
    Ok(rustix::fs::statx(dir, c"", flags, StatxFlags::empty())?)
}


#[cfg(unix)]
pub fn recordings_mounted_with(ask: AskMountFn, dir: &RecordingDir) -> Result<bool, FilesError> {
    let answer = ask(&dir.handle).map_err(|error| FilesError::Mount(error.kind()))?;
    if answer.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT) {
        Ok(answer.stx_attributes.contains(StatxAttributes::MOUNT_ROOT))
    } else {
        Err(FilesError::MountUnknown)
    }
}


/// Whether the held directory is the root of a mount, as it was at its opening: the caller sweeps nothing on `false` or on an error.
#[cfg(unix)]
pub fn recordings_mounted(dir: &RecordingDir) -> Result<bool, FilesError> {
    recordings_mounted_with(ask_mount, dir)
}


#[cfg(not(unix))]
pub fn recordings_mounted(_dir: &RecordingDir) -> Result<bool, FilesError> {
    Err(unsupported())
}


/// Reads at most `cap` entries of the held directory; one more is a refusal, never a short count.
#[cfg(unix)]
pub fn recording_entries(dir: &RecordingDir, cap: usize) -> Result<DirEntries, FilesError> {
    let refused = |error: Errno| FilesError::List(error.kind());
    let mut found = DirEntries::default();
    let listing = rustix::fs::Dir::read_from(&*dir.handle).map_err(refused)?;
    let named = listing.filter(|entry| {
        entry
            .as_ref()
            .map_or(true, |read| ![&b"."[..], b".."].contains(&read.file_name().to_bytes()))
    });
    for entry in named.take(cap.saturating_add(1)) {
        let read = entry.map_err(refused)?;
        let id = read.file_name().to_str().ok().and_then(|name| name.strip_suffix(RECORDING_SUFFIX));
        match id.filter(|text| valid_request_id(text)) {
            Some(text) => {
                found.ids.insert(text.to_owned());
            }
            None => found.others += 1,
        }
    }
    if found.ids.len() + found.others > cap {
        Err(FilesError::DirTooLarge { cap })
    } else {
        Ok(found)
    }
}


#[cfg(not(unix))]
pub fn recording_entries(_dir: &RecordingDir, _cap: usize) -> Result<DirEntries, FilesError> {
    Err(unsupported())
}


/// Takes back the empty file of a session whose recorder did not start; a failure is logged and the file stays.
#[cfg(unix)]
pub fn discard_empty(dir: &RecordingDir, session_id: &str) {
    if let Err(error) = remove_recording(dir, session_id) {
        let cause = error.to_string();
        tracing::warn!(empty_recording_kept = cause);
    }
}


#[cfg(not(unix))]
pub fn discard_empty(_dir: &RecordingDir, _session_id: &str) {}
