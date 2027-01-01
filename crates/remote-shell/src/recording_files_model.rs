use crate::error::StoreError;
use crate::recorder_model::{RecorderError, SlotGuard};
use std::collections::BTreeSet;
use std::fmt::{Display, Formatter, Result as FmtResult};
use std::fs::{File, Metadata};
use std::io::ErrorKind;
use std::sync::Arc;
use thiserror::Error;


pub const RECORDING_SUFFIX: &str = ".rec";


pub const RECORDING_FILE_MODE: u32 = 0o600;


/// No access at all for the group or others on the recordings directory.
pub const FORBIDDEN_DIR_MODE: u32 = 0o077;


/// 64 sessions of 256 MiB: one value for every tenant, a code change to alter it (coordinator call 2026-12-20).
pub const RECORDING_BUDGET_BYTES_PER_TENANT: u64 = 17_179_869_184;


/// The recordings directory, opened and judged once and held for the life of the process: files are made relative to it, never by path.
pub struct RecordingDir {
    pub(crate) handle: Arc<File>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirFault {
    Missing,
    NotADirectory,
    OpenToOthers,
    ForeignOwner,
    Unreadable(ErrorKind),
}


impl Display for DirFault {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        match self {
            DirFault::Missing => formatter.write_str("missing"),
            DirFault::NotADirectory => formatter.write_str("not a directory, or a symbolic link"),
            DirFault::OpenToOthers => formatter.write_str("the group or others have access"),
            DirFault::ForeignOwner => formatter.write_str("owned by another user"),
            DirFault::Unreadable(kind) => write!(formatter, "cannot be opened: {kind:?}"),
        }
    }
}


/// Fixed texts and an `io::ErrorKind`: never a path or the refused id.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum FilesError {
    #[error("recordings directory refused: {reason}")]
    DirUnsafe { reason: DirFault },
    #[error("the session id is not 32 lowercase hexadecimal digits")]
    BadSessionId,
    #[error("the session already has a recording file")]
    AlreadyRecorded,
    #[error("the recording file cannot be created: {0:?}")]
    Create(ErrorKind),
    #[error("the recording file cannot be removed: {0:?}")]
    Remove(ErrorKind),
    #[error("the recording file cannot be read: {0:?}")]
    Read(ErrorKind),
    #[error("the recordings directory cannot be synced: {0:?}")]
    Sync(ErrorKind),
    #[error("the recordings directory cannot be listed: {0:?}")]
    List(ErrorKind),
    #[error("the recordings directory holds more than {cap} entries")]
    DirTooLarge { cap: usize },
    #[error("the kernel does not say whether the recordings directory is a mount")]
    MountUnknown,
    #[error("the recordings directory cannot be asked for its mount: {0:?}")]
    Mount(ErrorKind),
    #[error("recording files are not supported on this system")]
    Unsupported,
}


/// `Foreign`: a valid header names another tenant or session. `NoHeader`: no valid header. `TooRecent`: the file does not prove its own age.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    Absent,
    Own,
    NoHeader,
    NotRegular,
    Foreign,
    TooRecent,
}


/// What stands under a session's name, opened with no link followed; `NotRegular` was never opened, or is no file.
#[derive(Debug)]
pub enum HeldEntry {
    Absent,
    NotRegular,
    Opened(File, Metadata),
}


/// The directory's entries: the session ids of the recording names, and the count of every other name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirEntries {
    pub ids: BTreeSet<String>,
    pub others: usize,
}


/// Why a session has no recording to write to; the bridge then ends it before it reads any event.
#[derive(Debug, Error)]
pub enum StartFault {
    #[error(transparent)]
    Recorder(#[from] RecorderError),
    #[error("recording budget full: {used} bytes used or reserved, {budget} allowed")]
    BudgetFull { used: u64, budget: u64 },
    #[error("the session has no open row in the register")]
    NotOpen,
    #[error(transparent)]
    Files(#[from] FilesError),
    #[error(transparent)]
    Store(#[from] StoreError),
}


/// What one tenant's recordings take: the closed files still on disk plus the worst case of every open session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordingUsage {
    pub used: u64,
    pub session_open: bool,
}


/// A session that holds a recorder slot and passed the budget: the only way to a recording file, used once.
pub struct ReservedRecording {
    pub(crate) guard: SlotGuard,
    pub(crate) session_id: String,
}
