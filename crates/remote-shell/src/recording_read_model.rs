use crate::error::StoreError;
use crate::recording::{GoodPart, Limits, MAX_FRAMES_CEILING, MAX_RECORDING_BYTES_CEILING};
use crate::recording_files_model::{FilesError, RecordingDir};
use crate::store_model::SessionRow;
use crate::types::{ChainHash, StoreExec};
use core_audit::error::AuditError;
use core_audit::log::AuditLog;
use std::fs::File;
use thiserror::Error;


/// The widest recording any setting allows: a file written under another cap still reads.
pub const READ_LIMITS: Limits = Limits {
    max_recording_bytes: MAX_RECORDING_BYTES_CEILING,
    max_frames: MAX_FRAMES_CEILING,
};


/// What a stale session left on disk; `Foreign`: a valid header that is not the one of this register row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbandonedFile {
    Proved { part: GoodPart, size: u64 },
    NoHeader { size: u64 },
    Absent,
    NotRegular,
    Foreign,
}


/// What the platform lends to one read: the held directory, a store and the process audit log.
pub struct ReadParts<'run, 'store> {
    pub dir: &'run RecordingDir,
    pub exec: &'run mut StoreExec<'store>,
    pub audit: &'run AuditLog<File>,
}


/// An audited read: the file at its start, and the register row its hash is compared with.
#[derive(Debug)]
pub struct OpenedRecording {
    pub file: File,
    pub row: SessionRow,
}


/// Fixed texts: never an id, a path or another session's name.
#[derive(Debug, Error)]
pub enum ReadError {
    #[error("the reader is outside the subject grammar")]
    Reader,
    #[error("the clock is outside the range of the audit")]
    Clock,
    #[error("no such session for this tenant")]
    Unknown,
    #[error("the session is still open")]
    StillOpen,
    #[error("the recording was deleted")]
    Deleted,
    #[error("the read could not be audited: {0}")]
    Audit(#[from] AuditError),
    #[error("the session has no recording file")]
    Missing,
    #[error("the entry under the session's name is not a regular file")]
    NotRegular,
    #[error("the recording file is larger than any recording can be")]
    TooLarge,
    #[error("the file's header is not the one of this session")]
    NotProved,
    #[error(transparent)]
    Files(#[from] FilesError),
    #[error(transparent)]
    Store(#[from] StoreError),
}


/// The file against its register row; `Unproved`: the row holds no hash to compare with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashVerdict {
    Match,
    Mismatch,
    Unproved,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadProof {
    pub frames: u64,
    pub final_hash: ChainHash,
    pub verdict: HashVerdict,
}
