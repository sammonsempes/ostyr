use crate::error::StoreError;
use crate::recording_files_model::{FilesError, RecordingDir};
use crate::types::{Seconds, StoreExec, SweepGate};
use core_audit::error::AuditError;
use core_audit::log::AuditLog;
use std::fs::File;
use thiserror::Error;


/// Owner decision 2026-12-19: 90 days, then deleted; a code change to alter it.
pub const RECORDING_RETENTION_DAYS: i64 = 90;


/// The period of the platform's tick, the first one at its start.
pub const RETENTION_SWEEP_SECONDS: u64 = 3_600;


/// The most rows of one tenant that one tick deletes, whatever the clock says.
pub const RETENTION_BATCH: usize = 500;


/// The most directory entries one tick reads to count the orphans.
pub const MAX_DIR_ENTRIES: usize = 100_000;


/// The ids one orphan lookup carries.
pub const ORPHAN_LOOKUP_IDS: usize = 1_000;


/// What the platform lends to one tick: its one gate, the held directory, a store and the process audit log.
pub struct SweepParts<'run, 'store> {
    pub gate: &'run SweepGate,
    pub dir: &'run RecordingDir,
    pub exec: &'run mut StoreExec<'store>,
    pub audit: &'run AuditLog<File>,
}


/// A closed row past its retention whose file is not marked deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueRow {
    pub session_id: String,
    pub closed_at: Seconds,
    pub file_bytes: Option<i64>,
}


/// How one due row ended; the last five leave it to the next tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowOutcome {
    Deleted,
    AlreadyGone,
    NotRegular,
    AlreadyMarked,
    Foreign,
    TooRecent,
    BadId,
    AuditFailed,
    Failed,
}


/// One tenant's tick; `full_batch` says that more rows may be due.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionReport {
    pub deleted: u64,
    pub already_gone: u64,
    pub not_regular: u64,
    pub already_marked: u64,
    pub foreign: u64,
    pub too_recent: u64,
    pub bad_id: u64,
    pub audit_failed: u64,
    pub failed: u64,
    pub full_batch: bool,
}


#[derive(Debug, Error)]
pub enum SweepError {
    #[error("the previous retention sweep is still running")]
    Busy,
    #[error("the clock is outside the range of the audit")]
    Clock,
    #[error("the register gave a row that is not due: nothing was deleted")]
    NotDue,
    #[error(transparent)]
    Files(#[from] FilesError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the deletion could not be audited: {0}")]
    Audit(#[from] AuditError),
}


#[derive(Debug)]
pub struct TenantSweep {
    pub tenant: String,
    pub result: Result<RetentionReport, SweepError>,
}


/// `orphans`: the directory entries that no kept row of the given tenants names; counted, never deleted.
#[derive(Debug)]
pub struct SweepOutcome {
    pub tenants: Vec<TenantSweep>,
    pub orphans: Result<usize, SweepError>,
}
