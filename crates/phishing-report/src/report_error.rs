use alerts::error::StoreError;
use core_pg::error::PgError;
use thiserror::Error;


/// What storing one report can end in; no variant holds message text or a server message.
#[derive(Debug, Error)]
pub enum ReportError {
    #[error("the tenant holds the most reports it may")]
    TenantFull,
    #[error("this reporter holds the most reports it may")]
    ReporterFull,
    #[error("the record cannot be stored as json")]
    Unstorable,
    #[error("the record is larger than the limit")]
    RecordTooLarge,
    #[error("too many concurrent database requests")]
    Busy,
    #[error("the connection could not be leased: {0}")]
    Lease(#[source] StoreError),
    #[error("database: {0}")]
    Pg(#[from] PgError),
    #[error("the store task did not finish")]
    Task,
    #[error("the record cannot be written")]
    Encode,
    #[error("the alert cannot be built")]
    AlertBuild,
    #[error("the alert could not be stored")]
    Alert(#[source] StoreError),
}
