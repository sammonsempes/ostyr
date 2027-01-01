use core_pg::error::PgError;
use std::io;
use std::str::Utf8Error;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum HeaderError {
    #[error("the header has no `{0}` column")]
    Missing(&'static str),
    #[error("the header repeats the `{0}` column")]
    Duplicate(&'static str),
    #[error("the header has more than {max} columns")]
    TooManyColumns { max: usize },
    #[error("the header line is longer than the line cap")]
    TooLong,
    #[error("the header line is not valid UTF-8: {0}")]
    Utf8(#[from] Utf8Error),
}


#[derive(Debug, Error)]
pub enum RowError {
    #[error("column-count")]
    ColumnCount,
    #[error("address")]
    Address,
    #[error("hwaddr")]
    Mac,
    #[error("expire")]
    Expire,
    #[error("valid_lifetime")]
    Lifetime,
    #[error("lifetime-range")]
    Range,
    #[error("subnet_id")]
    Subnet,
    #[error("state")]
    State,
    #[error("line-too-long")]
    TooLong,
    #[error("not-utf8")]
    Utf8,
}


#[derive(Debug, Error)]
pub enum KeaError {
    #[error("refused lease file header: {0}")]
    Header(#[from] HeaderError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("the lease file is not a regular file")]
    NotRegular,
    #[error("cannot serialise the ECS event: {0}")]
    Export(#[from] core_export::error::ExportError),
    #[error("usage: kea_leases <csv> [--follow]")]
    Usage,
}


#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("history store: {0}")]
    Pg(#[from] core_pg::error::PgError),
    #[error("history settings out of range")]
    Settings,
    #[error("time outside the supported range")]
    TimeRange,
    #[error("not an IP address")]
    Address,
    #[error("not a MAC address")]
    Mac,
    #[error("the store answered an unexpected shape")]
    Answer,
    #[error("the time window is reversed or wider than the lookup allows")]
    Window,
    #[error("too many requests in flight")]
    Busy,
    #[error("not a valid history source")]
    Source,
}


#[derive(Debug, Error)]
pub enum RoundError {
    #[error("lease file: {0}")]
    Follow(#[from] KeaError),
    #[error("history: {0}")]
    History(#[from] HistoryError),
    #[error("alerts: {0}")]
    Alerts(#[from] alerts::error::StoreError),
    #[error("database: {0}")]
    Pg(#[from] core_pg::error::PgError),
    #[error("the already-alerted lookup failed, the batch is retried next round")]
    LookupFailed,
    #[error("the event bus: {0}")]
    Nats(core_config::types::BoxError),
    #[error("the event bus call panicked")]
    NatsPanic,
}


#[derive(Debug, Error)]
pub enum ServeError {
    #[error("usage: ostyr-dhcp <settings.yaml>")]
    Usage,
    #[error("stopped at the round cap of {rounds} rounds, restart the service")]
    RoundCap { rounds: usize },
    #[error("{0}")]
    Failed(#[source] Box<dyn std::error::Error>),
}


/// A refused reload thread at start: `engine` is the fixed word `settings` or `known`, and the source holds the error kind only.
#[derive(Debug, Error)]
#[error("the {engine} reload thread could not be started")]
pub struct ReloadStartError {
    pub engine: &'static str,
    #[source]
    pub source: io::Error,
}


pub const NOT_STORED: &str = "not stored";


pub const MAY_BE_STORED: &str = "may be stored";


/// A statement the client stopped waiting for may still commit on the server, so its write is "may be stored", never "not stored".
pub fn pg_outcome(error: &PgError) -> &'static str {
    if matches!(error, PgError::ClientDeadline { .. }) {
        MAY_BE_STORED
    } else {
        NOT_STORED
    }
}


pub fn history_outcome(error: &HistoryError) -> &'static str {
    match error {
        HistoryError::Pg(source) => pg_outcome(source),
        _ => NOT_STORED,
    }
}


pub fn store_outcome(error: &alerts::error::StoreError) -> &'static str {
    match error {
        alerts::error::StoreError::Pg(source) => pg_outcome(source),
        _ => NOT_STORED,
    }
}
