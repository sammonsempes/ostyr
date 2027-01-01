use core_config::error::ConfigError;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum StatusPageError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("input of another tenant than the page")]
    TenantMismatch,
    #[error("too many {what}: limit {limit}")]
    TooMany { what: &'static str, limit: usize },
    #[error("text `{field}` longer than {limit} bytes")]
    TextTooLong { field: &'static str, limit: usize },
    #[error("text `{field}` is blank or holds a control, bidi or blank character")]
    TextInvalid { field: &'static str },
    #[error("two components map to one service")]
    DuplicateService,
    #[error("invalid rule for service `{service}`: {reason}")]
    InvalidRule { service: String, reason: &'static str },
    #[error("{format} output larger than {limit} bytes")]
    OutputTooLarge { format: &'static str, limit: usize },
    #[error("page settings out of range: {0}")]
    InvalidSettings(String),
    #[error("`pg_file` and the incident reader must be given together")]
    ReaderMismatch,
    #[error("`checks_fetch` needs `pg_file`: without the incident store the page would serve the sample")]
    ChecksWithoutStore,
    #[error("page `{field}` refused: {reason}")]
    InvalidChecks { field: &'static str, reason: &'static str },
    #[error("`heartbeat_file` needs `pg_file`: the sample page has no rounds")]
    HeartbeatWithoutStore,
    #[error("heartbeat_file {0}")]
    Heartbeat(&'static str),
    #[error(transparent)]
    HeartbeatFile(#[from] core_config::heartbeat::HeartbeatError),
    #[error(transparent)]
    Pg(#[from] core_pg::error::PgError),
    #[error("snapshot of tenant `{snapshot}` refused by the page of tenant `{page}`")]
    SnapshotTenant { page: String, snapshot: String },
    #[error(transparent)]
    Audit(#[from] core_audit::error::AuditError),
    #[error(transparent)]
    Watch(#[from] core_config::error::WatchError),
    #[error("cannot listen on {address}: {source}")]
    Bind { address: std::net::SocketAddr, source: std::io::Error },
    #[error("the runtime could not start its workers: {0}")]
    Runtime(#[source] std::io::Error),
    #[error("input or output failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot serialise the page: {0}")]
    Json(#[from] serde_json::Error),
}


#[derive(Debug, Error)]
pub enum StoreError {
    #[error("text `{field}` longer than {limit} characters")]
    TextTooLong { field: &'static str, limit: usize },
    #[error("text `{field}` is empty or holds a control character")]
    TextInvalid { field: &'static str },
    #[error("more than {limit} declared services")]
    TooManyServices { limit: usize },
    #[error("limit {limit} is outside 1..={max}")]
    LimitOutOfRange { limit: u32, max: u32 },
    #[error("no such incident for this tenant, a stale version, or the update limit is reached")]
    Conflict,
    #[error(transparent)]
    Config(#[from] core_config::error::ConfigError),
    #[error("the incident read exceeded its deadline")]
    ReadTimeout,
    #[error("unexpected value in column `{column}`")]
    BadRow { column: &'static str },
    #[error(transparent)]
    Pg(#[from] core_pg::error::PgError),
    #[error(transparent)]
    Lease(#[from] alerts::error::StoreError),
}


/// Why a round of check reads gave no states; every text is fixed: no SQL, label value or server text reaches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StateFault {
    #[error("the check store settings could not be used")]
    Settings,
    #[error("a state query could not be built")]
    Query,
    #[error("a state query failed")]
    Fetch,
    #[error("a sample time is outside the supported range")]
    Timestamp,
    #[error("the samples read reach the results cap")]
    Capacity,
    #[error("the round budget is spent")]
    Budget,
    #[error("the service is stopping")]
    Stopped,
    #[error("the reader thread did not deliver")]
    Thread,
    #[error("the samples do not derive states")]
    Derive,
}
