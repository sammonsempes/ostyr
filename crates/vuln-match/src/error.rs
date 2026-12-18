//! Error types.

use crate::model::Family;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum VersionError {
    #[error("unsupported ecosystem {0}")]
    UnknownEcosystem(String),
    #[error("unparsable {family:?} version {text}")]
    Unparsable { family: Family, text: String },
}


#[derive(Debug, Error)]
pub enum OsvError {
    #[error("record of {size} bytes exceeds the limit of {max}")]
    TooLarge { size: usize, max: usize },
    #[error("{what}: {count} exceeds the limit of {max}")]
    TooMany { what: &'static str, count: usize, max: usize },
    #[error("invalid OSV JSON")]
    Json(#[from] serde_json::Error),
}


#[derive(Debug, Error)]
pub enum FeedError {
    #[error("cannot read the feed archive")]
    Io(#[from] std::io::Error),
    #[error("archive exceeds the limit of {max} bytes")]
    ArchiveTooLarge { max: u64 },
    #[error("archive checksum {actual} does not match the configured {expected}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("archive holds {count} entries, the limit is {max}")]
    TooManyEntries { count: u64, max: usize },
    #[error("the archive ends inside a header or an entry")]
    Truncated,
    #[error("unexpected record where an entry header was expected")]
    BadHeader,
    #[error("data descriptor not followed by a known record")]
    BadDescriptor,
    #[error("archive retains more than {max} versions and events")]
    TooManyRetained { max: u64 },
    #[error("no licence is allowed in the feed settings")]
    NoAllowedLicences,
    #[error("entry {name:?} uses an unsupported compression method")]
    UnsupportedMethod { name: String },
    #[error("directory entry {name:?} carries data")]
    DirectoryEntryWithData { name: String },
    #[error("unsafe entry name {name:?}")]
    UnsafeName { name: String },
    #[error("entry {name:?} exceeds {max} uncompressed bytes")]
    EntryTooLarge { name: String, max: u64 },
    #[error("archive retains more than {max} uncompressed bytes")]
    TotalTooLarge { max: u64 },
    #[error("archive inflates to more than {max} bytes in total")]
    InflatedTooLarge { max: u64 },
    #[error("a stop arrived while the archive was read")]
    Stopped,
    #[error("entry {name:?} exceeds the compression ratio of {max}")]
    RatioExceeded { name: String, max: u64 },
}


#[derive(Debug, Error)]
pub enum EolError {
    #[error("end-of-life table: {count} entries exceed the limit of {max}")]
    TooMany { count: usize, max: usize },
    #[error("end-of-life table: {0}")]
    Config(#[from] core_config::error::ConfigError),
}


#[derive(Debug, Error)]
pub enum KevError {
    #[error("cannot read the KEV catalogue")]
    Io(#[from] std::io::Error),
    #[error("KEV catalogue exceeds the limit of {max} bytes")]
    TooLarge { max: u64 },
    #[error("KEV catalogue holds {count} entries, the limit is {max}")]
    TooMany { count: usize, max: usize },
    #[error("invalid KEV JSON")]
    Json(#[from] serde_json::Error),
}


#[derive(Debug, Error)]
pub enum EpssError {
    #[error("cannot read the EPSS file")]
    Io(#[from] std::io::Error),
    #[error("EPSS file exceeds the limit of {max} bytes")]
    TooLarge { max: u64 },
    #[error("EPSS line {line} exceeds the limit of {max} bytes")]
    LineTooLong { line: usize, max: usize },
    #[error("EPSS file holds more than {max} rows")]
    TooMany { max: usize },
    #[error("EPSS first line is not a model version and score date comment")]
    BadMeta,
    #[error("EPSS header is not cve,epss,percentile")]
    BadHeader,
}


/// No variant carries a stored or submitted text.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Pg(#[from] core_pg::error::PgError),
    #[error("connection: {0}")]
    Lease(#[from] alerts::error::StoreError),
    #[error("a scan holds at most {max} findings")]
    TooManyFindings { max: usize },
    #[error("the asset name is outside the grammar")]
    BadAsset,
    #[error("the time does not fit the column")]
    BadTime,
    #[error("the row cap must be between 1 and {max}")]
    BadCap { max: u64 },
    #[error("page size must be between 1 and {max}")]
    BadLimit { max: usize },
    #[error("the cursor does not name a stored key")]
    BadCursor,
    #[error("the tenant has no counter row: rebuild the counters first")]
    CountersMissing,
    #[error("a stored key is outside the grammar: the schema is not migrated")]
    StoredValue,
    #[error("the store answered with a malformed row")]
    BadAnswer,
}


/// Every text is fixed: the server's message, a row, the statement, the URL and the password never reach an error.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum SourceError {
    #[error("the tenant is not valid")]
    Tenant,
    #[error("the inventory age is outside {min} to {max} seconds or the clock is out of range")]
    Window { min: i64, max: i64 },
    #[error("reader_profile_changed: {0} setting(s) outside the allowed list")]
    ProfileChanged(usize),
    #[error("the read passed its limit")]
    ReadLimit,
    #[error("summary_scan_limit: the summary scan passed its limit")]
    SummaryScanLimit,
    #[error("the reply is longer than its limit")]
    BodyTooLarge,
    #[error("the reply is malformed")]
    Malformed,
    #[error("the event store is unavailable")]
    Unavailable,
    #[error("the event store refused the read")]
    Refused,
    #[error("the reader settings could not be used")]
    Setup,
    #[error("the read stopped before it finished")]
    Stopped,
}


/// The `inventory_source` setting text is not one of the two forms.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum SourceSettingError {
    #[error("inventory_source must be `dir:<absolute path>` or `clickhouse:<absolute path of the reader settings file>`")]
    Form,
    #[error("the path of inventory_source must be absolute")]
    Relative,
}


/// No variant carries a stored text.
#[derive(Debug, Error)]
pub enum IndicatorError {
    #[error("the time does not fit the indicator")]
    TimeOutOfRange,
    #[error("the given time differs from the database clock by more than {max} seconds")]
    ClockSkew { max: u64 },
    #[error("the findings store answered a row that cannot be read")]
    BadRow,
    #[error("the computed value is not a finite number of at least 0")]
    ValueOutOfRange,
    #[error("the findings store failed")]
    Store(#[source] core_pg::error::PgError),
    #[error("the output could not be written")]
    Write(#[from] std::io::Error),
}
