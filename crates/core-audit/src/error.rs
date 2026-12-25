use std::io;
use std::path::PathBuf;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum BrokenReason {
    #[error("line is not terminated by a newline")]
    Unterminated,
    #[error("line is not a valid record: {0}")]
    Malformed(#[source] serde_json::Error),
    #[error("line is not in canonical form")]
    NonCanonical,
    #[error("previous hash does not match the preceding record (record deleted, inserted or reordered)")]
    ChainMismatch,
    #[error("record hash does not match its content (record edited)")]
    HashMismatch,
}


#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("cannot format the timestamp: {0}")]
    Timestamp(#[from] time::error::Format),
    #[error("line {line}: {reason}")]
    Broken {
        line: usize,
        #[source]
        reason: BrokenReason,
    },
    #[error("chain head is {actual}, expected {expected} (log truncated or replaced)")]
    HeadMismatch { expected: String, actual: String },
    #[error("an earlier append failed: the log handle refuses further appends, reopen the log to verify it")]
    LogPoisoned,
    #[error("file mode is {mode:o}, it must grant no access to group or other")]
    InsecurePermissions { mode: u32 },
    #[error("the audit log is not a regular file")]
    NotRegularFile,
    #[error("the audit log is a symbolic link, which is refused")]
    SymlinkRefused,
    #[error("the audit log directory is refused: {reason}")]
    UntrustedDirectory { reason: &'static str },
    #[error("cannot reopen the audit log through /proc/self/fd: /proc is not mounted or not readable")]
    ProcUnavailable,
    #[error("the audit log is owned by uid {owner}, expected {expected}")]
    ForeignOwner { owner: u32, expected: u32 },
    #[error("the audit log has {links} links, expected one")]
    LinkedFile { links: u64 },
    #[error("the audit log was replaced by another file after it was opened")]
    Replaced,
    #[error("another process holds the audit log with an exclusive lock")]
    LockedElsewhere,
    #[error("{max} cut ends of the audit log are already kept in {}: read them, move them to another directory, then start again", directory.display())]
    TooManyTornFiles { directory: PathBuf, max: usize },
    #[error("cannot use `{name}`, the kept copy of the cut end of the audit log: {source}")]
    TornCopyRefused {
        name: String,
        #[source]
        source: Box<AuditError>,
    },
    #[error("`{name}` should hold the cut end of the audit log but holds other bytes: move it to another directory, then start again")]
    TornCopyDiffers { name: String },
    #[error("line {line}: the record is longer than {max} bytes")]
    RecordTooLong { line: usize, max: usize },
    #[error("the record is {size} bytes, the limit is {max}")]
    RecordTooLarge { size: usize, max: usize },
    #[error("{count} audit parameters, the limit is {max}")]
    TooManyParameters { count: usize, max: usize },
    #[error("an audit parameter key is {length} bytes, the limit is {max}")]
    KeyTooLong { length: usize, max: usize },
    #[error(
        "usage: append <file> <count> | verify <file> [head] | export <file> [head] (verify and export run as the service user that owns the file)"
    )]
    Usage,
    #[error("invalid count `{value}`: {source}")]
    InvalidCount {
        value: String,
        #[source]
        source: std::num::ParseIntError,
    },
}
