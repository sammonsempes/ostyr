use core_audit::error::AuditError;
use core_config::error::{ConfigError, WatchError};
use std::io;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("invalid settings: {0}")]
    Invalid(String),
    #[error("`listen`, `spool_dir` and `relay_name` are read at start only, restart the relay to change them")]
    StartOnlyChanged,
    #[error("max_connections {max} needs {needed} file descriptors, the soft limit RLIMIT_NOFILE is {soft}")]
    Descriptors { max: usize, needed: u64, soft: u64 },
    #[error(transparent)]
    Config(#[from] ConfigError),
}


#[derive(Debug, Error)]
pub enum RelayError {
    #[error("usage: ostyr-relay <relay.yaml> <audit-file> [<heartbeat-file>]")]
    Usage,
    #[error("refusing to run as root: use an unprivileged user with CAP_NET_BIND_SERVICE")]
    Root,
    #[error("settings: {0}")]
    Settings(#[from] SettingsError),
    #[error("audit: {0}")]
    Audit(#[from] AuditError),
    #[error("watch: {0}")]
    Watch(#[from] WatchError),
    #[error("the audit file is held by another relay: {0}")]
    AuditLocked(#[source] io::Error),
    #[error("the audit file could not be locked: {0}")]
    AuditLockFailed(#[source] io::Error),
    #[error("the audit file was replaced while the relay was starting")]
    AuditReplaced,
    #[error("heartbeat file {0}")]
    HeartbeatPath(&'static str),
    #[error("heartbeat: {0}")]
    Heartbeat(#[from] core_config::heartbeat::HeartbeatError),
    #[error("the runtime could not start its workers: {0}")]
    Runtime(#[source] io::Error),
    #[error("io: {0}")]
    Io(#[from] io::Error),
}
