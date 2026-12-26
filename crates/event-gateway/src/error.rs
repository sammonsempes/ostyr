use agent_channel::error::AppError;
use agent_channel::model::GateError;
use async_nats::jetstream::context::PublishErrorKind;
use core_audit::error::AuditError;
use core_config::error::{ConfigError, WatchError};
use core_config::heartbeat::HeartbeatError;
use serde_json::error::Category;
use siem_ingest::error::{NatsError, SettingsError};
use std::path::PathBuf;
use thiserror::Error;


/// Every text is fixed and no variant keeps a source built from peer bytes, so no credential or payload reaches a log line.
#[derive(Debug, Error)]
pub enum GatewayError {
    #[error(transparent)]
    Nats(#[from] NatsError),
    #[error("invalid gateway settings: {0}")]
    Settings(#[from] SettingsError),
    #[error("{max} batches are already being published")]
    Busy { max: usize },
    #[error("the agent has spent its budget of {max} bytes for this minute")]
    OverBudget { max: u64 },
    #[error("NATS is unreachable, retrying after a backoff")]
    BackingOff,
    #[error("the batch was not published before the deadline")]
    Timeout(#[source] tokio::time::error::Elapsed),
    #[error("the batch holds {count} events, above the limit of {max}")]
    TooManyEvents { count: usize, max: usize },
    #[error("an event of {size} bytes does not fit the NATS server limit of {max} bytes")]
    PayloadTooLarge { size: usize, max: usize },
    #[error("an event holds more than {max} values")]
    TooManyValues { max: usize },
    #[error("the agent identity cannot be used in a NATS subject or message id")]
    Identity,
    #[error("an event is not exactly one JSON object ({category:?} at line {line} column {column})")]
    NotAnObject { category: Category, line: usize, column: usize },
    #[error("an event could not be re-encoded with the identity tenant ({category:?} at line {line} column {column})")]
    Encode { category: Category, line: usize, column: usize },
    #[error("the orders stream could not be read")]
    OrdersFailed,
    #[error("the orders stream answered with a message that does not match the request")]
    OrdersReply,
    #[error("the desktop claim could not be relayed")]
    DesktopUnavailable,
    #[error("the shell claim could not be relayed")]
    ShellClaimUnavailable,
    #[error("the shell session could not be registered")]
    ShellRegistry,
    #[error("the shell session is not attached to NATS")]
    ShellNotAttached,
    #[error("a shell message could not be published")]
    ShellPublish,
    #[error("a shell subscription could not be opened")]
    ShellSubscribe,
    #[error("NATS refused or did not confirm an event: {0}")]
    Publish(PublishErrorKind),
    #[error(transparent)]
    App(#[from] AppError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error("audit file {path:?}: {source}")]
    AuditFile {
        path: PathBuf,
        #[source]
        source: AuditError,
    },
    #[error(transparent)]
    Watch(#[from] WatchError),
    #[error("heartbeat_file {0}")]
    HeartbeatSetting(&'static str),
    #[error(transparent)]
    Heartbeat(#[from] HeartbeatError),
    #[error("the runtime could not start its workers: {0}")]
    Runtime(#[source] std::io::Error),
    #[error("input or output failed: {0}")]
    Io(#[from] std::io::Error),
}


/// Keeps the category and position of a parse error, never its text: serde repeats the peer's bytes in it.
pub fn not_an_object(error: serde_json::Error) -> GatewayError {
    GatewayError::NotAnObject {
        category: error.classify(),
        line: error.line(),
        column: error.column(),
    }
}


/// Same for an encoding error.
pub fn encode_failed(error: serde_json::Error) -> GatewayError {
    GatewayError::Encode {
        category: error.classify(),
        line: error.line(),
        column: error.column(),
    }
}


/// Why a relayed order added nothing to the shell gate; every text is fixed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ShellRefusal {
    #[error("the order is not for the connection's identity")]
    Mismatch,
    #[error("the order's lifetime or issue time is not acceptable")]
    Lifetime,
    #[error("the order is past its expiry")]
    Expired,
    #[error("the gate refused the session: {0}")]
    Gate(#[from] GateError),
}


/// A core publish failure keeps no text: the error can name the subject, which is built from the certificate identity.
impl From<async_nats::client::PublishError> for GatewayError {
    fn from(_error: async_nats::client::PublishError) -> Self {
        Self::ShellPublish
    }
}


/// A subscribe failure keeps no text for the same reason.
impl From<async_nats::SubscribeError> for GatewayError {
    fn from(_error: async_nats::SubscribeError) -> Self {
        Self::ShellSubscribe
    }
}


/// A mark whose sender is gone is a session that is not attached.
impl From<tokio::sync::watch::error::RecvError> for GatewayError {
    fn from(_error: tokio::sync::watch::error::RecvError) -> Self {
        Self::ShellNotAttached
    }
}
