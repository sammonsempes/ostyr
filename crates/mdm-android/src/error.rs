use thiserror::Error;


/// A device report refused as a whole; no variant carries peer text.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReportError {
    #[error("report of {bytes} bytes is over its cap")]
    TooLarge { bytes: usize },
    #[error("malformed report: {category} at line {line} column {column}")]
    Malformed { category: &'static str, line: usize, column: usize },
    #[error("unsupported protocol version")]
    BadVersion,
    #[error("field {field} refused: {reason}")]
    BadField { field: &'static str, reason: &'static str },
}


/// An action list the platform refuses to write.
#[derive(Debug, Error)]
pub enum ActionsError {
    #[error("{count} actions is over the cap")]
    TooManyActions { count: usize },
    #[error("action id is not 32 lowercase hex characters")]
    BadActionId,
    #[error("action list could not be written")]
    Write(#[source] serde_json::Error),
}
