use thiserror::Error;


/// Fixed text per class: a ClickHouse message, which quotes the row, never reaches a log or a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertClass {
    ParseError,
    TooManyParts,
    Unavailable,
    Timeout,
    Unauthorized,
    Rejected,
}


#[derive(Debug, Error)]
pub enum InsertError {
    #[error("ClickHouse insert failed: {0:?}")]
    Class(InsertClass),
    #[error("the ClickHouse password file could not be read")]
    Credentials(#[source] std::io::Error),
    #[error("the ClickHouse password file is refused")]
    CredentialsFile(#[source] core_config::secret_file::SecretFileError),
    #[error("the ClickHouse password file exceeds the size cap")]
    CredentialsTooLarge,
    #[error("the ClickHouse CA file could not be read")]
    CaFile(#[source] std::io::Error),
    #[error("the ClickHouse CA file exceeds the size cap")]
    CaTooLarge,
    #[error("the ClickHouse CA file holds no usable PEM certificate")]
    CaInvalid(#[source] ureq::Error),
}
