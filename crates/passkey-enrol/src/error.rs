use core_pg::error::PgError;
use thiserror::Error;


/// Fixed texts only: no variant carries a code, a digest, SQL, a row or peer text.
#[derive(Debug, Error)]
pub enum EnrolError {
    #[error("the user id is refused")]
    InvalidUser,
    #[error("the code lifetime is outside the allowed range")]
    InvalidTtl,
    #[error("the ceremony time is outside the allowed range")]
    InvalidCeremony,
    #[error("the tenant already holds the maximum number of open enrolment codes")]
    TenantFull,
    #[error("the enrolment code is not usable")]
    NotUsable,
    #[error("the claim ended before the code was spent")]
    ClaimLost,
    #[error("a stored or computed number is out of range")]
    Range,
    #[error("cannot draw random bytes: {0}")]
    Random(#[from] getrandom::Error),
    #[error("the database refused: {0}")]
    Pg(#[from] PgError),
}


/// Fixed texts only: never serde text, never a byte of the peer's input.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CeremonyError {
    #[error("the credential is malformed")]
    Malformed,
    #[error("the client data is refused")]
    ClientData,
    #[error("the attestation is refused")]
    Attestation,
    #[error("the authenticator data is refused")]
    AuthData,
    #[error("the creation options are refused")]
    Options,
    #[error("the enrolment link is refused")]
    Link,
}


/// What a Zitadel call refused: fixed texts only, never provider text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ZitadelFault {
    #[error("the user cannot be enrolled")]
    NotUsable,
    #[error("the identity provider is unavailable")]
    Unavailable,
    #[error("the identity provider returned creation options that are refused")]
    Options,
}


/// The ways the service stops: fixed texts and causes that hold no peer bytes.
#[derive(Debug, Error)]
pub enum ServeError {
    #[error("usage: ostyr-passkey-enrol <module.yaml> <enrol.yaml>")]
    Usage,
    #[error("settings: {0}")]
    Settings(#[from] core_config::error::ConfigError),
    #[error("server: {0}")]
    Server(#[from] core_api::error::StartupError),
    #[error("database: {0}")]
    Pg(#[from] PgError),
    #[error("cannot watch a settings file: {0}")]
    Watch(#[from] core_config::error::WatchError),
    #[error("cannot register the reload signal: {0}")]
    Signals(#[from] std::io::Error),
    #[error("cannot install the log subscriber: {0}")]
    Subscriber(#[from] tracing::dispatcher::SetGlobalDefaultError),
}


/// Why the recorded ids file gave no ids: fixed texts and the file error, never a byte of the file.
#[derive(Debug, Error)]
pub enum RecordedError {
    #[error("cannot read the recorded ids file: {0}")]
    Read(#[from] core_config::error::ConfigError),
    #[error("the recorded ids file is not printable ASCII")]
    NotAscii,
    #[error("the recorded ids file does not hold enrol_user_id and enrol_pat_id exactly once each")]
    Keys,
    #[error("a recorded id is not digits")]
    NotDigits,
}
