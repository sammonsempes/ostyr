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
    #[error("the enrolment code is not usable")]
    Rejected { reason: &'static str, user_id: String },
    #[error("the key file holds no key that can sign a code")]
    NoKey,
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


/// The runtime of the binary could not start its workers: the OS refused a thread.
#[derive(Debug, Error)]
#[error("the runtime could not start its workers: {0}")]
pub struct RuntimeError(#[source] pub std::io::Error);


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
    #[error("no decoy recorded")]
    NoDecoy,
    #[error("the recorded decoy is the enrolment user")]
    DecoyIsEnrol,
}


/// Why a CLI command refused or failed: fixed texts and causes that hold no code and no peer bytes.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("usage: ostyr-passkey-enrol issue|revoke <module.yaml> <enrol.yaml> <tenant> <user-id> (issue only: [--ttl-minutes N]) or decoy <module.yaml> <enrol.yaml> <tenant>")]
    Usage,
    #[error("an argument is refused")]
    Argument,
    #[error("the tenant is refused")]
    InvalidTenant,
    #[error("the user id is refused")]
    InvalidUser,
    #[error("the decoy user cannot be enrolled")]
    DecoyUser,
    #[error("the decoy user is not recorded, so no link can be issued")]
    DecoyUnrecorded,
    #[error("the lifetime must be 1 to 4 digits of minutes, from 5 to 1440")]
    InvalidTtl,
    #[error("the tenant is not in the enrolment settings")]
    UnknownTenant,
    #[error("settings: {0}")]
    Settings(#[from] core_config::error::ConfigError),
    #[error("the module settings hold no audit_log")]
    NoAuditLog,
    #[error("the CLI audit log path is refused")]
    AuditPath,
    #[error("cannot build the identity provider transport: {0}")]
    Transport(#[from] ServeError),
    #[error("the user is not an active human of the tenant organisation")]
    UserNotUsable,
    #[error("the identity provider is unavailable")]
    ZitadelUnavailable,
    #[error("the enrolment link is refused")]
    Link,
    #[error("cli audit log busy")]
    AuditBusy,
    #[error("cannot lock the CLI audit log: {0}")]
    Lock(#[source] std::io::Error),
    #[error("cannot judge the audit log files: {0}")]
    Identity(#[source] std::io::Error),
    #[error("the CLI audit log: {0}")]
    Audit(#[from] core_audit::error::AuditError),
    #[error("the enrolment code table does not exist, start the service once to create it")]
    NoTable,
    #[error("the enrolment code table is of an older version, start the service once to upgrade it")]
    OldTable,
    #[error("cannot read the key that signs the codes: {0}")]
    CodeKey(#[source] Box<core_api::error::StartupError>),
    #[error("{0}")]
    Store(#[from] EnrolError),
    #[error("database: {0}")]
    Database(#[from] PgError),
    #[error("cannot print the link: {0}")]
    Print(#[source] std::io::Error),
    #[error("{0}")]
    Recorded(#[from] RecordedError),
    #[error("decoy list over bound")]
    DecoyListOver,
    #[error("the identity provider refused the decoy passkey")]
    DecoyRefused,
    #[error("the decoy passkey may or may not be registered, run the command again")]
    DecoyUnknown,
    #[error("cannot generate the decoy key")]
    Key,
    #[error("cannot install the log subscriber: {0}")]
    Subscriber(#[from] tracing::dispatcher::SetGlobalDefaultError),
}
