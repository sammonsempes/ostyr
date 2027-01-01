use core_api::error::StartupError;
use core_audit::error::AuditError;
use core_config::error::ConfigError;
use core_config::error::WatchError;
use core_config::secret_file::SecretFileError;
use core_pg::error::PgError;
use thiserror::Error;


/// Fixed texts only: no variant carries a code, a digest, SQL, a row or peer text.
#[derive(Debug, Error)]
pub enum EnrolError {
    #[error("the tenant name is refused")]
    InvalidTenant,
    #[error("the code lifetime is outside the allowed range")]
    InvalidTtl,
    #[error("the claim time is outside the allowed range")]
    InvalidClaim,
    #[error("the agent id is refused")]
    InvalidAgentId,
    #[error("the certificate serial is refused")]
    InvalidSerial,
    #[error("the certificate validity is outside the allowed range")]
    InvalidValidity,
    #[error("the signing authority has expired")]
    IssuerExpired,
    #[error("the signing authority certificate is refused")]
    IssuerCertificate,
    #[error("the signing authority key is refused")]
    IssuerKey,
    #[error("the signing authority certificate file: {0}")]
    IssuerCertificateFile(#[source] ConfigError),
    #[error("the signing authority key file: {0}")]
    IssuerKeyFile(#[source] SecretFileError),
    #[error("the platform CA certificate is refused")]
    PlatformCa,
    #[error("the platform CA certificate file: {0}")]
    PlatformCaFile(#[source] ConfigError),
    #[error("the device certificate cannot be built")]
    Certificate,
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


/// Why a CSR is refused: fixed texts only, never a byte of the request.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CsrError {
    #[error("the request is larger than the allowed size")]
    TooLarge,
    #[error("the request is not exactly one PEM certificate request block")]
    Pem,
    #[error("the request is not a valid PKCS#10 structure")]
    Parse,
    #[error("the request key is not an uncompressed P-256 key")]
    KeyType,
    #[error("the request signature algorithm is not ecdsa-with-SHA256")]
    SignatureAlgorithm,
    #[error("the request signature does not verify")]
    Signature,
    #[error("the request key cannot be used")]
    Key,
}


/// The ways the command line stops: fixed texts and causes that hold no code and no peer bytes.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("usage: ostyr-agent-enrol [--settings <file>] issue-code <tenant> [--ttl <minutes>]")]
    Usage,
    #[error("the tenant name is refused")]
    Tenant,
    #[error("--ttl is an integer from 1 to 1440 minutes")]
    Ttl,
    #[error("settings: {0}")]
    Settings(#[from] ConfigError),
    #[error("ca_file must hold exactly one PEM certificate")]
    CaFile,
    #[error("audit: {0}")]
    Audit(#[from] AuditError),
    #[error("the audit log is busy: another issue-code holds it")]
    AuditLockBusy,
    #[error("cannot lock the audit log: {0}")]
    Lock(#[source] std::io::Error),
    #[error("enrolment: {0}")]
    Enrol(#[from] EnrolError),
    #[error("database: {0}")]
    Pg(#[from] PgError),
    #[error("cannot write the output: {0}")]
    Output(#[from] std::io::Error),
}


/// The ways the service stops: fixed texts and causes that hold no peer bytes.
#[derive(Debug, Error)]
pub enum ServeError {
    #[error("usage: ostyr-agent-enrol serve <module.yaml> <service.yaml>")]
    Usage,
    #[error("settings: {0}")]
    Settings(#[from] ConfigError),
    #[error("{0}")]
    Enrol(#[from] EnrolError),
    #[error("server: {0}")]
    Server(#[from] StartupError),
    #[error("database: {0}")]
    Pg(#[from] PgError),
    #[error("cannot watch a settings file: {0}")]
    Watch(#[from] WatchError),
    #[error("cannot register the reload signal: {0}")]
    Signals(#[from] std::io::Error),
    #[error("cannot install the log subscriber: {0}")]
    Subscriber(#[from] tracing::dispatcher::SetGlobalDefaultError),
}


/// The binary could not start its runtime (an OS refusal of a worker thread, for one).
#[derive(Debug, Error)]
pub enum StartError {
    #[error("cannot start the runtime: {0}")]
    Runtime(#[source] std::io::Error),
}
