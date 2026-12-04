use core_audit::error::AuditError;
use core_config::error::ConfigError;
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
    #[error("enrolment: {0}")]
    Enrol(#[from] EnrolError),
    #[error("database: {0}")]
    Pg(#[from] PgError),
    #[error("cannot write the output: {0}")]
    Output(#[from] std::io::Error),
}
