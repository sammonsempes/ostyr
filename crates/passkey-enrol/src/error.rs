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
