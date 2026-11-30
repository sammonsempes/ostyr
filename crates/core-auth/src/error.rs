use core_audit::error::AuditError;
use core_config::error::ConfigError;
use std::io;
use thiserror::Error;
use time::OffsetDateTime;


#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PolicyViolation {
    #[error("password is shorter than the minimum length")]
    TooShort,
    #[error("password is longer than the maximum length")]
    TooLong,
    #[error("password appears in the compromised-password list")]
    Compromised,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OidcDenial {
    #[error("the login state is unknown or expired")]
    BadState,
    #[error("the identity provider failed or answered invalidly")]
    Provider,
    #[error("the provider returned no ID token")]
    MissingIdToken,
    #[error("the ID token has expired")]
    Expired,
    #[error("the ID token audience is wrong")]
    WrongAudience,
    #[error("the ID token issuer is wrong")]
    WrongIssuer,
    #[error("the ID token nonce does not match")]
    BadNonce,
    #[error("the ID token signature is invalid")]
    BadSignature,
    #[error("the ID token is invalid")]
    InvalidToken,
    #[error("the ID token subject is unusable")]
    InvalidSubject,
    #[error("no group of the user maps to a role")]
    Unmapped,
    #[error("too many logins are pending")]
    TooManyPending,
    #[error("the ID token does not prove multi-factor authentication")]
    MfaMissing,
    #[error("the provider advertises an endpoint that is not https")]
    InsecureEndpoint,
    #[error("the ID token lists an audience that is not trusted")]
    UntrustedAudience,
    #[error("the ID token authorized party is missing or foreign")]
    BadAzp,
    #[error("a mapped role is not in the role catalog in use")]
    UnknownRole,
    #[error("a mapped role requires a WebAuthn credential, which an identity provider login cannot give")]
    WebauthnRequired,
    #[error("a mapped role is a break-glass role, which an identity provider never grants")]
    BreakGlassRole,
    #[error("the user does not belong to the tenant organisation")]
    WrongOrganisation,
}


#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RolesError {
    #[error("the roles file is larger than {max} bytes")]
    TooLarge { max: u64 },
    #[error("the roles file holds a byte outside printable ASCII or a backslash on line {line}")]
    ForbiddenByte { line: usize },
    #[error("the roles file is malformed ({category}, line {line}, column {column})")]
    Syntax { category: String, line: usize, column: usize },
    #[error("the roles file holds more than {max} roles")]
    TooManyRoles { max: usize },
    #[error("a role holds more than {max} permissions")]
    TooManyPermissions { max: usize },
    #[error("role number {index} has an invalid name")]
    InvalidRoleName { index: usize },
    #[error("role number {index} has an invalid permission name")]
    InvalidPermissionName { index: usize },
    #[error("role number {index} names a policy that does not exist")]
    UnknownPolicy { index: usize },
    #[error("role `{0}` is defined twice")]
    DuplicateRole(String),
    #[error("role `{0}` is break-glass and must also carry policy.webauthn_required")]
    BreakGlassWithoutWebauthn(String),
}


#[derive(Debug, Error)]
pub enum AuthError {
    #[error("roles file rejected: {0}")]
    Roles(#[from] RolesError),
    #[error("OIDC role map names role `{0}`, which requires a WebAuthn credential")]
    OidcWebauthnRole(String),
    #[error("OIDC role map names role `{0}`, which is break-glass")]
    OidcBreakGlassRole(String),
    #[error("OIDC organisation id must be 1 to 64 ASCII alphanumeric characters")]
    OidcOrganisation,
    #[error("OIDC mfa_amr must list the required methods when an organisation id is set")]
    OidcMfaAmrEmpty,
    #[error("OIDC login refused: {0}")]
    Oidc(#[from] OidcDenial),
    #[error("configuration file rejected: {0}")]
    Config(#[from] ConfigError),
    #[error("the client secret reference could not be resolved: {0}")]
    Secret(#[source] io::Error),
    #[error("OIDC URL `{0}` must use https")]
    InsecureUrl(String),
    #[error("OIDC URL is invalid: {0}")]
    InvalidUrl(#[from] openidconnect::url::ParseError),
    #[error("account `{0}` uses the reserved oidc: prefix without being external")]
    ReservedAccount(String),
    #[error("random source failed: {0}")]
    Random(#[from] getrandom::Error),
    #[error("password hashing parameters rejected: {0}")]
    Params(#[from] argon2::Error),
    #[error("password hash failed: {0}")]
    Hash(#[from] argon2::password_hash::Error),
    #[error("password policy: {0}")]
    Policy(#[from] PolicyViolation),
    #[error("store key must be exactly 32 bytes")]
    InvalidKey,
    #[error("a secret could not be encrypted")]
    Encrypt,
    #[error("a stored secret could not be decrypted")]
    Decrypt,
    #[error("account store I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("account store is malformed: {0}")]
    Format(#[from] serde_json::Error),
    #[error("account store version {found} is not supported")]
    UnsupportedVersion { found: u32 },
    #[error("key file rejected")]
    KeyFile(#[source] core_config::secret_file::SecretFileError),
    #[error("account store file rejected")]
    StoreFile(#[source] core_config::secret_file::SecretFileError),
    #[error("account store is {size} bytes, above the {max} byte limit")]
    StoreTooLarge { size: u64, max: u64 },
    #[error("audit failed: {0}")]
    Audit(#[from] AuditError),
    #[error("system clock is before 1970")]
    ClockBeforeEpoch,
    #[error("invalid user name")]
    InvalidUsername,
    #[error("account already exists")]
    AccountExists,
    #[error("the store already holds accounts")]
    AlreadyBootstrapped,
    #[error("no such account")]
    NoSuchAccount,
    #[error("unknown role `{0}`")]
    UnknownRole(String),
    #[error("role `{0}` is built in and cannot be redefined")]
    BuiltInRole(String),
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("a second factor is required")]
    MfaRequired,
    #[error("the second factor is invalid")]
    MfaInvalid,
    #[error("this account must enrol a second factor before logging in")]
    MfaEnrolmentRequired,
    #[error("too many failures, locked until {until}")]
    Locked { until: OffsetDateTime },
    #[error("permission denied")]
    PermissionDenied,
    #[error("session is invalid or expired")]
    SessionInvalid,
    #[error("a WebAuthn credential is required for this account")]
    WebauthnRequired,
    #[error("the WebAuthn ceremony failed: {0}")]
    Webauthn(#[from] webauthn_rs::prelude::WebauthnError),
    #[error("WebAuthn is not configured")]
    WebauthnNotConfigured,
    #[error("the WebAuthn challenge is unknown, used or not bound to this request")]
    ChallengeInvalid,
    #[error("the WebAuthn challenge has expired")]
    ChallengeExpired,
    #[error("too many WebAuthn challenges are pending")]
    TooManyChallenges,
    #[error("too many passkey challenges are pending for this source")]
    SourceChallengesFull,
    #[error("the credential signature counter went backwards")]
    CounterRegression,
    #[error("the credential is not registered for this account")]
    UnknownCredential,
    #[error("the credential is already registered")]
    CredentialExists,
    #[error("the credential name is invalid")]
    InvalidCredentialName,
    #[error("the last second factor of an account that requires one cannot be removed")]
    LastFactor,
    #[error("passkeys are for local accounts only, not for accounts of an identity provider")]
    ExternalAccount,
    #[error("credentials of `{0}` belong to an external account")]
    ExternalCredentials(String),
    #[error("credentials of `{0}` belong to no account")]
    OrphanCredential(String),
    #[error("invalid command: {0}")]
    Usage(String),
}
