use core_audit::error::AuditError;
use core_auth::error::AuthError;
use core_config::error::{ConfigError, WatchError};
use core_config::types::BoxError;
use rustls_pki_types::pem;
use std::io;
use std::net::{AddrParseError, SocketAddr};
use thiserror::Error;


#[derive(Debug, Error)]
pub enum StartupError {
    #[error("usage: {0}")]
    Usage(String),
    #[error("setting `{0}` is required")]
    MissingSetting(&'static str),
    #[error("`{value}` is not a socket address: {source}")]
    InvalidAddress {
        value: String,
        #[source]
        source: AddrParseError,
    },
    #[error("tls_certificate and tls_key must be set together")]
    IncompleteTls,
    #[error("oidc and oidc_secret_file must be set together")]
    IncompleteOidc,
    #[error("setting `{name}` has an invalid value `{value}`: {source}")]
    InvalidSetting {
        name: &'static str,
        value: String,
        #[source]
        source: BoxError,
    },
    #[error("setting `trusted_forwarders` entry `{entry}` is wider than the minimum prefix length {minimum}")]
    ForwarderTooWide { entry: String, minimum: u8 },
    #[error("setting `{name}` must be between {minimum} and {maximum}")]
    OutOfRange { name: &'static str, minimum: String, maximum: String },
    #[error(transparent)]
    InsecureFile(core_config::secret_file::SecretFileError),
    #[error("{file}: larger than {limit} bytes")]
    FileTooLarge { file: String, limit: u64 },
    #[error(
        "the key file {key_file} does not decrypt {failed} of {total} stored TOTP secrets, and no key kept at {previous} opens them either: \
         restore the key that sealed them"
    )]
    StoreKeyMismatch {
        key_file: String,
        previous: String,
        failed: usize,
        total: usize,
    },
    #[error("previous key file {file}: {source}")]
    PreviousKey {
        file: String,
        #[source]
        source: AuthError,
    },
    #[error("the zitadel_login file holds a byte that is not allowed on line {line}")]
    ZitadelLoginForbiddenByte { line: usize },
    #[error("the zitadel_login file is refused: {0}")]
    ZitadelLoginFile(&'static str),
    #[error("zitadel_login is set and the accounts store holds {0} local account(s) with a password, a TOTP or a passkey")]
    ZitadelStoreCredentials(usize),
    #[error("zitadel_login needs oidc and oidc_secret_file")]
    ZitadelWithoutOidc,
    #[error("the webauthn file holds a byte that is not allowed on line {line}")]
    WebauthnForbiddenByte { line: usize },
    #[error("the webauthn file is refused: {0}")]
    WebauthnFile(&'static str),
    #[error("the reload engine is gone, the file watch cannot follow the module file")]
    EngineGone,
    #[error("file watch: {0}")]
    Watch(#[from] WatchError),
    #[error("plain HTTP is refused on {0}: configure tls_certificate and tls_key, or bind to a loopback address")]
    PlainHttpRefused(SocketAddr),
    #[error("configuration: {0}")]
    Config(#[from] ConfigError),
    #[error("authentication: {0}")]
    Auth(#[from] AuthError),
    #[error("audit log: {0}")]
    Audit(#[from] AuditError),
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("PEM file: {0}")]
    Pem(#[from] pem::Error),
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
    #[error("OpenAPI document: {0}")]
    Document(#[from] serde_json::Error),
}
