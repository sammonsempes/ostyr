use core_config::error::ConfigError;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum OncallError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("{file}: larger than {max} bytes")]
    FileTooLarge { file: String, max: u64 },
    #[error("{what}: {value} is outside {min}..={max}")]
    OutOfBounds { what: &'static str, value: u64, min: u64, max: u64 },
    #[error("override of `{person}` ends before it starts")]
    OverrideRange { person: String },
    #[error("`{name}` ends before it starts")]
    ExpiryRange { name: String },
    #[error("invalid regex `{pattern}`")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("channel `{channel}`: {reason}")]
    InvalidChannel { channel: String, reason: &'static str },
    #[error("the setting `{field}` is not valid")]
    InvalidSetting { field: &'static str },
    #[error("`{field}` holds a CR or LF")]
    HeaderInjection { field: &'static str },
}


/// The text of each variant never holds the target, a header or a secret.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("the channel kind is not sent over https")]
    NotHttps,
    #[error("the target is not an https URL")]
    Target,
    #[error("the text holds a forbidden character")]
    ForbiddenChar,
    #[error("no secrets directory for the tenant")]
    NoSecretsDir,
    #[error("the secret file is refused")]
    SecretFile(#[source] std::io::Error),
    #[error("the secret file is refused by the secret-file checks")]
    SecretRefused(#[source] core_config::secret_file::SecretFileError),
    #[error("the secret file is larger than {max} bytes")]
    SecretTooLarge { max: u64 },
    #[error("the secret is empty or not printable text")]
    SecretFormat,
    #[error("the CA file is refused")]
    CaFile(#[source] Box<OncallError>),
    #[error("the CA certificate is refused")]
    Certificate(#[source] ureq::Error),
    #[error("the request failed: {0}")]
    Request(TransportKind),
    #[error("the receiver did not answer with a success status")]
    Status,
    #[error("the receiver rate-limited the request")]
    RateLimited,
    #[error("the receiver answered with a server error")]
    ServerFault,
    #[error("the settings have no smtp section")]
    SmtpNotConfigured,
    #[error("the address is refused")]
    Address(#[source] lettre::address::AddressError),
    #[error("the text is too large or holds a line break in the subject")]
    MailText,
    #[error("the channel has a secret file but the settings no smtp username")]
    NoUsername,
    #[error("the mail cannot be built")]
    Build(#[source] lettre::error::Error),
    #[error("the address form is refused")]
    AddressForm,
    #[error("the TLS setup is refused")]
    TlsSetup(#[source] rustls::Error),
    #[error("the TLS exchange with the relay failed")]
    Handshake,
    #[error("the certificate of the relay is refused")]
    Untrusted,
    #[error("the relay did not confirm the mail: {0}")]
    Unconfirmed(#[source] Box<TransportError>),
    #[error("the CA certificate is refused")]
    SmtpCertificate(#[source] rustls_pki_types::pem::Error),
    #[error("the CA file holds no certificate")]
    NoCertificate,
    #[error("the relay host is not a valid server name")]
    InvalidHost(#[source] rustls_pki_types::InvalidDnsNameError),
    #[error("the connection failed")]
    Io(#[source] std::io::Error),
    #[error("no relay address was tried")]
    NoAddress,
    #[error("the send did not finish before the deadline")]
    Deadline,
    #[error("the server closed the connection")]
    Closed,
    #[error("the server reply is larger than the bound")]
    ReplyTooLong,
    #[error("the server reply is malformed")]
    ReplyFormat,
    #[error("the server refused a command with code {code}")]
    Rejected { code: u16 },
    #[error("the server does not offer STARTTLS")]
    NoStarttls,
    #[error("the server does not offer AUTH PLAIN")]
    NoAuth,
}


/// Fixed texts: nothing derived from the key or the MAC reaches an error.
#[derive(Debug, Error)]
pub enum LinkError<UsedError: std::error::Error + 'static> {
    #[error("the link is malformed")]
    Malformed,
    #[error("the link is not valid")]
    Tampered,
    #[error("the link has expired")]
    Expired,
    #[error("the link was already used")]
    Reused,
    #[error("the link belongs to another tenant")]
    OtherTenant,
    #[error("the tenant name is not valid")]
    InvalidTenant,
    #[error("no random bytes are available")]
    Random(#[source] getrandom::Error),
    #[error("the used-link store failed")]
    Used(#[source] UsedError),
    #[error("the alert store refused the event")]
    Alert(#[source] StoreError),
}


#[derive(Debug, Error)]
pub enum KeyError {
    #[error(transparent)]
    File(#[from] core_pg::error::PgError),
    #[error("the key file is refused by the secret-file checks")]
    Open(#[source] core_config::secret_file::SecretFileError),
    #[error("the key file grants access to group or other")]
    Mode(#[source] core_config::secret_file::SecretFileError),
    #[error("the key file is not owned by the service user")]
    Owner(#[source] core_config::secret_file::SecretFileError),
    #[error("key file ownership cannot be checked on this platform")]
    Unsupported,
    #[error("the key is shorter than {min} bytes")]
    TooShort { min: usize },
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum LifecycleError {
    #[error("the alert is resolved and accepts no event")]
    Resolved,
    #[error("the alert is already acknowledged")]
    AlreadyAcknowledged,
    #[error("escalation must go to level {expected}, not {requested}")]
    WrongLevel { expected: u32, requested: u32 },
    #[error("level {requested} is above the limit {max}")]
    LevelLimit { requested: u32, max: u32 },
}


#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    Pg(#[from] core_pg::error::PgError),
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
    #[error("the fingerprint is empty, longer than {max} bytes or holds a control character")]
    InvalidFingerprint { max: usize },
    #[error("the channel name is empty, longer than {max} bytes or holds a control character")]
    InvalidChannel { max: usize },
    #[error("the limit {limit} is not between 1 and {max}")]
    LimitOutOfRange { limit: u32, max: u32 },
    #[error("no such alert for this tenant")]
    NotFound,
    #[error("the alert was changed by someone else")]
    Conflict,
    #[error("the database returned an unexpected value for `{column}`")]
    BadRow { column: &'static str },
}


#[derive(Debug, Error)]
pub enum SourceError {
    #[error("the alert store failed")]
    Alerts(#[from] alerts::error::StoreError),
    #[error("the purge ran past its deadline")]
    PurgeDeadline,
    #[error("the on-call store failed")]
    Store(#[from] StoreError),
    #[error("no source tenant is configured")]
    NoTenants,
    #[error("the poller id is not usable")]
    Holder(#[from] HolderError),
    #[error("the tenant name is not valid")]
    Tenant(#[from] core_pg::error::PgError),
    #[error("no on-call severity is mapped for `{severity}`")]
    Unmapped { severity: String },
}


#[derive(Debug, Error)]
pub enum HolderError {
    #[error("the poller id is empty, too long or holds a character outside letters, digits, `-`, `_` and `.`")]
    Invalid,
    #[error("no random suffix for the poller id")]
    Random(#[source] getrandom::Error),
}


/// What a failed connection tells: a fixed class, never text the peer chose (a rustls name error lists the certificate names raw).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TransportKind {
    #[error("the request timed out")]
    Timeout,
    #[error("no connection was made in time")]
    ConnectTimeout,
    #[error("the TLS exchange failed")]
    Tls,
    #[error("the certificate of the receiver is refused")]
    Certificate,
    #[error("the connection could not be made")]
    Connect,
    #[error("an I/O failure ({kind})")]
    Io { kind: std::io::ErrorKind },
    #[error("the HTTP exchange was refused")]
    Protocol,
    #[error("the request could not be built")]
    Unbuilt,
}


/// A certificate refusal comes before any byte of the request; a broken record has the same kind and can come after the body.
pub fn is_certificate(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|inner| matches!(inner, rustls::Error::InvalidCertificate(_)))
}


/// Only `ConnectTimeout`, `Certificate`, `Connect` and the `Io` kinds of a connect tell that nothing was sent.
pub fn transport_kind(error: &ureq::Error) -> TransportKind {
    match error {
        ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => TransportKind::ConnectTimeout,
        ureq::Error::Timeout(_) => TransportKind::Timeout,
        ureq::Error::Io(source) if is_certificate(source) => TransportKind::Certificate,
        ureq::Error::Http(_) | ureq::Error::BadUri(_) | ureq::Error::RequireHttpsOnly(_) | ureq::Error::BodyExceedsLimit(_) => TransportKind::Unbuilt,
        ureq::Error::Tls(_) => TransportKind::Tls,
        ureq::Error::Io(source) if source.kind() == std::io::ErrorKind::InvalidData => TransportKind::Tls,
        ureq::Error::Io(source) => TransportKind::Io { kind: source.kind() },
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => TransportKind::Connect,
        _ => TransportKind::Protocol,
    }
}


/// What a read route can fail on; no text of the store or the peer is kept in it.
#[derive(Debug, Error)]
pub enum ReadError {
    #[error("no database connection could be leased")]
    Lease(#[from] alerts::error::StoreError),
    #[error("the alert store failed")]
    Store(#[from] StoreError),
    #[error("a stored alert cannot be shown")]
    Unrepresentable,
}


/// Why the file of a job is not a recent success: `Old` is told as such, the others as a file that cannot be trusted. A disk has `Read` only; `Owner`, `Long` and `Lines` are for the file of the end dates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FileFault {
    #[error("older than its limit")]
    Old,
    #[error("cannot be read ({kind})")]
    Read { kind: std::io::ErrorKind },
    #[error("not a regular file")]
    NotRegular,
    #[error("dated ahead of the clock")]
    Ahead,
    #[error("not owned by root")]
    Owner,
    #[error("longer than {max} bytes")]
    Long { max: u64 },
    #[error("{refused} of its lines cannot be used")]
    Lines { refused: usize },
}


/// Refusals of the stack watch: an I/O failure shows its class only, and no text of the webhook, of Docker or of the system.
#[derive(Debug, Error)]
pub enum StackError {
    #[error("cannot be read ({})", .0.kind())]
    Read(#[source] std::io::Error),
    #[error(transparent)]
    Config(ConfigError),
    #[error("not valid UTF-8")]
    NotUtf8,
    #[error(transparent)]
    Setting(#[from] OncallError),
    #[error("not a state of this program")]
    State,
    #[error("more than {max} records")]
    Records { max: usize },
    #[error("more than {max} end dates")]
    Ends { max: usize },
    #[error("the uptime cannot be read")]
    Uptime,
    #[error("the state file cannot be written ({})", .0.kind())]
    Store(#[source] std::io::Error),
    #[error("nobody is told, the webhook file cannot be used: {0}")]
    Webhook(#[source] TransportError),
    #[error("a Docker command cannot be run ({})", .0.kind())]
    Run(#[source] std::io::Error),
    #[error("a Docker command ended with exit code {code}")]
    Exit { code: i32 },
    #[error("a Docker command was killed")]
    Killed,
    #[error("a Docker command printed more than {max} bytes")]
    Output { max: u64 },
    #[error("the container list is not a list of at most {max} ids")]
    Ids { max: usize },
}


impl From<ConfigError> for StackError {
    fn from(error: ConfigError) -> Self {
        match error {
            ConfigError::Io { source, .. } => Self::Read(source),
            other => Self::Config(other),
        }
    }
}
