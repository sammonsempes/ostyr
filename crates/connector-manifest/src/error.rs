use core_config::error::ConfigError;
use core_config::secret_file::SecretFileError;
use std::io;
use thiserror::Error;


/// No variant carries file bytes: only fixed text, package-relative file names (bounded) and a trusted key id.
#[derive(Debug, Error)]
pub enum ConnectorError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("{file}: {message}")]
    Document { file: String, message: String },
    #[error(transparent)]
    SecretFile(#[from] SecretFileError),
    #[error("output: {0}")]
    Output(#[from] io::Error),
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("{path}: symbolic link")]
    Symlink { path: String },
    #[error("{path}: not a regular file")]
    NotRegular { path: String },
    #[error("{path}: file was replaced while it was opened")]
    Swapped { path: String },
    #[error("{path}: file has more than one hard link")]
    HardLinked { path: String },
    #[error("{path}: file is larger than {max} bytes")]
    FileTooLarge { path: String, max: u64 },
    #[error("more than {max} files in the package")]
    TooManyFiles { max: usize },
    #[error("package is larger than {max} bytes")]
    PackageTooLarge { max: u64 },
    #[error("{name}: file name is not allowed")]
    BadFileName { name: String },
    #[error("the package has no connector.yaml")]
    MissingManifest,
    #[error("the package has no connector.sig")]
    MissingSignature,
    #[error("connector.sig is malformed")]
    MalformedSignature,
    #[error("signing key `{key_id}` is not trusted")]
    UnknownKey { key_id: String },
    #[error("signing key `{key_id}` has expired")]
    KeyExpired { key_id: String },
    #[error("the signature does not verify")]
    BadSignature,
    #[error("{path}: file added after signing")]
    FileAdded { path: String },
    #[error("{path}: file changed after signing")]
    FileChanged { path: String },
    #[error("{path}: file removed after signing")]
    FileRemoved { path: String },
    #[error("the manifest publisher is not the publisher of the signing key")]
    WrongPublisher,
    #[error("the manifest is larger than {max} bytes")]
    ManifestTooLarge { max: usize },
    #[error("invalid `{field}`")]
    Invalid { field: &'static str },
    #[error("reading a package directory is not supported on this platform")]
    Unsupported,
    #[error("the system clock is before the Unix epoch")]
    Clock,
    #[error("the OpenAPI document is not valid ({category}) at line {line} column {column}")]
    OpenApi { category: String, line: usize, column: usize },
    #[error("the OpenAPI document exceeds the bound on {bound} ({max})")]
    OpenApiBound { bound: &'static str, max: usize },
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    WorkDir(#[from] core_config::trusted_dir::TrustedDirError),
    #[error("the entry point is not a file of the signed package")]
    MissingEntry,
    #[error("the entry point cannot run: {reason}")]
    UnsupportedEntry { reason: &'static str },
    #[error("the request is larger than {max} bytes")]
    RequestTooLarge { max: usize },
    #[error("`{action}` is not an action of the manifest")]
    UnknownAction { action: String },
    #[error("the entry could not be written: {reason}")]
    EntryWrite { reason: &'static str },
    #[error("the run could not start: {0}")]
    Launch(#[source] io::Error),
    #[error("a pipe or a cgroup file of the run failed: {0}")]
    Pipe(#[source] io::Error),
    #[error("the connector did not end before the deadline")]
    RunTimeout,
    #[error("the connector exited with {code:?}")]
    RunFailed { code: Option<i32> },
    #[error("the reply is larger than {max} bytes")]
    ReplyTooLarge { max: usize },
    #[error("the reply exceeds the bound on {bound}")]
    ReplyBound { bound: &'static str },
    #[error("the reply does not follow the reply grammar")]
    MalformedReply,
    #[error("the run cgroup still held processes after the kill rounds")]
    KillFailed,
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Script(#[from] script_library::error::ScriptError),
    #[error("the uid range of the pool is held by an account (uid {uid})")]
    PoolRangeTaken { uid: u32 },
    #[error("no free uid in the pool of {size} (busy {busy}, quarantined {quarantined})")]
    PoolExhausted { size: u32, busy: u32, quarantined: u32 },
    #[error("the work root is not a tmpfs")]
    ScratchNotTmpfs,
    #[error("a scratch directory of uid {uid} was left behind")]
    ScratchLeftover { uid: u32 },
    #[error("the work root has no room for a scratch directory")]
    ScratchFull,
    #[error("the scratch directory of uid {uid} could not be cleaned")]
    CleanupFailed { uid: u32 },
    #[error("`{name}` is not a secret of the manifest")]
    UnknownSecret { name: String },
    #[error("the secret `{name}` is required and missing")]
    MissingSecret { name: String },
    #[error("the secrets exceed the bound on {bound}")]
    SecretBound { bound: &'static str },
    #[error("a secret is not text")]
    SecretNotText,
    #[error("/proc is mounted with hidepid, the busy check cannot see every process")]
    ProcHidden,
    #[error("the private networks file is refused: {reason}")]
    PrivateNetworksInvalid { reason: &'static str },
    #[error("unprivileged network namespaces are unavailable, the run is refused")]
    NetnsUnavailable,
    #[error("the egress socket directory could not be prepared: {0}")]
    EgressSocket(#[source] io::Error),
    #[error("usage: {0}")]
    Usage(&'static str),
}
