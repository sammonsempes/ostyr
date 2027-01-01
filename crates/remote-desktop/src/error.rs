use crate::types::BoxError;
use core_pg::error::PgError;
use std::io;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum CodecError {
    #[error("cannot decode: {0}")]
    Postcard(#[from] postcard::Error),
    #[error("trailing bytes after the encoded value")]
    TrailingBytes,
}


/// Which claim broke its grammar; never the value.
#[derive(Debug, Error)]
pub enum ClaimError {
    #[error("the tenant claim is invalid")]
    Tenant(#[source] PgError),
    #[error("the viewer subject claim is invalid")]
    Subject,
    #[error("the device peer id claim is invalid")]
    Peer,
    #[error("the key id claim is invalid")]
    KeyId,
    #[error("a device token carries a viewer subject")]
    DeviceSubject,
}


/// Fixed texts: no variant carries claims, peer identifiers or subjects.
#[derive(Debug, Error)]
pub enum TokenError {
    #[error("token is too large")]
    TooLarge,
    #[error("token is not base64url")]
    BadEncoding(#[source] data_encoding::DecodeError),
    #[error("malformed token: {0}")]
    Malformed(#[from] CodecError),
    #[error("unknown signing key")]
    UnknownKey,
    #[error("signing key is revoked")]
    KeyRevoked,
    #[error("signing key is outside its validity period")]
    KeyOutsideValidity,
    #[error("bad signature")]
    BadSignature,
    #[error("token is bound to another signing key")]
    KeyIdMismatch,
    #[error("token expires at or before its start")]
    InvalidLifetime,
    #[error("token lifetime is longer than the maximum")]
    LifetimeTooLong,
    #[error("token is expired")]
    Expired,
    #[error("token starts in the future beyond the clock skew")]
    NotYetValid,
    #[error("token claims refused: {0}")]
    Claims(#[from] ClaimError),
    #[error("the expected peer or tenant is invalid")]
    BadExpectation,
    #[error("token has no role")]
    MissingRole,
    #[error("token carries no session end")]
    MissingSessionEnd,
    #[error("token session ends at or before its start")]
    InvalidSessionEnd,
    #[error("token session is longer than the maximum")]
    SessionEndTooLong,
    #[error("token session has ended")]
    SessionEnded,
    #[error("token is for another role")]
    WrongRole,
    #[error("token is for another device")]
    WrongPeer,
    #[error("token is for another tenant")]
    WrongTenant,
    #[error("token was already used")]
    Replayed,
    #[error("too many live tokens, token refused")]
    ReplayFull,
}


#[derive(Debug, Error)]
pub enum IssueError {
    #[error("cannot encode: {0}")]
    Encode(#[from] postcard::Error),
    #[error("the signer failed: {0}")]
    Signer(#[source] BoxError),
    #[error("the token would be larger than the maximum")]
    TooLarge,
    #[error("claims refused: {0}")]
    Claims(#[from] ClaimError),
    #[error("the token would expire at or before its start")]
    InvalidLifetime,
    #[error("the token lifetime would be longer than the maximum")]
    LifetimeTooLong,
    #[error("the token session would end at or before its start")]
    InvalidSessionEnd,
    #[error("the token session would be longer than the maximum")]
    SessionEndTooLong,
}


/// Fixed texts: never the tenant, subject, peer or a token.
#[derive(Debug, Error)]
pub enum PairError {
    #[error("the tenant is invalid")]
    Tenant,
    #[error("the viewer subject is invalid")]
    Subject,
    #[error("the device peer id is invalid")]
    Peer,
    #[error("cannot draw random bytes: {0}")]
    Random(#[from] getrandom::Error),
    #[error("both tokens drew the same nonce")]
    SameNonce,
    #[error("the pair cannot be issued: {0}")]
    Issue(#[from] IssueError),
    #[error("the signing key does not cover the token lifetime")]
    KeyNotCovering,
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifierError {
    #[error("the live token cap must be between 1 and the ceiling")]
    LiveTokens,
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum ShareError {
    #[error("key id `{id}` is also an agent-command key id")]
    SharedId { id: String },
    #[error("the public key of `{id}` is also an agent-command key")]
    SharedPublicKey { id: String },
}


#[derive(Debug, Error)]
pub enum CliError {
    #[error("usage: {0}")]
    Usage(&'static str),
    #[error("invalid hexadecimal: {0}")]
    Hex(#[from] data_encoding::DecodeError),
    #[error("seed must be 32 bytes")]
    Seed,
    #[error("session id must be 16 bytes (32 hexadecimal characters)")]
    SessionLength,
    #[error("session seconds must be a number: {0}")]
    SessionSeconds(#[from] std::num::ParseIntError),
    #[error("session seconds must be digits only, from 1 to the maximum session length")]
    SessionRange,
    #[error("invalid claims: {0}")]
    Request(#[from] serde_json::Error),
    #[error(transparent)]
    Issue(#[from] IssueError),
    #[error(transparent)]
    Pair(#[from] PairError),
    #[error("cannot draw random bytes: {0}")]
    Random(#[from] getrandom::Error),
    #[error("cannot write: {0}")]
    Io(#[from] io::Error),
    #[error("the public file was created but the seed file was not created or may be incomplete: {0}")]
    PublicKept(#[source] Box<CliError>),
    #[error("the public file was created but writing it failed, it may be empty or truncated: {0}")]
    PublicWriteFailed(#[source] Box<CliError>),
    #[error("the seed file could not be read")]
    SeedFile,
    #[error("the seed file is refused by the secret-file checks")]
    SeedOpen(#[source] core_config::secret_file::SecretFileError),
    #[error("the seed file is not text")]
    SeedText,
    #[error("the seed file grants access to group or other")]
    SeedMode,
    #[error("the seed file belongs to another user")]
    SeedOwner,
    #[error("seed file permissions cannot be checked on this platform")]
    Unsupported,
    #[error("cannot inspect the seed file: {0}")]
    Inspect(#[source] io::Error),
}


/// Fixed texts: no variant carries peer bytes or the underlying decode error.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("the frame ended before its header or body was complete")]
    Truncated,
    #[error("the frame could not be read: {0:?}")]
    Read(io::ErrorKind),
    #[error("the frame body is larger than the first frame cap")]
    TooLarge,
    #[error("the frame declares an empty body")]
    EmptyBody,
    #[error("the frame header is longer than the minimal header for its body length")]
    NonMinimalHeader,
    #[error("the frame body is not a valid protobuf message")]
    Malformed,
    #[error("the frame is not a RequestRelay message")]
    WrongVariant,
    #[error("the frame has unknown or duplicated fields or a non canonical encoding")]
    NonCanonical,
    #[error("the frame carries an empty uuid or licence key")]
    EmptyField,
}


/// Start-up and run failures of the gate binary: fixed texts, causes kept as sources.
#[cfg(unix)]
#[derive(Debug, Error)]
pub enum AppError {
    #[error("usage: ostyr-rd-gate <settings-file> <audit-log> [<heartbeat-file>]")]
    Usage,
    #[error("the gate holds no secret and needs no capability: refusing to run as root")]
    Root,
    #[error("invalid settings: {0}")]
    Invalid(String),
    #[error("the relay public key file is empty or not one line of base64 characters")]
    RelayKey,
    #[error("another gate holds the audit log")]
    AuditLocked(#[source] io::Error),
    #[error("settings or keys: {0}")]
    Config(#[from] core_config::error::ConfigError),
    #[error("audit log: {0}")]
    Audit(#[from] core_audit::error::AuditError),
    #[error("live token cap: {0}")]
    Verifier(#[from] VerifierError),
    #[error("watching the keys file: {0}")]
    Watch(#[from] core_config::error::WatchError),
    #[error("heartbeat file {0}")]
    HeartbeatPath(&'static str),
    #[error("heartbeat: {0}")]
    Heartbeat(#[from] core_config::heartbeat::HeartbeatError),
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    #[error("the runtime could not start its workers: {0}")]
    Runtime(#[source] io::Error),
}
