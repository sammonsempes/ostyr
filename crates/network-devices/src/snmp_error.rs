use crate::snmp_codec::ReportClass;
use core_config::secret_file::SecretFileError;
use std::io;
use thiserror::Error;


/// Every variant is a fixed word: no peer byte, key or password ever reaches an error.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    #[error("length")]
    Length,
    #[error("oid")]
    Oid,
    #[error("too_large")]
    TooLarge,
    #[error("malformed")]
    Malformed,
    #[error("version")]
    Version,
    #[error("security_model")]
    SecurityModel,
    #[error("flags")]
    Flags,
    #[error("engine")]
    Engine,
    #[error("authentication")]
    Authentication,
    #[error("decryption")]
    Decryption,
    #[error("shape")]
    Shape,
    #[error("too_many_varbinds")]
    TooManyVarbinds,
    #[error("keys")]
    Keys,
}


/// A credential refusal is a fixed word: the file path may sit in a cause, never a value read from the file.
#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("open")]
    Open(#[source] SecretFileError),
    #[error("mode")]
    Mode(#[source] SecretFileError),
    #[error("owner")]
    Owner(#[source] SecretFileError),
    #[error("read")]
    Read(#[source] io::Error),
    #[error("too_large")]
    TooLarge,
    #[error("grammar")]
    Grammar,
    #[error("tenant")]
    Tenant,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuthFailure {
    #[error("wrong_digest")]
    WrongDigest,
    #[error("decryption")]
    Decryption,
    #[error("no_answer")]
    NoAnswer,
}


/// No variant holds a byte taken from a datagram: report classes, field names and causes of our own socket only.
#[derive(Debug, Error)]
pub enum SnmpError {
    #[error("insecure_version")]
    InsecureVersion,
    #[error("settings")]
    Settings,
    #[error("entropy")]
    Entropy,
    #[error("codec")]
    Codec(#[from] CodecError),
    #[error("socket")]
    Socket(#[source] io::Error),
    #[error("timeout")]
    Timeout,
    #[error("flooded")]
    Flooded,
    #[error("auth: {0}")]
    Auth(AuthFailure),
    #[error("report: {0}")]
    Report(ReportClass),
    #[error("shape: {0}")]
    Shape(&'static str),
}
