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
