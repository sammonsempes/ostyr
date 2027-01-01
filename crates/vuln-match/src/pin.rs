//! A feed digest kept in a root-owned pin file, so a fetcher can update it without rewriting the tracked settings.

use std::path::{Component, Path};
use thiserror::Error;


/// 64 hex characters and one optional LF.
pub const MAX_PIN_BYTES: u64 = 65;


pub const PIN_HEX_CHARS: usize = 64;


#[derive(Debug, Error)]
pub enum PinError {
    #[cfg(unix)]
    #[error("the pin file is refused: {0}")]
    Read(#[source] core_config::trusted_file::TrustedFileError),
    #[cfg(not(unix))]
    #[error("a pin file needs a Unix host")]
    Unsupported,
    #[error("the pin file must hold exactly 64 lowercase hex characters and one optional line feed")]
    Text,
    #[error("an entry takes exactly one of sha256 and sha256_file")]
    Source,
}


#[cfg(unix)]
pub fn pin_bytes(path: &Path) -> Result<Vec<u8>, PinError> {
    core_config::trusted_file::read_trusted_file(path, MAX_PIN_BYTES).map_err(PinError::Read)
}


#[cfg(not(unix))]
pub fn pin_bytes(_path: &Path) -> Result<Vec<u8>, PinError> {
    Err(PinError::Unsupported)
}


/// The digest the bytes hold, or the refusal.
pub fn parse_pin(bytes: &[u8]) -> Result<String, PinError> {
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if body.len() == PIN_HEX_CHARS && body.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(body.iter().map(|byte| char::from(*byte)).collect())
    } else {
        Err(PinError::Text)
    }
}


pub fn read_pin(path: &Path) -> Result<String, PinError> {
    parse_pin(&pin_bytes(path)?)
}


/// True for an absolute path with no `..` component.
pub fn is_plain_absolute(path: &Path) -> bool {
    path.is_absolute() && path.components().all(|part| part != Component::ParentDir)
}
