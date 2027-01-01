//! The SHA-256 a blocklist must have: written in the policy, or in a trusted pin file that a fetcher updates beside the list.

use crate::error::ListError;
#[cfg(unix)]
use crate::limits::MAX_PIN_BYTES;
use crate::limits::SHA256_HEX_LENGTH;
use crate::policy::Blocklist;
#[cfg(unix)]
use core_config::trusted_file::{read_trusted_file, TrustedFileError};
use std::fs::{read_dir, symlink_metadata};
use std::io::ErrorKind;
use std::path::Path;


/// The directory opens and holds nothing under this name; a dangling link, a missing directory or a refused look is not an absence.
pub fn is_absent(path: &Path) -> bool {
    let missing = symlink_metadata(path).is_err_and(|failure| failure.kind() == ErrorKind::NotFound);
    missing && path.parent().is_some_and(|directory| read_dir(directory).is_ok())
}


/// A pin missing from a directory that opened is `Absent` only when its list is absent too: the fetcher has provided neither.
#[cfg(unix)]
pub fn pin_failure(failure: TrustedFileError, list: &Path) -> ListError {
    match failure {
        TrustedFileError::Io(source) if source.kind() == ErrorKind::NotFound && is_absent(list) => ListError::Absent,
        other => ListError::PinUnreadable(other),
    }
}


#[cfg(unix)]
pub fn pin_bytes(pin: &Path, list: &Path) -> Result<Vec<u8>, ListError> {
    read_trusted_file(pin, MAX_PIN_BYTES).map_err(|failure| pin_failure(failure, list))
}


#[cfg(not(unix))]
pub fn pin_bytes(_pin: &Path, _list: &Path) -> Result<Vec<u8>, ListError> {
    Err(ListError::PinUnsupported)
}


/// Exactly 64 lowercase hexadecimal digits and one optional line feed.
pub fn parse_pin(bytes: &[u8]) -> Result<String, ListError> {
    let digits = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if digits.len() == SHA256_HEX_LENGTH && digits.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(digits.iter().map(|byte| char::from(*byte)).collect())
    } else {
        Err(ListError::PinMalformed)
    }
}


/// The digest this round compares the list with; a pin file is read once, before the list.
pub fn pin_of(list: &Blocklist) -> Result<String, ListError> {
    match (&list.sha256, &list.sha256_file) {
        (Some(digest), None) => Ok(digest.clone()),
        (None, Some(file)) => parse_pin(&pin_bytes(Path::new(file), Path::new(&list.path))?),
        (Some(_), Some(_)) | (None, None) => Err(ListError::PinSource),
    }
}
