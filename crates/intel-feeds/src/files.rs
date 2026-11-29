//! A CA file read through the shared trusted-file read of core-config: judged directory, no-follow regular file, owner, mode, one link, capped.

#[cfg(not(unix))]
use crate::retro_state::open_state;
#[cfg(unix)]
use core_config::trusted_file::{read_trusted_file, TrustedFileError};
use core_pg::error::PgError;
#[cfg(not(unix))]
use core_pg::password::read_capped;
use std::path::Path;
use zeroize::Zeroizing;


/// The pem bytes of a non-secret file, read at most `limit` bytes.
#[cfg(unix)]
pub fn read_trusted(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PgError> {
    let file = path.display().to_string();
    read_trusted_file(path, limit)
        .map(Zeroizing::new)
        .map_err(|failure| pg_error(file, limit, failure))
}


/// The pem bytes of a regular file, read at most `limit` bytes.
#[cfg(not(unix))]
pub fn read_trusted(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PgError> {
    let file = path.display().to_string();
    let mut handle = open_state(path).map_err(PgError::from)?;
    read_capped(&mut handle, limit, &file)
}


/// Each refusal keeps its category; the cause text stays with `Io` only.
#[cfg(unix)]
pub fn pg_error(file: String, limit: u64, failure: TrustedFileError) -> PgError {
    match failure {
        TrustedFileError::Io(source) => PgError::Io { file, source },
        TrustedFileError::Directory(inner) => PgError::Io {
            file,
            source: std::io::Error::other(inner),
        },
        TrustedFileError::Symlink => PgError::SecretSymlink { file },
        TrustedFileError::Mode => PgError::SecretMode { file },
        TrustedFileError::Owner => PgError::SecretOwner { file },
        TrustedFileError::TooLarge => PgError::TooLarge { file, limit },
        TrustedFileError::NotRegular | TrustedFileError::Links | TrustedFileError::NotUtf8 { .. } => PgError::NotRegular { file },
    }
}
