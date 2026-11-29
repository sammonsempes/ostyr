//! The CA file read through the shared trusted-file read of core-config: judged parent directory, one judged file handle.

use core_config::error::ConfigError;
use core_config::trusted_file::{read_trusted_utf8, TrustedFileError};
use std::path::Path;


pub const DIRECTORY_REFUSED: &str = "the directory is not trusted";


pub const FILE_REFUSED: &str = "the file is not trusted";


pub const NOT_REGULAR: &str = "the file is not a regular file";


pub const FOREIGN_OWNER: &str = "the file is owned by neither root nor the service user";


pub const OPEN_TO_WRITES: &str = "the file can be written by its group or by others";


/// A refusal of the watched file, named by its label.
pub fn refuse(file: &str, reason: String) -> ConfigError {
    ConfigError::WatchedFile {
        file: file.to_owned(),
        reason,
    }
}


/// The text of the judged file, capped at `max_bytes`; a refusal names the failed check, never file bytes.
pub fn read_trusted_text(path: &Path, max_bytes: u64) -> Result<String, ConfigError> {
    let label = path.display().to_string();
    read_trusted_utf8(path, max_bytes).map_err(|failure| match failure {
        TrustedFileError::TooLarge => ConfigError::TooLarge {
            file: label.clone(),
            max: max_bytes,
        },
        TrustedFileError::NotUtf8 { valid_up_to } => ConfigError::NotUtf8 {
            file: label.clone(),
            valid_up_to,
        },
        TrustedFileError::Directory(inner) => refuse(&label, format!("{DIRECTORY_REFUSED}: {inner}")),
        TrustedFileError::NotRegular => refuse(&label, NOT_REGULAR.to_owned()),
        TrustedFileError::Owner => refuse(&label, FOREIGN_OWNER.to_owned()),
        TrustedFileError::Mode => refuse(&label, OPEN_TO_WRITES.to_owned()),
        other => refuse(&label, format!("{FILE_REFUSED}: {other}")),
    })
}
