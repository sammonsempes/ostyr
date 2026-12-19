//! Reading the file through the trusted-file path and the live reload engine.

use crate::error::{
    READ_DIRECTORY, READ_IO, READ_LINKS, READ_MODE, READ_NOT_REGULAR, READ_NOT_UTF8, READ_OWNER, READ_SYMLINK, RIGHTS_FILE, TOO_LARGE,
};
use crate::limits::MAX_FILE_BYTES;
use crate::rights::{parse_rights_text, rights_state};
use crate::types::{HostRules, Rights};
use core_config::error::ConfigError;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::strict::refuse;
use core_config::trusted_file::{read_trusted_utf8, TrustedFileError};
use core_config::types::{LoaderFn, SharedAuditFn};
use std::path::{Path, PathBuf};


/// A fixed reason per category: never a path, an errno or a byte of the file.
pub fn read_reason(error: &TrustedFileError) -> &'static str {
    match error {
        TrustedFileError::Directory(_) => READ_DIRECTORY,
        TrustedFileError::Symlink => READ_SYMLINK,
        TrustedFileError::NotRegular => READ_NOT_REGULAR,
        TrustedFileError::Owner => READ_OWNER,
        TrustedFileError::Mode => READ_MODE,
        TrustedFileError::Links => READ_LINKS,
        TrustedFileError::TooLarge => TOO_LARGE,
        TrustedFileError::NotUtf8 { .. } => READ_NOT_UTF8,
        TrustedFileError::Io(_) => READ_IO,
    }
}


/// Reads through the trusted-file path and parses exactly the bytes read.
pub fn load_rights(path: &Path) -> Result<Rights, ConfigError> {
    let text = read_trusted_utf8(path, MAX_FILE_BYTES).map_err(|error| refuse(RIGHTS_FILE, read_reason(&error).to_owned()))?;
    parse_rights_text(&text)
}


pub fn rights_loader(path: PathBuf) -> Box<LoaderFn<Rights>> {
    Box::new(move || load_rights(&path))
}


/// A bad or missing first file is an error: the engine never starts with no rights, and the caller answers 503.
pub fn open_rights_engine(path: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> Result<ReloadEngine<Rights>, ConfigError> {
    open_engine(rights_loader(path), rights_state, Vec::new(), audit, context)
}


/// The placeholder of an engine whose first file did not load: no service, which no valid file has, so the handler answers 503.
pub fn unloaded_rights() -> Rights {
    Rights {
        services: Vec::new(),
        hosts: HostRules::new(),
    }
}


pub fn rights_loaded(rights: &Rights) -> bool {
    !rights.services.is_empty()
}
