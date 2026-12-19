//! Reading the two key files through the trusted-secret path, and the live reload engine over them.

use crate::error::KEYS_FILE;
use crate::key::session_keys;
use crate::session_error::session_word;
use crate::types::{KeyFile, KeyFiles, SessionKey, SessionKeys};
use core_auth::cli::read_key_file;
use core_auth::error::AuthError;
use core_config::error::ConfigError;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::strict::refuse;
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};


pub const KEY_INVALID: &str = "the key file is not exactly 32 bytes";


pub const KEY_REFUSED: &str = "the key file is refused";


/// A fixed reason per category: never a path or an errno.
pub fn key_reason(error: &AuthError) -> &'static str {
    match error {
        AuthError::InvalidKey => KEY_INVALID,
        _ => KEY_REFUSED,
    }
}


pub fn read_session_key(file: &KeyFile) -> Result<SessionKey, ConfigError> {
    let path = file.path.to_string_lossy();
    let key = read_key_file(&path).map_err(|error| refuse(KEYS_FILE, key_reason(&error).to_owned()))?;
    Ok(SessionKey { id: file.id.clone(), key })
}


/// Each file is opened and read once, then both labels and bytes are checked.
pub fn load_session_keys(files: &KeyFiles) -> Result<SessionKeys, ConfigError> {
    let current = read_session_key(&files.current)?;
    let previous = files.previous.as_ref().map(read_session_key).transpose()?;
    session_keys(current, previous).map_err(|error| refuse(KEYS_FILE, session_word(&error).to_owned()))
}


pub fn keys_loader(files: KeyFiles) -> Box<LoaderFn<SessionKeys>> {
    Box::new(move || load_session_keys(&files))
}


/// The labels only: a new key under an old label is not a change, so every rotation uses a new label.
pub fn keys_state(keys: &SessionKeys) -> ConfigState {
    [("current", Some(&keys.current)), ("previous", keys.previous.as_ref())]
        .into_iter()
        .filter_map(|(name, key)| key.map(|present| (format!("session-key.{name}"), format!("id={}", present.id))))
        .collect()
}


/// A bad or missing first key file gives no engine: the caller answers 503.
pub fn open_keys_engine(files: KeyFiles, audit: Box<SharedAuditFn>, context: ReloadContext) -> Result<ReloadEngine<SessionKeys>, ConfigError> {
    open_engine(keys_loader(files), keys_state, Vec::new(), audit, context)
}
