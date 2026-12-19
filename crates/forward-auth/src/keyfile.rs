//! Reading the two key files through the trusted-secret path, and the live reload engine over them.

use crate::error::KEYS_FILE;
use crate::key::session_keys;
use crate::session_error::session_word;
use crate::types::{KeyFile, KeyFiles, KeyFilesFn, SessionKey, SessionKeys};
use core_auth::cli::{KEY_READ_LIMIT, KEY_READ_LIMIT_BYTES};
use core_auth::error::AuthError;
use core_auth::secretbox::KEY_BYTES;
use core_auth::types::StoreKey;
use core_config::error::ConfigError;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::secret_file::open_secret;
use core_config::strict::refuse;
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use secrecy::SecretSlice;
use std::fs::Metadata;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;


pub const KEY_INVALID: &str = "the key file is not exactly 32 bytes";


pub const KEY_PATH_REFUSED: &str = "the key file path is not UTF-8";


pub const KEY_REFUSED: &str = "the key file is refused";


/// A fixed reason per category: never a path or an errno.
pub fn key_reason(error: &AuthError) -> &'static str {
    match error {
        AuthError::InvalidKey => KEY_INVALID,
        _ => KEY_REFUSED,
    }
}


/// One opened handle gives the bytes and the identity, so what is checked is what is read.
pub fn read_handle(path: &Path) -> Result<(StoreKey, String), AuthError> {
    let file = open_secret(path).map_err(AuthError::KeyFile)?;
    let identity = file_identity(&file.metadata()?);
    let mut bytes = Vec::with_capacity(KEY_READ_LIMIT_BYTES);
    file.take(KEY_READ_LIMIT).read_to_end(&mut bytes)?;
    if bytes.len() == KEY_BYTES {
        Ok((SecretSlice::from(bytes), identity))
    } else {
        Err(AuthError::InvalidKey)
    }
}


/// Device, inode, size and both change times: no secret, and an in-place overwrite changes it.
pub fn file_identity(metadata: &Metadata) -> String {
    format!(
        "{}-{}-{}-{}.{}-{}.{}",
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec()
    )
}


/// A path that is not UTF-8 is refused by name, never opened under a replaced path.
pub fn read_session_key(file: &KeyFile) -> Result<SessionKey, ConfigError> {
    file.path.to_str().ok_or_else(|| refuse(KEYS_FILE, KEY_PATH_REFUSED.to_owned()))?;
    let (key, identity) = read_handle(&file.path).map_err(|error| refuse(KEYS_FILE, key_reason(&error).to_owned()))?;
    Ok(SessionKey {
        id: file.id.clone(),
        key,
        identity,
    })
}


/// Each file is opened and read once, then both labels and bytes are checked.
pub fn load_session_keys(files: &KeyFiles) -> Result<SessionKeys, ConfigError> {
    let current = read_session_key(&files.current)?;
    let previous = files.previous.as_ref().map(read_session_key).transpose()?;
    session_keys(current, previous).map_err(|error| refuse(KEYS_FILE, session_word(&error).to_owned()))
}


/// The labels and paths are asked from the settings on every reload, never captured once.
pub fn keys_loader(source: Box<KeyFilesFn>) -> Box<LoaderFn<SessionKeys>> {
    Box::new(move || load_session_keys(&source()?))
}


/// The labels and the file identities, never a key byte: an in-place replacement is a change.
pub fn keys_state(keys: &SessionKeys) -> ConfigState {
    [("current", Some(&keys.current)), ("previous", keys.previous.as_ref())]
        .into_iter()
        .filter_map(|(name, key)| key.map(|present| (format!("session-key.{name}"), format!("id={};file={}", present.id, present.identity))))
        .collect()
}


/// A bad or missing first key file gives no engine: the caller answers 503.
pub fn open_keys_engine(
    source: Box<KeyFilesFn>,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<SessionKeys>, ConfigError> {
    open_engine(keys_loader(source), keys_state, Vec::new(), audit, context)
}


/// The placeholder of an engine whose first key files did not load: an empty label, which no valid key has, so the handler answers 503.
pub fn unloaded_keys() -> SessionKeys {
    SessionKeys {
        current: SessionKey {
            id: String::new(),
            key: SecretSlice::from(Vec::new()),
            identity: String::new(),
        },
        previous: None,
    }
}


pub fn keys_loaded(keys: &SessionKeys) -> bool {
    !keys.current.id.is_empty()
}
