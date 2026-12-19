//! The two session keys and the lifetime setting.

use crate::limits::{MAX_KEY_ID_BYTES, MAX_SESSION_SECONDS};
use crate::session_error::SessionError;
use crate::types::{SessionKey, SessionKeys, SessionSettings};
use core_auth::secretbox::KEY_BYTES;
use secrecy::ExposeSecret;


/// An operator label, never derived from the key: `[a-z0-9-]`, 1 to 16 bytes.
pub fn valid_key_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_KEY_ID_BYTES && id.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}


pub fn check_key(key: &SessionKey) -> Result<(), SessionError> {
    if !valid_key_id(&key.id) {
        Err(SessionError::BadKeyId)
    } else if key.key.expose_secret().len() == KEY_BYTES {
        Ok(())
    } else {
        Err(SessionError::InvalidKey)
    }
}


pub fn check_pair(current: &SessionKey, previous: &SessionKey) -> Result<(), SessionError> {
    if current.id == previous.id {
        Err(SessionError::DuplicateKeyId)
    } else if current.key.expose_secret() == previous.key.expose_secret() {
        Err(SessionError::DuplicateKey)
    } else {
        Ok(())
    }
}


/// Two labels must differ and the same bytes under two labels is refused.
pub fn session_keys(current: SessionKey, previous: Option<SessionKey>) -> Result<SessionKeys, SessionError> {
    check_key(&current)?;
    previous
        .as_ref()
        .map(|key| check_key(key).and_then(|()| check_pair(&current, key)))
        .transpose()?;
    Ok(SessionKeys { current, previous })
}


/// 1 second to 24 hours.
pub fn session_settings(session_seconds: u64) -> Result<SessionSettings, SessionError> {
    if (1..=MAX_SESSION_SECONDS).contains(&session_seconds) {
        Ok(SessionSettings { session_seconds })
    } else {
        Err(SessionError::BadSettings)
    }
}
