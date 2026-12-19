//! The fixed words of a session refusal.

use core_auth::error::AuthError;
use std::fmt;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    Expired,
    NotYetValid,
    BadSignature,
    BadFormat,
    BadClaims,
    BadHost,
    TooLong,
    UnknownKey,
    TooManyGroups,
    BadGroup,
    BadSubject,
    BadKeyId,
    DuplicateKeyId,
    DuplicateKey,
    InvalidKey,
    BadSettings,
    MissingCookie,
    DuplicateCookie,
    Random,
    Crypto,
}


/// Never the cookie, a key or a host: one word per refusal.
pub fn session_word(error: &SessionError) -> &'static str {
    match error {
        SessionError::Expired => "expired",
        SessionError::NotYetValid => "not_yet_valid",
        SessionError::BadSignature => "bad_signature",
        SessionError::BadFormat => "bad_format",
        SessionError::BadClaims => "bad_claims",
        SessionError::BadHost => "bad_host",
        SessionError::TooLong => "too_long",
        SessionError::UnknownKey => "unknown_key",
        SessionError::TooManyGroups => "too_many_groups",
        SessionError::BadGroup => "bad_group",
        SessionError::BadSubject => "bad_subject",
        SessionError::BadKeyId => "bad_key_id",
        SessionError::DuplicateKeyId => "duplicate_key_id",
        SessionError::DuplicateKey => "duplicate_key",
        SessionError::InvalidKey => "invalid_key",
        SessionError::BadSettings => "bad_settings",
        SessionError::MissingCookie => "missing_cookie",
        SessionError::DuplicateCookie => "duplicate_cookie",
        SessionError::Random => "random_failed",
        SessionError::Crypto => "crypto_failed",
    }
}


impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(session_word(self))
    }
}


impl std::error::Error for SessionError {}


impl From<AuthError> for SessionError {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::Random(_) => Self::Random,
            _ => Self::Crypto,
        }
    }
}


impl From<chacha20poly1305::aead::Error> for SessionError {
    fn from(_: chacha20poly1305::aead::Error) -> Self {
        Self::Crypto
    }
}


impl From<serde_json::Error> for SessionError {
    fn from(_: serde_json::Error) -> Self {
        Self::BadClaims
    }
}
