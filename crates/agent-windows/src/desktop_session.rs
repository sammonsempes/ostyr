//! The session user lookup of a remote desktop order: the native lookup mapped to the agent's named errors.

use crate::error::SessionError;
use crate::model::{WORD_AMBIGUOUS_SESSION, WORD_NO_SESSION, WORD_SESSION_UNREADABLE};
use crate::types::ActiveSessionFn;
use sys_windows::types::{ActiveSession, ActiveSessionError};


/// The one user at the screen, whole (session id, SID, filtered account): consumers compare the id and the SID, never the account text.
pub fn session_user(read: ActiveSessionFn) -> Result<ActiveSession, SessionError> {
    read().map_err(map_session_error)
}


/// Only `NoSession` and `Ambiguous` keep their meaning; every other failure is `Unreadable`, never "no session".
pub fn map_session_error(error: ActiveSessionError) -> SessionError {
    match error {
        ActiveSessionError::NoSession => SessionError::NoSession,
        ActiveSessionError::Ambiguous => SessionError::Ambiguous,
        other => SessionError::Unreadable(other),
    }
}


/// The audit word of a refused lookup.
pub fn session_word(error: &SessionError) -> &'static str {
    match error {
        SessionError::NoSession => WORD_NO_SESSION,
        SessionError::Ambiguous => WORD_AMBIGUOUS_SESSION,
        SessionError::Unreadable(_) => WORD_SESSION_UNREADABLE,
    }
}
