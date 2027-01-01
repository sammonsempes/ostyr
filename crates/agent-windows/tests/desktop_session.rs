#[path = "common/types.rs"]
mod types;


use agent_windows::desktop_session::{session_user, session_word};
use agent_windows::error::SessionError;
use agent_windows::model::{WORD_AMBIGUOUS_SESSION, WORD_NO_SESSION, WORD_SESSION_UNREADABLE};
use std::error::Error;
use sys_windows::types::{ActiveSession, ActiveSessionError};
use types::TestResult;


const SESSION_ID: u32 = 2;


const ACCESS_DENIED: u32 = 5;


const SID: &str = "S-1-5-21-1-2-3-1001";


fn one() -> Result<ActiveSession, ActiveSessionError> {
    Ok(ActiveSession {
        session_id: SESSION_ID,
        sid: SID.to_string(),
        account: "LAB\\user".to_string(),
    })
}


fn none() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::NoSession)
}


fn two() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::Ambiguous)
}


fn truncated() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::ProcessListTruncated)
}


fn many() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::TooManySessions)
}


fn unreadable() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::Unreadable {
        operation: "WTSEnumerateSessions",
        code: ACCESS_DENIED,
    })
}


#[test]
fn one_session_comes_back_whole() -> TestResult {
    let session = session_user(one)?;
    assert_eq!((session.session_id, session.sid.as_str()), (SESSION_ID, SID));
    Ok(())
}


#[test]
fn no_session_and_two_sessions_keep_their_meaning() -> TestResult {
    assert!(matches!(session_user(none), Err(SessionError::NoSession)));
    assert!(matches!(session_user(two), Err(SessionError::Ambiguous)));
    Ok(())
}


#[test]
fn a_truncated_list_too_many_sessions_and_a_read_error_are_unreadable_with_their_cause() -> TestResult {
    [truncated, many, unreadable].into_iter().try_for_each(|read| match session_user(read) {
        Err(error @ SessionError::Unreadable(_)) => {
            assert!(error.source().is_some());
            assert!(format!("{error:?}").contains("Unreadable"));
            Ok(())
        }
        other => Err(format!("not unreadable: {other:?}").into()),
    })
}


#[test]
fn each_error_has_its_audit_word() -> TestResult {
    assert_eq!(session_word(&SessionError::NoSession), WORD_NO_SESSION);
    assert_eq!(session_word(&SessionError::Ambiguous), WORD_AMBIGUOUS_SESSION);
    assert_eq!(
        session_word(&SessionError::Unreadable(ActiveSessionError::TooManySessions)),
        WORD_SESSION_UNREADABLE
    );
    Ok(())
}
