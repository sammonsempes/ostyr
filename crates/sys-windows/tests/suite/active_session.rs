use crate::types::TestResult;
use sys_windows::active_session::active_user_session;
use sys_windows::types::ActiveSessionError;


#[test]
fn the_native_read_gives_a_session_or_a_named_refusal_never_a_guess() -> TestResult {
    let outcome = active_user_session();
    match outcome {
        Ok(session) => assert!((session.sid.starts_with("S-1-5-21-") || session.sid.starts_with("S-1-12-1-")) && !session.account.is_empty()),
        Err(error) => assert!(
            matches!(
                error,
                ActiveSessionError::NoSession
                    | ActiveSessionError::Ambiguous
                    | ActiveSessionError::ProcessListTruncated
                    | ActiveSessionError::TooManySessions
                    | ActiveSessionError::Unreadable { .. }
            ),
            "{error}"
        ),
    }
    Ok(())
}
