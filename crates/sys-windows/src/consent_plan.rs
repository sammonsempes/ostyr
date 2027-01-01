use crate::shell_token_judge::PRIVILEGE_CHANGE_NOTIFY;
use crate::shell_token_types::TokenFacts;
use crate::types::ConsoleError;


/// The first argument of the helper: the agent's own binary in its consent mode.
pub const HELPER_MODE: &str = "consent-prompt";


/// The number of arguments after the program name.
pub const HELPER_ARGUMENT_COUNT: usize = 3;


/// The longest wait on the helper (105 s): above the 100 s of the prompt text plus its grace, below the remote-desktop consent window.
pub const MAX_CONSENT_WAIT_MILLIS: u32 = 105_000;


/// The longest a consent dialog stays up by itself: the prompt text promises this many seconds.
pub const CONSENT_WAIT_SECONDS: u32 = 100;


/// The wait for the helper to end after it was terminated.
pub const CONSENT_TERMINATE_WAIT_MILLIS: u64 = 10_000;


/// The exit code the job is terminated with at the deadline: neither 10 (grant) nor 11 (refusal), and never read.
pub const CONSENT_KILL_CODE: u32 = 13;


/// The value of `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`: the helper cannot create a child process.
pub const CHILD_PROCESS_RESTRICTED: u32 = 1;


/// The window station and desktop of the interactive user.
pub const CONSENT_DESKTOP: &str = "winsta0\\default";


/// The session label of the fixed environment.
pub const CONSENT_LABEL: &str = "consent";


/// The most bytes of the requester argument.
pub const MAX_REQUESTER_BYTES: usize = 256;


const SYSTEM_SID: &str = "S-1-5-18";


/// Checks the wait: at least 1 ms and at most `MAX_CONSENT_WAIT_MILLIS`.
pub fn check_wait_millis(millis: u32) -> Result<u32, ConsoleError> {
    (1..=MAX_CONSENT_WAIT_MILLIS)
        .contains(&millis)
        .then_some(millis)
        .ok_or(ConsoleError::BadDeadline {
            max_millis: MAX_CONSENT_WAIT_MILLIS,
        })
}


/// The three arguments after the program name: the mode, the requester and the whole minutes.
pub fn helper_arguments(requester: &str, minutes: u32) -> Result<[String; HELPER_ARGUMENT_COUNT], ConsoleError> {
    (requester.len() <= MAX_REQUESTER_BYTES)
        .then(|| [HELPER_MODE.to_string(), requester.to_string(), minutes.to_string()])
        .ok_or(ConsoleError::TooLarge {
            what: "requester",
            max_units: MAX_REQUESTER_BYTES,
        })
}


/// Judges the token of the started helper: SYSTEM user, the judged session, no privilege but `SeChangeNotify`, not an impersonation token.
pub fn check_consent_token(facts: &TokenFacts, session_id: u32) -> Result<(), ConsoleError> {
    let refused = |what: &'static str| ConsoleError::ConsentToken { what };
    (facts.user == SYSTEM_SID).then_some(()).ok_or(refused("user"))?;
    (facts.session_id == session_id).then_some(()).ok_or(refused("session"))?;
    facts
        .privileges
        .iter()
        .all(|luid| *luid == PRIVILEGE_CHANGE_NOTIFY)
        .then_some(())
        .ok_or(refused("privileges"))?;
    facts.impersonation_level.is_none().then_some(()).ok_or(refused("impersonation"))
}
