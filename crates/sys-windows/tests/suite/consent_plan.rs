use crate::types::TestResult;
use sys_windows::consent_plan::{
    check_consent_token, check_wait_millis, helper_arguments, CHILD_PROCESS_RESTRICTED, CONSENT_DESKTOP, CONSENT_KILL_CODE,
    CONSENT_TERMINATE_WAIT_MILLIS, CONSENT_WAIT_SECONDS, HELPER_MODE, MAX_CONSENT_WAIT_MILLIS, MAX_REQUESTER_BYTES,
};
use sys_windows::shell_token_judge::PRIVILEGE_CHANGE_NOTIFY;
use sys_windows::shell_token_types::TokenFacts;
use sys_windows::types::ConsoleError;


const GRANT_CODE: u32 = 10;


const REFUSE_CODE: u32 = 11;


const OTHER_CODE: u32 = 12;


const SESSION: u32 = 3;


const OTHER_SESSION: u32 = 4;


const SHUTDOWN_PRIVILEGE: u64 = 19;


const IMPERSONATION_LEVEL: u32 = 2;


const MINUTES: u32 = 480;


const WAIT_SECONDS_LIMIT: u32 = 105;


const MILLIS_PER_SECOND: u32 = 1000;


fn facts() -> TokenFacts {
    TokenFacts {
        user: "S-1-5-18".to_string(),
        owner: "S-1-5-32-544".to_string(),
        groups: Vec::new(),
        restricted_sids: 0,
        privileges: vec![PRIVILEGE_CHANGE_NOTIFY],
        elevation_type: 1,
        elevated: true,
        session_id: SESSION,
        app_container: false,
        capabilities: 0,
        ui_access: false,
        device_groups: 0,
        impersonation_level: None,
    }
}


fn refusal(facts: &TokenFacts) -> Option<&'static str> {
    match check_consent_token(facts, SESSION) {
        Err(ConsoleError::ConsentToken { what }) => Some(what),
        _ => None,
    }
}


#[test]
fn the_wait_is_one_millisecond_to_one_hundred_and_five_seconds() -> TestResult {
    assert_eq!(MAX_CONSENT_WAIT_MILLIS, WAIT_SECONDS_LIMIT * MILLIS_PER_SECOND);
    assert!(matches!(
        check_wait_millis(0),
        Err(ConsoleError::BadDeadline {
            max_millis: MAX_CONSENT_WAIT_MILLIS
        })
    ));
    assert!(matches!(
        check_wait_millis(MAX_CONSENT_WAIT_MILLIS + 1),
        Err(ConsoleError::BadDeadline { .. })
    ));
    assert!(matches!(check_wait_millis(u32::MAX), Err(ConsoleError::BadDeadline { .. })));
    assert_eq!(check_wait_millis(1)?, 1);
    assert_eq!(check_wait_millis(MAX_CONSENT_WAIT_MILLIS)?, MAX_CONSENT_WAIT_MILLIS);
    Ok(())
}


#[test]
fn the_kill_code_is_neither_a_grant_nor_a_refusal_nor_the_other_answer() -> TestResult {
    for answer in [GRANT_CODE, REFUSE_CODE, OTHER_CODE, 0, 1] {
        assert_ne!(CONSENT_KILL_CODE, answer);
    }
    Ok(())
}


#[test]
fn the_helper_starts_no_child_on_the_interactive_desktop() -> TestResult {
    assert_eq!(CHILD_PROCESS_RESTRICTED, 1);
    assert_eq!(CONSENT_DESKTOP, "winsta0\\default");
    Ok(())
}


#[test]
fn the_helper_gets_its_mode_the_requester_and_the_minutes() -> TestResult {
    assert_eq!(
        helper_arguments("alice@example", MINUTES)?,
        [HELPER_MODE.to_string(), "alice@example".to_string(), "480".to_string()]
    );
    assert_eq!(HELPER_MODE, "consent-prompt");
    assert!(helper_arguments(&"a".repeat(MAX_REQUESTER_BYTES), 1).is_ok());
    assert!(matches!(
        helper_arguments(&"a".repeat(MAX_REQUESTER_BYTES + 1), 1),
        Err(ConsoleError::TooLarge { what: "requester", .. })
    ));
    Ok(())
}


#[test]
fn a_system_token_of_the_session_with_only_change_notify_is_accepted() -> TestResult {
    check_consent_token(&facts(), SESSION)?;
    let mut bare = facts();
    bare.privileges = Vec::new();
    check_consent_token(&bare, SESSION)?;
    Ok(())
}


#[test]
fn each_other_token_is_refused_by_name() -> TestResult {
    let mut other_user = facts();
    other_user.user = "S-1-5-21-1-2-3-1001".to_string();
    assert_eq!(refusal(&other_user), Some("user"));
    let mut other_session = facts();
    other_session.session_id = OTHER_SESSION;
    assert_eq!(refusal(&other_session), Some("session"));
    let mut privileged = facts();
    privileged.privileges = vec![PRIVILEGE_CHANGE_NOTIFY, SHUTDOWN_PRIVILEGE];
    assert_eq!(refusal(&privileged), Some("privileges"));
    let mut impersonating = facts();
    impersonating.impersonation_level = Some(IMPERSONATION_LEVEL);
    assert_eq!(refusal(&impersonating), Some("impersonation"));
    Ok(())
}


const REMOTE_DESKTOP_REGISTER: &str = include_str!("../../../remote-desktop/src/register.rs");


const REMOTE_DESKTOP_CONSENT_DECLARATION: &str = "pub const CONSENT_SECONDS: i64 = ";


const REMOTE_DESKTOP_SKEW_DECLARATION: &str = "pub const LIVE_SKEW_SECONDS: i64 = ";


const GRACE_SECONDS: u64 = 5;


fn remote_desktop_constant(declaration: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let (_, tail) = REMOTE_DESKTOP_REGISTER
        .split_once(declaration)
        .ok_or("remote-desktop constant not found")?;
    let (digits, _) = tail.split_once(';').ok_or("remote-desktop constant has no end")?;
    Ok(digits.trim().parse()?)
}


#[test]
fn the_dialog_wait_the_launch_wait_and_the_terminate_wait_fit_inside_the_remote_desktop_consent_window() -> TestResult {
    let dialog = u64::from(CONSENT_WAIT_SECONDS);
    let launch_wait = u64::from(MAX_CONSENT_WAIT_MILLIS) / u64::from(MILLIS_PER_SECOND);
    let terminate = CONSENT_TERMINATE_WAIT_MILLIS / u64::from(MILLIS_PER_SECOND);
    assert_eq!(launch_wait, dialog + GRACE_SECONDS);
    let worst_case = launch_wait + terminate;
    let skew = remote_desktop_constant(REMOTE_DESKTOP_SKEW_DECLARATION)?;
    assert!(
        skew >= GRACE_SECONDS,
        "the remote-desktop skew {skew} s is below the {GRACE_SECONDS} s grace"
    );
    let window = remote_desktop_constant(REMOTE_DESKTOP_CONSENT_DECLARATION)? + skew;
    assert!(worst_case < window, "{worst_case} s is not below {window} s");
    Ok(())
}
