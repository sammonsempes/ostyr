use crate::types::TestResult;
use std::cell::Cell;
use sys_windows::active_session_judge::{
    account_text, guard_of, guarded, is_logon_ui, is_user_sid, process_failure, select_active_session, session_count_verdict, token_failure,
    MAX_ACCOUNT_CHARS, MAX_SESSIONS, MAX_SID_CHARS, USER_SID_PREFIX, WTS_ACTIVE,
};
use sys_windows::types::{ActiveSession, ActiveSessionError, ConsoleError, DirAclError, SessionFacts};


const USER_SID: &str = "S-1-5-21-835517466-1627115369-1465581611-1002";


const OTHER_SID: &str = "S-1-5-21-835517466-1627115369-1465581611-1003";


const DISCONNECTED: u32 = 4;


const CONNECTED: u32 = 1;


const LONG_NAME_CHARS: usize = 10_000;


const SECOND_SESSION: u32 = 2;


const THIRD_SESSION: u32 = 3;


const ERROR_CASES: usize = 3;


const ACCESS_DENIED: u32 = 5;


const NO_MEMORY: u32 = 8;


const GUARD_VALUE: u32 = 7;


const MARKER: &str = "Zq9Marker";


fn facts(session_id: u32, state: u32, user: &str, sid: Option<&str>) -> SessionFacts {
    SessionFacts {
        session_id,
        state,
        domain: "WS".to_owned(),
        user: user.to_owned(),
        sid: sid.map(str::to_owned),
        logon_ui: false,
    }
}


fn console_user() -> SessionFacts {
    facts(1, WTS_ACTIVE, "labuser", Some(USER_SID))
}


#[test]
fn one_active_console_user_is_selected_with_its_sid_and_filtered_name() -> TestResult {
    let selected = select_active_session(&[facts(0, DISCONNECTED, "", None), console_user()], 0)?;
    assert_eq!(
        selected,
        ActiveSession {
            session_id: 1,
            sid: USER_SID.to_owned(),
            account: "WS\\labuser".to_owned()
        }
    );
    Ok(())
}


#[test]
fn a_disconnected_session_whose_user_is_still_listed_selects_nobody() -> TestResult {
    let disconnected = facts(1, DISCONNECTED, "labuser", Some(USER_SID));
    assert_eq!(select_active_session(&[disconnected], 0), Err(ActiveSessionError::NoSession));
    Ok(())
}


#[test]
fn a_logon_screen_session_with_no_user_selects_nobody() -> TestResult {
    let logon_screen = facts(1, CONNECTED, "", None);
    let active_without_user = facts(SECOND_SESSION, WTS_ACTIVE, "", None);
    assert_eq!(
        select_active_session(&[logon_screen, active_without_user], 0),
        Err(ActiveSessionError::NoSession)
    );
    assert_eq!(select_active_session(&[], 0), Err(ActiveSessionError::NoSession));
    let nameless_with_sid = facts(1, WTS_ACTIVE, "", Some(USER_SID));
    assert_eq!(select_active_session(&[nameless_with_sid], 0), Err(ActiveSessionError::NoSession));
    Ok(())
}


#[test]
fn two_active_users_are_ambiguous_never_the_first() -> TestResult {
    let console = console_user();
    let remote = facts(THIRD_SESSION, WTS_ACTIVE, "other", Some(OTHER_SID));
    assert_eq!(
        select_active_session(&[console.clone(), remote.clone()], 0),
        Err(ActiveSessionError::Ambiguous)
    );
    assert_eq!(select_active_session(&[remote, console], 0), Err(ActiveSessionError::Ambiguous));
    Ok(())
}


#[test]
fn a_service_sid_is_never_selected() -> TestResult {
    let selected = [
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-21-",
        "S-1-5-21-1-x",
        "S-1-5-210-1",
        "S-1-5-32-544",
    ]
    .iter()
    .map(|sid| select_active_session(&[facts(1, WTS_ACTIVE, "SYSTEM", Some(sid))], 0))
    .collect::<Vec<_>>();
    assert!(selected.iter().all(|outcome| *outcome == Err(ActiveSessionError::NoSession)));
    assert_eq!(
        select_active_session(&[facts(1, WTS_ACTIVE, "labuser", None)], 0),
        Err(ActiveSessionError::NoSession)
    );
    Ok(())
}


#[test]
fn a_locked_console_selects_nobody_and_leaves_the_other_user() -> TestResult {
    let mut locked = console_user();
    locked.logon_ui = true;
    assert_eq!(
        select_active_session(std::slice::from_ref(&locked), 0),
        Err(ActiveSessionError::NoSession)
    );
    let other = facts(SECOND_SESSION, WTS_ACTIVE, "other", Some(OTHER_SID));
    assert_eq!(select_active_session(&[locked, other], 0)?.session_id, SECOND_SESSION);
    Ok(())
}


#[test]
fn a_truncated_process_list_selects_nobody_even_with_one_candidate() -> TestResult {
    assert_eq!(select_active_session(&[console_user()], 1), Err(ActiveSessionError::ProcessListTruncated));
    assert_eq!(
        select_active_session(&[console_user()], usize::MAX),
        Err(ActiveSessionError::ProcessListTruncated)
    );
    Ok(())
}


#[test]
fn a_hostile_name_is_filtered_and_capped() -> TestResult {
    assert_eq!(account_text("WS", "evil\u{202E}name\u{1b}[31m"), "WS\\evil?name??31m");
    assert_eq!(account_text("", "lab.user_1-x"), "lab.user_1-x");
    assert_eq!(account_text("D", "e\u{e9}\u{200B}\n"), "D\\e???");
    let long = "a".repeat(LONG_NAME_CHARS);
    let cut = account_text("", &long);
    assert_eq!(cut.chars().count(), MAX_ACCOUNT_CHARS);
    assert!(cut.ends_with('?'));
    assert_eq!(
        account_text("", &long.chars().take(MAX_ACCOUNT_CHARS).collect::<String>()),
        "a".repeat(MAX_ACCOUNT_CHARS)
    );
    assert_eq!(
        account_text("", &long.chars().take(MAX_ACCOUNT_CHARS + 1).collect::<String>())
            .chars()
            .count(),
        MAX_ACCOUNT_CHARS
    );
    Ok(())
}


#[test]
fn a_selected_session_carries_the_filtered_name_only() -> TestResult {
    let mut hostile = console_user();
    hostile.user = format!("{MARKER}\u{202E}{}", "x".repeat(LONG_NAME_CHARS));
    let selected = select_active_session(&[hostile], 0)?;
    assert!(selected.account.starts_with("WS\\Zq9Marker?"));
    assert!(selected.account.chars().count() <= MAX_ACCOUNT_CHARS);
    Ok(())
}


#[test]
fn no_error_holds_an_account_name() -> TestResult {
    let mut named = console_user();
    named.user = MARKER.to_owned();
    let second = facts(SECOND_SESSION, WTS_ACTIVE, MARKER, Some(OTHER_SID));
    let errors = [
        select_active_session(&[named.clone(), second], 0),
        select_active_session(&[named], 1),
        select_active_session(&[], 0),
    ]
    .into_iter()
    .filter_map(Result::err)
    .map(|error| format!("{error} {error:?}"))
    .collect::<Vec<String>>();
    assert_eq!(errors.len(), ERROR_CASES);
    assert!(errors.iter().all(|text| !text.contains(MARKER)));
    Ok(())
}


#[test]
fn the_user_sid_grammar_is_bounded() -> TestResult {
    assert!(is_user_sid(USER_SID));
    assert!(!is_user_sid("S-1-5-21-"));
    assert!(!is_user_sid("S-1-5-21-1 2"));
    assert!(!is_user_sid("s-1-5-21-1"));
    assert!(is_user_sid("S-1-12-1-1234-5678-9-1"));
    assert!(!is_user_sid("S-1-12-2-1234"));
    assert!(!is_user_sid("S-1-12-1-"));
    assert!(!is_user_sid("S-1-12-1-12a"));
    let longest = format!("{USER_SID_PREFIX}{}", "1".repeat(MAX_SID_CHARS - USER_SID_PREFIX.len()));
    assert!(is_user_sid(&longest));
    assert!(!is_user_sid(&format!("{longest}1")));
    Ok(())
}


#[test]
fn the_logon_screen_image_is_matched_without_case() -> TestResult {
    assert!(is_logon_ui("LogonUI.exe"));
    assert!(is_logon_ui("LOGONUI.EXE"));
    assert!(!is_logon_ui("LogonUI.exe.x"));
    assert!(!is_logon_ui("explorer.exe"));
    Ok(())
}


#[test]
fn the_session_count_is_capped_before_any_query() -> TestResult {
    assert_eq!(session_count_verdict(0), Ok(0));
    assert_eq!(session_count_verdict(u32::try_from(MAX_SESSIONS)?), Ok(MAX_SESSIONS));
    assert_eq!(
        session_count_verdict(u32::try_from(MAX_SESSIONS)? + 1),
        Err(ActiveSessionError::TooManySessions)
    );
    assert_eq!(session_count_verdict(u32::MAX), Err(ActiveSessionError::TooManySessions));
    Ok(())
}


#[test]
fn failures_keep_their_code_and_never_text() -> TestResult {
    let windows = DirAclError::Windows {
        operation: "GetTokenInformation",
        code: ACCESS_DENIED,
    };
    assert_eq!(
        token_failure(&windows),
        ActiveSessionError::Unreadable {
            operation: "GetTokenInformation",
            code: ACCESS_DENIED
        }
    );
    assert_eq!(
        token_failure(&DirAclError::Malformed(MARKER)),
        ActiveSessionError::Unreadable {
            operation: "token user",
            code: 0
        }
    );
    let console = ConsoleError::Windows {
        operation: "CreateToolhelp32Snapshot",
        code: NO_MEMORY,
    };
    assert_eq!(
        process_failure(&console),
        ActiveSessionError::Unreadable {
            operation: "CreateToolhelp32Snapshot",
            code: NO_MEMORY
        }
    );
    assert_eq!(
        process_failure(&ConsoleError::BadSessionLabel { max_bytes: 1 }),
        ActiveSessionError::Unreadable {
            operation: "process list",
            code: 0
        }
    );
    Ok(())
}


#[test]
fn a_guard_releases_its_value_once_on_drop_and_on_an_early_error() -> TestResult {
    let released = Cell::new(0);
    {
        let guard = guard_of(GUARD_VALUE, |value: &mut u32| released.set(released.get() + *value));
        assert_eq!(*guarded(&guard), GUARD_VALUE);
        assert_eq!(released.get(), 0);
    }
    assert_eq!(released.get(), GUARD_VALUE);
    let failing = |counter: &Cell<u32>| -> Result<(), ActiveSessionError> {
        let _guard = guard_of((), |_: &mut ()| counter.set(counter.get() + 1));
        Err(ActiveSessionError::NoSession)
    };
    let drops = Cell::new(0);
    assert_eq!(failing(&drops), Err(ActiveSessionError::NoSession));
    assert_eq!(drops.get(), 1);
    Ok(())
}
