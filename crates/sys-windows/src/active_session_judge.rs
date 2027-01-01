use crate::types::{ActiveSession, ActiveSessionError, ConsoleError, DirAclError, SessionFacts};


/// The `WTSActive` connect state.
pub const WTS_ACTIVE: u32 = 0;


/// The longest account name kept, in characters; a longer one ends with a visible `?`.
pub const MAX_ACCOUNT_CHARS: usize = 64;


/// The most sessions read; a host that reports more selects nobody.
pub const MAX_SESSIONS: usize = 256;


/// The most UTF-16 units read of one name.
pub const MAX_NAME_UNITS: usize = 1_024;


/// The longest user SID string accepted (`S-1-5-21-` and up to 14 sub-authorities).
pub const MAX_SID_CHARS: usize = 184;


pub const USER_SID_PREFIX: &str = "S-1-5-21-";


/// The Entra ID user SID prefix.
pub const ENTRA_SID_PREFIX: &str = "S-1-12-1-";


pub const LOGON_UI_IMAGE: &str = "LogonUI.exe";


pub const SHOWN_REPLACEMENT: char = '?';


/// Releases its value once, when dropped; the native layer wraps every WTS buffer in one.
pub struct ReleaseGuard<Value, Release: FnMut(&mut Value)> {
    value: Value,
    release: Release,
}


impl<Value, Release: FnMut(&mut Value)> Drop for ReleaseGuard<Value, Release> {
    fn drop(&mut self) {
        (self.release)(&mut self.value);
    }
}


pub fn guard_of<Value, Release: FnMut(&mut Value)>(value: Value, release: Release) -> ReleaseGuard<Value, Release> {
    ReleaseGuard { value, release }
}


/// The value a guard holds.
pub fn guarded<Value, Release: FnMut(&mut Value)>(guard: &ReleaseGuard<Value, Release>) -> &Value {
    &guard.value
}


fn is_shown(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | '\\')
}


/// `DOMAIN\user` from the two names: ASCII letters, digits and `._-\` stay, every other character becomes `?`, the length is capped with a visible `?`.
pub fn account_text(domain: &str, user: &str) -> String {
    let joined = if domain.is_empty() {
        user.to_owned()
    } else {
        format!("{domain}\\{user}")
    };
    let shown = joined
        .chars()
        .map(|character| if is_shown(character) { character } else { SHOWN_REPLACEMENT })
        .collect::<Vec<char>>();
    let cut = shown.len() > MAX_ACCOUNT_CHARS;
    shown
        .into_iter()
        .take(if cut { MAX_ACCOUNT_CHARS - 1 } else { MAX_ACCOUNT_CHARS })
        .chain(cut.then_some(SHOWN_REPLACEMENT))
        .collect()
}


/// A domain or Entra ID user SID string: `S-1-5-21-` or `S-1-12-1-` then digits and dashes only, bounded; service SIDs never match.
pub fn is_user_sid(sid: &str) -> bool {
    [USER_SID_PREFIX, ENTRA_SID_PREFIX]
        .iter()
        .filter_map(|prefix| sid.strip_prefix(prefix))
        .any(|rest| !rest.is_empty() && rest.chars().all(|character| character.is_ascii_digit() || character == '-'))
        && sid.len() <= MAX_SID_CHARS
}


/// Whether a toolhelp image name is the logon screen process (ASCII case-insensitive).
pub fn is_logon_ui(name: &str) -> bool {
    name.eq_ignore_ascii_case(LOGON_UI_IMAGE)
}


/// Refuses a host that reports more than `MAX_SESSIONS` sessions, before any of them is queried.
pub fn session_count_verdict(count: u32) -> Result<usize, ActiveSessionError> {
    usize::try_from(count)
        .ok()
        .filter(|sessions| *sessions <= MAX_SESSIONS)
        .ok_or(ActiveSessionError::TooManySessions)
}


/// The error a failed token read becomes: its Win32 code when it has one, fixed otherwise; never text of the account.
pub fn token_failure(error: &DirAclError) -> ActiveSessionError {
    match error {
        DirAclError::Windows { operation, code } => ActiveSessionError::Unreadable { operation, code: *code },
        _ => ActiveSessionError::Unreadable {
            operation: "token user",
            code: 0,
        },
    }
}


/// The error a failed process list read becomes: its Win32 code when it has one, fixed otherwise.
pub fn process_failure(error: &ConsoleError) -> ActiveSessionError {
    match error {
        ConsoleError::Windows { operation, code } => ActiveSessionError::Unreadable { operation, code: *code },
        _ => ActiveSessionError::Unreadable {
            operation: "process list",
            code: 0,
        },
    }
}


fn candidate_sid(facts: &SessionFacts) -> Option<&str> {
    facts
        .sid
        .as_deref()
        .filter(|sid| facts.state == WTS_ACTIVE && !facts.user.is_empty() && is_user_sid(sid) && !facts.logon_ui)
}


/// Exactly one session that is active, has a user name, a domain user SID and no logon screen process; an incomplete process list selects nobody.
pub fn select_active_session(facts: &[SessionFacts], omitted_processes: usize) -> Result<ActiveSession, ActiveSessionError> {
    (omitted_processes == 0).then_some(()).ok_or(ActiveSessionError::ProcessListTruncated)?;
    let candidates = facts
        .iter()
        .filter_map(|session| candidate_sid(session).map(|sid| (session, sid)))
        .collect::<Vec<(&SessionFacts, &str)>>();
    match candidates.as_slice() {
        [] => Err(ActiveSessionError::NoSession),
        [(session, sid)] => Ok(ActiveSession {
            session_id: session.session_id,
            sid: (*sid).to_owned(),
            account: account_text(&session.domain, &session.user),
        }),
        _ => Err(ActiveSessionError::Ambiguous),
    }
}
