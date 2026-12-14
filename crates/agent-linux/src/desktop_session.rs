use crate::desktop_handoff::valid_handoff_uid;
use crate::error::{SensorError, SessionError};
use crate::types::UpdateRunFn;
use crate::updates::command;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;


pub const LOGINCTL_PATH: &str = "/usr/bin/loginctl";


pub const DESKTOP_SWITCH_FILE: &str = "desktop.yaml";


pub const SESSION_DEADLINE_SECONDS: u64 = 5;


/// The output cap of one lookup, this module's own: the sensor cap of 4096 bytes would be exceeded by about 40 ssh logins and deny every lookup.
pub const MAX_SESSION_OUTPUT_BYTES: u64 = 65_536;


pub const MAX_DESKTOP_SESSIONS: usize = 256;


pub const MAX_SESSION_ID_BYTES: usize = 32;


pub const MAX_VALUE_BYTES: usize = 32;


pub const PROPERTIES: &[&str] = &["Id", "User", "Type", "State", "Remote", "Class", "LockedHint"];


pub const PROPERTY_FLAG: &str = "-p";


/// One session as `loginctl show-session` states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFacts {
    pub id: String,
    pub uid: u32,
    pub kind: String,
    pub state: String,
    pub remote: bool,
    pub class: String,
    pub locked: bool,
}


/// `desktop.yaml` sits next to the settings file, like `shell.yaml`; it is read by `shell::switch_fn`.
pub fn desktop_switch_path(config: &Path) -> PathBuf {
    config.with_file_name(DESKTOP_SWITCH_FILE)
}


pub fn valid_session_id(text: &str) -> bool {
    (1..=MAX_SESSION_ID_BYTES).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_alphanumeric())
}


/// A property value: short, and only letters, digits, `-` and `_` (padding or any other byte is refused).
pub fn valid_value(text: &str) -> bool {
    text.len() <= MAX_VALUE_BYTES && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}


pub fn first_column(line: &str) -> Result<String, SessionError> {
    line.split_whitespace()
        .next()
        .filter(|id| valid_session_id(id))
        .map(str::to_owned)
        .ok_or(SessionError::Unreadable)
}


/// The first column of each line of `list-sessions --no-legend`; a bad id, a duplicate or more than `MAX_DESKTOP_SESSIONS` lines is `Unreadable`.
pub fn parse_session_ids(text: &str) -> Result<Vec<String>, SessionError> {
    if text.lines().take(MAX_DESKTOP_SESSIONS + 1).count() > MAX_DESKTOP_SESSIONS {
        Err(SessionError::Unreadable)
    } else {
        let ids = text.lines().map(first_column).collect::<Result<Vec<_>, _>>()?;
        let distinct: BTreeSet<&String> = ids.iter().collect();
        if distinct.len() == ids.len() {
            Ok(ids)
        } else {
            Err(SessionError::Unreadable)
        }
    }
}


pub fn parse_yes_no(text: &str) -> Result<bool, SessionError> {
    match text {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(SessionError::Unreadable),
    }
}


pub fn parse_uid(text: &str) -> Result<u32, SessionError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        Err(SessionError::Unreadable)
    } else {
        text.parse().map_err(|_| SessionError::Unreadable)
    }
}


pub fn insert_property<'a>(mut found: BTreeMap<&'a str, &'a str>, line: &'a str) -> Result<BTreeMap<&'a str, &'a str>, SessionError> {
    let (key, value) = line.split_once('=').ok_or(SessionError::Unreadable)?;
    if PROPERTIES.contains(&key) && valid_value(value) && found.insert(key, value).is_none() {
        Ok(found)
    } else {
        Err(SessionError::Unreadable)
    }
}


/// One block: exactly the seven properties, each once, each value in its grammar.
pub fn parse_block(block: &str) -> Result<SessionFacts, SessionError> {
    let found = if block.ends_with('\n') {
        Err(SessionError::Unreadable)
    } else {
        block.lines().try_fold(BTreeMap::new(), insert_property)
    }?;
    let field = |key: &str| found.get(key).copied().ok_or(SessionError::Unreadable);
    Ok(SessionFacts {
        id: field("Id")?.to_owned(),
        uid: parse_uid(field("User")?)?,
        kind: field("Type")?.to_owned(),
        state: field("State")?.to_owned(),
        remote: parse_yes_no(field("Remote")?)?,
        class: field("Class")?.to_owned(),
        locked: parse_yes_no(field("LockedHint")?)?,
    })
}


/// The blocks of `show-session`: one per requested id, in any order, none repeated.
pub fn parse_blocks(text: &str, ids: &[String]) -> Result<Vec<SessionFacts>, SessionError> {
    let body = text.strip_suffix('\n').ok_or(SessionError::Unreadable)?;
    let facts = body.split("\n\n").map(parse_block).collect::<Result<Vec<_>, _>>()?;
    let shown: BTreeSet<&String> = facts.iter().map(|session| &session.id).collect();
    let asked: BTreeSet<&String> = ids.iter().collect();
    if facts.len() == ids.len() && shown == asked {
        Ok(facts)
    } else {
        Err(SessionError::Unreadable)
    }
}


/// A graphical session on the local seat of a user: x11 or wayland, active, not remote, class user (a greeter is not a user).
pub fn is_local_graphical(session: &SessionFacts) -> bool {
    matches!(session.kind.as_str(), "x11" | "wayland") && session.state == "active" && !session.remote && session.class == "user"
}


/// Exactly one uid, valid for a handoff, whose screen is not locked.
pub fn select_uid(facts: &[SessionFacts]) -> Result<u32, SessionError> {
    let chosen: Vec<&SessionFacts> = facts.iter().filter(|session| is_local_graphical(session)).collect();
    let mut uids = chosen.iter().map(|session| session.uid).collect::<BTreeSet<u32>>().into_iter();
    match (uids.next(), uids.next()) {
        (None, _) => Err(SessionError::NoActiveSession),
        (Some(_), Some(_)) => Err(SessionError::Ambiguous),
        (Some(uid), None) if !valid_handoff_uid(uid) => Err(SessionError::NoActiveSession),
        (Some(uid), None) if chosen.iter().any(|session| session.locked) => {
            tracing::info!(uid, "the screen of the active user is locked");
            Err(SessionError::Locked)
        }
        (Some(uid), None) => Ok(uid),
    }
}


pub async fn run_loginctl(run: UpdateRunFn, arguments: &[&str]) -> Result<String, SessionError> {
    let spec = command(LOGINCTL_PATH, arguments, &[0], MAX_SESSION_OUTPUT_BYTES);
    let output = run(spec, Duration::from_secs(SESSION_DEADLINE_SECONDS)).await?;
    String::from_utf8(output).map_err(|error| SessionError::Command(SensorError::Utf8(error.utf8_error())))
}


/// The one local user at the screen, from two `loginctl` runs; zero, two, a locked screen or any parse surprise is a named error, never a guess.
pub async fn active_session_uid(run: UpdateRunFn) -> Result<u32, SessionError> {
    let listing = run_loginctl(run, &["list-sessions", "--no-legend", "--no-pager"]).await?;
    let ids = parse_session_ids(&listing)?;
    if ids.is_empty() {
        Err(SessionError::NoActiveSession)
    } else {
        let mut arguments = vec!["show-session"];
        arguments.extend(ids.iter().map(String::as_str));
        arguments.extend(PROPERTIES.iter().flat_map(|name| [PROPERTY_FLAG, *name]));
        let shown = run_loginctl(run, &arguments).await?;
        select_uid(&parse_blocks(&shown, &ids)?)
    }
}
