use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_linux::desktop_session::{
    active_session_uid, desktop_switch_path, first_column, is_local_graphical, parse_block, parse_blocks, parse_session_ids, parse_uid, parse_yes_no,
    select_uid, valid_session_id, valid_value, SessionFacts, DESKTOP_SWITCH_FILE, LOGINCTL_PATH, MAX_DESKTOP_SESSIONS, MAX_SESSION_OUTPUT_BYTES,
    PROPERTIES, SESSION_DEADLINE_SECONDS,
};
use agent_linux::error::{SensorError, SessionError};
use agent_linux::model::CommandSpec;
use agent_linux::shell::{read_switch, switch_path, SwitchState, ENABLED_BYTES, SWITCH_FILE};
use agent_linux::types::{UpdateFuture, UpdateRunFn};
use agent_linux::updates::child_environment;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::time::Duration;
use tempfile::tempdir;


const UID: u32 = 1000;


const OTHER: u32 = 1001;


const PAIR: usize = 2;


const PRIVATE: u32 = 0o600;


const GROUP_WRITABLE: u32 = 0o660;


const LIST_TWO: &str = "165 1000 ubuntu seat0 -\n    171 1002 third - -\n";


const LIST_ONE: &str = "165 1000 ubuntu seat0 -\n";


const LIST_LOCAL_PAIR: &str = "165 1000 ubuntu seat0 -\n166 1001 second seat1 -\n";


const SHOW_CONSOLE_AND_SSH: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no\n\nId=171\nUser=1002\nRemote=yes\nType=tty\nClass=user\nState=active\nLockedHint=no\n";


const SHOW_CONSOLE: &str = "Id=165\nUser=1000\nRemote=no\nType=wayland\nClass=user\nState=active\nLockedHint=no\n";


const SHOW_LOCKED: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=yes\n";


const SHOW_GREETER: &str = "Id=165\nUser=117\nRemote=no\nType=x11\nClass=greeter\nState=active\nLockedHint=no\n";


const SHOW_REMOTE_X11: &str = "Id=165\nUser=1000\nRemote=yes\nType=x11\nClass=user\nState=active\nLockedHint=no\n";


const SHOW_ROOT: &str = "Id=165\nUser=0\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no\n";


const SHOW_NOT_ACTIVE: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=online\nLockedHint=no\n";


const SHOW_PAIR: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no\n\nId=166\nUser=1001\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no\n";


const SHOW_EXTRA_KEY: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no\nSeat=seat0\n";


const SHOW_DUPLICATE_KEY: &str = "Id=165\nUser=1000\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no\n";


const SHOW_PADDED: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState= active\nLockedHint=no\n";


const BLOCK_ONE: &str = "Id=165\nUser=1000\nRemote=no\nType=x11\nClass=user\nState=active\nLockedHint=no";


const OVER_UID: &str = "4294967296";


const LONG_ID: usize = 33;


const OVER_SESSIONS: usize = 257;


const INVALID_BYTE: u8 = 0xff;


const SHOW_ARGUMENTS_TWO: &[&str] = &[
    "show-session",
    "165",
    "171",
    "-p",
    "Id",
    "-p",
    "User",
    "-p",
    "Type",
    "-p",
    "State",
    "-p",
    "Remote",
    "-p",
    "Class",
    "-p",
    "LockedHint",
];


fn facts(uid: u32, remote: bool, class: &str, locked: bool) -> SessionFacts {
    SessionFacts {
        id: "1".to_owned(),
        uid,
        kind: "x11".to_owned(),
        state: "active".to_owned(),
        remote,
        class: class.to_owned(),
        locked,
    }
}


fn arguments_of(spec: &CommandSpec) -> Vec<String> {
    spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect()
}


fn well_formed(spec: &CommandSpec, deadline: Duration) -> bool {
    spec.program.as_path() == Path::new(LOGINCTL_PATH)
        && spec.environment == Some(child_environment())
        && spec.accepted_codes == [0]
        && spec.max_output == MAX_SESSION_OUTPUT_BYTES
        && deadline == Duration::from_secs(SESSION_DEADLINE_SECONDS)
}


fn serve(spec: CommandSpec, deadline: Duration, list: &'static [u8], show: &'static [u8], show_arguments: &[&str]) -> UpdateFuture {
    let arguments = arguments_of(&spec);
    let answer = if !well_formed(&spec, deadline) {
        Err(SensorError::Exit(None))
    } else if arguments.first().map(String::as_str) == Some("list-sessions") {
        if arguments == ["list-sessions", "--no-legend", "--no-pager"] {
            Ok(list.to_vec())
        } else {
            Err(SensorError::Exit(None))
        }
    } else if arguments == show_arguments {
        Ok(show.to_vec())
    } else {
        Err(SensorError::Exit(None))
    };
    Box::pin(async move { answer })
}


fn console_and_ssh(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, LIST_TWO.as_bytes(), SHOW_CONSOLE_AND_SSH.as_bytes(), SHOW_ARGUMENTS_TWO)
}


const SHOW_ARGUMENTS_ONE: &[&str] = &[
    "show-session",
    "165",
    "-p",
    "Id",
    "-p",
    "User",
    "-p",
    "Type",
    "-p",
    "State",
    "-p",
    "Remote",
    "-p",
    "Class",
    "-p",
    "LockedHint",
];


fn single(spec: CommandSpec, deadline: Duration, show: &'static str) -> UpdateFuture {
    serve(spec, deadline, LIST_ONE.as_bytes(), show.as_bytes(), SHOW_ARGUMENTS_ONE)
}


fn wayland_console(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_CONSOLE)
}


fn locked_console(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_LOCKED)
}


fn greeter_only(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_GREETER)
}


fn remote_x11(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_REMOTE_X11)
}


fn root_console(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_ROOT)
}


fn switched_away(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_NOT_ACTIVE)
}


fn extra_key(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_EXTRA_KEY)
}


fn duplicate_key(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_DUPLICATE_KEY)
}


fn padded_value(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    single(spec, deadline, SHOW_PADDED)
}


fn two_local_users(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    let arguments = [
        "show-session",
        "165",
        "166",
        "-p",
        "Id",
        "-p",
        "User",
        "-p",
        "Type",
        "-p",
        "State",
        "-p",
        "Remote",
        "-p",
        "Class",
        "-p",
        "LockedHint",
    ];
    serve(spec, deadline, LIST_LOCAL_PAIR.as_bytes(), SHOW_PAIR.as_bytes(), &arguments)
}


fn no_sessions(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, b"", b"", &[])
}


fn bad_list_id(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, b"bad;id 1000\n", b"", &[])
}


fn invalid_utf8(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Ok(vec![INVALID_BYTE]) })
}


fn command_fails(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Err(SensorError::Timeout) })
}


async fn lookup(run: UpdateRunFn) -> Result<u32, SessionError> {
    active_session_uid(run).await
}


#[tokio::test]
async fn the_console_user_is_found_among_ssh_logins() -> TestResult {
    let _logs = scoped_logging();
    assert_eq!(lookup(console_and_ssh).await?, UID);
    assert_eq!(lookup(wayland_console).await?, UID);
    Ok(())
}


#[tokio::test]
async fn a_session_that_is_not_a_local_active_user_session_selects_nobody() -> TestResult {
    let _logs = scoped_logging();
    let runs = [greeter_only as UpdateRunFn, remote_x11, root_console, switched_away, no_sessions];
    for run in runs {
        assert!(matches!(lookup(run).await, Err(SessionError::NoActiveSession)));
    }
    Ok(())
}


#[tokio::test]
async fn two_users_at_screens_are_ambiguous() -> TestResult {
    let _logs = scoped_logging();
    assert!(matches!(lookup(two_local_users).await, Err(SessionError::Ambiguous)));
    Ok(())
}


#[tokio::test]
async fn a_locked_screen_is_named_and_asks_nobody() -> TestResult {
    let _logs = scoped_logging();
    assert!(matches!(lookup(locked_console).await, Err(SessionError::Locked)));
    Ok(())
}


#[tokio::test]
async fn a_surprising_listing_is_unreadable_and_a_failed_command_is_a_command_error() -> TestResult {
    let _logs = scoped_logging();
    let runs = [extra_key as UpdateRunFn, duplicate_key, padded_value, bad_list_id];
    for run in runs {
        assert!(matches!(lookup(run).await, Err(SessionError::Unreadable)));
    }
    assert!(matches!(lookup(invalid_utf8).await, Err(SessionError::Command(SensorError::Utf8(_)))));
    assert!(matches!(lookup(command_fails).await, Err(SessionError::Command(SensorError::Timeout))));
    Ok(())
}


#[test]
fn the_selection_rule_checks_every_condition() -> TestResult {
    assert!(is_local_graphical(&facts(UID, false, "user", false)));
    assert!(!is_local_graphical(&facts(UID, true, "user", false)));
    assert!(!is_local_graphical(&facts(UID, false, "greeter", false)));
    let mut session = facts(UID, false, "user", false);
    session.kind = "tty".to_owned();
    assert!(!is_local_graphical(&session));
    session.kind = "wayland".to_owned();
    assert!(is_local_graphical(&session));
    session.state = "online".to_owned();
    assert!(!is_local_graphical(&session));
    Ok(())
}


#[test]
fn selection_is_exactly_one_valid_unlocked_uid() -> TestResult {
    let _logs = scoped_logging();
    assert!(matches!(select_uid(&[]), Err(SessionError::NoActiveSession)));
    assert!(matches!(
        select_uid(&[facts(0, false, "user", false)]),
        Err(SessionError::NoActiveSession)
    ));
    assert!(matches!(
        select_uid(&[facts(u32::MAX, false, "user", false)]),
        Err(SessionError::NoActiveSession)
    ));
    assert!(matches!(
        select_uid(&[facts(UID, false, "user", false), facts(OTHER, false, "user", false)]),
        Err(SessionError::Ambiguous)
    ));
    assert!(matches!(
        select_uid(&[facts(0, false, "user", false), facts(OTHER, false, "user", false)]),
        Err(SessionError::Ambiguous)
    ));
    assert_eq!(
        select_uid(&[
            facts(UID, false, "user", false),
            facts(UID, false, "user", false),
            facts(OTHER, true, "user", false)
        ])?,
        UID
    );
    assert!(matches!(
        select_uid(&[facts(UID, false, "user", false), facts(UID, false, "user", true)]),
        Err(SessionError::Locked)
    ));
    assert_eq!(select_uid(&[facts(UID, false, "user", false), facts(OTHER, true, "user", true)])?, UID);
    Ok(())
}


#[test]
fn session_ids_are_parsed_by_their_first_column() -> TestResult {
    assert_eq!(parse_session_ids(LIST_TWO)?, ["165", "171"]);
    assert_eq!(parse_session_ids("")?, Vec::<String>::new());
    assert_eq!(first_column("  c4 117 gdm seat0 tty1")?, "c4");
    for text in ["\n", "165 1\n\n171 2\n", "a;b 1\n", "165 1\n165 2\n", "-p 1\n"] {
        assert!(matches!(parse_session_ids(text), Err(SessionError::Unreadable)));
    }
    let long = format!("{} 1\n", "a".repeat(LONG_ID));
    assert!(matches!(parse_session_ids(&long), Err(SessionError::Unreadable)));
    assert!(valid_session_id(&"a".repeat(LONG_ID - 1)));
    assert!(!valid_session_id(""));
    Ok(())
}


#[test]
fn the_listing_is_capped_by_count_before_it_is_materialised() -> TestResult {
    let at_cap: String = (0..MAX_DESKTOP_SESSIONS).map(|index| format!("{index} 1000 u s t\n")).collect();
    assert_eq!(parse_session_ids(&at_cap)?.len(), MAX_DESKTOP_SESSIONS);
    let over: String = (0..OVER_SESSIONS).map(|index| format!("{index} 1000 u s t\n")).collect();
    assert!(matches!(parse_session_ids(&over), Err(SessionError::Unreadable)));
    Ok(())
}


#[test]
fn a_block_has_exactly_the_seven_properties_once() -> TestResult {
    let parsed = parse_block(BLOCK_ONE)?;
    assert_eq!(
        parsed,
        SessionFacts {
            id: "165".to_owned(),
            ..facts(UID, false, "user", false)
        }
    );
    assert_eq!(PROPERTIES.len(), BLOCK_ONE.lines().count());
    let missing = BLOCK_ONE.replace("Class=user\n", "");
    let unknown = BLOCK_ONE.replace("Class=user", "Class2=user");
    let no_equals = BLOCK_ONE.replace("Class=user", "Class");
    let repeated = format!("{BLOCK_ONE}\nId=165");
    let space = BLOCK_ONE.replace("Class=user", "Class=us er");
    let long = BLOCK_ONE.replace("Class=user", &format!("Class={}", "a".repeat(LONG_ID)));
    let blank_line = format!("{BLOCK_ONE}\n\n");
    for text in ["", &missing, &unknown, &no_equals, &repeated, &space, &long, &blank_line] {
        assert!(matches!(parse_block(text), Err(SessionError::Unreadable)), "{text:?}");
    }
    Ok(())
}


#[test]
fn blocks_must_match_the_requested_ids() -> TestResult {
    let ids = ["165".to_owned(), "171".to_owned()];
    assert_eq!(parse_blocks(SHOW_CONSOLE_AND_SSH, &ids)?.len(), PAIR);
    let swapped = ["171".to_owned(), "165".to_owned()];
    assert_eq!(parse_blocks(SHOW_CONSOLE_AND_SSH, &swapped)?.len(), PAIR);
    assert!(matches!(parse_blocks(SHOW_CONSOLE_AND_SSH, &ids[..1]), Err(SessionError::Unreadable)));
    assert!(matches!(parse_blocks(SHOW_CONSOLE, &ids), Err(SessionError::Unreadable)));
    assert!(matches!(parse_blocks(SHOW_CONSOLE, &["166".to_owned()]), Err(SessionError::Unreadable)));
    assert!(matches!(parse_blocks(BLOCK_ONE, &ids[..1]), Err(SessionError::Unreadable)));
    assert!(matches!(
        parse_blocks(&format!("{SHOW_CONSOLE}\n"), &ids[..1]),
        Err(SessionError::Unreadable)
    ));
    Ok(())
}


#[test]
fn values_are_parsed_strictly() -> TestResult {
    assert_eq!(parse_uid("1000")?, UID);
    for text in ["", "+1", "-1", "1 ", OVER_UID, "0x10"] {
        assert!(matches!(parse_uid(text), Err(SessionError::Unreadable)), "{text:?}");
    }
    assert!(parse_yes_no("yes")?);
    assert!(!parse_yes_no("no")?);
    assert!(matches!(parse_yes_no("Yes"), Err(SessionError::Unreadable)));
    assert!(valid_value("") && valid_value("lock-screen") && valid_value("a_b"));
    assert!(!valid_value("a b") && !valid_value("a=b") && !valid_value("a\n"));
    Ok(())
}


#[test]
fn the_desktop_switch_is_its_own_file_read_like_the_shell_switch() -> TestResult {
    assert_eq!(DESKTOP_SWITCH_FILE, "desktop.yaml");
    assert_ne!(DESKTOP_SWITCH_FILE, SWITCH_FILE);
    let directory = tempdir()?;
    let config = directory.path().join("settings.yaml");
    let path = desktop_switch_path(&config);
    assert_eq!(path, directory.path().join("desktop.yaml"));
    assert_ne!(path, switch_path(&config));
    let owner = rustix::process::getuid().as_raw();
    assert_eq!(read_switch(&path, owner), SwitchState::Disabled);
    fs::write(&path, ENABLED_BYTES)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE))?;
    assert_eq!(read_switch(&path, owner), SwitchState::Enabled);
    fs::write(&path, b"enabled: true # x\n")?;
    assert!(matches!(read_switch(&path, owner), SwitchState::Refused(_)));
    fs::write(&path, ENABLED_BYTES)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    assert!(matches!(read_switch(&path, owner), SwitchState::Refused(_)));
    fs::remove_file(&path)?;
    fs::write(directory.path().join("target.yaml"), ENABLED_BYTES)?;
    symlink(directory.path().join("target.yaml"), &path)?;
    assert!(matches!(read_switch(&path, owner), SwitchState::Refused(_)));
    Ok(())
}
