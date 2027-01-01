use crate::probes::{first_missing_spawn_privilege, process_is_running};
use crate::types::TestResult;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::time::Duration;
use sys_windows::consent_launch::{launch_consent_helper, launch_consent_helper_with, no_wait_fault};
use sys_windows::consent_plan::{CONSENT_KILL_CODE, MAX_CONSENT_WAIT_MILLIS};
use sys_windows::types::{ConsentOutcome, ConsoleError};
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    CreateEventW, GetExitCodeProcess, OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};


const MINUTES: u32 = 5;


const WAIT_MILLIS: u32 = 20_000;


const SHORT_WAIT_MILLIS: u32 = 1_500;


const KILL_WATCH_MILLIS: u32 = 60_000;


const POLL_ATTEMPTS: u32 = 200;


const POLL_MILLIS: u64 = 50;


const OPEN_FAILED: u32 = 1;


const GRANT: u32 = 10;


const REFUSE: u32 = 11;


const OTHER: u32 = 12;


const HANDLE_CLOSED: u32 = 21;


const NO_FOREIGN_STANDARD_HANDLE: u32 = 30;


const VISIBLE_DESKTOP: u32 = 40;


const SPAWN_REFUSED: u32 = 50;


const NO_SUCH_SESSION: u32 = 9_999;


const REFUSED_BY_HOOK: u32 = 5;


fn helper_program() -> Result<String, Box<dyn std::error::Error>> {
    let tests = std::env::current_exe()?;
    let examples: PathBuf = tests
        .parent()
        .and_then(|deps| deps.parent())
        .ok_or("no target directory")?
        .join("examples")
        .join("consent_probe.exe");
    Ok(examples.to_string_lossy().into_owned())
}


fn own_session() -> Result<u32, Box<dyn std::error::Error>> {
    let mut session = 0;
    let process = std::process::id();
    // SAFETY: the id is this process's own and `session` is a valid out pointer.
    unsafe { ProcessIdToSessionId(process, &mut session) }.map_err(|error| error.to_string())?;
    Ok(session)
}


fn launched(requester: &str, wait: u32) -> Result<Option<ConsentOutcome>, Box<dyn std::error::Error>> {
    match first_missing_spawn_privilege()? {
        Some(name) => {
            let refused = launch_consent_helper(own_session()?, &helper_program()?, requester, MINUTES, wait);
            assert!(
                matches!(refused, Err(ConsoleError::MissingPrivilege { name: refused_name }) if refused_name == name),
                "{refused:?}"
            );
            Ok(None)
        }
        None => Ok(Some(launch_consent_helper(own_session()?, &helper_program()?, requester, MINUTES, wait)?)),
    }
}


const DEADLINE_MARKER: &str = "deadline";


const FAILED_WAIT_MARKER: &str = "failed-wait";


fn kill_code_prefix(marker: &str) -> String {
    format!("ostyr-consent-kill-{marker}-{}-", std::process::id())
}


fn kill_code_path(marker: &str, child: u32) -> PathBuf {
    std::env::temp_dir().join(format!("{}{child}.code", kill_code_prefix(marker)))
}


fn watch_exit_code(marker: &'static str, child: u32) -> Result<(), u32> {
    // SAFETY: opening by id with the two rights the watcher needs.
    let opened = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, child) }.map_err(|_| OPEN_FAILED)?;
    // SAFETY: the handle was just opened and nothing else owns it.
    let owned = unsafe { OwnedHandle::from_raw_handle(opened.0) };
    std::thread::Builder::new()
        .spawn(move || {
            // SAFETY: the handle is open and owned by this thread for the whole wait.
            let waited = unsafe { WaitForSingleObject(HANDLE(owned.as_raw_handle()), KILL_WATCH_MILLIS) };
            let mut code = 0;
            // SAFETY: the handle is open and `code` is a valid out pointer.
            let read = unsafe { GetExitCodeProcess(HANDLE(owned.as_raw_handle()), &mut code) };
            let text = if waited == WAIT_OBJECT_0 && read.is_ok() {
                code.to_string()
            } else {
                "unread".to_string()
            };
            std::fs::write(kill_code_path(marker, child), text)
        })
        .map(|_| ())
        .map_err(|_| OPEN_FAILED)
}


fn pid_in_error(child: u32) -> Result<(), u32> {
    Err(child)
}


fn wait_always_fails() -> bool {
    true
}


fn refused_by_hook(_child: u32) -> Result<(), u32> {
    Err(REFUSED_BY_HOOK)
}


fn privileged() -> Result<bool, Box<dyn std::error::Error>> {
    Ok(first_missing_spawn_privilege()?.is_none())
}


fn inheritable_event() -> Result<OwnedHandle, Box<dyn std::error::Error>> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())?,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    // SAFETY: the attributes are valid for the call; the returned handle is owned at once below.
    let created = unsafe { CreateEventW(Some(&attributes), false, false, None) }.map_err(|error| error.to_string())?;
    // SAFETY: the handle was just created and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(created.0) })
}


fn watch_deadline_code(child: u32) -> Result<(), u32> {
    watch_exit_code(DEADLINE_MARKER, child)
}


fn watch_failed_wait_code(child: u32) -> Result<(), u32> {
    watch_exit_code(FAILED_WAIT_MARKER, child)
}


fn watched_kill_code(marker: &str) -> Result<String, Box<dyn std::error::Error>> {
    let prefix = kill_code_prefix(marker);
    let found = (0..POLL_ATTEMPTS).find_map(|_| {
        std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        std::fs::read_dir(std::env::temp_dir()).ok().and_then(|entries| {
            entries
                .filter_map(Result::ok)
                .find(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
                .and_then(|entry| std::fs::read_to_string(entry.path()).ok().map(|text| (entry.path(), text)))
        })
    });
    let (path, text) = found.ok_or("the watcher never wrote the exit code")?;
    std::fs::remove_file(path)?;
    Ok(text)
}


fn gone_soon(process_id: u32) -> bool {
    (0..POLL_ATTEMPTS).any(|_| {
        std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        !process_is_running(process_id)
    })
}


#[test]
fn an_ended_helper_gives_its_exit_code_only() -> TestResult {
    for (command, code) in [("exit-10", GRANT), ("exit-11", REFUSE), ("exit-12", OTHER)] {
        if let Some(outcome) = launched(command, WAIT_MILLIS)? {
            assert_eq!(outcome, ConsentOutcome::Ended(code), "{command}");
        }
    }
    Ok(())
}


#[test]
fn a_helper_past_the_deadline_is_deadline_and_killed_with_the_fixed_code() -> TestResult {
    if privileged()? {
        let outcome = launch_consent_helper_with(
            own_session()?,
            &helper_program()?,
            "sleep",
            MINUTES,
            SHORT_WAIT_MILLIS,
            watch_deadline_code,
            no_wait_fault,
        )?;
        assert_eq!(outcome, ConsentOutcome::Deadline);
        let killed: u32 = watched_kill_code(DEADLINE_MARKER)?.parse()?;
        assert!(![GRANT, REFUSE].contains(&killed), "killed with {killed}");
        assert_eq!(killed, CONSENT_KILL_CODE);
    }
    Ok(())
}


#[test]
fn a_helper_cannot_start_a_child_process() -> TestResult {
    if let Some(outcome) = launched("spawn", WAIT_MILLIS)? {
        assert_eq!(outcome, ConsentOutcome::Ended(SPAWN_REFUSED));
    }
    Ok(())
}


#[test]
fn the_helper_holds_none_of_the_launchers_handles() -> TestResult {
    let event = inheritable_event()?;
    let requester = format!("inherit-{}", event.as_raw_handle().addr());
    if let Some(outcome) = launched(&requester, WAIT_MILLIS)? {
        assert_eq!(outcome, ConsentOutcome::Ended(HANDLE_CLOSED));
    }
    Ok(())
}


#[test]
fn no_standard_handle_of_the_launcher_reaches_the_helper() -> TestResult {
    if let Some(outcome) = launched("std", WAIT_MILLIS)? {
        assert_eq!(outcome, ConsentOutcome::Ended(NO_FOREIGN_STANDARD_HANDLE));
    }
    Ok(())
}


#[test]
fn the_helper_runs_on_the_interactive_window_station_and_desktop() -> TestResult {
    if let Some(outcome) = launched("desktop", WAIT_MILLIS)? {
        assert_eq!(outcome, ConsentOutcome::Ended(VISIBLE_DESKTOP));
    }
    Ok(())
}


#[test]
fn a_refused_hook_kills_the_child_and_refuses_the_launch() -> TestResult {
    if privileged()? {
        let refused = launch_consent_helper_with(
            own_session()?,
            &helper_program()?,
            "sleep",
            MINUTES,
            WAIT_MILLIS,
            pid_in_error,
            no_wait_fault,
        );
        let (operation, code) = match refused {
            Err(ConsoleError::Windows { operation, code }) => Ok((operation, code)),
            other => Err(format!("expected a refused assignment, got {other:?}")),
        }?;
        assert_eq!(operation, "ConsentHook");
        assert!(gone_soon(code));
        let hooked = launch_consent_helper_with(
            own_session()?,
            &helper_program()?,
            "sleep",
            MINUTES,
            WAIT_MILLIS,
            refused_by_hook,
            no_wait_fault,
        );
        assert!(matches!(hooked, Err(ConsoleError::Windows { code: REFUSED_BY_HOOK, .. })), "{hooked:?}");
    }
    Ok(())
}


#[test]
fn a_session_that_does_not_exist_is_a_named_error_and_starts_nothing() -> TestResult {
    if privileged()? {
        let refused = launch_consent_helper(NO_SUCH_SESSION, &helper_program()?, "exit-10", MINUTES, WAIT_MILLIS);
        assert!(matches!(refused, Err(ConsoleError::Windows { .. })), "{refused:?}");
    }
    Ok(())
}


#[test]
fn a_bad_wait_or_program_is_refused_before_any_token_or_process() -> TestResult {
    for wait in [0, MAX_CONSENT_WAIT_MILLIS + 1, u32::MAX] {
        let refused = launch_consent_helper(0, "C:\\missing\\helper.exe", "x", MINUTES, wait);
        assert!(matches!(refused, Err(ConsoleError::BadDeadline { .. })), "{wait}: {refused:?}");
    }
    let relative = launch_consent_helper(0, "helper.exe", "x", MINUTES, WAIT_MILLIS);
    assert!(matches!(relative, Err(ConsoleError::BadProgram(_))), "{relative:?}");
    Ok(())
}


#[test]
fn a_failed_wait_leaves_no_helper_alive() -> TestResult {
    if privileged()? {
        let refused = launch_consent_helper_with(
            own_session()?,
            &helper_program()?,
            "sleep",
            MINUTES,
            WAIT_MILLIS,
            watch_failed_wait_code,
            wait_always_fails,
        );
        assert!(
            matches!(
                refused,
                Err(ConsoleError::Windows {
                    operation: "WaitForSingleObject",
                    ..
                })
            ),
            "{refused:?}"
        );
        let killed: u32 = watched_kill_code(FAILED_WAIT_MARKER)?.parse()?;
        assert_eq!(killed, CONSENT_KILL_CODE);
    }
    Ok(())
}
