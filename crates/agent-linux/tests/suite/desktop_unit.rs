use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_linux::desktop_unit::{
    announce_desktop, capability_event, endpoint_state, parse_unit, require_active, state_word, DesktopState, ENDPOINT_UNIT, MAX_UNIT_OUTPUT_BYTES,
    PROPERTY_LIST, UNIT_DEADLINE_SECONDS,
};
use agent_linux::error::{DesktopUnitError, SensorError};
use agent_linux::model::{CommandSpec, SYSTEMCTL_PATH};
use agent_linux::types::{SpoolLock, UpdateFuture};
use agent_linux::updates::child_environment;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tempfile::tempdir;


const STAMP: &str = "2026-12-15T10:00:00Z";


const ENVELOPE_LIMIT: usize = 1_048_576;


const NOT_UTF8: &[u8; 2] = b"\xff\xfe";


const TOO_BIG: u64 = 10_485_760;


const ACTIVE: &str = "LoadState=loaded\nActiveState=active\nSubState=running\nExecMainPID=4242\n";


const INACTIVE: &str = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nExecMainPID=0\n";


const FAILED_UNIT: &str = "LoadState=loaded\nActiveState=failed\nSubState=failed\nExecMainPID=0\n";


const ACTIVE_FAILED: &str = "LoadState=loaded\nActiveState=active\nSubState=failed\nExecMainPID=0\n";


const ACTIVE_EXITED: &str = "LoadState=loaded\nActiveState=active\nSubState=exited\nExecMainPID=4242\n";


const ACTIVE_NO_PID: &str = "LoadState=loaded\nActiveState=active\nSubState=running\nExecMainPID=0\n";


const ACTIVATING: &str = "LoadState=loaded\nActiveState=activating\nSubState=start\nExecMainPID=0\n";


const ABSENT: &str = "LoadState=not-found\nActiveState=inactive\nSubState=dead\nExecMainPID=0\n";


const MASKED: &str = "LoadState=masked\nActiveState=inactive\nSubState=dead\nExecMainPID=0\n";


const EXTRA_LINE: &str = "LoadState=loaded\nActiveState=active\nSubState=running\nExecMainPID=4242\nMainPID=1\n";


const DUPLICATE_LINE: &str = "LoadState=loaded\nActiveState=active\nActiveState=active\nSubState=running\nExecMainPID=4242\n";


const TWO_LOAD_STATES: &str = "LoadState=loaded\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nExecMainPID=0\n";


const NO_LOAD_STATE: &str = "ActiveState=active\nSubState=running\nExecMainPID=4242\n";


const GARBAGE_LINE: &str = "LoadState=loaded\nActiveState=active\nSubState=running\nExecMainPID=4242\nnonsense\n";


const BAD_PID: &str = "LoadState=loaded\nActiveState=active\nSubState=running\nExecMainPID=x\n";


const BAD_STATE: &str = "LoadState=loaded\nActiveState=bogus\nSubState=running\nExecMainPID=4242\n";


const EMPTY: &str = "";


fn well_formed(spec: &CommandSpec, deadline: Duration) -> bool {
    let arguments: Vec<String> = spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect();
    spec.program.as_path() == Path::new(SYSTEMCTL_PATH)
        && arguments == ["show", "-p", PROPERTY_LIST, ENDPOINT_UNIT]
        && spec.environment == Some(child_environment())
        && spec.accepted_codes == [0]
        && spec.max_output == MAX_UNIT_OUTPUT_BYTES
        && deadline == Duration::from_secs(UNIT_DEADLINE_SECONDS)
}


fn serve(spec: CommandSpec, deadline: Duration, text: &'static str) -> UpdateFuture {
    let answer = if well_formed(&spec, deadline) {
        Ok(text.as_bytes().to_vec())
    } else {
        Err(SensorError::Exit(None))
    };
    Box::pin(async move { answer })
}


fn serve_active(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, ACTIVE)
}


fn serve_inactive(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, INACTIVE)
}


fn serve_failed_unit(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, FAILED_UNIT)
}


fn serve_active_failed(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, ACTIVE_FAILED)
}


fn serve_active_exited(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, ACTIVE_EXITED)
}


fn serve_active_no_pid(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, ACTIVE_NO_PID)
}


fn serve_activating(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, ACTIVATING)
}


fn serve_absent(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, ABSENT)
}


fn serve_masked(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, MASKED)
}


fn serve_extra_line(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, EXTRA_LINE)
}


fn serve_duplicate_line(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, DUPLICATE_LINE)
}


fn serve_two_load_states(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, TWO_LOAD_STATES)
}


fn serve_no_load_state(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, NO_LOAD_STATE)
}


fn serve_garbage_line(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, GARBAGE_LINE)
}


fn serve_bad_pid(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, BAD_PID)
}


fn serve_bad_state(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, BAD_STATE)
}


fn serve_empty(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    serve(spec, deadline, EMPTY)
}


fn serve_missing_systemctl(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Err(SensorError::Exit(None)) })
}


fn serve_oversized(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Err(SensorError::TooLarge(TOO_BIG)) })
}


fn serve_not_utf8(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Ok(NOT_UTF8.to_vec()) })
}


#[tokio::test]
async fn the_four_states_are_read_from_one_systemctl_call() -> TestResult {
    let _logs = scoped_logging();
    assert_eq!(endpoint_state(serve_active).await, DesktopState::Active);
    assert_eq!(endpoint_state(serve_inactive).await, DesktopState::Inactive);
    assert_eq!(endpoint_state(serve_absent).await, DesktopState::Absent);
    assert_eq!(endpoint_state(serve_activating).await, DesktopState::Present);
    Ok(())
}


#[tokio::test]
async fn a_stopped_or_failed_unit_is_inactive() -> TestResult {
    let _logs = scoped_logging();
    assert_eq!(endpoint_state(serve_failed_unit).await, DesktopState::Inactive);
    Ok(())
}


#[tokio::test]
async fn active_with_a_failed_sub_state_or_no_main_process_is_not_active() -> TestResult {
    let _logs = scoped_logging();
    assert_eq!(endpoint_state(serve_active_failed).await, DesktopState::Inactive);
    assert_eq!(endpoint_state(serve_active_no_pid).await, DesktopState::Inactive);
    assert_eq!(endpoint_state(serve_active_exited).await, DesktopState::Inactive);
    assert_eq!(parse_unit(ACTIVE_EXITED)?, DesktopState::Inactive);
    Ok(())
}


#[tokio::test]
async fn activating_is_present_never_active() -> TestResult {
    let _logs = scoped_logging();
    assert_ne!(endpoint_state(serve_activating).await, DesktopState::Active);
    assert_ne!(endpoint_state(serve_activating).await, DesktopState::Inactive);
    Ok(())
}


#[tokio::test]
async fn an_absent_unit_is_absent_never_inactive() -> TestResult {
    let _logs = scoped_logging();
    assert_ne!(endpoint_state(serve_absent).await, DesktopState::Inactive);
    assert_eq!(state_word(endpoint_state(serve_absent).await), "absent");
    Ok(())
}


#[tokio::test]
async fn any_parse_surprise_is_unknown_never_active() -> TestResult {
    let _logs = scoped_logging();
    assert_eq!(endpoint_state(serve_masked).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_extra_line).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_duplicate_line).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_two_load_states).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_no_load_state).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_garbage_line).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_bad_pid).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_bad_state).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_empty).await, DesktopState::Unknown);
    Ok(())
}


#[tokio::test]
async fn a_missing_systemctl_an_oversized_answer_and_bad_utf8_are_unknown() -> TestResult {
    let _logs = scoped_logging();
    assert_eq!(endpoint_state(serve_missing_systemctl).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_oversized).await, DesktopState::Unknown);
    assert_eq!(endpoint_state(serve_not_utf8).await, DesktopState::Unknown);
    Ok(())
}


#[test]
fn the_parser_names_its_refusals() -> TestResult {
    assert!(matches!(parse_unit(EMPTY), Err(DesktopUnitError::Unreadable)));
    assert!(matches!(parse_unit(MASKED), Err(DesktopUnitError::Unreadable)));
    assert_eq!(parse_unit(ACTIVE)?, DesktopState::Active);
    Ok(())
}


#[tokio::test]
async fn open_desktop_is_refused_unless_the_unit_is_active() -> TestResult {
    let _logs = scoped_logging();
    require_active(serve_active).await?;
    assert!(matches!(
        require_active(serve_inactive).await,
        Err(DesktopUnitError::NotActive("inactive"))
    ));
    assert!(matches!(
        require_active(serve_activating).await,
        Err(DesktopUnitError::NotActive("present"))
    ));
    assert!(matches!(
        require_active(serve_active_exited).await,
        Err(DesktopUnitError::NotActive("inactive"))
    ));
    assert!(matches!(require_active(serve_absent).await, Err(DesktopUnitError::NotActive("absent"))));
    assert!(matches!(require_active(serve_bad_pid).await, Err(DesktopUnitError::NotActive("unknown"))));
    Ok(())
}


#[test]
fn the_event_carries_the_state_word_only() -> TestResult {
    let event = capability_event(DesktopState::Active, STAMP);
    assert!(event.contains("\"state\":\"active\"") && event.contains("remote_desktop") && event.contains("agent.capability"));
    assert!(!event.contains("4242") && !event.contains(ENDPOINT_UNIT));
    assert!(siem_ingest::parse::check_message(event.as_bytes(), ENVELOPE_LIMIT).is_ok());
    Ok(())
}


#[tokio::test]
async fn announce_spools_one_line_with_the_state() -> TestResult {
    let _logs = scoped_logging();
    let dir = tempdir()?;
    let spool = dir.path().join("spool");
    let state = announce_desktop(serve_absent, &spool, &SpoolLock::default()).await?;
    assert_eq!(state, DesktopState::Absent);
    let text = fs::read_to_string(&spool)?;
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("\"state\":\"absent\""));
    Ok(())
}


#[tokio::test]
async fn announce_fails_when_the_spool_cannot_be_written() -> TestResult {
    let _logs = scoped_logging();
    let dir = tempdir()?;
    let spool = dir.path().join("missing-dir").join("spool");
    assert!(announce_desktop(serve_active, &spool, &SpoolLock::default()).await.is_err());
    Ok(())
}
