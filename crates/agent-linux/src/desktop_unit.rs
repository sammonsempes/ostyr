use crate::error::{DesktopUnitError, SensorError, SourceError};
use crate::exec_events::now_text;
use crate::model::SYSTEMCTL_PATH;
use crate::sensor::{parse_show, ActiveState};
use crate::spool::append_locked;
use crate::types::{SpoolLock, UpdateRunFn};
use crate::updates::command;
use core_audit::ecs::ECS_VERSION;
use serde_json::json;
use std::iter::once;
use std::path::Path;
use std::time::Duration;


pub const ENDPOINT_UNIT: &str = "ostyr-rd-endpoint.service";


pub const LOAD_STATE_PREFIX: &str = "LoadState=";


pub const LOAD_STATE_LOADED: &str = "loaded";


pub const LOAD_STATE_NOT_FOUND: &str = "not-found";


pub const RUNNING_SUB_STATE: &str = "running";


pub const PROPERTY_LIST: &str = "LoadState,ActiveState,SubState,ExecMainPID";


pub const UNIT_DEADLINE_SECONDS: u64 = 5;


/// Four short lines; a larger answer is `SensorError::TooLarge`.
pub const MAX_UNIT_OUTPUT_BYTES: u64 = 4096;


pub const CAPABILITY_NAME: &str = "remote_desktop";


/// What the agent knows of the endpoint unit: `Present` is a loaded unit that is neither running nor cleanly stopped (activating, reloading).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopState {
    Absent,
    Inactive,
    Present,
    Active,
    Unknown,
}


pub fn state_word(state: DesktopState) -> &'static str {
    match state {
        DesktopState::Absent => "absent",
        DesktopState::Inactive => "inactive",
        DesktopState::Present => "present",
        DesktopState::Active => "active",
        DesktopState::Unknown => "unknown",
    }
}


/// The text without its `LoadState=` line, and that line's value; zero or two such lines is `Unreadable`.
pub fn split_load_state(text: &str) -> Result<(&str, String), DesktopUnitError> {
    let (loads, rest): (Vec<&str>, Vec<&str>) = text.lines().partition(|line| line.starts_with(LOAD_STATE_PREFIX));
    match loads.as_slice() {
        [line] => Ok((line.trim_start_matches(LOAD_STATE_PREFIX), rest.join("\n"))),
        _ => Err(DesktopUnitError::Unreadable),
    }
}


/// Exactly one `LoadState`, and the other three keys through the sensor's strict parser; only a running main process is `Active`.
pub fn parse_unit(text: &str) -> Result<DesktopState, DesktopUnitError> {
    let (load, rest) = split_load_state(text)?;
    let unit = parse_show(&rest).map_err(|_| DesktopUnitError::Unreadable)?;
    match (load, unit.active) {
        (LOAD_STATE_NOT_FOUND, _) => Ok(DesktopState::Absent),
        (LOAD_STATE_LOADED, ActiveState::Active) if unit.sub_state == RUNNING_SUB_STATE && unit.pid != 0 => Ok(DesktopState::Active),
        (LOAD_STATE_LOADED, ActiveState::Active | ActiveState::Down) => Ok(DesktopState::Inactive),
        (LOAD_STATE_LOADED, ActiveState::Transitional) => Ok(DesktopState::Present),
        _ => Err(DesktopUnitError::Unreadable),
    }
}


pub async fn read_unit(run: UpdateRunFn) -> Result<DesktopState, DesktopUnitError> {
    let spec = command(SYSTEMCTL_PATH, &["show", "-p", PROPERTY_LIST, ENDPOINT_UNIT], &[0], MAX_UNIT_OUTPUT_BYTES);
    let output = run(spec, Duration::from_secs(UNIT_DEADLINE_SECONDS)).await?;
    let text = String::from_utf8(output).map_err(|error| DesktopUnitError::Command(SensorError::Utf8(error.utf8_error())))?;
    parse_unit(&text)
}


/// Any failure is logged and is `Unknown`, never `Active`.
pub async fn endpoint_state(run: UpdateRunFn) -> DesktopState {
    read_unit(run).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "the remote desktop unit state is unknown");
        DesktopState::Unknown
    })
}


/// S4C's gate: a fresh read per `OpenDesktop`; anything but `Active` is refused with the state word.
pub async fn require_active(run: UpdateRunFn) -> Result<(), DesktopUnitError> {
    match endpoint_state(run).await {
        DesktopState::Active => Ok(()),
        other => Err(DesktopUnitError::NotActive(state_word(other))),
    }
}


/// The agent-channel event (kind `agent.capability`): the state word only, no pid and no path.
pub fn capability_event(state: DesktopState, timestamp: &str) -> String {
    json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "agent.capability"},
        "agent": {"capability": {"name": CAPABILITY_NAME, "state": state_word(state)}},
    })
    .to_string()
}


/// Reads the unit once and spools one capability line; a spool failure is an error, an unreadable unit is `unknown`.
pub async fn announce_desktop(run: UpdateRunFn, spool: &Path, lock: &SpoolLock) -> Result<DesktopState, SourceError> {
    let state = endpoint_state(run).await;
    let line = capability_event(state, &now_text());
    append_locked(lock, once(Ok(line)), spool)?;
    tracing::info!(state = state_word(state), "remote desktop capability");
    Ok(state)
}
