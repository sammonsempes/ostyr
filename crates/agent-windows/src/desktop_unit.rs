//! The state of the remote desktop endpoint service as the service control manager reports it: observed, never restarted.

use crate::types::ServiceReadFn;
use std::time::Duration;
use sys_windows::types::{ServiceState, SysmonReadError};
use tracing::warn;


/// The name of the endpoint service (created by the install step).
pub const ENDPOINT_SERVICE: &str = "ostyr-rd-endpoint";


/// The deadline of one service read, in seconds.
pub const READ_DEADLINE_SECONDS: u64 = 5;


/// The word of the capability in the status line.
pub const CAPABILITY_KEY: &str = "remote_desktop";


/// What the agent knows of the endpoint service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointState {
    Active,
    Inactive,
    Absent,
    Unknown,
}


/// The word reported for a state.
pub fn state_word(state: EndpointState) -> &'static str {
    match state {
        EndpointState::Active => "active",
        EndpointState::Inactive => "inactive",
        EndpointState::Absent => "absent",
        EndpointState::Unknown => "unknown",
    }
}


/// Only `Running` is active: a pending or paused service is not ready, a state the SCM adds later is unknown.
pub fn state_of_service(state: ServiceState) -> EndpointState {
    match state {
        ServiceState::Running => EndpointState::Active,
        ServiceState::Stopped
        | ServiceState::StartPending
        | ServiceState::StopPending
        | ServiceState::ContinuePending
        | ServiceState::PausePending
        | ServiceState::Paused => EndpointState::Inactive,
        ServiceState::Other(_) => EndpointState::Unknown,
    }
}


/// A missing service is absent; every other read error is unknown, never active.
pub fn state_of_error(error: &SysmonReadError) -> EndpointState {
    match error {
        SysmonReadError::NotFound { .. } => EndpointState::Absent,
        SysmonReadError::BadName { .. }
        | SysmonReadError::TooMany { .. }
        | SysmonReadError::TooLarge { .. }
        | SysmonReadError::Grew { .. }
        | SysmonReadError::BadText { .. }
        | SysmonReadError::Malformed { .. }
        | SysmonReadError::Changing { .. }
        | SysmonReadError::Timeout { .. }
        | SysmonReadError::WorkerFailed
        | SysmonReadError::Descriptor(_)
        | SysmonReadError::Windows { .. } => EndpointState::Unknown,
    }
}


/// Reads the service once through `read`, bounded by `READ_DEADLINE_SECONDS`; only the state is kept.
pub fn endpoint_state(read: ServiceReadFn) -> EndpointState {
    match read(ENDPOINT_SERVICE, Duration::from_secs(READ_DEADLINE_SECONDS)) {
        Ok(info) => state_of_service(info.state),
        Err(error) => {
            let reason = error.to_string();
            warn!(%reason, "the endpoint service state could not be read");
            state_of_error(&error)
        }
    }
}


/// The status words of the capability: `remote_desktop=<word>`.
pub fn capability_text(read: ServiceReadFn) -> String {
    format!("{CAPABILITY_KEY}={}", state_word(endpoint_state(read)))
}


/// The production reader: the SCM.
#[cfg(windows)]
pub const SERVICE_READ_FN: ServiceReadFn = sys_windows::sysmon_native::read_service;


/// The reader off Windows, where there is no service manager: the service is absent.
pub fn missing_service_read(_name: &str, _deadline: Duration) -> Result<sys_windows::types::ServiceInfo, SysmonReadError> {
    Err(SysmonReadError::NotFound { what: "service" })
}


#[cfg(not(windows))]
pub const SERVICE_READ_FN: ServiceReadFn = missing_service_read;
