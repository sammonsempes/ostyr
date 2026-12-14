use crate::types::TestResult;
#[cfg(not(windows))]
use agent_windows::desktop_unit::SERVICE_READ_FN;
use agent_windows::desktop_unit::{
    capability_text, endpoint_state, missing_service_read, state_of_error, state_of_service, state_word, EndpointState, ENDPOINT_SERVICE,
    READ_DEADLINE_SECONDS,
};
use std::time::Duration;
use sys_windows::types::{ServiceInfo, ServiceState, StartType, SysmonReadError};


const SERVICE_TYPE: u32 = 16;


const OTHER_CODE: u32 = 99;


const TIMEOUT_MILLIS: u64 = 5000;


const DENIED_CODE: u32 = 5;


fn info(state: ServiceState) -> Result<ServiceInfo, SysmonReadError> {
    Ok(ServiceInfo {
        state,
        start_type: StartType::Auto,
        service_type: SERVICE_TYPE,
        image_path: "C:\\secret\\path.exe".to_owned(),
    })
}


fn running(name: &str, deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    assert_eq!(name, ENDPOINT_SERVICE);
    assert_eq!(deadline, Duration::from_secs(READ_DEADLINE_SECONDS));
    info(ServiceState::Running)
}


fn stopped(_name: &str, _deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    info(ServiceState::Stopped)
}


fn start_pending(_name: &str, _deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    info(ServiceState::StartPending)
}


fn other(_name: &str, _deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    info(ServiceState::Other(OTHER_CODE))
}


fn timed_out(_name: &str, _deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    Err(SysmonReadError::Timeout { millis: TIMEOUT_MILLIS })
}


fn denied(_name: &str, _deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    Err(SysmonReadError::Windows {
        operation: "OpenServiceW",
        code: DENIED_CODE,
    })
}


#[test]
fn running_is_active_and_the_read_is_bounded() -> TestResult {
    assert_eq!(endpoint_state(running), EndpointState::Active);
    Ok(())
}


#[test]
fn start_pending_is_never_active() -> TestResult {
    assert_eq!(endpoint_state(start_pending), EndpointState::Inactive);
    assert_eq!(capability_text(start_pending), "remote_desktop=inactive");
    Ok(())
}


#[test]
fn every_service_state_maps_to_its_word() -> TestResult {
    let expected = [
        (ServiceState::Running, EndpointState::Active),
        (ServiceState::Stopped, EndpointState::Inactive),
        (ServiceState::StartPending, EndpointState::Inactive),
        (ServiceState::StopPending, EndpointState::Inactive),
        (ServiceState::ContinuePending, EndpointState::Inactive),
        (ServiceState::PausePending, EndpointState::Inactive),
        (ServiceState::Paused, EndpointState::Inactive),
        (ServiceState::Other(OTHER_CODE), EndpointState::Unknown),
    ];
    expected
        .iter()
        .for_each(|(state, word)| assert_eq!(state_of_service(*state), *word, "{state:?}"));
    assert_eq!(endpoint_state(stopped), EndpointState::Inactive);
    assert_eq!(endpoint_state(other), EndpointState::Unknown);
    Ok(())
}


#[test]
fn a_missing_service_is_absent_never_inactive() -> TestResult {
    assert_eq!(endpoint_state(missing_service_read), EndpointState::Absent);
    #[cfg(not(windows))]
    assert_eq!(endpoint_state(SERVICE_READ_FN), EndpointState::Absent);
    assert_eq!(capability_text(missing_service_read), "remote_desktop=absent");
    Ok(())
}


#[test]
fn a_read_error_is_unknown_never_active() -> TestResult {
    assert_eq!(endpoint_state(timed_out), EndpointState::Unknown);
    assert_eq!(endpoint_state(denied), EndpointState::Unknown);
    let errors = [
        SysmonReadError::BadName { what: "x" },
        SysmonReadError::TooMany { what: "x", max: 1 },
        SysmonReadError::TooLarge {
            what: "x",
            max: 1,
            unit: "bytes",
        },
        SysmonReadError::Grew { what: "x" },
        SysmonReadError::BadText { what: "x" },
        SysmonReadError::Malformed { what: "x" },
        SysmonReadError::Changing { attempts: 1 },
        SysmonReadError::Timeout { millis: 1 },
        SysmonReadError::WorkerFailed,
        SysmonReadError::Windows { operation: "x", code: 1 },
    ];
    errors
        .iter()
        .for_each(|error| assert_eq!(state_of_error(error), EndpointState::Unknown, "{error}"));
    assert_eq!(state_of_error(&SysmonReadError::NotFound { what: "service" }), EndpointState::Absent);
    Ok(())
}


#[test]
fn the_capability_text_holds_the_word_only() -> TestResult {
    let text = capability_text(running);
    assert_eq!(text, "remote_desktop=active");
    assert!(!text.contains("secret") && !text.contains("path"), "{text}");
    [
        (EndpointState::Active, "active"),
        (EndpointState::Inactive, "inactive"),
        (EndpointState::Absent, "absent"),
        (EndpointState::Unknown, "unknown"),
    ]
    .iter()
    .for_each(|(state, word)| assert_eq!(state_word(*state), *word));
    Ok(())
}
