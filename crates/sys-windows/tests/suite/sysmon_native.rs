use crate::types::TestResult;
use std::time::Duration;
use sys_windows::sysmon_native::{list_filter_instances, list_fixed_volumes, list_loaded_filters, native_machine, read_registry_key, read_service};
use sys_windows::types::{NativeMachine, ServiceState, StartType, SysmonReadError};


const DEADLINE: Duration = Duration::from_secs(60);


const EVENT_LOG: &str = "EventLog";


const EVENT_LOG_KEY: &str = "SYSTEM\\CurrentControlSet\\Services\\EventLog";


const MISSING_SERVICE: &str = "OstyrNoSuchService";


const MISSING_KEY: &str = "SYSTEM\\CurrentControlSet\\Services\\OstyrNoSuchService";


const FILTER: &str = "luafv";


const REG_DWORD: u32 = 4;


const ADMINISTRATORS_OWNER: &str = "S-1-5-32-544";


const NEVER_LOADED_FILTER: &str = "OstyrNoSuchFilter";


#[test]
fn a_running_service_reports_state_start_type_and_raw_image_path() -> TestResult {
    let info = read_service(EVENT_LOG, DEADLINE)?;
    assert_eq!(info.state, ServiceState::Running);
    assert_eq!(info.start_type, StartType::Auto);
    assert!(info.image_path.to_ascii_lowercase().contains("svchost.exe"), "{}", info.image_path);
    Ok(())
}


#[test]
fn a_missing_service_and_a_bad_name_are_named() -> TestResult {
    assert!(matches!(
        read_service(MISSING_SERVICE, DEADLINE),
        Err(SysmonReadError::NotFound { what: "service" })
    ));
    assert!(matches!(read_service("-x", DEADLINE), Err(SysmonReadError::BadName { .. })));
    Ok(())
}


#[test]
fn a_registry_key_is_read_consistently_with_types_subkeys_and_owner() -> TestResult {
    let snapshot = read_registry_key(EVENT_LOG_KEY, DEADLINE)?;
    let start = snapshot.values.iter().find(|value| value.name == "Start").ok_or("Start value missing")?;
    assert_eq!(start.kind, REG_DWORD);
    assert!(snapshot.last_write > 0);
    assert!(snapshot.subkeys.iter().any(|name| name == "Security"), "{:?}", snapshot.subkeys);
    assert!(snapshot.descriptor.dacl.is_some());
    assert!(!snapshot.descriptor.owner.is_empty());
    assert_eq!(snapshot.descriptor.owner, ADMINISTRATORS_OWNER);
    assert_eq!(read_registry_key(EVENT_LOG_KEY, DEADLINE)?.values, snapshot.values);
    Ok(())
}


#[test]
fn a_missing_key_and_a_bad_path_are_named() -> TestResult {
    assert!(matches!(
        read_registry_key(MISSING_KEY, DEADLINE),
        Err(SysmonReadError::NotFound { what: "registry key" })
    ));
    assert!(matches!(read_registry_key("a\\..\\b", DEADLINE), Err(SysmonReadError::BadName { .. })));
    Ok(())
}


#[test]
fn the_system_volume_is_a_fixed_volume_with_a_drive_letter_and_a_device() -> TestResult {
    let volumes = list_fixed_volumes(DEADLINE)?;
    let system = volumes
        .iter()
        .find(|volume| volume.mount_points.iter().any(|mount| mount.eq_ignore_ascii_case("C:\\")))
        .ok_or("no volume mounted at C:")?;
    assert!(system.device.starts_with("\\Device\\"), "{}", system.device);
    assert!(system.guid_path.starts_with("\\\\?\\Volume{"));
    Ok(())
}


#[test]
fn the_filter_manager_lists_loaded_minifilters_with_altitudes_and_their_instances() -> TestResult {
    let filters = list_loaded_filters(DEADLINE)?;
    let found = filters
        .iter()
        .find(|filter| filter.name.eq_ignore_ascii_case(FILTER))
        .ok_or("luafv is not loaded")?;
    assert!(!found.altitude.is_empty());
    let instances = list_filter_instances(FILTER, DEADLINE)?;
    assert!(!instances.is_empty());
    assert!(instances
        .iter()
        .all(|instance| instance.filter.eq_ignore_ascii_case(FILTER) && !instance.volume_device.is_empty()));
    Ok(())
}


#[test]
fn a_filter_that_is_not_loaded_is_named_and_a_bad_name_is_refused() -> TestResult {
    assert!(matches!(
        list_filter_instances(NEVER_LOADED_FILTER, DEADLINE),
        Err(SysmonReadError::NotFound { what: "filter" })
    ));
    assert!(matches!(list_filter_instances("-x", DEADLINE), Err(SysmonReadError::BadName { .. })));
    Ok(())
}


#[test]
fn the_native_machine_is_a_known_architecture() -> TestResult {
    let machine = native_machine()?;
    assert!(
        matches!(machine, NativeMachine::Amd64 | NativeMachine::Arm64 | NativeMachine::X86),
        "{machine:?}"
    );
    Ok(())
}
