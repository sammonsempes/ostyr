use crate::probes::{create_probe_key, create_subkey, flip_value, set_binary_value};
use crate::types::{Outcomes, TestResult};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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
    let filter_list = list_loaded_filters(DEADLINE)?;
    assert!(filter_list.refused.is_empty(), "{:?}", filter_list.refused);
    let filters = &filter_list.filters;
    let found = filters
        .iter()
        .find(|filter| filter.name.eq_ignore_ascii_case(FILTER))
        .ok_or("luafv is not loaded")?;
    assert!(!found.altitude.is_empty());
    let instance_list = list_filter_instances(FILTER, DEADLINE)?;
    assert!(instance_list.refused.is_empty(), "{:?}", instance_list.refused);
    let instances = &instance_list.instances;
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


const REAL: &[u8] = b"REAL";


const FAKE: &[u8] = b"FAKE";


const GROW_SMALL_BYTES: usize = 8;


const GROW_LARGE_BYTES: usize = 4096;


const OVER_CAP_BYTES: usize = 1_048_577;


const VALUE_ENTRIES: u32 = 3;


const SUBKEY_ENTRIES: u32 = 2;


const SMALL_FILL: u8 = 1;


const LARGE_FILL: u8 = 2;


const GROW_READS: usize = 300;


const HIGH_SURROGATE: u16 = 0xD800;


const LOW_SURROGATE: u16 = 0xDC00;


const INSTANCE_NAME: &str = "Sysmon Instance";


fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}


fn run_marker() -> String {
    format!("OstyrT936BNative{}", std::process::id())
}


fn bad_value_names() -> Vec<(&'static str, Vec<u16>)> {
    vec![
        ("first", [0].into_iter().chain(units("Rules")).collect()),
        ("middle", units("Rules").into_iter().chain([0]).chain(units("hidden")).collect()),
        (
            "nulthentext",
            units("Rules").into_iter().chain([0]).chain(units("x")).chain([0]).collect(),
        ),
        ("doublenul", units("Rules").into_iter().chain([0, 0]).chain(units("x")).collect()),
        ("surrogate", units("Ru").into_iter().chain([HIGH_SURROGATE]).chain(units("les")).collect()),
    ]
}


fn bad_subkey_names() -> Vec<(&'static str, Vec<u16>)> {
    vec![
        ("first", [0].into_iter().chain(units("Inst")).collect()),
        ("middle", units(INSTANCE_NAME).into_iter().chain([0]).chain(units("x")).collect()),
        ("last", units(INSTANCE_NAME).into_iter().chain([0]).collect()),
        ("allnul", vec![0, 0]),
        ("surrogate", units("Sys").into_iter().chain([LOW_SURROGATE]).collect()),
    ]
}


#[test]
fn a_value_name_with_a_nul_is_refused_alone_and_never_a_second_real_name() -> TestResult {
    for (label, planted) in bad_value_names() {
        let key = create_probe_key(&format!("{}V{label}", run_marker())).map_err(|code| format!("create {label}: {code}"))?;
        set_binary_value(&key, &units("Rules"), REAL).map_err(|code| format!("set real {label}: {code:#x}"))?;
        set_binary_value(&key, &planted, FAKE).map_err(|code| format!("set planted {label}: {code:#x}"))?;
        set_binary_value(&key, &units("Other"), REAL).map_err(|code| format!("set other {label}: {code:#x}"))?;
        let snapshot = read_registry_key(&key.path, DEADLINE)?;
        let mut names = snapshot.values.iter().map(|value| value.name.clone()).collect::<Vec<String>>();
        names.sort();
        assert_eq!(names, ["Other", "Rules"], "{label}");
        let rules = snapshot.values.iter().find(|value| value.name == "Rules").ok_or("Rules missing")?;
        assert_eq!(rules.data, REAL, "{label}");
        assert_eq!(snapshot.refused.len(), 1, "{label}: {:?}", snapshot.refused);
        let refused = snapshot.refused.first().ok_or("no refused entry")?;
        assert_eq!(refused.what, "registry value name", "{label}");
        assert!(refused.index < VALUE_ENTRIES, "{label}: {refused:?}");
    }
    Ok(())
}


#[test]
fn a_subkey_name_with_a_nul_is_refused_alone_and_never_a_second_real_name() -> TestResult {
    for (label, planted) in bad_subkey_names() {
        let key = create_probe_key(&format!("{}K{label}", run_marker())).map_err(|code| format!("create {label}: {code}"))?;
        let _real = create_subkey(&key, &units(INSTANCE_NAME)).map_err(|code| format!("subkey real {label}: {code:#x}"))?;
        let _fake = create_subkey(&key, &planted).map_err(|code| format!("subkey planted {label}: {code:#x}"))?;
        let snapshot = read_registry_key(&key.path, DEADLINE)?;
        assert_eq!(snapshot.subkeys, [INSTANCE_NAME], "{label}");
        assert_eq!(snapshot.refused.len(), 1, "{label}: {:?}", snapshot.refused);
        let refused = snapshot.refused.first().ok_or("no refused entry")?;
        assert_eq!(refused.what, "registry subkey name", "{label}");
        assert!(refused.index < SUBKEY_ENTRIES, "{label}: {refused:?}");
    }
    Ok(())
}


fn reads_against_a_flipping_value(label: &str, large_bytes: usize) -> Result<Outcomes, Box<dyn std::error::Error>> {
    let key = create_probe_key(&format!("{}G{label}", run_marker())).map_err(|code| format!("create {label}: {code}"))?;
    set_binary_value(&key, &units("Rules"), REAL).map_err(|code| format!("set real {label}: {code:#x}"))?;
    set_binary_value(&key, &units("Plain"), FAKE).map_err(|code| format!("set plain {label}: {code:#x}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let writer_stop = Arc::clone(&stop);
    let path = key.path.clone();
    let writer = std::thread::spawn(move || {
        flip_value(
            &path,
            "Grow",
            &[SMALL_FILL; GROW_SMALL_BYTES],
            &vec![LARGE_FILL; large_bytes],
            &writer_stop,
        )
    });
    let outcomes = (0..GROW_READS)
        .map(|_| read_registry_key(&key.path, DEADLINE).map(|snapshot| snapshot.values.len()))
        .collect::<Outcomes>();
    stop.store(true, Ordering::Relaxed);
    let written = writer.join().map_err(|_| "writer thread panicked")?;
    written.map_err(|code| format!("flipper: {code:#x}"))?;
    Ok(outcomes)
}


#[test]
fn a_value_growing_during_the_read_is_retried_never_a_false_too_large() -> TestResult {
    let outcomes = reads_against_a_flipping_value("grow", GROW_LARGE_BYTES)?;
    for outcome in &outcomes {
        assert!(matches!(outcome, Ok(_) | Err(SysmonReadError::Changing { .. })), "{outcome:?}");
    }
    Ok(())
}


#[test]
fn a_value_growing_past_the_cap_is_changing_or_named_from_the_reported_size() -> TestResult {
    let outcomes = reads_against_a_flipping_value("cap", OVER_CAP_BYTES)?;
    for outcome in &outcomes {
        assert!(
            matches!(outcome, Ok(_) | Err(SysmonReadError::Changing { .. }))
                || matches!(
                    outcome,
                    Err(SysmonReadError::TooLarge {
                        what: "registry value data",
                        unit: "bytes",
                        ..
                    })
                ),
            "{outcome:?}"
        );
    }
    Ok(())
}
