use crate::types::TestResult;
use std::cell::Cell;
use sys_windows::sysmon_read::{
    check_count, check_key_path, check_service_name, check_size, collect_bounded, from_bounded, is_fixed_drive, machine_from_code,
    service_state_from_code, settle, start_type_from_code, utf16_text, volume_dos_name, DRIVE_FIXED, MAX_KEY_PATH_UNITS, MAX_REGISTRY_ATTEMPTS,
    MAX_SERVICE_NAME_UNITS, MAX_VALUE_BYTES, MAX_VALUE_NAME_UNITS,
};
use sys_windows::types::{BoundedError, NativeMachine, RegistryPass, RegistryValue, ServiceState, StartType, SysmonReadError};


const GUID_PATH: &str = "\\\\?\\Volume{0b1c2d3e-0000-4000-8000-000000000001}\\";


const GUID_DOS_NAME: &str = "Volume{0b1c2d3e-0000-4000-8000-000000000001}";


const SMALL_CAP: usize = 2;


const ITEMS_CAP: usize = 3;


const TEXT_CAP: usize = 8;


const PASSES_PER_ATTEMPT: usize = 2;


const MILLIS: u64 = 7;


const HIGH_SURROGATE: u16 = 0xd800;


const FIRST_TIME: u64 = 100;


const SECOND_TIME: u64 = 200;


const THIRD_TIME: u64 = 300;


const AMD64_CODE: u16 = 0x8664;


const ARM64_CODE: u16 = 0xaa64;


const X86_CODE: u16 = 0x014c;


const UNKNOWN_MACHINE_CODE: u16 = 0x1c0;


const UNKNOWN_STATE_CODE: u32 = 99;


const SERVICE_STATE_CODES: [(u32, ServiceState); 7] = [
    (1, ServiceState::Stopped),
    (2, ServiceState::StartPending),
    (3, ServiceState::StopPending),
    (4, ServiceState::Running),
    (5, ServiceState::ContinuePending),
    (6, ServiceState::PausePending),
    (7, ServiceState::Paused),
];


const START_TYPE_CODES: [(u32, StartType); 5] = [
    (0, StartType::Boot),
    (1, StartType::System),
    (2, StartType::Auto),
    (3, StartType::Demand),
    (4, StartType::Disabled),
];


fn pass(before: u64, after: u64, marker: &str) -> RegistryPass {
    RegistryPass {
        before,
        after,
        values: vec![RegistryValue {
            name: marker.to_owned(),
            kind: 1,
            data: marker.as_bytes().to_vec(),
        }],
        subkeys: Vec::new(),
    }
}


fn run_script(script: Vec<Result<RegistryPass, SysmonReadError>>) -> (Result<RegistryPass, SysmonReadError>, usize) {
    let reads = Cell::new(0);
    let mut remaining = script.into_iter();
    let result = settle(&mut || {
        reads.set(reads.get() + 1);
        remaining.next().unwrap_or(Err(SysmonReadError::WorkerFailed))
    });
    (result, reads.get())
}


#[test]
fn service_names_follow_the_ascii_grammar() -> TestResult {
    assert!(check_service_name("SysmonDrv").is_ok());
    assert!(check_service_name("Sysmon64").is_ok());
    assert!(check_service_name("a.b_c-d").is_ok());
    assert!(check_service_name(&"a".repeat(MAX_SERVICE_NAME_UNITS)).is_ok());
    assert!(matches!(check_service_name(""), Err(SysmonReadError::BadName { .. })));
    assert!(check_service_name(&"a".repeat(MAX_SERVICE_NAME_UNITS + 1)).is_err());
    assert!(check_service_name("-x").is_err());
    assert!(check_service_name("a b").is_err());
    assert!(check_service_name("a\\b").is_err());
    assert!(check_service_name("caf\u{e9}").is_err());
    Ok(())
}


#[test]
fn key_paths_follow_the_ascii_grammar() -> TestResult {
    assert!(check_key_path("SYSTEM\\CurrentControlSet\\Services\\SysmonDrv\\Instances\\Sysmon Instance").is_ok());
    assert!(check_key_path("SYSTEM").is_ok());
    assert!(check_key_path("").is_err());
    assert!(check_key_path("a\\\\b").is_err());
    assert!(check_key_path("a\\").is_err());
    assert!(check_key_path("a\\.\\b").is_err());
    assert!(check_key_path("a\\..\\b").is_err());
    assert!(check_key_path("a\\-x").is_err());
    assert!(check_key_path("a\\ x").is_err());
    assert!(check_key_path("a/b").is_err());
    assert!(check_key_path("a\u{0}b").is_err());
    assert!(check_key_path(&"a".repeat(MAX_KEY_PATH_UNITS)).is_ok());
    assert!(check_key_path(&"a".repeat(MAX_KEY_PATH_UNITS + 1)).is_err());
    Ok(())
}


#[test]
fn counts_and_sizes_over_their_cap_are_named() -> TestResult {
    assert!(check_count(SMALL_CAP, SMALL_CAP, "things").is_ok());
    assert!(matches!(
        check_count(SMALL_CAP + 1, SMALL_CAP, "things"),
        Err(SysmonReadError::TooMany {
            what: "things",
            max: SMALL_CAP
        })
    ));
    assert!(check_size(MAX_VALUE_NAME_UNITS, MAX_VALUE_NAME_UNITS, "name").is_ok());
    assert!(matches!(
        check_size(MAX_VALUE_BYTES + 1, MAX_VALUE_BYTES, "value"),
        Err(SysmonReadError::TooLarge {
            what: "value",
            max: MAX_VALUE_BYTES
        })
    ));
    Ok(())
}


#[test]
fn a_bounded_collection_keeps_its_cap_and_its_first_error() -> TestResult {
    let ok = |value: usize| -> Result<usize, SysmonReadError> { Ok(value) };
    assert_eq!(
        collect_bounded((0..ITEMS_CAP).map(ok), ITEMS_CAP, "items")?,
        (0..ITEMS_CAP).collect::<Vec<usize>>()
    );
    assert!(matches!(
        collect_bounded((0..ITEMS_CAP + 1).map(ok), ITEMS_CAP, "items"),
        Err(SysmonReadError::TooMany {
            what: "items",
            max: ITEMS_CAP
        })
    ));
    let failing = (0..ITEMS_CAP).map(|value| if value == 1 { Err(SysmonReadError::WorkerFailed) } else { Ok(value) });
    assert!(matches!(collect_bounded(failing, ITEMS_CAP, "items"), Err(SysmonReadError::WorkerFailed)));
    Ok(())
}


#[test]
fn utf16_text_stops_at_the_first_nul_and_is_bounded() -> TestResult {
    let units = "ab".encode_utf16().chain([0]).chain("zz".encode_utf16()).collect::<Vec<u16>>();
    assert_eq!(utf16_text(&units, TEXT_CAP, "text")?, "ab");
    assert_eq!(utf16_text(&[], TEXT_CAP, "text")?, "");
    assert!(matches!(
        utf16_text(&"abc".encode_utf16().collect::<Vec<u16>>(), SMALL_CAP, "text"),
        Err(SysmonReadError::TooLarge { .. })
    ));
    assert!(matches!(
        utf16_text(&[HIGH_SURROGATE], TEXT_CAP, "text"),
        Err(SysmonReadError::BadText { what: "text" })
    ));
    Ok(())
}


#[test]
fn a_steady_key_is_accepted_after_two_equal_passes() -> TestResult {
    let (result, reads) = run_script(vec![Ok(pass(FIRST_TIME, FIRST_TIME, "a")), Ok(pass(FIRST_TIME, FIRST_TIME, "a"))]);
    assert_eq!(result?, pass(FIRST_TIME, FIRST_TIME, "a"));
    assert_eq!(reads, PASSES_PER_ATTEMPT);
    Ok(())
}


#[test]
fn a_key_time_that_moved_during_the_pass_is_never_accepted() -> TestResult {
    let moved = (0..MAX_REGISTRY_ATTEMPTS * PASSES_PER_ATTEMPT)
        .map(|_| Ok(pass(FIRST_TIME, SECOND_TIME, "a")))
        .collect();
    let (result, reads) = run_script(moved);
    assert!(matches!(result, Err(SysmonReadError::Changing { attempts }) if attempts == MAX_REGISTRY_ATTEMPTS));
    assert_eq!(reads, MAX_REGISTRY_ATTEMPTS);
    Ok(())
}


#[test]
fn two_passes_with_other_bytes_are_retried_and_a_later_steady_pair_wins() -> TestResult {
    let (result, reads) = run_script(vec![
        Ok(pass(FIRST_TIME, FIRST_TIME, "a")),
        Ok(pass(FIRST_TIME, FIRST_TIME, "b")),
        Ok(pass(SECOND_TIME, SECOND_TIME, "c")),
        Ok(pass(SECOND_TIME, SECOND_TIME, "c")),
    ]);
    assert_eq!(result?, pass(SECOND_TIME, SECOND_TIME, "c"));
    assert_eq!(reads, MAX_REGISTRY_ATTEMPTS);
    Ok(())
}


#[test]
fn a_key_that_never_repeats_is_changing() -> TestResult {
    let alternating = (0..MAX_REGISTRY_ATTEMPTS * PASSES_PER_ATTEMPT)
        .map(|index| Ok(pass(THIRD_TIME, THIRD_TIME, if index % PASSES_PER_ATTEMPT == 0 { "a" } else { "b" })))
        .collect();
    let (result, reads) = run_script(alternating);
    assert!(matches!(result, Err(SysmonReadError::Changing { .. })));
    assert_eq!(reads, MAX_REGISTRY_ATTEMPTS * PASSES_PER_ATTEMPT);
    Ok(())
}


#[test]
fn a_read_error_in_either_pass_ends_the_read() -> TestResult {
    let (first, first_reads) = run_script(vec![Err(SysmonReadError::NotFound { what: "key" })]);
    assert!(matches!(first, Err(SysmonReadError::NotFound { what: "key" })));
    assert_eq!(first_reads, 1);
    let (second, second_reads) = run_script(vec![
        Ok(pass(FIRST_TIME, FIRST_TIME, "a")),
        Err(SysmonReadError::NotFound { what: "key" }),
    ]);
    assert!(matches!(second, Err(SysmonReadError::NotFound { what: "key" })));
    assert_eq!(second_reads, PASSES_PER_ATTEMPT);
    Ok(())
}


#[test]
fn volume_paths_become_dos_device_names() -> TestResult {
    assert_eq!(volume_dos_name(GUID_PATH)?, GUID_DOS_NAME);
    for bad in [
        "Volume{0b1c}\\",
        "\\\\?\\Volume{0b1c}",
        "\\\\?\\Foo{0b1c}\\",
        "\\\\?\\Volume{0b1c\\",
        "\\\\?\\Volume{0b 1c}\\",
        "",
    ] {
        assert!(
            matches!(volume_dos_name(bad), Err(SysmonReadError::BadName { what: "volume path" })),
            "{bad}"
        );
    }
    Ok(())
}


#[test]
fn only_fixed_drives_count() -> TestResult {
    assert!(is_fixed_drive(DRIVE_FIXED));
    assert!(!is_fixed_drive(DRIVE_FIXED + 1));
    assert!(!is_fixed_drive(0));
    Ok(())
}


#[test]
fn machine_codes_map_to_named_machines() -> TestResult {
    assert_eq!(machine_from_code(AMD64_CODE), NativeMachine::Amd64);
    assert_eq!(machine_from_code(ARM64_CODE), NativeMachine::Arm64);
    assert_eq!(machine_from_code(X86_CODE), NativeMachine::X86);
    assert_eq!(machine_from_code(UNKNOWN_MACHINE_CODE), NativeMachine::Other(UNKNOWN_MACHINE_CODE));
    Ok(())
}


#[test]
fn service_codes_map_to_states_and_start_types() -> TestResult {
    SERVICE_STATE_CODES
        .iter()
        .for_each(|(code, state)| assert_eq!(service_state_from_code(*code), *state));
    START_TYPE_CODES
        .iter()
        .for_each(|(code, start)| assert_eq!(start_type_from_code(*code), *start));
    assert_eq!(service_state_from_code(UNKNOWN_STATE_CODE), ServiceState::Other(UNKNOWN_STATE_CODE));
    assert_eq!(start_type_from_code(UNKNOWN_STATE_CODE), StartType::Other(UNKNOWN_STATE_CODE));
    Ok(())
}


#[test]
fn a_bounded_failure_becomes_a_read_error() -> TestResult {
    assert!(matches!(
        from_bounded(BoundedError::Timeout { millis: MILLIS }),
        SysmonReadError::Timeout { millis: MILLIS }
    ));
    assert!(matches!(from_bounded(BoundedError::WorkerFailed), SysmonReadError::WorkerFailed));
    Ok(())
}
