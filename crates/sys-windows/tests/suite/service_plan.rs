use crate::types::{ConfigChange, TestResult};
use std::sync::mpsc::channel;
use std::time::Duration;
use sys_windows::service_plan::*;
use sys_windows::types::{Ace, ControlAnswer, DirAclError, ParsedDescriptor, ServiceError, ServicePhase, ServiceSpec, StopReason};


const BOTH_ARGUMENTS: usize = 2;


const BASE: usize = 0x1000;


const BUFFER_BYTES: usize = 512;


const STRING_AT: usize = 256;


const SECOND_STRING_AT: usize = 320;


const POINTER_SIZE: usize = 8;


const OFFSET_START_TYPE: usize = 4;


const OFFSET_ERROR_CONTROL: usize = 8;


const OFFSET_PATH: usize = 16;


const OFFSET_GROUP: usize = 24;


const OFFSET_DEPENDENCIES: usize = 40;


const OFFSET_ACCOUNT: usize = 48;


const OFFSET_FAILURE_COUNT: usize = 24;


const OFFSET_FAILURE_ACTIONS: usize = 32;


const ACTION_SIZE: usize = 8;


const DEPENDENCIES_EMPTY_AT: usize = 400;


const SHORT_BUFFER_BYTES: usize = 12;


const LONE_SURROGATE: [u8; 4] = [0x00, 0xD8, 0x00, 0x00];


const TYPE_OWN_PROCESS: u32 = 0x10;


const TYPE_SHARE_PROCESS: u32 = 0x20;


const START_AUTO: u32 = 2;


const START_DEMAND: u32 = 3;


const ERROR_NONE: u32 = 0;


const ERROR_NORMAL: u32 = 1;


const SID_TYPE_UNRESTRICTED: u32 = 1;


const ONE_MINUTE_MILLIS: u32 = 60_000;


const ONE_DAY_SECONDS: u32 = 86_400;


const ENOUGH_NAME_CHARS: usize = 256;


const BEATS: u32 = 3;


const BEAT_MILLIS: u64 = 30_000;


const TWO_BEATS: u32 = 2;


const MEASURED_NAME: &str = "OstyrLong";


const FITTING_IMAGE_UNITS: usize = 4_020;


const TWENTY_MINUTES_SECONDS: u64 = 1_200;


const TWENTY_MINUTES_BEATS: u32 = 40;


const MAX_BUDGET_SECONDS: u64 = 86_400;


const LONG_NAME_UNITS: usize = 4_100;


const FIRST_CHECKPOINT: u32 = 3;


const RUNNING_CHECKPOINT: u32 = 9;


const STOPPING_CHECKPOINT: u32 = 4;


const STOPPED_CHECKPOINT: u32 = 7;


const BODY_CODE: u32 = 42;


const HUGE_ARGUMENT_UNITS: usize = 40_000;


const FAILURE_ACTION_COUNT: u32 = 3;


const EXTRA_RIGHT: u32 = 0x10_0000;


const USER_STOP: u32 = 0x20;


const USER_START: u32 = 0x10;


const USER_CONTROL: u32 = 0x100;


const CONTROL_CODES: [u32; 10] = [0, 2, 3, 6, 127, 128, 200, 255, 256, u32::MAX];


const SERVICE_EXISTS_CODES: [u32; 3] = [1073, 1078, 1072];


const NO_RIGHTS_CODES: [u32; 2] = [5, 1307];


const OTHER_CODE: u32 = 87;


const PARENT_MISSING_CODE: u32 = 3;


const ALREADY_EXISTS_CODE: u32 = 183;


const HRESULT_ACCESS_DENIED: u32 = 0x8007_0005;


const HRESULT_NOT_ACTIVE: u32 = 0x8007_0423;


const WIN32_NOT_ACTIVE: u32 = 0x423;


const HRESULT_OTHER_FACILITY: u32 = 0x8000_4005;


const ACCESS_DENIED_CODE: u32 = 5;


const MAX_CONFIG_UNITS: usize = 32_768;


const PAST_THE_CAP: usize = 2;


fn spec() -> ServiceSpec {
    ServiceSpec {
        name: "OstyrAgent".to_string(),
        executable: "C:\\Program Files\\Ostyr Agent\\agent.exe".to_string(),
        arguments: vec!["C:\\ProgramData\\Ostyr\\state".to_string(), "C:\\ProgramData\\Ostyr\\spool".to_string()],
    }
}


#[test]
fn the_stop_budget_comes_from_the_caller_and_is_bounded_by_the_heartbeat() -> TestResult {
    assert_eq!(heartbeat_beats(Duration::from_secs(TWENTY_MINUTES_SECONDS))?, TWENTY_MINUTES_BEATS);
    assert_eq!(heartbeat_beats(Duration::from_millis(1))?, 1);
    assert_eq!(heartbeat_beats(Duration::from_millis(BEAT_MILLIS + 1))?, TWO_BEATS);
    assert_eq!(heartbeat_beats(Duration::from_secs(MAX_BUDGET_SECONDS))?, MAX_STOP_HEARTBEATS);
    assert!(u64::from(MAX_STOP_HEARTBEATS) * BEAT_MILLIS / MILLIS_PER_SECOND == MAX_BUDGET_SECONDS);
    let above = heartbeat_beats(Duration::from_secs(MAX_BUDGET_SECONDS + 1));
    assert!(
        matches!(above, Err(ServiceError::BadStopBudget { max_seconds }) if max_seconds == MAX_BUDGET_SECONDS),
        "{above:?}"
    );
    assert!(matches!(heartbeat_beats(Duration::ZERO), Err(ServiceError::BadStopBudget { .. })));
    assert!(matches!(heartbeat_beats(Duration::MAX), Err(ServiceError::BadStopBudget { .. })));
    Ok(())
}


#[test]
fn an_image_path_the_read_back_buffer_cannot_hold_is_refused_by_name() -> TestResult {
    let long = ServiceSpec {
        arguments: vec![format!("C:\\{}", "a".repeat(LONG_NAME_UNITS))],
        ..spec()
    };
    let refused = image_path(&long);
    assert!(matches!(refused, Err(ServiceError::ImagePathTooLong { .. })), "{refused:?}");
    let longer_name = ServiceSpec {
        name: "n".repeat(MAX_SERVICE_NAME_CHARS),
        arguments: vec![format!("C:\\{}", "a".repeat(LONG_NAME_UNITS - MAX_SERVICE_NAME_CHARS))],
        ..spec()
    };
    assert!(matches!(image_path(&longer_name), Err(ServiceError::ImagePathTooLong { .. })));
    assert!(image_path(&spec()).is_ok());
    assert!(check_readback_size(MEASURED_NAME, &"x".repeat(FITTING_IMAGE_UNITS)).is_ok());
    assert!(check_readback_size(MEASURED_NAME, &"x".repeat(FITTING_IMAGE_UNITS + 1)).is_err());
    Ok(())
}


#[test]
fn the_heartbeat_ends_on_a_signal_a_dropped_sender_or_the_beat_cap() -> TestResult {
    let (held, receiver) = channel::<()>();
    let mut beats = 0;
    assert_eq!(heartbeat_loop(&receiver, Duration::from_millis(1), BEATS, &mut || beats += 1), BEATS);
    assert_eq!(beats, BEATS);
    held.send(())?;
    let mut none = 0;
    assert_eq!(heartbeat_loop(&receiver, Duration::from_millis(1), BEATS, &mut || none += 1), 0);
    drop(held);
    assert_eq!(heartbeat_loop(&receiver, Duration::from_millis(1), BEATS, &mut || none += 1), 0);
    assert_eq!(none, 0);
    Ok(())
}


#[test]
fn a_service_name_is_a_short_ascii_word() -> TestResult {
    assert!(validate_service_name("OstyrAgent").is_ok());
    assert!(validate_service_name("a.b_c-d").is_ok());
    assert!(validate_service_name(&"a".repeat(MAX_SERVICE_NAME_CHARS)).is_ok());
    for bad in ["", "-x", "a b", "a\\b", "a/b", "\u{e9}"] {
        assert!(matches!(validate_service_name(bad), Err(ServiceError::BadName { .. })), "{bad:?}");
    }
    assert!(validate_service_name(&"a".repeat(ENOUGH_NAME_CHARS + 1)).is_err());
    Ok(())
}


#[test]
fn only_stop_shutdown_and_interrogate_are_answered_and_every_other_code_is_refused() -> TestResult {
    assert_eq!(control_answer(CONTROL_STOP), ControlAnswer::Request(StopReason::Stop));
    assert_eq!(control_answer(CONTROL_SHUTDOWN), ControlAnswer::Request(StopReason::Shutdown));
    assert_eq!(control_answer(CONTROL_INTERROGATE), ControlAnswer::Interrogate);
    for code in CONTROL_CODES {
        let answer = control_answer(code);
        assert_eq!(answer, ControlAnswer::Unsupported, "{code}");
        assert_eq!(control_reply(answer), ERROR_CALL_NOT_IMPLEMENTED);
    }
    assert_eq!(control_reply(control_answer(CONTROL_STOP)), NO_ERROR);
    assert_eq!(control_reply(control_answer(CONTROL_SHUTDOWN)), NO_ERROR);
    assert_eq!(control_reply(control_answer(CONTROL_INTERROGATE)), NO_ERROR);
    Ok(())
}


#[test]
fn each_phase_reports_its_own_state_controls_and_codes() -> TestResult {
    let starting = status_fields(ServicePhase::Starting, FIRST_CHECKPOINT);
    assert_eq!(
        (starting.state, starting.accepted, starting.checkpoint),
        (SERVICE_START_PENDING, 0, FIRST_CHECKPOINT)
    );
    assert_eq!(starting.wait_hint, START_WAIT_HINT_MILLIS);
    let running = status_fields(ServicePhase::Running, RUNNING_CHECKPOINT);
    assert_eq!(
        (running.state, running.accepted, running.checkpoint, running.wait_hint),
        (SERVICE_RUNNING, ACCEPT_STOP | ACCEPT_SHUTDOWN, 0, 0)
    );
    let stopping = status_fields(ServicePhase::Stopping, STOPPING_CHECKPOINT);
    assert_eq!(
        (stopping.state, stopping.accepted, stopping.checkpoint),
        (SERVICE_STOP_PENDING, 0, STOPPING_CHECKPOINT)
    );
    assert_eq!(stopping.wait_hint, STOP_WAIT_HINT_MILLIS);
    let clean = status_fields(ServicePhase::Stopped(0), STOPPED_CHECKPOINT);
    assert_eq!(
        (clean.state, clean.accepted, clean.checkpoint, clean.exit_code, clean.specific_code),
        (SERVICE_STOPPED, 0, 0, 0, 0)
    );
    let failed = status_fields(ServicePhase::Stopped(BODY_CODE), STOPPED_CHECKPOINT);
    assert_eq!(
        (failed.state, failed.exit_code, failed.specific_code),
        (SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, BODY_CODE)
    );
    Ok(())
}


#[test]
fn the_checkpoint_counts_up_and_never_wraps() -> TestResult {
    assert_eq!(next_checkpoint(0), 1);
    assert_eq!(next_checkpoint(u32::MAX), u32::MAX);
    Ok(())
}


#[test]
fn an_image_field_is_an_absolute_local_path_without_percent_or_slash() -> TestResult {
    assert!(check_image_field("executable", "C:\\Program Files\\x.exe").is_ok());
    for bad in ["C:\\%TEMP%\\x.exe", "C:/dir/x.exe", "x.exe", "\\\\host\\share\\x.exe", "C:\\a\\..\\x.exe"] {
        assert!(
            matches!(check_image_field("executable", bad), Err(ServiceError::BadPath { .. })),
            "{bad:?}"
        );
    }
    Ok(())
}


#[test]
fn the_image_path_quotes_the_executable_and_each_argument() -> TestResult {
    assert_eq!(
        image_path(&spec())?,
        "\"C:\\Program Files\\Ostyr Agent\\agent.exe\" C:\\ProgramData\\Ostyr\\state C:\\ProgramData\\Ostyr\\spool"
    );
    let spaced = ServiceSpec {
        arguments: vec!["C:\\Program Data\\state".to_string()],
        ..spec()
    };
    assert_eq!(
        image_path(&spaced)?,
        "\"C:\\Program Files\\Ostyr Agent\\agent.exe\" \"C:\\Program Data\\state\""
    );
    Ok(())
}


#[test]
fn a_bad_name_executable_or_argument_refuses_the_image_path() -> TestResult {
    let named = ServiceSpec {
        name: "-x".to_string(),
        ..spec()
    };
    assert!(matches!(image_path(&named), Err(ServiceError::BadName { .. })));
    let relative = ServiceSpec {
        executable: "agent.exe".to_string(),
        ..spec()
    };
    assert!(matches!(image_path(&relative), Err(ServiceError::BadPath { .. })));
    let batch = ServiceSpec {
        executable: "C:\\x\\agent.bat".to_string(),
        ..spec()
    };
    assert!(matches!(image_path(&batch), Err(ServiceError::BadPath { reason: "not an .exe", .. })));
    let flag = ServiceSpec {
        arguments: vec!["-x".to_string()],
        ..spec()
    };
    assert!(matches!(image_path(&flag), Err(ServiceError::BadPath { .. })));
    let percent = ServiceSpec {
        arguments: vec!["C:\\%PATH%".to_string()],
        ..spec()
    };
    assert!(matches!(image_path(&percent), Err(ServiceError::BadPath { .. })));
    let long = ServiceSpec {
        arguments: vec![format!("C:\\{}", "a".repeat(HUGE_ARGUMENT_UNITS))],
        ..spec()
    };
    assert!(matches!(image_path(&long), Err(ServiceError::ImagePath(_))));
    Ok(())
}


#[test]
fn only_a_hard_disk_volume_device_is_a_local_disk() -> TestResult {
    assert!(is_local_disk_device("\\Device\\HarddiskVolume3"));
    for bad in ["\\Device\\Mup\\host\\share", "\\??\\C:\\dir", "\\Device\\LanmanRedirector\\x", ""] {
        assert!(!is_local_disk_device(bad), "{bad:?}");
    }
    Ok(())
}


#[test]
fn the_descriptor_texts_are_protected_and_name_only_the_trusted_principals() -> TestResult {
    assert_eq!(DIRECTORY_SDDL, "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    assert!(DIRECTORY_SDDL.contains("D:P("));
    assert!(EXECUTABLE_SDDL.contains("D:P("));
    assert!(EXECUTABLE_SDDL.starts_with("O:BAG:SY"));
    assert!(EXECUTABLE_SDDL.ends_with("(A;;0x1200a9;;;BU)"));
    assert!(!SERVICE_SDDL.contains(";;;BU)") && !SERVICE_SDDL.contains(";;;WD)") && !SERVICE_SDDL.contains(";;;AU)"));
    Ok(())
}


#[test]
fn the_expected_configuration_matches_itself_and_each_field_names_its_difference() -> TestResult {
    let expected = expected_config("\"C:\\x.exe\"");
    compare_config(&expected, &expected.clone())?;
    let changes: Vec<(&str, ConfigChange)> = vec![
        ("service type", Box::new(|config| config.service_type = TYPE_SHARE_PROCESS)),
        ("start type", Box::new(|config| config.start_type = START_DEMAND)),
        ("error control", Box::new(|config| config.error_control = ERROR_NONE)),
        ("image path", Box::new(|config| config.binary_path = "C:\\x.exe".to_string())),
        ("load order group", Box::new(|config| config.load_order_group = "g".to_string())),
        ("dependencies", Box::new(|config| config.has_dependencies = true)),
        ("account", Box::new(|config| config.account = "NT AUTHORITY\\LocalService".to_string())),
        ("delayed start", Box::new(|config| config.delayed_auto_start = true)),
        ("SID type", Box::new(|config| config.sid_type = SID_TYPE_UNRESTRICTED)),
        ("failure reset period", Box::new(|config| config.failure.reset_seconds = 1)),
        ("failure actions", Box::new(|config| config.failure.actions.clear())),
        ("failure non-crash flag", Box::new(|config| config.failure.on_non_crash = false)),
    ];
    for (field, change) in changes {
        let mut actual = expected.clone();
        change(&mut actual);
        let verdict = compare_config(&expected, &actual);
        assert!(
            matches!(&verdict, Err(ServiceError::Mismatch { field: named }) if named == field),
            "{field}: {verdict:?}"
        );
    }
    let mut cased = expected.clone();
    cased.account = "localsystem".to_string();
    compare_config(&expected, &cased)?;
    assert_eq!(
        (expected.service_type, expected.start_type, expected.error_control),
        (TYPE_OWN_PROCESS, START_AUTO, ERROR_NORMAL)
    );
    Ok(())
}


#[test]
fn the_failure_actions_restart_three_times_after_a_minute_and_the_last_one_repeats() -> TestResult {
    let failure = expected_failure();
    assert_eq!(failure.reset_seconds, ONE_DAY_SECONDS);
    assert!(failure.on_non_crash);
    assert_eq!(
        failure.actions,
        vec![
            (ACTION_RESTART, RESTART_DELAY_MILLIS),
            (ACTION_RESTART, RESTART_DELAY_MILLIS),
            (ACTION_RESTART, RESTART_DELAY_MILLIS),
        ]
    );
    assert!(failure
        .actions
        .iter()
        .all(|(kind, delay)| *kind == ACTION_RESTART && *delay >= ONE_MINUTE_MILLIS));
    Ok(())
}


fn descriptor_with(aces: Option<Vec<Ace>>) -> ParsedDescriptor {
    ParsedDescriptor {
        owner: "S-1-5-32-544".to_string(),
        dacl: aces,
    }
}


#[test]
fn the_service_dacl_is_compared_entry_by_entry() -> TestResult {
    compare_service_dacl(&descriptor_with(Some(expected_service_aces())))?;
    let null = compare_service_dacl(&descriptor_with(None));
    assert!(
        matches!(&null, Err(ServiceError::Mismatch { field }) if field == "service DACL (NULL)"),
        "{null:?}"
    );
    let mut short = expected_service_aces();
    short.pop();
    let counted = compare_service_dacl(&descriptor_with(Some(short)));
    assert!(
        matches!(&counted, Err(ServiceError::Mismatch { field }) if field == "service DACL entry count"),
        "{counted:?}"
    );
    for index in 0..expected_service_aces().len() {
        let mut changed = expected_service_aces();
        if let Some(ace) = changed.get_mut(index) {
            ace.mask |= EXTRA_RIGHT;
        }
        let verdict = compare_service_dacl(&descriptor_with(Some(changed)));
        let wanted = format!("service DACL entry {index}");
        assert!(
            matches!(&verdict, Err(ServiceError::Mismatch { field }) if *field == wanted),
            "{index}: {verdict:?}"
        );
    }
    Ok(())
}


#[test]
fn the_service_dacl_gives_users_no_stop_and_no_user_control() -> TestResult {
    let aces = expected_service_aces();
    for ace in aces.iter().filter(|ace| ace.sid == "S-1-5-4" || ace.sid == "S-1-5-6") {
        assert_eq!(ace.mask & (USER_STOP | USER_CONTROL | USER_START), 0, "{}", ace.sid);
    }
    assert!(aces.iter().all(|ace| ace.sid != "S-1-5-32-545" && ace.sid != "S-1-1-0"));
    Ok(())
}


fn put(buffer: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
    buffer.splice(offset..offset + bytes.len(), bytes.iter().copied());
}


fn put_text(buffer: &mut Vec<u8>, offset: usize, text: &str) {
    let bytes = text
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<u8>>();
    put(buffer, offset, &bytes);
}


fn pointer(address: usize) -> [u8; POINTER_SIZE] {
    address.to_le_bytes()
}


fn config_buffer() -> Vec<u8> {
    let mut buffer = vec![0u8; BUFFER_BYTES];
    put(&mut buffer, 0, &TYPE_OWN_PROCESS.to_le_bytes());
    put(&mut buffer, OFFSET_START_TYPE, &START_AUTO.to_le_bytes());
    put(&mut buffer, OFFSET_ERROR_CONTROL, &ERROR_NORMAL.to_le_bytes());
    put(&mut buffer, OFFSET_PATH, &pointer(BASE + STRING_AT));
    put(&mut buffer, OFFSET_ACCOUNT, &pointer(BASE + SECOND_STRING_AT));
    put_text(&mut buffer, STRING_AT, "\"C:\\x.exe\" C:\\a");
    put_text(&mut buffer, SECOND_STRING_AT, "LocalSystem");
    buffer
}


#[test]
fn a_service_config_answer_is_read_through_pointers_inside_the_buffer() -> TestResult {
    let config = parse_config(&config_buffer(), BASE)?;
    assert_eq!(
        (config.service_type, config.start_type, config.error_control),
        (TYPE_OWN_PROCESS, START_AUTO, ERROR_NORMAL)
    );
    assert_eq!(config.binary_path, "\"C:\\x.exe\" C:\\a");
    assert_eq!(config.account, "LocalSystem");
    assert_eq!(config.load_order_group, "");
    assert!(!config.has_dependencies);
    Ok(())
}


#[test]
fn dependencies_are_seen_only_when_the_list_is_not_empty() -> TestResult {
    let mut listed = config_buffer();
    put(&mut listed, OFFSET_DEPENDENCIES, &pointer(BASE + STRING_AT));
    assert!(parse_config(&listed, BASE)?.has_dependencies);
    let mut empty = config_buffer();
    put(&mut empty, OFFSET_DEPENDENCIES, &pointer(BASE + DEPENDENCIES_EMPTY_AT));
    assert!(!parse_config(&empty, BASE)?.has_dependencies);
    let mut group = config_buffer();
    put(&mut group, OFFSET_GROUP, &pointer(BASE + SECOND_STRING_AT));
    assert_eq!(parse_config(&group, BASE)?.load_order_group, "LocalSystem");
    Ok(())
}


#[test]
fn a_malformed_service_config_answer_is_refused_by_name() -> TestResult {
    let mut below = config_buffer();
    put(&mut below, OFFSET_PATH, &pointer(BASE - POINTER_SIZE));
    assert!(matches!(parse_config(&below, BASE), Err(ServiceError::Malformed { what: "image path" })));
    let mut outside = config_buffer();
    put(&mut outside, OFFSET_PATH, &pointer(BASE + BUFFER_BYTES + POINTER_SIZE));
    assert!(matches!(
        parse_config(&outside, BASE),
        Err(ServiceError::Malformed { what: "image path" })
    ));
    assert!(matches!(
        parse_config(&[0u8; OFFSET_START_TYPE], BASE),
        Err(ServiceError::Malformed { .. })
    ));
    assert!(matches!(
        parse_config(&[0u8; SHORT_BUFFER_BYTES], BASE),
        Err(ServiceError::Malformed { .. })
    ));
    let mut surrogate = config_buffer();
    put(&mut surrogate, STRING_AT, &LONE_SURROGATE);
    assert!(matches!(
        parse_config(&surrogate, BASE),
        Err(ServiceError::Malformed { what: "image path" })
    ));
    let mut unterminated = vec![0u8; STRING_AT];
    put(&mut unterminated, OFFSET_PATH, &pointer(BASE + STRING_AT));
    unterminated.extend(std::iter::repeat_n(b'a', MAX_CONFIG_UNITS + PAST_THE_CAP).flat_map(|byte| [byte, 0]));
    assert!(matches!(
        parse_config(&unterminated, BASE),
        Err(ServiceError::Malformed { what: "image path" })
    ));
    let mut deps = config_buffer();
    put(&mut deps, OFFSET_DEPENDENCIES, &pointer(BASE - POINTER_SIZE));
    assert!(matches!(parse_config(&deps, BASE), Err(ServiceError::Malformed { what: "dependencies" })));
    Ok(())
}


fn failure_buffer(count: u32, actions_at: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; BUFFER_BYTES];
    put(&mut buffer, 0, &ONE_DAY_SECONDS.to_le_bytes());
    put(&mut buffer, OFFSET_FAILURE_COUNT, &count.to_le_bytes());
    put(&mut buffer, OFFSET_FAILURE_ACTIONS, &pointer(actions_at));
    [
        (ACTION_RESTART, ONE_MINUTE_MILLIS),
        (ACTION_RESTART, ONE_MINUTE_MILLIS),
        (ACTION_RESTART, ONE_MINUTE_MILLIS),
    ]
    .iter()
    .enumerate()
    .for_each(|(index, (kind, delay))| {
        put(&mut buffer, STRING_AT + index * ACTION_SIZE, &kind.to_le_bytes());
        put(&mut buffer, STRING_AT + index * ACTION_SIZE + OFFSET_START_TYPE, &delay.to_le_bytes());
    });
    buffer
}


#[test]
fn failure_actions_are_read_from_the_array_inside_the_buffer() -> TestResult {
    let read = parse_failure_actions(&failure_buffer(FAILURE_ACTION_COUNT, BASE + STRING_AT), BASE)?;
    assert_eq!(read.reset_seconds, ONE_DAY_SECONDS);
    assert_eq!(read.actions, expected_failure().actions);
    assert!(!read.on_non_crash);
    let none = parse_failure_actions(&failure_buffer(0, 0), BASE)?;
    assert!(none.actions.is_empty());
    Ok(())
}


#[test]
fn a_malformed_failure_action_answer_is_refused_by_name() -> TestResult {
    let too_many = u32::try_from(MAX_FAILURE_ACTIONS + 1)?;
    assert!(matches!(
        parse_failure_actions(&failure_buffer(too_many, BASE + STRING_AT), BASE),
        Err(ServiceError::Malformed {
            what: "failure action count"
        })
    ));
    assert!(matches!(
        parse_failure_actions(&failure_buffer(FAILURE_ACTION_COUNT, 0), BASE),
        Err(ServiceError::Malformed { what: "failure action list" })
    ));
    assert!(matches!(
        parse_failure_actions(&failure_buffer(FAILURE_ACTION_COUNT, BASE - POINTER_SIZE), BASE),
        Err(ServiceError::Malformed { what: "failure actions" })
    ));
    assert!(matches!(
        parse_failure_actions(&failure_buffer(FAILURE_ACTION_COUNT, BASE + BUFFER_BYTES - POINTER_SIZE), BASE),
        Err(ServiceError::Malformed { what: "failure action" })
    ));
    assert!(matches!(
        parse_failure_actions(&[0u8; POINTER_SIZE], BASE),
        Err(ServiceError::Malformed { .. })
    ));
    Ok(())
}


#[test]
fn a_flag_answer_is_a_u32() -> TestResult {
    assert_eq!(parse_u32_answer(&1u32.to_le_bytes(), "flag")?, 1);
    assert!(matches!(parse_u32_answer(&[1, 0], "flag"), Err(ServiceError::Malformed { what: "flag" })));
    Ok(())
}


#[test]
fn a_win32_code_is_unwrapped_from_its_hresult_only() -> TestResult {
    assert_eq!(win32_code(HRESULT_ACCESS_DENIED), ACCESS_DENIED_CODE);
    assert_eq!(win32_code(HRESULT_NOT_ACTIVE), WIN32_NOT_ACTIVE);
    assert_eq!(win32_code(ACCESS_DENIED_CODE), ACCESS_DENIED_CODE);
    assert_eq!(win32_code(HRESULT_OTHER_FACILITY), HRESULT_OTHER_FACILITY);
    Ok(())
}


#[test]
fn registration_failures_are_named() -> TestResult {
    for code in NO_RIGHTS_CODES {
        assert!(matches!(registration_error("x", code), ServiceError::NotElevated), "{code}");
    }
    for code in SERVICE_EXISTS_CODES {
        assert!(matches!(registration_error("x", code), ServiceError::AlreadyInstalled), "{code}");
    }
    assert!(matches!(
        registration_error("op", OTHER_CODE),
        ServiceError::Windows {
            operation: "op",
            code: OTHER_CODE
        }
    ));
    Ok(())
}


#[test]
fn a_directory_creation_answer_is_new_existing_or_named() -> TestResult {
    assert!(!directory_created("C:\\d", 0)?);
    assert!(directory_created("C:\\d", ALREADY_EXISTS_CODE)?);
    assert!(matches!(directory_created("C:\\a\\d", PARENT_MISSING_CODE), Err(ServiceError::ParentMissing { path }) if path == "C:\\a\\d"));
    for code in NO_RIGHTS_CODES {
        assert!(matches!(directory_created("C:\\d", code), Err(ServiceError::NotElevated)), "{code}");
    }
    assert!(matches!(
        directory_created("C:\\d", OTHER_CODE),
        Err(ServiceError::Windows { code: OTHER_CODE, .. })
    ));
    Ok(())
}


#[test]
fn an_existing_directory_that_is_refused_is_named_and_a_new_one_keeps_the_judge_error() -> TestResult {
    let error = || DirAclError::UntrustedOwner {
        path: "C:\\d".into(),
        sid: "S-1-5-21-1".to_string(),
    };
    let existing = judge_failure(true, "C:\\d", error());
    assert!(
        matches!(&existing, ServiceError::ExistingRefused { path, reason } if path == "C:\\d" && reason.contains("S-1-5-21-1")),
        "{existing:?}"
    );
    let probe = judge_failure(
        true,
        "C:\\d",
        DirAclError::UntrustedOwner {
            path: format!("C:\\d\\{PROBE_FILE_NAME}").into(),
            sid: "S-1-5-21-1".to_string(),
        },
    );
    assert!(
        matches!(&probe, ServiceError::ExistingRefused { reason, .. } if reason.starts_with("C:\\d is owned") && !reason.contains(PROBE_FILE_NAME)),
        "{probe:?}"
    );
    assert!(matches!(
        judge_failure(false, "C:\\d", error()),
        ServiceError::Judge(DirAclError::UntrustedOwner { .. })
    ));
    Ok(())
}


#[test]
fn a_refused_executable_is_named_with_its_reason() -> TestResult {
    let refused = binary_refused("C:\\x.exe", &DirAclError::NullDacl { path: "C:\\x.exe".into() });
    assert!(
        matches!(&refused, ServiceError::BinaryRefused { path, reason } if path == "C:\\x.exe" && reason.contains("NULL DACL")),
        "{refused:?}"
    );
    Ok(())
}


#[test]
fn every_service_failure_has_a_message_and_keeps_its_cause() -> TestResult {
    let errors = [
        ServiceError::NotUnderScm,
        ServiceError::AlreadyStarted,
        ServiceError::NotElevated,
        ServiceError::AlreadyInstalled,
        ServiceError::Mismatch { field: "f".to_string() },
        ServiceError::Windows { operation: "op", code: 1 },
        ServiceError::Io {
            operation: "op",
            kind: std::io::ErrorKind::NotFound,
        },
    ];
    assert!(errors.iter().all(|error| !error.to_string().is_empty()));
    let judged = ServiceError::from(DirAclError::Malformed("x"));
    assert!(judged.to_string().contains("malformed"));
    Ok(())
}


#[test]
fn an_existing_target_is_reused_only_for_the_same_digest() -> TestResult {
    assert!(check_reuse("C:\\p.exe", b"abc", b"abc").is_ok());
    let other = check_reuse("C:\\p.exe", b"abc", b"abd");
    assert!(matches!(other, Err(ServiceError::BinaryRefused { .. })), "{other:?}");
    let shorter = check_reuse("C:\\p.exe", b"abc", b"ab");
    assert!(matches!(shorter, Err(ServiceError::BinaryRefused { .. })), "{shorter:?}");
    assert_ne!(executable_digest(b"abc"), executable_digest(b"abd"));
    Ok(())
}


const FILE_EXISTS: u32 = 80;


const ALREADY_EXISTS: u32 = 183;


const ACCESS_DENIED: u32 = 5;


const PATH_NOT_FOUND: u32 = 3;


#[test]
fn only_the_two_exists_codes_mean_an_existing_target() -> TestResult {
    assert!(target_exists(FILE_EXISTS) && target_exists(ALREADY_EXISTS));
    assert!(!target_exists(ACCESS_DENIED) && !target_exists(0) && !target_exists(PATH_NOT_FOUND));
    Ok(())
}


#[test]
fn the_service_word_is_accepted_only_as_the_exact_first_argument() -> TestResult {
    let with_word = |arguments: &[&str]| ServiceSpec {
        arguments: arguments.iter().map(|argument| argument.to_string()).collect(),
        ..spec()
    };
    assert_eq!(
        image_path(&with_word(&["service", "C:\\ProgramData\\Ostyr\\state", "C:\\ProgramData\\Ostyr\\spool"]))?,
        "\"C:\\Program Files\\Ostyr Agent\\agent.exe\" service C:\\ProgramData\\Ostyr\\state C:\\ProgramData\\Ostyr\\spool"
    );
    ["Service", "SERVICE", "servise", "service ", "\"service\"", "service\0x", "run"]
        .iter()
        .for_each(|word| {
            assert!(
                matches!(image_path(&with_word(&[word, "C:\\state"])), Err(ServiceError::BadPath { .. })),
                "{word:?}"
            )
        });
    assert!(matches!(
        image_path(&with_word(&["C:\\state", "service"])),
        Err(ServiceError::BadPath { .. })
    ));
    assert!(matches!(
        image_path(&with_word(&["service", "service"])),
        Err(ServiceError::BadPath { .. })
    ));
    assert!(matches!(image_path(&with_word(&["service", "-x"])), Err(ServiceError::BadPath { .. })));
    assert_eq!(path_arguments(&with_word(&["service", "C:\\a"]).arguments).count(), 1);
    assert_eq!(path_arguments(&with_word(&["C:\\a", "service"]).arguments).count(), BOTH_ARGUMENTS);
    Ok(())
}


#[test]
fn the_secret_file_descriptor_text_is_exact() -> TestResult {
    assert_eq!(SECRET_FILE_SDDL, "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
    Ok(())
}
