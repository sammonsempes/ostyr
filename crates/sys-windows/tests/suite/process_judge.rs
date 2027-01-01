use crate::types::TestResult;
use sys_windows::process_judge::{
    agent_verdict, boot_verdict, count_omitted, creation_millis, creation_verdict, critical_verdict, failed_terminate_outcome, filetime_ticks,
    filetime_to_unix_millis, has_room, image_verdict, liveness_verdict, open_failure, outcome_code, outcome_word, pid_verdict, push_entry,
    shown_units, snapshot_name, terminated_outcome, win32_code, CRITICAL_IMAGES, FILETIME_UNIX_EPOCH, KILL_EXIT_CODE, NIL_BOOT_ID, WAIT_SIGNALLED,
    WAIT_TIMED_OUT,
};
use sys_windows::types::{KillOutcome, ProcessEntry, ProcessList};


const SYSTEM_DIRECTORY: &str = "C:\\Windows\\System32";


const WAIT_FAILED: u32 = 0xFFFF_FFFF;


const LAST_ERROR: u32 = 6;


const ACCESS_DENIED: u32 = 5;


const INVALID_PARAMETER: u32 = 87;


const SOME_PID: u32 = 1000;


const AGENT_PID: u32 = 2000;


const LINUX_BOOT_ID: &str = "3f1c2a7e-9d4b-4c55-8a10-5b6e7f8091a2";


const NINETEEN_SIXTY_NINE_TICKS: u64 = FILETIME_UNIX_EPOCH - 1;


const HRESULT_ACCESS_DENIED: i32 = 0x8007_0005_u32.cast_signed();


const HRESULT_OTHER: i32 = 0x8000_4005_u32.cast_signed();


const EXPECTED_MILLIS: u64 = 1_700_000_000_123;


const ONE_BIT: u32 = 1;


const TWO_BITS: u32 = 2;


const THREE_BITS: u32 = 3;


const SYSTEM_PID: u32 = 4;


const HIGH_PART: u32 = 1;


const LOW_PART: u32 = 2;


const HIGH_SHIFT: u32 = 32;


const TICKS_BELOW_TWO_MILLIS: u64 = 19_999;


const TICKS_OF_TWO_MILLIS: u64 = 20_000;


const TWO_MILLIS: u64 = 2;


const CRITICAL_IMAGE_COUNT: usize = 8;


const STILL_ACTIVE: u32 = 259;


const LETTER_A: u16 = 0x61;


const LETTER_B: u16 = 0x62;


const LETTER_C: u16 = 0x63;


const ESCAPE: u16 = 0x1B;


const HIGH_SURROGATE: u16 = 0xD800;


const LOW_SURROGATE: u16 = 0xDC00;


const EMOJI_HIGH: u16 = 0xD83D;


const EMOJI_LOW: u16 = 0xDE00;


const SMALL_CAP: usize = 2;


#[test]
fn a_pid_with_low_bits_set_is_invalid_and_zero_and_four_are_protected() -> TestResult {
    assert_eq!(pid_verdict(SOME_PID + ONE_BIT), Err(KillOutcome::InvalidPid));
    assert_eq!(pid_verdict(SOME_PID + TWO_BITS), Err(KillOutcome::InvalidPid));
    assert_eq!(pid_verdict(SOME_PID + THREE_BITS), Err(KillOutcome::InvalidPid));
    assert_eq!(pid_verdict(0), Err(KillOutcome::ProtectedPid));
    assert_eq!(pid_verdict(SYSTEM_PID), Err(KillOutcome::ProtectedPid));
    assert_eq!(pid_verdict(SOME_PID), Ok(()));
    Ok(())
}


#[test]
fn only_the_nil_boot_id_is_a_windows_identity() -> TestResult {
    assert_eq!(boot_verdict(NIL_BOOT_ID), Ok(()));
    assert_eq!(boot_verdict(LINUX_BOOT_ID), Err(KillOutcome::WrongPlatformIdentity));
    assert_eq!(boot_verdict(""), Err(KillOutcome::WrongPlatformIdentity));
    Ok(())
}


#[test]
fn a_win32_hresult_gives_its_win32_code_and_any_other_value_stays_whole() -> TestResult {
    assert_eq!(win32_code(HRESULT_ACCESS_DENIED), ACCESS_DENIED);
    assert_eq!(win32_code(HRESULT_OTHER), HRESULT_OTHER.cast_unsigned());
    Ok(())
}


#[test]
fn an_open_failure_is_a_named_word() -> TestResult {
    assert_eq!(open_failure(INVALID_PARAMETER), KillOutcome::NoSuchProcess);
    assert_eq!(open_failure(ACCESS_DENIED), KillOutcome::AccessDenied);
    assert_eq!(open_failure(LAST_ERROR), KillOutcome::OpenFailed(LAST_ERROR));
    Ok(())
}


#[test]
fn a_zero_wait_is_running_gone_or_failed() -> TestResult {
    assert_eq!(liveness_verdict(WAIT_TIMED_OUT, LAST_ERROR), Ok(()));
    assert_eq!(liveness_verdict(WAIT_SIGNALLED, LAST_ERROR), Err(KillOutcome::GoneBefore));
    assert_eq!(liveness_verdict(WAIT_FAILED, LAST_ERROR), Err(KillOutcome::WaitFailed(LAST_ERROR)));
    Ok(())
}


#[test]
fn a_filetime_converts_to_truncated_unix_milliseconds_and_refuses_times_before_1970() -> TestResult {
    assert_eq!(
        filetime_ticks(HIGH_PART, LOW_PART),
        (u64::from(HIGH_PART) << HIGH_SHIFT) | u64::from(LOW_PART)
    );
    assert_eq!(filetime_to_unix_millis(FILETIME_UNIX_EPOCH), Some(0));
    assert_eq!(filetime_to_unix_millis(FILETIME_UNIX_EPOCH + TICKS_BELOW_TWO_MILLIS), Some(1));
    assert_eq!(filetime_to_unix_millis(FILETIME_UNIX_EPOCH + TICKS_OF_TWO_MILLIS), Some(TWO_MILLIS));
    assert_eq!(filetime_to_unix_millis(NINETEEN_SIXTY_NINE_TICKS), None);
    assert_eq!(filetime_to_unix_millis(0), None);
    Ok(())
}


#[test]
fn a_creation_time_is_converted_or_a_query_failure() -> TestResult {
    assert_eq!(creation_millis(Ok(FILETIME_UNIX_EPOCH + TICKS_OF_TWO_MILLIS)), Ok(TWO_MILLIS));
    assert_eq!(creation_millis(Err(LAST_ERROR)), Err(KillOutcome::QueryFailed(LAST_ERROR)));
    assert_eq!(creation_millis(Ok(NINETEEN_SIXTY_NINE_TICKS)), Err(KillOutcome::QueryFailed(0)));
    Ok(())
}


#[test]
fn a_stale_creation_time_is_a_changed_process() -> TestResult {
    assert_eq!(creation_verdict(EXPECTED_MILLIS, EXPECTED_MILLIS), Ok(()));
    assert_eq!(creation_verdict(EXPECTED_MILLIS + 1, EXPECTED_MILLIS), Err(KillOutcome::ProcessChanged));
    assert_eq!(creation_verdict(EXPECTED_MILLIS - 1, EXPECTED_MILLIS), Err(KillOutcome::ProcessChanged));
    Ok(())
}


#[test]
fn only_an_explicit_false_from_the_critical_check_continues() -> TestResult {
    assert_eq!(critical_verdict(Ok(false)), Ok(()));
    assert_eq!(critical_verdict(Ok(true)), Err(KillOutcome::CriticalProcess));
    assert_eq!(critical_verdict(Err(LAST_ERROR)), Err(KillOutcome::CriticalUnknown(LAST_ERROR)));
    Ok(())
}


#[test]
fn every_critical_system_image_is_refused_whatever_its_case() -> TestResult {
    assert_eq!(CRITICAL_IMAGES.len(), CRITICAL_IMAGE_COUNT);
    assert!(CRITICAL_IMAGES.contains(&"svchost.exe"));
    for name in CRITICAL_IMAGES {
        let path = format!("C:\\Windows\\System32\\{name}");
        assert_eq!(image_verdict(Some(&path), SYSTEM_DIRECTORY), Err(KillOutcome::CriticalImage), "{path}");
        let shouted = path.to_ascii_uppercase();
        assert_eq!(
            image_verdict(Some(&shouted), SYSTEM_DIRECTORY),
            Err(KillOutcome::CriticalImage),
            "{shouted}"
        );
    }
    Ok(())
}


#[test]
fn an_unknown_or_empty_image_is_refused_and_an_ordinary_image_continues() -> TestResult {
    assert_eq!(image_verdict(None, SYSTEM_DIRECTORY), Err(KillOutcome::ImageUnknown));
    assert_eq!(image_verdict(Some(""), SYSTEM_DIRECTORY), Err(KillOutcome::ImageUnknown));
    assert_eq!(image_verdict(Some("C:\\Windows\\System32\\notepad.exe"), SYSTEM_DIRECTORY), Ok(()));
    assert_eq!(image_verdict(Some("C:\\Users\\x\\svchost.exe"), SYSTEM_DIRECTORY), Ok(()));
    assert_eq!(image_verdict(Some("C:\\Windows\\System32\\x\\svchost.exe"), SYSTEM_DIRECTORY), Ok(()));
    Ok(())
}


#[test]
fn the_agent_itself_is_refused() -> TestResult {
    assert_eq!(agent_verdict(AGENT_PID, AGENT_PID), Err(KillOutcome::AgentProcess));
    assert_eq!(agent_verdict(SOME_PID, AGENT_PID), Ok(()));
    Ok(())
}


#[test]
fn a_failed_terminate_is_an_earlier_exit_or_a_failure_with_its_code() -> TestResult {
    assert_eq!(failed_terminate_outcome(ACCESS_DENIED, WAIT_SIGNALLED), KillOutcome::ExitedBeforeKill);
    assert_eq!(
        failed_terminate_outcome(ACCESS_DENIED, WAIT_TIMED_OUT),
        KillOutcome::TerminateFailed(ACCESS_DENIED)
    );
    Ok(())
}


#[test]
fn a_kill_is_killed_only_on_a_signalled_wait() -> TestResult {
    assert_eq!(terminated_outcome(WAIT_SIGNALLED, LAST_ERROR), KillOutcome::Killed);
    assert_eq!(terminated_outcome(WAIT_TIMED_OUT, LAST_ERROR), KillOutcome::SignalledNotExited);
    assert_eq!(terminated_outcome(WAIT_FAILED, LAST_ERROR), KillOutcome::WaitFailed(LAST_ERROR));
    Ok(())
}


#[test]
fn the_kill_exit_code_is_neither_zero_nor_still_active() -> TestResult {
    assert_ne!(KILL_EXIT_CODE, 0);
    assert_ne!(KILL_EXIT_CODE, STILL_ACTIVE);
    Ok(())
}


#[test]
fn shown_text_replaces_unpaired_surrogates_and_control_characters() -> TestResult {
    let units = [LETTER_A, HIGH_SURROGATE, LETTER_B, ESCAPE, LETTER_C, LOW_SURROGATE];
    assert_eq!(shown_units(&units), "a\u{FFFD}b\u{FFFD}c\u{FFFD}");
    assert_eq!(shown_units(&[EMOJI_HIGH, EMOJI_LOW]), "\u{1F600}");
    Ok(())
}


#[test]
fn a_snapshot_name_stops_at_its_first_nul() -> TestResult {
    assert_eq!(snapshot_name(&[LETTER_A, LETTER_B, 0, LETTER_C]), "ab");
    assert_eq!(snapshot_name(&[LETTER_A, LETTER_B]), "ab");
    assert_eq!(snapshot_name(&[0]), "");
    Ok(())
}


fn row(creation: Option<u64>, image: Option<&str>) -> ProcessEntry {
    ProcessEntry {
        pid: SOME_PID,
        parent_pid: 0,
        name: "x.exe".to_string(),
        creation_millis: creation,
        image: image.map(str::to_string),
    }
}


#[test]
fn a_full_list_cuts_visibly_and_counts_unreadable_rows() -> TestResult {
    let cap = SMALL_CAP;
    let empty = ProcessList {
        entries: Vec::new(),
        omitted: 0,
        unreadable: 0,
    };
    assert!(has_room(&empty, cap));
    let one = push_entry(empty, row(None, None));
    let two = push_entry(one, row(Some(1), None));
    assert!(!has_room(&two, cap));
    let three = push_entry(two, row(None, Some("C:\\a.exe")));
    assert_eq!((three.entries.len(), three.unreadable, three.omitted), (SMALL_CAP + 1, 1, 0));
    let cut = count_omitted(count_omitted(three));
    assert_eq!(cut.omitted, SMALL_CAP);
    Ok(())
}


#[test]
fn every_outcome_has_a_fixed_word_and_the_codes_are_carried() -> TestResult {
    let words = [
        (KillOutcome::Killed, "killed", None),
        (KillOutcome::InvalidPid, "invalid_pid", None),
        (KillOutcome::ProtectedPid, "protected_pid", None),
        (KillOutcome::AgentProcess, "agent_process", None),
        (KillOutcome::WrongPlatformIdentity, "wrong_platform_identity", None),
        (KillOutcome::NoSuchProcess, "no_such_process", None),
        (KillOutcome::AccessDenied, "access_denied", None),
        (KillOutcome::OpenFailed(LAST_ERROR), "open_failed", Some(LAST_ERROR)),
        (KillOutcome::GoneBefore, "gone_before", None),
        (KillOutcome::WaitFailed(LAST_ERROR), "wait_failed", Some(LAST_ERROR)),
        (KillOutcome::QueryFailed(LAST_ERROR), "query_failed", Some(LAST_ERROR)),
        (KillOutcome::ProcessChanged, "process_changed", None),
        (KillOutcome::CriticalProcess, "critical_process", None),
        (KillOutcome::CriticalUnknown(LAST_ERROR), "critical_unknown", Some(LAST_ERROR)),
        (KillOutcome::ImageUnknown, "image_unknown", None),
        (KillOutcome::CriticalImage, "critical_image", None),
        (KillOutcome::ExitedBeforeKill, "exited_before_kill", None),
        (KillOutcome::TerminateFailed(LAST_ERROR), "terminate_failed", Some(LAST_ERROR)),
        (KillOutcome::SignalledNotExited, "signalled_not_exited", None),
    ];
    for (outcome, word, code) in words {
        assert_eq!(outcome_word(&outcome), word);
        assert_eq!(outcome_code(&outcome), code, "{word}");
    }
    Ok(())
}
