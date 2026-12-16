use crate::types::TestResult;
use std::cell::Cell;
use std::path::Path;
use sys_windows::endpoint_judge::*;
use sys_windows::types::{Candidate, ImageKind, ProcessError, Tally};


const FLOOD_FACTOR: usize = 2;


const DOCUMENTED_PID_CAP: usize = 256;


const PINNED: &str = "C:\\Program Files\\Ostyr\\endpoint\\ostyr-endpoint.exe";


const OTHER_USER: &str = "S-1-5-21-1-2-3-1001";


fn system() -> Option<String> {
    Some(SYSTEM_SID.to_string())
}


fn other_user() -> Option<String> {
    Some(OTHER_USER.to_string())
}


#[test]
fn the_pinned_path_keeps_the_install_grammar() -> TestResult {
    assert_eq!(pinned_image(Path::new(PINNED))?, PINNED);
    [
        "relative\\x.exe",
        "\\\\?\\C:\\x.exe",
        "\\\\host\\share\\x.exe",
        "C:/x.exe",
        "C:\\%TEMP%\\x.exe",
        "C:\\a\\..\\x.exe",
        "",
    ]
    .iter()
    .for_each(|bad| assert!(matches!(pinned_image(Path::new(bad)), Err(ProcessError::Image(_))), "{bad}"));
    Ok(())
}


#[test]
fn the_snapshot_name_prefilter_compares_the_file_name_ignoring_ascii_case() -> TestResult {
    assert_eq!(pinned_name(PINNED), "ostyr-endpoint.exe");
    assert_eq!(pinned_name("plain.exe"), "plain.exe");
    assert!(name_matches("OSTYR-Endpoint.EXE", PINNED));
    assert!(!name_matches("ostyr-endpoint.exe.bak", PINNED));
    assert!(!name_matches("notepad.exe", PINNED));
    Ok(())
}


#[test]
fn only_the_win32_form_of_the_pinned_path_matches_ignoring_ascii_case() -> TestResult {
    assert_eq!(judge_image(Some(PINNED), PINNED), ImageKind::Pinned);
    assert_eq!(judge_image(Some(&PINNED.to_ascii_uppercase()), PINNED), ImageKind::Pinned);
    assert_eq!(judge_image(Some("C:\\Windows\\notepad.exe"), PINNED), ImageKind::Other);
    assert_eq!(
        judge_image(Some("C:\\Program Files\\Ostyr\\endpoint\\other.exe"), PINNED),
        ImageKind::Other
    );
    Ok(())
}


#[test]
fn another_form_of_the_path_is_unusable_never_a_match() -> TestResult {
    [
        "\\\\?\\C:\\Program Files\\Ostyr\\endpoint\\ostyr-endpoint.exe",
        "\\Device\\HarddiskVolume3\\Program Files\\Ostyr\\endpoint\\ostyr-endpoint.exe",
        "C:\\PROGRA~1\\Ostyr\\endpoint\\ostyr-endpoint.exe",
        "C:/Program Files/Ostyr/endpoint/ostyr-endpoint.exe",
        "ostyr-endpoint.exe",
    ]
    .iter()
    .for_each(|form| assert_eq!(judge_image(Some(form), PINNED), ImageKind::Unusable, "{form}"));
    assert_eq!(judge_image(None, PINNED), ImageKind::Unusable);
    Ok(())
}


#[test]
fn a_pinned_image_needs_a_system_token_user() -> TestResult {
    assert_eq!(decide(ImageKind::Pinned, &system), Candidate::Endpoint);
    assert_eq!(decide(ImageKind::Pinned, &other_user), Candidate::Skipped);
    assert_eq!(decide(ImageKind::Pinned, &|| None), Candidate::Skipped);
    assert_eq!(decide(ImageKind::Pinned, &|| Some("S-1-5-18-1".to_string())), Candidate::Skipped);
    Ok(())
}


#[test]
fn the_token_is_read_only_for_the_pinned_image() -> TestResult {
    let reads = Cell::new(0usize);
    let counting = || {
        reads.set(reads.get() + 1);
        system()
    };
    assert_eq!(decide(ImageKind::Other, &counting), Candidate::NotEndpoint);
    assert_eq!(decide(ImageKind::Unusable, &counting), Candidate::Skipped);
    assert_eq!(reads.get(), 0);
    assert_eq!(decide(ImageKind::Pinned, &counting), Candidate::Endpoint);
    assert_eq!(reads.get(), 1);
    Ok(())
}


#[test]
fn a_walk_over_the_row_bound_is_an_error_never_a_cut_list() -> TestResult {
    let at_bound = Tally {
        scanned: MAX_SNAPSHOT_ENTRIES - 1,
        ..Tally::default()
    };
    let last = count_row(at_bound)?;
    assert_eq!(last.scanned, MAX_SNAPSHOT_ENTRIES);
    assert!(matches!(
        count_row(last),
        Err(ProcessError::TooManyProcesses { max: MAX_SNAPSHOT_ENTRIES })
    ));
    Ok(())
}


#[test]
fn the_pids_are_kept_up_to_the_cap_and_the_next_one_is_an_error() -> TestResult {
    let full = (0..MAX_ENDPOINT_PIDS).try_fold(Tally::default(), |tally, index| {
        record(tally, u32::try_from(index).unwrap_or(0), Candidate::Endpoint)
    })?;
    assert_eq!(full.pids.len(), MAX_ENDPOINT_PIDS);
    assert!(matches!(
        record(full, 1, Candidate::Endpoint),
        Err(ProcessError::TooManyEndpoints { max: MAX_ENDPOINT_PIDS })
    ));
    Ok(())
}


#[test]
fn skipped_processes_are_counted_outside_the_cap_and_others_are_ignored() -> TestResult {
    let full = (0..MAX_ENDPOINT_PIDS).try_fold(Tally::default(), |tally, index| {
        record(tally, u32::try_from(index).unwrap_or(0), Candidate::Endpoint)
    })?;
    let flooded =
        (0..MAX_ENDPOINT_PIDS * FLOOD_FACTOR).try_fold(full, |tally, index| record(tally, u32::try_from(index).unwrap_or(0), Candidate::Skipped))?;
    assert_eq!(flooded.skipped, MAX_ENDPOINT_PIDS * FLOOD_FACTOR);
    assert_eq!(flooded.pids.len(), MAX_ENDPOINT_PIDS);
    let untouched = record(flooded.clone(), 1, Candidate::NotEndpoint)?;
    assert_eq!(untouched, flooded);
    Ok(())
}


#[test]
fn the_caps_are_the_documented_values() -> TestResult {
    assert_eq!(MAX_ENDPOINT_PIDS, DOCUMENTED_PID_CAP);
    assert_eq!(SYSTEM_SID, "S-1-5-18");
    Ok(())
}
