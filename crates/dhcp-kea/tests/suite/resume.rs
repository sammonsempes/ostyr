use crate::types::TestResult;
use dhcp_kea::error::KeaError;
use dhcp_kea::follow::{identity, poll, resume_follow, Counts, FollowState, Limits, MAX_BYTES_PER_POLL, MAX_LINE_BYTES};
use dhcp_kea::row::Converted;
use std::fs::{create_dir, metadata, rename, write, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::tempdir;


const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const ROW_1: &str = "10.0.0.1,aa:bb:cc:dd:ee:01,01,3600,1700003600,1,0,0,host1.example.,0,";


const ROW_2: &str = "10.0.0.2,aa:bb:cc:dd:ee:02,01,3600,1700003600,1,0,0,host2.example.,0,";


const ROW_6: &str = "10.0.0.6,aa:bb:cc:dd:ee:06,01,3600,1700003600,1,0,0,host6.example.,0,";


const OTHER_HEADER: &str = "address,hwaddr,valid_lifetime,expire,subnet_id,hostname,state";


const OTHER_ROW: &str = "10.0.0.7,aa:bb:cc:dd:ee:07,3600,1700003600,1,host7.example.,0";


const INSIDE_LINE: u64 = 3;


const INSIDE_HEADER: u64 = 5;


const HUGE_LINE: usize = 200_000;


const SMALL_BUDGET: u64 = 100_000;


const TERABYTE: u64 = 1 << 40;


const RECOVERY_START: i64 = 1_650_000_000;


const MAX_POLLS: usize = 8;


fn lines(rows: &[&str]) -> String {
    rows.iter().map(|row| format!("{row}\n")).collect()
}


fn identity_of(path: &Path) -> Result<(u64, u64), KeaError> {
    Ok(identity(&metadata(path)?))
}


fn emitted(path: &Path, state: &mut FollowState, counts: &mut Counts, limits: &Limits) -> Result<Vec<String>, KeaError> {
    let mut events: Vec<Converted> = Vec::new();
    poll(path, state, limits, counts, &mut events)?;
    Ok(events
        .iter()
        .filter_map(|found| found.event.source.as_ref().and_then(|source| source.ip.clone()))
        .collect())
}


fn several_polls(path: &Path, state: &mut FollowState, counts: &mut Counts, limits: &Limits) -> Result<Vec<String>, KeaError> {
    (0..MAX_POLLS).try_fold(Vec::new(), |mut all, _| {
        all.extend(emitted(path, state, counts, limits)?);
        Ok(all)
    })
}


fn resumed(path: &Path, who: (u64, u64), offset: u64) -> Result<FollowState, Box<dyn std::error::Error>> {
    resume_follow(path, who, offset)?.ok_or_else(|| "the file is absent".into())
}


fn two_rows(directory: &Path) -> Result<(PathBuf, u64, u64), Box<dyn std::error::Error>> {
    let path = directory.join("kea-leases4.csv");
    write(&path, lines(&[HEADER, ROW_1, ROW_2]))?;
    let header_end = lines(&[HEADER]).len() as u64;
    let after_first = lines(&[HEADER, ROW_1]).len() as u64;
    Ok((path, header_end, after_first))
}


#[test]
fn a_cursor_on_a_line_start_of_the_same_file_is_restored() -> TestResult {
    let directory = tempdir()?;
    let (path, _, after_first) = two_rows(directory.path())?;
    let mut state = resumed(&path, identity_of(&path)?, after_first)?;
    assert!(!state.cursor_reset);
    assert_eq!(state.offset, after_first);
    assert!(state.columns.is_some());
    let mut counts = Counts::default();
    assert_eq!(emitted(&path, &mut state, &mut counts, &Limits::default())?, ["10.0.0.2"]);
    Ok(())
}


#[test]
fn a_cursor_at_the_end_of_the_file_is_restored() -> TestResult {
    let directory = tempdir()?;
    let (path, _, _) = two_rows(directory.path())?;
    let length = metadata(&path)?.len();
    let state = resumed(&path, identity_of(&path)?, length)?;
    assert!(!state.cursor_reset);
    assert_eq!(state.offset, length);
    Ok(())
}


#[test]
fn a_cursor_at_the_end_of_the_header_is_restored() -> TestResult {
    let directory = tempdir()?;
    let (path, header_end, _) = two_rows(directory.path())?;
    let state = resumed(&path, identity_of(&path)?, header_end)?;
    assert!(!state.cursor_reset);
    assert_eq!(state.offset, header_end);
    Ok(())
}


fn assert_fresh(path: &Path, state: &mut FollowState, header_end: u64) -> TestResult {
    assert!(state.cursor_reset);
    assert_eq!(state.offset, header_end);
    assert!(state.columns.is_some());
    let mut counts = Counts::default();
    assert_eq!(emitted(path, state, &mut counts, &Limits::default())?, ["10.0.0.1", "10.0.0.2"]);
    Ok(())
}


#[test]
fn another_identity_gives_a_fresh_state() -> TestResult {
    let directory = tempdir()?;
    let (path, header_end, after_first) = two_rows(directory.path())?;
    let (device, inode) = identity_of(&path)?;
    let mut state = resumed(&path, (device, inode + 1), after_first)?;
    assert_fresh(&path, &mut state, header_end)
}


#[test]
fn an_offset_past_the_end_gives_a_fresh_state() -> TestResult {
    let directory = tempdir()?;
    let (path, header_end, _) = two_rows(directory.path())?;
    let length = metadata(&path)?.len();
    let mut state = resumed(&path, identity_of(&path)?, length + 1)?;
    assert_fresh(&path, &mut state, header_end)
}


#[test]
fn an_offset_inside_a_line_gives_a_fresh_state() -> TestResult {
    let directory = tempdir()?;
    let (path, header_end, _) = two_rows(directory.path())?;
    let mut state = resumed(&path, identity_of(&path)?, header_end + INSIDE_LINE)?;
    assert_fresh(&path, &mut state, header_end)
}


#[test]
fn an_offset_inside_the_header_gives_a_fresh_state() -> TestResult {
    let directory = tempdir()?;
    let (path, header_end, _) = two_rows(directory.path())?;
    let mut inside = resumed(&path, identity_of(&path)?, INSIDE_HEADER)?;
    assert_fresh(&path, &mut inside, header_end)?;
    let mut zero = resumed(&path, identity_of(&path)?, 0)?;
    assert_fresh(&path, &mut zero, header_end)
}


#[test]
fn the_header_is_read_from_the_handle_that_was_opened() -> TestResult {
    let directory = tempdir()?;
    let (path, _, after_first) = two_rows(directory.path())?;
    let original = identity_of(&path)?;
    let mut state = resumed(&path, original, after_first)?;
    let replacement = directory.path().join("replacement");
    write(&replacement, lines(&[OTHER_HEADER, OTHER_ROW]))?;
    rename(&replacement, &path)?;
    assert_eq!(state.identity, Some(original));
    let mut counts = Counts::default();
    let found = emitted(&path, &mut state, &mut counts, &Limits::default())?;
    assert_eq!(found, ["10.0.0.2", "10.0.0.7"]);
    Ok(())
}


#[test]
fn an_absent_file_gives_no_state() -> TestResult {
    let directory = tempdir()?;
    assert!(resume_follow(&directory.path().join("missing.csv"), (0, 0), 0)?.is_none());
    Ok(())
}


#[test]
fn a_file_without_a_complete_header_gives_a_fresh_unread_state() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("kea-leases4.csv");
    write(&path, HEADER)?;
    let state = resumed(&path, identity_of(&path)?, 1)?;
    assert!(state.cursor_reset);
    assert_eq!(state.offset, 0);
    assert!(state.columns.is_none());
    Ok(())
}


#[test]
fn a_header_that_cannot_be_read_is_an_error() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("kea-leases4.csv");
    write(&path, lines(&["not,a,lease,header"]))?;
    assert!(matches!(resume_follow(&path, (0, 0), 0), Err(KeaError::Header(_))));
    write(&path, lines(&[&"a".repeat(HUGE_LINE)]))?;
    assert!(matches!(resume_follow(&path, (0, 0), 0), Err(KeaError::Header(_))));
    Ok(())
}


#[test]
fn a_directory_is_not_resumed() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("kea-leases4.csv");
    create_dir(&path)?;
    assert!(matches!(resume_follow(&path, (0, 0), 0), Err(KeaError::NotRegular)));
    Ok(())
}


fn sparse(path: &Path) -> TestResult {
    write(path, lines(&[HEADER]))?;
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(TERABYTE)?;
    Ok(())
}


#[test]
fn a_terabyte_without_a_newline_is_read_in_bounded_polls() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("kea-leases4.csv");
    sparse(&path)?;
    let mut state = FollowState::default();
    let mut counts = Counts::default();
    let limits = Limits::default();
    assert!(emitted(&path, &mut state, &mut counts, &limits)?.is_empty());
    assert!(state.offset <= MAX_BYTES_PER_POLL + MAX_LINE_BYTES);
    assert!(state.skipping && state.stalled);
    assert_eq!(counts.malformed.get("line-too-long"), Some(&1));
    let first = state.offset;
    assert!(emitted(&path, &mut state, &mut counts, &limits)?.is_empty());
    assert!(state.offset > first && state.offset <= first + MAX_BYTES_PER_POLL);
    assert_eq!(counts.malformed.get("line-too-long"), Some(&1));
    Ok(())
}


#[test]
fn an_over_long_line_is_skipped_over_several_polls_then_reading_goes_on() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("kea-leases4.csv");
    write(&path, lines(&[HEADER, &"a".repeat(HUGE_LINE), ROW_1]))?;
    let limits = Limits {
        max_bytes: SMALL_BUDGET,
        ..Limits::default()
    };
    let mut state = FollowState::default();
    let mut counts = Counts::default();
    assert!(emitted(&path, &mut state, &mut counts, &limits)?.is_empty());
    assert!(state.offset <= SMALL_BUDGET && state.skipping);
    assert!(emitted(&path, &mut state, &mut counts, &limits)?.is_empty());
    assert!(state.skipping);
    assert_eq!(emitted(&path, &mut state, &mut counts, &limits)?, ["10.0.0.1"]);
    assert!(!state.skipping);
    assert_eq!(counts.malformed.get("line-too-long"), Some(&1));
    assert_eq!(state.offset, metadata(&path)?.len());
    Ok(())
}


#[test]
fn a_skip_that_reaches_the_end_of_the_file_waits_for_the_newline() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("kea-leases4.csv");
    write(&path, format!("{}{}", lines(&[HEADER]), "a".repeat(HUGE_LINE)))?;
    let mut state = FollowState::default();
    let mut counts = Counts::default();
    assert!(emitted(&path, &mut state, &mut counts, &Limits::default())?.is_empty());
    assert!(state.skipping && !state.stalled);
    assert!(emitted(&path, &mut state, &mut counts, &Limits::default())?.is_empty());
    let mut file = OpenOptions::new().append(true).open(&path)?;
    file.write_all(format!("\n{}", lines(&[ROW_1])).as_bytes())?;
    assert_eq!(emitted(&path, &mut state, &mut counts, &Limits::default())?, ["10.0.0.1"]);
    assert_eq!(counts.malformed.get("line-too-long"), Some(&1));
    Ok(())
}


#[test]
fn a_poll_that_spent_its_byte_budget_stops_and_goes_on_next_poll() -> TestResult {
    let directory = tempdir()?;
    let (path, _, _) = two_rows(directory.path())?;
    let limits = Limits {
        max_bytes: 1,
        ..Limits::default()
    };
    let mut state = FollowState::default();
    let mut counts = Counts::default();
    assert!(emitted(&path, &mut state, &mut counts, &limits)?.is_empty());
    assert!(state.stalled);
    assert_eq!(emitted(&path, &mut state, &mut counts, &limits)?, ["10.0.0.1"]);
    assert_eq!(emitted(&path, &mut state, &mut counts, &limits)?, ["10.0.0.2"]);
    Ok(())
}


#[test]
fn a_rotation_waits_for_the_old_file_to_be_skipped_to_its_end() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("kea-leases4.csv");
    write(&path, lines(&[HEADER, &"a".repeat(HUGE_LINE), ROW_1]))?;
    let limits = Limits {
        max_bytes: SMALL_BUDGET,
        ..Limits::default()
    };
    let mut state = FollowState::default();
    let mut counts = Counts::default();
    assert!(emitted(&path, &mut state, &mut counts, &limits)?.is_empty());
    rename(&path, directory.path().join("kea-leases4.csv.1"))?;
    write(&path, lines(&[HEADER, ROW_2]))?;
    assert_eq!(several_polls(&path, &mut state, &mut counts, &limits)?, ["10.0.0.1", "10.0.0.2"]);
    Ok(())
}


#[test]
fn an_over_long_line_of_the_compacted_file_is_skipped_over_several_polls() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("kea-leases4.csv");
    write(&path, lines(&[HEADER, ROW_1]))?;
    let limits = Limits {
        max_bytes: SMALL_BUDGET,
        started: RECOVERY_START,
        ..Limits::default()
    };
    let mut state = FollowState::default();
    let mut counts = Counts::default();
    assert_eq!(emitted(&path, &mut state, &mut counts, &limits)?, ["10.0.0.1"]);
    write(
        directory.path().join("kea-leases4.csv.2"),
        lines(&[HEADER, &"a".repeat(HUGE_LINE), ROW_6]),
    )?;
    assert_eq!(several_polls(&path, &mut state, &mut counts, &limits)?, ["10.0.0.6"]);
    assert_eq!(counts.malformed.get("line-too-long"), Some(&1));
    assert_eq!(counts.recovered, 1);
    Ok(())
}
