use crate::types::TestResult;
use core_export::collector_line::{check_collector_line, CollectorKind};
use dhcp_kea::error::KeaError;
use dhcp_kea::follow::{resume_follow, FollowState};
use dhcp_kea::header::parse_header;
use dhcp_kea::row::convert_row;
use rustix::fs::{mknodat, FileType, Mode, CWD};
use site_collector::kea::{
    append_lines, commit_cursor, counts_summary, drain_pending, event_line, follow_step, kea_round, lines_of, log_counts, poll_follower,
    start_follower, start_follower_with,
};
use site_collector::kea_cursor::{cursor_of, format_cursor, head_digest, parse_cursor, read_cursor_file, same_place};
use site_collector::kea_model::{
    CursorRecord, Drain, KeaCounts, KeaIo, KeaLimits, KeaRuntime, KeaSettings, LOWEST_SINCE, MAX_OUTBOX_BYTES, SINCE_HELD_WARN_POLLS,
    SINCE_MARGIN_SECONDS,
};
use site_collector::serve_kea::{cursor_names, open_runtime, PRODUCTION_IO};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};


pub const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const PRIVATE_MODE: u32 = 0o700;


const NOW: i64 = 1_700_002_000;


const LATER: i64 = 1_700_009_000;


const OLD_CLTT: i64 = 1_699_990_000;


const NEW_CLTT: i64 = 1_700_001_900;


const LIFETIME: i64 = 3600;


const FIVE_ROWS: u8 = 5;


const THREE_ROWS: u8 = 3;


const TWO_LINES: u64 = 2;


const SPARSE_BYTES: u64 = 1 << 40;


const HOST_LABEL: usize = 63;


const ROW_SHIFT: u8 = 3;


const SECOND_ROW: u8 = 2;


const TWO: usize = 2;


const DEFAULT_INTERVAL: u64 = 10;


const POLL_LINES: usize = 1000;


const OFFSET_PAST_END: u64 = 1000;


const DIGEST_LEN: usize = 64;


const SHORT_DIGEST_LEN: usize = 63;


const PADDING: usize = 100;


const OVERSIZE: usize = 500;


const DEVICE: u64 = 1;


const INODE: u64 = 2;


const OTHER_INODE: u64 = 7;


const OFFSET: u64 = 3;


const OTHER_OFFSET: u64 = 6;


const SINCE: i64 = 4;


const OTHER_SINCE: i64 = 5;


pub struct Lab {
    pub root: TempDir,
    pub leases: PathBuf,
}


pub fn private_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_MODE))
}


pub fn lab() -> Result<Lab, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    private_directory(&root.path().join("outbox"))?;
    private_directory(&root.path().join("state"))?;
    let leases = root.path().join("kea-leases4.csv");
    Ok(Lab { root, leases })
}


pub fn lease_row(number: u8, cltt: i64, lifetime: i64) -> String {
    format!(
        "10.0.2.{number},aa:bb:cc:dd:ee:{number:02x},01,{lifetime},{},1,0,0,h{number}.example.,0,",
        cltt + lifetime
    )
}


pub fn write_leases(path: &Path, rows: &[String]) -> io::Result<()> {
    let mut file = File::create(path)?;
    writeln!(file, "{HEADER}")?;
    rows.iter().try_for_each(|row| writeln!(file, "{row}"))
}


pub fn append_rows(path: &Path, rows: &[String]) -> io::Result<()> {
    let mut file = OpenOptions::new().append(true).open(path)?;
    rows.iter().try_for_each(|row| writeln!(file, "{row}"))
}


pub fn settings_for(lab: &Lab, files: &[&Path]) -> KeaSettings {
    KeaSettings {
        tenant: "acme".to_owned(),
        lease_files: files.iter().map(|file| file.display().to_string()).collect(),
        agent_spool_file: lab.root.path().join("outbox/events").display().to_string(),
        audit_file: lab.root.path().join("audit.log").display().to_string(),
        state_dir: lab.root.path().join("state").display().to_string(),
        interval_seconds: DEFAULT_INTERVAL,
    }
}


pub fn runtime_for(lab: &Lab, now: i64) -> Result<KeaRuntime, Box<dyn std::error::Error>> {
    Ok(open_runtime(&settings_for(lab, &[&lab.leases]), now)?)
}


pub fn outbox_lines(lab: &Lab) -> Result<Vec<String>, io::Error> {
    match fs::read_to_string(lab.root.path().join("outbox/events")) {
        Ok(text) => Ok(text.lines().map(str::to_owned).collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}


pub fn cursor_path(lab: &Lab) -> PathBuf {
    lab.root.path().join("state").join(cursor_names(0).0)
}


fn rows(count: u8, cltt: i64) -> Vec<String> {
    (1..=count).map(|number| lease_row(number, cltt, LIFETIME)).collect()
}


fn failing_cursor(_dir: &site_collector::types::DirHandle, _temporary: &str, _name: &str, _text: &str) -> io::Result<()> {
    Err(io::Error::other("injected cursor failure"))
}


fn failing_append(_lines: &[String], _spool: &Path) -> io::Result<bool> {
    Err(io::Error::other("injected append failure"))
}


fn take_outbox(lab: &Lab) -> io::Result<String> {
    let path = lab.root.path().join("outbox/events");
    let text = fs::read_to_string(&path).or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Ok(String::new())
        } else {
            Err(error)
        }
    })?;
    fs::write(&path, "")?;
    Ok(text)
}


fn round(runtime: &mut KeaRuntime, now: i64) {
    kea_round(runtime, &PRODUCTION_IO, &KeaLimits::default(), now);
}


#[test]
fn a_lease_file_read_once_emits_each_row_once_and_each_line_passes_the_contract() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    round(&mut runtime, NOW);
    let lines = outbox_lines(&lab)?;
    assert_eq!(lines.len(), usize::from(THREE_ROWS));
    lines
        .iter()
        .try_for_each(|line| check_collector_line(CollectorKind::KeaLease, line.as_bytes()).map(|_| ()))?;
    assert!(cursor_path(&lab).exists());
    assert!(runtime
        .followers
        .iter()
        .all(|follower| follower.counts.processed == u64::from(THREE_ROWS)));
    log_counts(&runtime);
    assert!(runtime.followers.iter().all(|follower| counts_summary(follower).contains("appended=3")));
    Ok(())
}


#[test]
fn a_restart_resumes_at_the_cursor_without_replay() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut first = runtime_for(&lab, NOW)?;
    round(&mut first, NOW);
    let mut second = runtime_for(&lab, NOW)?;
    round(&mut second, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), usize::from(THREE_ROWS));
    append_rows(&lab.leases, &[lease_row(FIVE_ROWS, NEW_CLTT, LIFETIME)])?;
    round(&mut second, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), usize::from(THREE_ROWS) + 1);
    Ok(())
}


#[test]
fn a_crash_between_the_append_and_the_cursor_duplicates_and_never_loses() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut crashing = runtime_for(&lab, NOW)?;
    let io = KeaIo {
        append: append_lines,
        write_cursor: failing_cursor,
    };
    kea_round(&mut crashing, &io, &KeaLimits::default(), NOW);
    assert_eq!(outbox_lines(&lab)?.len(), usize::from(THREE_ROWS));
    assert!(!cursor_path(&lab).exists());
    assert!(crashing.followers.iter().all(|follower| follower.extra.cursor_failures > 0));
    let mut restarted = runtime_for(&lab, NOW)?;
    round(&mut restarted, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), usize::from(THREE_ROWS) * TWO);
    Ok(())
}


#[test]
fn a_failing_append_keeps_the_events_pending_and_writes_no_cursor() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    let io = KeaIo {
        append: failing_append,
        write_cursor: PRODUCTION_IO.write_cursor,
    };
    kea_round(&mut runtime, &io, &KeaLimits::default(), NOW);
    assert!(!cursor_path(&lab).exists());
    assert!(runtime
        .followers
        .iter()
        .all(|follower| follower.extra.append_failures > 0 && follower.pending.len() == usize::from(THREE_ROWS)));
    round(&mut runtime, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), usize::from(THREE_ROWS));
    Ok(())
}


#[test]
fn a_rotated_file_is_followed_and_its_old_rows_are_drained_first() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(SECOND_ROW, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    append_rows(&lab.leases, &[lease_row(THREE_ROWS, NEW_CLTT, LIFETIME)])?;
    fs::rename(&lab.leases, lab.root.path().join("kea-leases4.csv.1"))?;
    write_leases(&lab.leases, &[lease_row(FIVE_ROWS, NEW_CLTT, LIFETIME)])?;
    round(&mut runtime, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), usize::from(THREE_ROWS) + 1);
    Ok(())
}


#[test]
fn a_one_tebibyte_sparse_file_is_read_within_its_budget_and_counted() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    OpenOptions::new().write(true).open(&lab.leases)?.set_len(SPARSE_BYTES)?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), 1);
    assert!(runtime
        .followers
        .iter()
        .all(|follower| follower.counts.malformed.contains_key("line-too-long")));
    Ok(())
}


#[test]
fn a_symlink_and_a_fifo_at_the_lease_path_are_refused_and_counted() -> TestResult {
    let lab = lab()?;
    let target = lab.root.path().join("real.csv");
    write_leases(&target, &rows(1, NEW_CLTT))?;
    symlink(&target, &lab.leases)?;
    let mut linked = runtime_for(&lab, NOW)?;
    round(&mut linked, NOW);
    assert!(linked.followers.iter().all(|follower| follower.counts.refused > 0));
    assert!(outbox_lines(&lab)?.is_empty());
    fs::remove_file(&lab.leases)?;
    mknodat(CWD, &lab.leases, FileType::Fifo, Mode::from_raw_mode(PRIVATE_MODE), 0)?;
    let mut piped = runtime_for(&lab, NOW)?;
    round(&mut piped, NOW);
    assert!(piped.followers.iter().all(|follower| follower.counts.refused > 0));
    assert!(outbox_lines(&lab)?.is_empty());
    Ok(())
}


#[test]
fn a_bad_header_is_a_counted_read_failure() -> TestResult {
    let lab = lab()?;
    fs::write(&lab.leases, "not,a,lease,header\n")?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    assert!(runtime.followers.iter().all(|follower| follower.extra.read_failures > 0));
    Ok(())
}


#[test]
fn the_worst_case_line_passes_the_contract_and_a_refused_event_is_dropped_alone() -> TestResult {
    let columns = parse_header(HEADER)?;
    let long_label = "a".repeat(HOST_LABEL);
    let hostname = format!("{long_label}.{long_label}.{long_label}.example.");
    let row = format!("10.0.2.1,aa:bb:cc:dd:ee:01,01,3600,{},1,0,0,{hostname},0,", NEW_CLTT + LIFETIME);
    let converted = convert_row(&columns, &row)?;
    let line = event_line(&converted)?;
    check_collector_line(CollectorKind::KeaLease, line.as_bytes())?;
    let mut tampered = convert_row(&columns, &row)?;
    tampered.event.event.dataset = Some("other.dataset".to_owned());
    assert!(event_line(&tampered).is_err());
    let mut extra = KeaCounts::default();
    let kept = lines_of(&[converted, tampered], &mut extra);
    assert_eq!(kept.len(), 1);
    assert_eq!(extra.refused_contract, 1);
    Ok(())
}


#[test]
fn a_full_outbox_pauses_the_reader_and_loses_nothing() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(FIVE_ROWS, NEW_CLTT))?;
    let columns = parse_header(HEADER)?;
    let one = event_line(&convert_row(&columns, &lease_row(1, NEW_CLTT, LIFETIME))?)?.len() as u64 + 1;
    let limits = KeaLimits {
        lines_per_poll: POLL_LINES,
        batch_bytes: one as usize,
        outbox_bytes: one * TWO_LINES + one / TWO_LINES,
    };
    let mut runtime = runtime_for(&lab, NOW)?;
    kea_round(&mut runtime, &PRODUCTION_IO, &limits, NOW);
    let first = outbox_lines(&lab)?;
    assert_eq!(first.len() as u64, TWO_LINES);
    assert!(fs::metadata(lab.root.path().join("outbox/events"))?.len() <= limits.outbox_bytes);
    assert!(!cursor_path(&lab).exists());
    assert!(runtime
        .followers
        .iter()
        .all(|follower| follower.paused && follower.extra.outbox_pauses == 1));
    kea_round(&mut runtime, &PRODUCTION_IO, &limits, NOW);
    assert!(runtime.followers.iter().all(|follower| follower.extra.outbox_pauses == 1));
    fs::write(lab.root.path().join("outbox/events"), "")?;
    let mut kept = String::new();
    (0..FIVE_ROWS).try_for_each(|_| -> io::Result<()> {
        kea_round(&mut runtime, &PRODUCTION_IO, &limits, NOW);
        kept.push_str(&take_outbox(&lab)?);
        Ok(())
    })?;
    let distinct = kept
        .lines()
        .chain(first.iter().map(String::as_str))
        .collect::<std::collections::BTreeSet<&str>>();
    assert_eq!(distinct.len(), usize::from(FIVE_ROWS));
    assert!(cursor_path(&lab).exists());
    assert!(runtime.followers.iter().all(|follower| !follower.paused));
    Ok(())
}


#[test]
fn the_default_limits_hold_the_documented_bounds() -> TestResult {
    let limits = KeaLimits::default();
    assert_eq!(limits.outbox_bytes, MAX_OUTBOX_BYTES);
    assert_eq!(limits.lines_per_poll, POLL_LINES);
    Ok(())
}


#[test]
fn a_first_start_sends_every_compacted_row_and_a_rotation_since_the_cursor_replays_it_whole() -> TestResult {
    let lab = lab()?;
    let compacted = lab.root.path().join("kea-leases4.csv.2");
    write_leases(&lab.leases, &[])?;
    write_leases(&compacted, &[lease_row(1, OLD_CLTT, LIFETIME), lease_row(SECOND_ROW, NEW_CLTT, LIFETIME)])?;
    let mut first = runtime_for(&lab, NOW)?;
    assert!(first.followers.iter().all(|follower| follower.started == LOWEST_SINCE));
    round(&mut first, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), TWO);
    let stored = fs::read_to_string(cursor_path(&lab))?;
    assert!(stored.contains(&format!(" {} ", NOW - SINCE_MARGIN_SECONDS)));
    fs::remove_file(lab.root.path().join("outbox/events"))?;
    fs::rename(&lab.leases, lab.root.path().join("kea-leases4.csv.1"))?;
    write_leases(&lab.leases, &[])?;
    write_leases(&compacted, &[lease_row(1, OLD_CLTT, LIFETIME), lease_row(SECOND_ROW, NEW_CLTT, LIFETIME)])?;
    let mut later = runtime_for(&lab, LATER)?;
    assert!(later.followers.iter().all(|follower| follower.started == LOWEST_SINCE));
    round(&mut later, LATER);
    assert_eq!(outbox_lines(&lab)?.len(), TWO);
    Ok(())
}


#[test]
fn a_restart_after_a_caught_up_poll_replays_no_compacted_row_older_than_since() -> TestResult {
    let lab = lab()?;
    let compacted = lab.root.path().join("kea-leases4.csv.2");
    write_leases(&lab.leases, &[])?;
    write_leases(&compacted, &[lease_row(1, OLD_CLTT, LIFETIME), lease_row(SECOND_ROW, NEW_CLTT, LIFETIME)])?;
    let mut first = runtime_for(&lab, NOW)?;
    round(&mut first, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), TWO);
    fs::remove_file(lab.root.path().join("outbox/events"))?;
    let mut later = runtime_for(&lab, LATER)?;
    assert!(later.followers.iter().all(|follower| follower.started == NOW - SINCE_MARGIN_SECONDS));
    round(&mut later, LATER);
    let lines = outbox_lines(&lab)?;
    assert_eq!(lines.len(), 1);
    assert!(lines.iter().all(|line| line.contains("10.0.2.2")));
    Ok(())
}


const SMALL_POLL: usize = 7;


const COMPACTED_ROWS: u8 = 40;


fn small_limits() -> KeaLimits {
    KeaLimits {
        lines_per_poll: SMALL_POLL,
        ..KeaLimits::default()
    }
}


fn distinct_addresses(lines: &[String]) -> usize {
    lines
        .iter()
        .filter_map(|line| line.split("10.0.2.").nth(1))
        .filter_map(|rest| rest.split('"').next())
        .collect::<std::collections::BTreeSet<&str>>()
        .len()
}


#[test]
fn a_restart_during_a_long_compacted_pass_emits_every_row_at_least_once() -> TestResult {
    let lab = lab()?;
    let compacted = lab.root.path().join("kea-leases4.csv.2");
    write_leases(&lab.leases, &[])?;
    write_leases(&compacted, &rows(COMPACTED_ROWS, OLD_CLTT))?;
    let mut first = runtime_for(&lab, NOW)?;
    let io = PRODUCTION_IO;
    let limits = small_limits();
    first.followers.iter_mut().try_for_each(|follower| -> TestResult {
        follow_step(follower, &first.state_dir, &first.agent.spool_path, &io, &limits, NOW);
        Ok(())
    })?;
    let stored = fs::read_to_string(cursor_path(&lab))?;
    assert!(stored.contains(" 0 "));
    assert!(first.followers.iter().all(|follower| follower.extra.since_held > 0));
    let mut second = runtime_for(&lab, NOW)?;
    assert!(second.followers.iter().all(|follower| follower.started == LOWEST_SINCE));
    round(&mut second, NOW);
    assert_eq!(distinct_addresses(&outbox_lines(&lab)?), usize::from(COMPACTED_ROWS));
    Ok(())
}


#[test]
fn unread_old_rows_of_a_main_file_rotated_during_the_downtime_are_all_emitted() -> TestResult {
    let lab = lab()?;
    let compacted = lab.root.path().join("kea-leases4.csv.2");
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    let mut first = runtime_for(&lab, NOW)?;
    round(&mut first, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), 1);
    let unread = (SECOND_ROW..=FIVE_ROWS)
        .map(|number| lease_row(number, OLD_CLTT, LIFETIME))
        .collect::<Vec<String>>();
    append_rows(&lab.leases, &unread)?;
    fs::rename(&lab.leases, lab.root.path().join("kea-leases4.csv.1"))?;
    write_leases(&lab.leases, &[])?;
    write_leases(&compacted, &rows(FIVE_ROWS, OLD_CLTT))?;
    let mut second = runtime_for(&lab, LATER)?;
    round(&mut second, LATER);
    assert_eq!(distinct_addresses(&outbox_lines(&lab)?), usize::from(FIVE_ROWS));
    Ok(())
}


#[test]
fn a_follower_that_is_not_caught_up_keeps_the_started_since_and_a_lower_since_is_rewritten() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    let first = read_cursor_file(&runtime.state_dir, &cursor_names(0).0).ok_or("no cursor")?;
    assert_eq!(first.since, NOW - SINCE_MARGIN_SECONDS);
    let follower = runtime.followers.first_mut().ok_or("no follower")?;
    follower.started = LOWEST_SINCE;
    let place = follower.written.clone().ok_or("nothing written")?;
    follower.awaiting = Some(CursorRecord {
        since: LOWEST_SINCE,
        ..place
    });
    assert!(commit_cursor(follower, &runtime.state_dir, &PRODUCTION_IO));
    let lowered = read_cursor_file(&runtime.state_dir, &cursor_names(0).0).ok_or("no cursor")?;
    assert_eq!(lowered.since, LOWEST_SINCE);
    assert_eq!(lowered.offset, first.offset);
    Ok(())
}


#[test]
fn a_cursor_at_the_same_place_is_refreshed_only_once_since_moved_by_a_margin() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    let follower = runtime.followers.first_mut().ok_or("no follower")?;
    let place = follower.written.clone().ok_or("nothing written")?;
    [
        (SINCE_MARGIN_SECONDS - 1, place.since),
        (SINCE_MARGIN_SECONDS, place.since + SINCE_MARGIN_SECONDS),
    ]
    .iter()
    .try_for_each(|(step, expected)| -> TestResult {
        follower.awaiting = Some(CursorRecord {
            since: place.since + step,
            ..place.clone()
        });
        assert!(commit_cursor(follower, &runtime.state_dir, &PRODUCTION_IO));
        let stored = read_cursor_file(&runtime.state_dir, &cursor_names(0).0).ok_or("no cursor")?;
        assert_eq!(stored.since, *expected);
        Ok(())
    })?;
    Ok(())
}


#[test]
fn a_first_start_cursor_round_trips_without_a_malformed_warning() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &[])?;
    write_leases(&lab.root.path().join("kea-leases4.csv.2"), &rows(COMPACTED_ROWS, OLD_CLTT))?;
    let mut first = runtime_for(&lab, NOW)?;
    let io = PRODUCTION_IO;
    let limits = small_limits();
    first.followers.iter_mut().for_each(|follower| {
        follow_step(follower, &first.state_dir, &first.agent.spool_path, &io, &limits, NOW);
    });
    let record = read_cursor_file(&first.state_dir, &cursor_names(0).0).ok_or("the first-start cursor is not read back")?;
    assert_eq!(record.since, LOWEST_SINCE);
    Ok(())
}


#[test]
fn an_absent_file_or_a_failed_poll_after_a_caught_up_poll_does_not_advance_since() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    let follower = runtime.followers.first_mut().ok_or("no follower")?;
    assert!(follower.state.caught_up);
    follower.started = LOWEST_SINCE;
    fs::remove_file(&lab.leases)?;
    poll_follower(follower, &KeaLimits::default(), LATER);
    assert!(!follower.state.caught_up);
    assert_eq!(follower.awaiting.as_ref().map(|record| record.since), Some(LOWEST_SINCE));
    symlink(lab.root.path().join("outbox"), &lab.leases)?;
    poll_follower(follower, &KeaLimits::default(), LATER);
    assert_eq!(follower.awaiting.as_ref().map(|record| record.since), Some(LOWEST_SINCE));
    Ok(())
}


#[test]
fn the_hold_is_counted_warned_once_and_released_when_the_follower_catches_up() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    let follower = runtime.followers.first_mut().ok_or("no follower")?;
    follower.held_polls = SINCE_HELD_WARN_POLLS;
    fs::remove_file(&lab.leases)?;
    poll_follower(follower, &KeaLimits::default(), NOW);
    assert!(follower.held_warned);
    poll_follower(follower, &KeaLimits::default(), NOW);
    assert_eq!(follower.extra.since_held, TWO as u64);
    assert!(counts_summary(follower).contains("since_held=2"));
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    poll_follower(follower, &KeaLimits::default(), NOW);
    poll_follower(follower, &KeaLimits::default(), NOW);
    assert!(!follower.held_warned);
    assert_eq!(follower.held_polls, 0);
    Ok(())
}


#[test]
fn a_cursor_since_in_the_future_starts_from_the_beginning_of_time() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    let stored = read_cursor_file(&runtime.state_dir, &cursor_names(0).0).ok_or("no cursor")?;
    assert_eq!(stored.since, NOW - SINCE_MARGIN_SECONDS);
    let earlier = start_follower(lab.leases.clone(), cursor_names(0), &runtime.state_dir, stored.since - 1);
    assert_eq!(earlier.started, LOWEST_SINCE);
    let valid = start_follower(lab.leases.clone(), cursor_names(0), &runtime.state_dir, NOW);
    assert_eq!(valid.started, stored.since);
    Ok(())
}


#[test]
fn a_file_truncated_and_regrown_to_the_same_length_is_read_again_from_its_header() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut first = runtime_for(&lab, NOW)?;
    round(&mut first, NOW);
    let before = fs::metadata(&lab.leases)?.len();
    let replaced = (1..=THREE_ROWS)
        .map(|number| lease_row(number + ROW_SHIFT, NEW_CLTT, LIFETIME))
        .collect::<Vec<String>>();
    write_leases(&lab.leases, &replaced)?;
    assert_eq!(fs::metadata(&lab.leases)?.len(), before);
    let mut second = runtime_for(&lab, NOW)?;
    round(&mut second, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), usize::from(THREE_ROWS) * TWO);
    Ok(())
}


#[test]
fn a_cursor_beyond_the_end_of_the_file_is_reset_to_the_header() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut first = runtime_for(&lab, NOW)?;
    round(&mut first, NOW);
    let mut stored = read_cursor_file(&first.state_dir, &cursor_names(0).0).ok_or("no cursor")?;
    stored.offset += OFFSET_PAST_END;
    fs::write(cursor_path(&lab), format_cursor(&stored))?;
    let mut second = runtime_for(&lab, NOW)?;
    assert!(second.followers.iter().all(|follower| follower.state.cursor_reset));
    round(&mut second, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), usize::from(THREE_ROWS) * TWO);
    Ok(())
}


#[test]
fn the_cursor_grammar_is_strict() -> TestResult {
    let digest = "a".repeat(DIGEST_LEN);
    let good = format!("v1 1 2 3 4 {digest}");
    let record = parse_cursor(&good).ok_or("good cursor refused")?;
    assert_eq!(format_cursor(&record), good);
    let refused = [
        format!("v2 1 2 3 4 {digest}"),
        format!("v1 +1 2 3 4 {digest}"),
        format!("v1 1 2 3 4  {digest}"),
        format!("v1 1 2 3 -4 {digest}"),
        format!("v1 1 2 3 4 {}", "A".repeat(DIGEST_LEN)),
        format!("v1 1 2 3 4 {}", "a".repeat(SHORT_DIGEST_LEN)),
        format!("v1 1 2 3 4 {digest}\n"),
        format!("v1 18446744073709551616 2 3 4 {digest}"),
        format!("v1 1 2 3 99999999999999999999 {digest}"),
        format!("v1 1 2 3 4 {digest} extra"),
        format!("v1 x 2 3 4 {digest}"),
        format!("v1 1 x 3 4 {digest}"),
        format!("v1 1 2 x 4 {digest}"),
        format!("v1 1 2 3 {} {digest}", u64::MAX),
        format!("v1  2 3 4 {digest}"),
        format!("v1 1 2 3 4 {}{}", digest, "0".repeat(PADDING)),
        String::new(),
    ];
    refused.iter().for_each(|text| assert!(parse_cursor(text).is_none(), "{text:?}"));
    Ok(())
}


#[test]
fn a_cursor_file_that_is_a_symlink_a_fifo_oversized_or_garbage_is_ignored() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    let genuine = fs::read_to_string(cursor_path(&lab))?;
    let name = cursor_names(0).0;
    assert!(read_cursor_file(&runtime.state_dir, &name).is_some());
    fs::remove_file(cursor_path(&lab))?;
    let elsewhere = lab.root.path().join("elsewhere.cursor");
    fs::write(&elsewhere, &genuine)?;
    symlink(&elsewhere, cursor_path(&lab))?;
    assert!(read_cursor_file(&runtime.state_dir, &name).is_none());
    fs::remove_file(cursor_path(&lab))?;
    mknodat(CWD, cursor_path(&lab), FileType::Fifo, Mode::from_raw_mode(PRIVATE_MODE), 0)?;
    assert!(read_cursor_file(&runtime.state_dir, &name).is_none());
    fs::remove_file(cursor_path(&lab))?;
    fs::write(cursor_path(&lab), "x".repeat(OVERSIZE))?;
    assert!(read_cursor_file(&runtime.state_dir, &name).is_none());
    fs::write(cursor_path(&lab), "garbage")?;
    assert!(read_cursor_file(&runtime.state_dir, &name).is_none());
    let started = start_follower(lab.leases.clone(), cursor_names(0), &runtime.state_dir, NOW);
    assert_eq!(started.started, LOWEST_SINCE);
    Ok(())
}


#[test]
fn the_head_digest_covers_the_header_and_the_first_row_only() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let first = head_digest(&File::open(&lab.leases)?)?;
    append_rows(&lab.leases, &[lease_row(FIVE_ROWS, NEW_CLTT, LIFETIME)])?;
    assert_eq!(head_digest(&File::open(&lab.leases)?)?, first);
    fs::write(&lab.leases, "")?;
    let empty = head_digest(&File::open(&lab.leases)?)?;
    assert_ne!(empty, first);
    fs::write(&lab.leases, format!("{HEADER}\n"))?;
    let header_only = head_digest(&File::open(&lab.leases)?)?;
    assert_ne!(header_only, first);
    fs::write(&lab.leases, format!("{HEADER}\n{}", lease_row(1, NEW_CLTT, LIFETIME)))?;
    assert_eq!(head_digest(&File::open(&lab.leases)?)?, header_only);
    Ok(())
}


#[test]
fn cursor_records_compare_by_place_not_by_since() -> TestResult {
    let record = CursorRecord {
        identity: (DEVICE, INODE),
        offset: OFFSET,
        since: SINCE,
        digest: "d".to_owned(),
    };
    assert!(same_place(
        &record,
        &CursorRecord {
            since: OTHER_SINCE,
            ..record.clone()
        }
    ));
    assert!(!same_place(
        &record,
        &CursorRecord {
            offset: OTHER_OFFSET,
            ..record.clone()
        }
    ));
    assert!(!same_place(
        &record,
        &CursorRecord {
            identity: (DEVICE, OTHER_INODE),
            ..record.clone()
        }
    ));
    assert!(!same_place(
        &record,
        &CursorRecord {
            digest: "e".to_owned(),
            ..record.clone()
        }
    ));
    Ok(())
}


#[test]
fn a_follower_without_a_file_has_no_cursor_and_a_missing_file_is_counted_absent() -> TestResult {
    let lab = lab()?;
    let mut runtime = runtime_for(&lab, NOW)?;
    assert!(runtime.followers.iter().all(|follower| cursor_of(&follower.state, NOW).is_none()));
    round(&mut runtime, NOW);
    assert!(runtime.followers.iter().all(|follower| follower.counts.absent > 0));
    assert!(!cursor_path(&lab).exists());
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    round(&mut runtime, NOW);
    assert_eq!(outbox_lines(&lab)?.len(), 1);
    Ok(())
}


#[test]
fn a_cursor_stored_for_an_absent_file_starts_a_fresh_follower() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    fs::remove_file(&lab.leases)?;
    let restarted = runtime_for(&lab, NOW)?;
    assert!(restarted
        .followers
        .iter()
        .all(|follower| follower.state.open.is_none() && follower.written.is_none()));
    Ok(())
}


#[test]
fn a_cursor_stored_for_a_file_that_cannot_be_opened_starts_a_fresh_follower() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    round(&mut runtime, NOW);
    fs::remove_file(&lab.leases)?;
    symlink(lab.root.path().join("elsewhere"), &lab.leases)?;
    let restarted = runtime_for(&lab, NOW)?;
    assert!(restarted.followers.iter().all(|follower| follower.state.open.is_none()));
    Ok(())
}


#[test]
fn the_step_functions_compose_through_the_public_entry_points() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut runtime = runtime_for(&lab, NOW)?;
    let limits = KeaLimits::default();
    let spool = runtime.agent.spool_path.clone();
    let follower = runtime.followers.first_mut().ok_or("no follower")?;
    poll_follower(follower, &limits, NOW);
    assert_eq!(follower.pending.len(), usize::from(THREE_ROWS));
    assert!(follower.awaiting.is_some());
    assert_eq!(drain_pending(follower, &spool, &PRODUCTION_IO, &limits)?, Drain::Done);
    assert!(commit_cursor(follower, &runtime.state_dir, &PRODUCTION_IO));
    assert!(commit_cursor(follower, &runtime.state_dir, &PRODUCTION_IO));
    assert_eq!(follow_step(follower, &runtime.state_dir, &spool, &PRODUCTION_IO, &limits, NOW), 0);
    Ok(())
}


fn resume_then_absent(path: &Path, identity: (u64, u64), offset: u64) -> Result<Option<FollowState>, KeaError> {
    if offset == 0 {
        Ok(None)
    } else {
        resume_follow(path, identity, offset)
    }
}


fn resume_then_failing(path: &Path, identity: (u64, u64), offset: u64) -> Result<Option<FollowState>, KeaError> {
    if offset == 0 {
        Err(KeaError::NotRegular)
    } else {
        resume_follow(path, identity, offset)
    }
}


#[test]
fn a_file_that_vanishes_between_the_head_check_and_the_rewind_starts_a_fresh_follower() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(THREE_ROWS, NEW_CLTT))?;
    let mut first = runtime_for(&lab, NOW)?;
    round(&mut first, NOW);
    let replaced = (1..=THREE_ROWS)
        .map(|number| lease_row(number + ROW_SHIFT, NEW_CLTT, LIFETIME))
        .collect::<Vec<String>>();
    write_leases(&lab.leases, &replaced)?;
    [resume_then_absent, resume_then_failing].iter().try_for_each(|resume| -> TestResult {
        let follower = start_follower_with(lab.leases.clone(), cursor_names(0), &first.state_dir, NOW, *resume);
        assert!(follower.state.open.is_none());
        assert!(follower.written.is_none());
        Ok(())
    })
}


#[test]
fn a_head_that_cannot_be_read_writes_no_cursor() -> TestResult {
    let lab = lab()?;
    write_leases(&lab.leases, &rows(1, NEW_CLTT))?;
    let write_only = OpenOptions::new().write(true).open(&lab.leases)?;
    let state = FollowState {
        identity: Some((DEVICE, INODE)),
        open: Some(write_only),
        ..FollowState::default()
    };
    assert!(cursor_of(&state, NOW).is_none());
    let unopened = FollowState {
        identity: Some((DEVICE, INODE)),
        ..FollowState::default()
    };
    assert!(cursor_of(&unopened, NOW).is_none());
    Ok(())
}
