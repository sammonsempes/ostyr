use crate::types;
use agent_windows::agent_log::{
    agent_log_path, capped_writer, failing_writer, file_length, file_writer, log_lost_line, log_lost_note, log_paths, log_writer, open_rotated,
    previous_log_path, unreported, CountedFile, LogGauge, LogOps, AGENT_LOG, CAP_MARKER, PRODUCTION_OPS,
};
use agent_windows::serve::entry_paths;
use agent_windows::settings::validate_audit_file;
use agent_windows::types::SharedGauge;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tempfile::tempdir;
use types::TestResult;


const CAP: u64 = 64;


const TWO_LOSSES: u64 = 2;


const THREE_LOSSES: u64 = 3;


const FOUR_LOSSES: u64 = 4;


const FIVE_LOSSES: u64 = 5;


const SIX_LOSSES: u64 = 6;


const SEVEN_LOSSES: u64 = 7;


const NINE_LOSSES: u64 = 9;


const BELOW_CAP_EVENTS: usize = 2;


const PAST_CAP_EVENTS: usize = 50;


const LINE: &[u8] = b"0123456789012345678901234567890123456789\n";


fn failing_length(_file: &File) -> io::Result<u64> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn failing_clone(_file: &File) -> io::Result<File> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn written_by(writer: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
    writer.write_all(bytes)
}


#[test]
fn the_log_names_are_fixed_and_both_are_judged_entries() -> TestResult {
    let state = Path::new("state");
    assert_eq!(AGENT_LOG, "agent.log");
    assert_eq!(agent_log_path(state), PathBuf::from("state/agent.log"));
    assert_eq!(previous_log_path(state), PathBuf::from("state/agent.log.1"));
    let listed = entry_paths(state, Path::new("spool/spool"), "audit-log");
    log_paths(state).iter().for_each(|path| assert!(listed.contains(path), "{path:?}"));
    Ok(())
}


#[test]
fn the_audit_file_grammar_cannot_name_either_log() -> TestResult {
    assert!(validate_audit_file("agent.log").is_err());
    assert!(validate_audit_file("agent.log.1").is_err());
    assert!(validate_audit_file("agent").is_ok());
    Ok(())
}


#[test]
fn below_the_cap_the_log_is_appended_and_kept() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join(AGENT_LOG);
    let previous = root.path().join("agent.log.1");
    fs::write(&path, "old\n")?;
    open_rotated(&path, &previous, CAP)?.write_all(b"new\n")?;
    assert_eq!(fs::read_to_string(&path)?, "old\nnew\n");
    assert!(!previous.exists());
    Ok(())
}


#[test]
fn at_the_cap_the_log_becomes_the_previous_generation_over_an_older_one() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join(AGENT_LOG);
    let previous = root.path().join("agent.log.1");
    fs::write(&previous, "oldest\n")?;
    fs::write(&path, vec![b'x'; usize::try_from(CAP)?])?;
    let mut fresh = open_rotated(&path, &previous, CAP)?;
    fresh.write_all(b"fresh\n")?;
    assert_eq!(fs::read(&previous)?, vec![b'x'; usize::try_from(CAP)?]);
    assert_eq!(fs::read_to_string(&path)?, "fresh\n");
    Ok(())
}


#[test]
fn a_log_that_cannot_be_renamed_is_an_error() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join(AGENT_LOG);
    fs::write(&path, vec![b'x'; usize::try_from(CAP)?])?;
    let blocked = root.path().join("missing").join("agent.log.1");
    assert!(open_rotated(&path, &blocked, CAP).is_err());
    assert!(open_rotated(&root.path().join("missing").join(AGENT_LOG), &blocked, CAP).is_err());
    Ok(())
}


#[test]
fn events_are_written_until_the_cap_then_one_marker_and_nothing_else() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join(AGENT_LOG);
    let file = open_rotated(&path, &root.path().join("agent.log.1"), CAP)?;
    let gauge = SharedGauge::default();
    (0..BELOW_CAP_EVENTS).try_for_each(|_| written_by(&mut *log_writer(&file, CAP, &gauge, PRODUCTION_OPS), LINE))?;
    assert!(!gauge.marked.load(Ordering::SeqCst));
    (0..PAST_CAP_EVENTS).try_for_each(|_| written_by(&mut *log_writer(&file, CAP, &gauge, PRODUCTION_OPS), LINE))?;
    let text = fs::read_to_string(&path)?;
    assert_eq!(text.matches(CAP_MARKER.trim_end()).count(), 1);
    assert_eq!(text.len(), LINE.len() * BELOW_CAP_EVENTS + CAP_MARKER.len());
    assert!(gauge.marked.load(Ordering::SeqCst));
    assert_eq!(gauge.lost.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_file_that_cannot_be_measured_or_cloned_or_written_fails_the_write_loudly() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join(AGENT_LOG);
    fs::write(&path, "")?;
    let readonly = File::open(&path)?;
    let gauge = SharedGauge::default();
    let no_length = LogOps {
        length_of: failing_length,
        ..PRODUCTION_OPS
    };
    let no_clone = LogOps {
        clone_of: failing_clone,
        ..PRODUCTION_OPS
    };
    assert!(written_by(&mut *log_writer(&readonly, CAP, &gauge, no_length), LINE).is_err());
    assert_eq!(gauge.lost.load(Ordering::SeqCst), 1);
    assert!(written_by(&mut *log_writer(&readonly, CAP, &gauge, no_clone), LINE).is_err());
    assert!(written_by(&mut *file_writer(&readonly, &gauge, PRODUCTION_OPS), LINE).is_err());
    assert!(written_by(&mut *failing_writer(&gauge), LINE).is_err());
    assert_eq!(gauge.lost.load(Ordering::SeqCst), FOUR_LOSSES);
    assert!(!gauge.marked.load(Ordering::SeqCst));
    assert!(written_by(&mut *capped_writer(&readonly, &gauge, no_clone), LINE).is_err());
    assert_eq!(gauge.lost.load(Ordering::SeqCst), FIVE_LOSSES);
    gauge.marked.store(false, Ordering::SeqCst);
    assert!(written_by(&mut *capped_writer(&readonly, &gauge, PRODUCTION_OPS), LINE).is_err());
    assert_eq!(gauge.lost.load(Ordering::SeqCst), SIX_LOSSES);
    assert!(gauge.marked.load(Ordering::SeqCst));
    assert!(written_by(&mut *capped_writer(&readonly, &gauge, PRODUCTION_OPS), LINE).is_ok());
    assert_eq!(gauge.lost.load(Ordering::SeqCst), SIX_LOSSES);
    assert_eq!(file_length(&readonly)?, 0);
    Ok(())
}


#[test]
fn a_counted_file_counts_only_the_writes_that_fail() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join(AGENT_LOG);
    fs::write(&path, "")?;
    let gauge = SharedGauge::default();
    let mut good = CountedFile {
        file: fs::OpenOptions::new().append(true).open(&path)?,
        gauge: gauge.clone(),
    };
    good.write_all(LINE)?;
    good.flush()?;
    assert_eq!(gauge.lost.load(Ordering::SeqCst), 0);
    let mut readonly = CountedFile {
        file: File::open(&path)?,
        gauge: gauge.clone(),
    };
    assert!(readonly.write_all(LINE).is_err());
    assert_eq!(gauge.lost.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(&path)?, LINE);
    Ok(())
}


#[test]
fn each_loss_is_returned_once_per_counter() -> TestResult {
    let (total, first, second) = (AtomicU64::new(THREE_LOSSES), AtomicU64::new(0), AtomicU64::new(0));
    assert_eq!(unreported(&total, &first), THREE_LOSSES);
    assert_eq!(unreported(&total, &first), 0);
    assert_eq!(unreported(&total, &second), THREE_LOSSES);
    total.store(FIVE_LOSSES, Ordering::SeqCst);
    assert_eq!(unreported(&total, &first), TWO_LOSSES);
    assert_eq!(unreported(&total, &second), TWO_LOSSES);
    first.store(NINE_LOSSES, Ordering::SeqCst);
    assert_eq!(unreported(&total, &first), 0);
    assert_eq!(first.load(Ordering::SeqCst), FIVE_LOSSES);
    Ok(())
}


#[test]
fn the_note_and_the_spool_line_hold_only_fixed_text_and_the_count() -> TestResult {
    assert_eq!(
        log_lost_note(SEVEN_LOSSES),
        format!("agent.log lost {SEVEN_LOSSES} writes while the disk refused them\n")
    );
    let line: serde_json::Value = serde_json::from_str(&log_lost_line(SEVEN_LOSSES, time::OffsetDateTime::UNIX_EPOCH))?;
    assert_eq!(line.pointer("/agent/log_lost"), Some(&serde_json::json!(SEVEN_LOSSES)));
    assert_eq!(line.pointer("/event/dataset"), Some(&serde_json::json!("ostyr.agent.log")));
    assert_eq!(line.pointer("/event/kind"), Some(&serde_json::json!("state")));
    assert_eq!(line.pointer("/@timestamp"), Some(&serde_json::json!("1970-01-01T00:00:00Z")));
    Ok(())
}


#[test]
fn a_log_that_fails_for_a_while_names_the_losses_once_when_the_disk_has_room_again() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join(AGENT_LOG);
    fs::write(&path, "")?;
    let refusing = File::open(&path)?;
    let working = fs::OpenOptions::new().append(true).open(&path)?;
    let gauge = SharedGauge::default();
    (0..THREE_LOSSES).for_each(|_| assert!(written_by(&mut *log_writer(&refusing, CAP, &gauge, PRODUCTION_OPS), LINE).is_err()));
    assert_eq!(gauge.lost.load(Ordering::SeqCst), THREE_LOSSES);
    assert_eq!(gauge.named.load(Ordering::SeqCst), 0);
    written_by(&mut *log_writer(&working, CAP, &gauge, PRODUCTION_OPS), b"first\n")?;
    written_by(&mut *log_writer(&working, CAP, &gauge, PRODUCTION_OPS), b"second\n")?;
    assert_eq!(fs::read_to_string(&path)?, format!("{}first\nsecond\n", log_lost_note(THREE_LOSSES)));
    assert_eq!(gauge.lost.load(Ordering::SeqCst), THREE_LOSSES);
    assert_eq!(gauge.named.load(Ordering::SeqCst), THREE_LOSSES);
    Ok(())
}


#[test]
fn a_gauge_with_nothing_lost_writes_no_note() -> TestResult {
    let root = tempdir()?;
    let path = root.path().join(AGENT_LOG);
    fs::write(&path, "")?;
    let working = fs::OpenOptions::new().append(true).open(&path)?;
    let gauge = LogGauge::default();
    let shared = std::sync::Arc::new(gauge);
    written_by(&mut *file_writer(&working, &shared, PRODUCTION_OPS), b"only\n")?;
    assert_eq!(fs::read_to_string(&path)?, "only\n");
    Ok(())
}
