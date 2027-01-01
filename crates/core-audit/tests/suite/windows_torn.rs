use crate::cut_log::{check_repaired, content, cut_site, is_unterminated, names, site, verified, LOG, RECORDS};
use crate::log_builder::build_log;
use crate::types::TestResult;
use core_audit::cli::sample_entry;
use core_audit::error::AuditError;
use core_audit::log::{append, open_existing_log, open_file_log};
use core_audit::torn_exclusive::{open_unwritable_by_others, SHARING_VIOLATION};
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::windows::fs::OpenOptionsExt;
use std::sync::{Arc, Barrier};
use tempfile::tempdir;


const OPENERS: usize = 4;


const SHARED_TO_READ: u32 = 1;


#[test]
fn a_log_held_by_a_first_open_is_never_repaired() -> TestResult {
    let sound = site(RECORDS, b"")?;
    let held = open_file_log(&sound.log)?;
    let cut_at = sound.kept.len() - 1 - RECORDS;
    OpenOptions::new().write(true).open(&sound.log)?.set_len(u64::try_from(cut_at)?)?;
    let torn = fs::read(&sound.log)?;
    assert!(is_unterminated(&open_file_log(&sound.log), RECORDS));
    assert!(is_unterminated(&open_existing_log(&sound.log), RECORDS));
    assert_eq!(fs::read(&sound.log)?, torn);
    assert_eq!(names(sound.dir.path())?, vec![LOG.to_owned()]);
    drop(held);
    drop(open_file_log(&sound.log)?);
    assert_eq!(verified(&sound.log)?, RECORDS);
    Ok(())
}


#[test]
fn a_repaired_log_is_shared_as_before() -> TestResult {
    let cut = cut_site()?;
    let first = open_file_log(&cut.log)?;
    check_repaired(&cut, RECORDS - 1)?;
    assert!(fs::rename(&cut.log, cut.dir.path().join("moved")).is_err());
    let second = open_file_log(&cut.log)?;
    append(&second, sample_entry(0))?;
    let shared = fs::read(&cut.log)?;
    append(&first, sample_entry(1))?;
    assert!(fs::read(&cut.log)?.starts_with(&shared), "a record of another handle was written over");
    Ok(())
}


#[test]
fn a_reader_does_not_stop_a_repair_unless_it_refuses_writers() -> TestResult {
    let cut = cut_site()?;
    let strict = OpenOptions::new().read(true).share_mode(SHARED_TO_READ).open(&cut.log)?;
    let refused = open_file_log(&cut.log);
    assert!(matches!(refused, Err(AuditError::Io(error)) if error.raw_os_error() == Some(SHARING_VIOLATION)));
    assert_eq!(fs::read(&cut.log)?, content(&cut));
    drop(strict);
    let reader = File::open(&cut.log)?;
    drop(open_file_log(&cut.log)?);
    check_repaired(&cut, RECORDS - 1)?;
    drop(reader);
    Ok(())
}


#[test]
fn the_repairing_handle_lets_readers_in_and_writers_out() -> TestResult {
    let cut = cut_site()?;
    let alone = open_unwritable_by_others(&cut.log)?;
    assert_eq!(fs::read(&cut.log)?, content(&cut));
    let refused = open_file_log(&cut.log);
    assert!(matches!(refused, Err(AuditError::Io(error)) if error.raw_os_error() == Some(SHARING_VIOLATION)));
    drop(alone);
    let missing = open_unwritable_by_others(&cut.dir.path().join("missing"));
    assert!(matches!(missing, Err(error) if error.kind() == ErrorKind::NotFound));
    Ok(())
}


#[test]
fn an_existing_log_is_opened_and_repaired_but_never_created() -> TestResult {
    let dir = tempdir()?;
    let missing = open_existing_log(&dir.path().join(LOG));
    assert!(matches!(missing, Err(AuditError::Io(error)) if error.kind() == ErrorKind::NotFound));
    assert!(names(dir.path())?.is_empty());
    let cut = cut_site()?;
    let log = open_existing_log(&cut.log)?;
    check_repaired(&cut, RECORDS - 1)?;
    append(&log, sample_entry(0))?;
    assert_eq!(verified(&cut.log)?, RECORDS + 1);
    Ok(())
}


#[test]
fn starts_that_meet_on_a_cut_log_repair_it_once() -> TestResult {
    let cut = cut_site()?;
    let barrier = Arc::new(Barrier::new(OPENERS));
    let starts: Vec<_> = (0..OPENERS)
        .map(|_| {
            let (path, gate) = (cut.log.clone(), Arc::clone(&barrier));
            std::thread::spawn(move || {
                gate.wait();
                open_file_log(&path).map(drop)
            })
        })
        .collect();
    let outcomes = starts
        .into_iter()
        .map(|start| start.join().map_err(|_panic| "a start panicked".into()))
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    assert!(outcomes.iter().all(|outcome| {
        outcome.is_ok()
            || is_unterminated(outcome, RECORDS)
            || matches!(outcome, Err(AuditError::Io(error)) if error.raw_os_error() == Some(SHARING_VIOLATION))
    }));
    drop(open_file_log(&cut.log)?);
    check_repaired(&cut, RECORDS - 1)?;
    assert_eq!(names(cut.dir.path())?.len(), 1 + 1);
    let (lines, _) = build_log(RECORDS - 1)?;
    assert!(fs::read_to_string(&cut.log)?.starts_with(&lines.concat()));
    Ok(())
}
