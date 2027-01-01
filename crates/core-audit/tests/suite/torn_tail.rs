use crate::failing_reader::flaky_reader;
use crate::log_builder::build_log;
use crate::types::TestResult;
use core_audit::cli::{export_file, verify_file};
use core_audit::error::{AuditError, BrokenReason};
use core_audit::log::{continue_log, owner_only};
use core_audit::verify::{empty_scan, scan, verify, Scan, MAX_RECORD_BYTES};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Cursor, Write};
use std::path::Path;


const COMPLETE_RECORDS: usize = 3;


fn write_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    owner_only(OpenOptions::new().write(true).create_new(true)).open(path)?.write_all(content)
}


fn is_cut_at<Output>(result: &Result<Output, AuditError>, expected: usize) -> bool {
    matches!(result, Err(AuditError::Broken { line, reason: BrokenReason::Unterminated }) if *line == expected)
}


#[test]
fn every_reader_and_a_caller_with_its_own_handle_refuse_a_cut_log_and_leave_it_untouched() -> TestResult {
    let (lines, _) = build_log(COMPLETE_RECORDS + 1)?;
    let full: String = lines.concat();
    let complete: usize = lines.iter().take(COMPLETE_RECORDS).map(String::len).sum();
    let dir = tempfile::tempdir()?;
    (complete + 1..full.len()).try_for_each(|length| -> TestResult {
        let path = dir.path().join(format!("audit-{length}.log"));
        let content = full.as_bytes().get(..length).ok_or("cut out of range")?;
        write_private(&path, content)?;
        let name = path.to_str().ok_or("path")?;
        let mut out = Vec::new();
        assert!(is_cut_at(&verify_file(name, None, &mut out), COMPLETE_RECORDS + 1));
        assert!(is_cut_at(&export_file(name, None, &mut out), COMPLETE_RECORDS + 1));
        assert!(out.is_empty());
        let handle = OpenOptions::new().read(true).append(true).open(&path)?;
        assert!(is_cut_at(&continue_log(handle), COMPLETE_RECORDS + 1));
        assert_eq!(fs::read(&path)?, content);
        fs::remove_file(&path)?;
        Ok(())
    })?;
    assert!(fs::read_dir(dir.path())?.next().is_none());
    Ok(())
}


#[cfg(windows)]
#[test]
fn windows_never_repairs_a_handle_the_caller_holds() -> TestResult {
    let (lines, _) = build_log(COMPLETE_RECORDS)?;
    let full: String = lines.concat();
    let complete: usize = lines.iter().take(COMPLETE_RECORDS - 1).map(String::len).sum();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    [complete + 1, full.len() - 1].iter().try_for_each(|length| -> TestResult {
        let content = full.as_bytes().get(..*length).ok_or("cut out of range")?;
        write_private(&path, content)?;
        let held = core_audit::log::open_checked(&path)?;
        assert!(is_cut_at(&core_audit::log::continue_locked_log(&path, held), COMPLETE_RECORDS));
        assert_eq!(fs::read(&path)?, content);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        fs::remove_file(&path)?;
        Ok(())
    })
}


#[test]
fn a_scan_gives_the_end_of_the_last_whole_line_and_goes_on_from_there() -> TestResult {
    let (lines, last_head) = build_log(COMPLETE_RECORDS)?;
    let full: String = lines.concat();
    let whole: usize = lines.iter().take(COMPLETE_RECORDS - 1).map(String::len).sum();
    let first = scan(
        Cursor::new(full.as_bytes().get(..whole + 1).ok_or("range")?),
        empty_scan(),
        MAX_RECORD_BYTES,
    )?;
    assert_eq!((first.records, first.length), (COMPLETE_RECORDS - 1, whole as u64));
    assert_eq!(first.rest, b"{");
    let next = scan(
        Cursor::new(full.as_bytes().get(whole..).ok_or("range")?),
        Scan { rest: Vec::new(), ..first },
        MAX_RECORD_BYTES,
    )?;
    assert_eq!((next.records, next.length), (COMPLETE_RECORDS, full.len() as u64));
    assert_eq!(next.head, last_head);
    assert!(next.rest.is_empty());
    assert!(verify(Cursor::new(full.as_bytes()), Some(&last_head)).is_ok());
    Ok(())
}


#[test]
fn a_failed_read_is_never_taken_for_the_end_of_a_cut_log() -> TestResult {
    let (lines, last_head) = build_log(COMPLETE_RECORDS)?;
    let full = lines.concat().into_bytes();
    let cut = full.get(..full.len() - 1).ok_or("range")?.to_vec();
    let read = |content: &[u8], fails: bool| verify(BufReader::new(flaky_reader(content.to_vec(), fails)), None);
    assert_eq!(read(&full, false)?.head, last_head);
    assert!(is_cut_at(&read(&cut, false), COMPLETE_RECORDS));
    assert!(matches!(read(&cut, true), Err(AuditError::Io(_))));
    assert!(matches!(read(&full, true), Err(AuditError::Io(_))));
    Ok(())
}
