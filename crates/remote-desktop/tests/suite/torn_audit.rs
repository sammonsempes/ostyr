use crate::common::types::TestResult;
use crate::held_log::{check_repaired, check_untouched, is_locked_out, plant_cut, plant_damaged, replace, without_locks};
use core_audit::error::AuditError;
use remote_desktop::app::{lock_audit, open_locked_log};
use remote_desktop::error::AppError;
use std::fs::File;
use std::path::PathBuf;


#[test]
fn a_cut_log_is_repaired_once_and_the_lock_stays_exclusive() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_cut(&path)?;
    let (log, held) = open_locked_log(&path, lock_audit)?;
    check_repaired(&path, &content)?;
    assert!(is_locked_out(&path)?);
    assert!(matches!(open_locked_log(&path, lock_audit), Err(AppError::AuditLocked(_))));
    check_repaired(&path, &content)?;
    drop(log);
    assert!(is_locked_out(&path)?);
    drop(held);
    Ok(())
}


#[test]
fn a_cut_log_another_handle_holds_is_refused_before_any_repair() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_cut(&path)?;
    let holder = File::open(&path)?;
    holder.try_lock_shared()?;
    assert!(matches!(open_locked_log(&path, lock_audit), Err(AppError::AuditLocked(_))));
    check_untouched(&path, &content)
}


#[test]
fn a_damaged_line_before_the_cut_still_refuses_the_start() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_damaged(&path)?;
    assert!(matches!(open_locked_log(&path, lock_audit), Err(AppError::Audit(_))));
    check_untouched(&path, &content)
}


fn swapped(file: &File) -> Result<(), AppError> {
    let path =
        std::fs::read_link(PathBuf::from("/proc/self/fd").join(std::os::fd::AsRawFd::as_raw_fd(file).to_string())).map_err(AppError::AuditLocked)?;
    replace(&path).map_err(AppError::AuditLocked)?;
    lock_audit(file)
}


#[test]
fn a_cut_log_replaced_after_the_open_is_refused_and_neither_file_is_repaired() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_cut(&path)?;
    assert!(matches!(open_locked_log(&path, swapped), Err(AppError::Audit(AuditError::Replaced))));
    assert_eq!(std::fs::read(dir.path().join("moved"))?, content);
    let other = std::fs::read(&path)?;
    check_untouched(&path, &other)?;
    assert!(!String::from_utf8(other)?.contains("audit.torn_tail"));
    Ok(())
}


fn lock_without_locks(file: &File) -> Result<(), AppError> {
    let path = PathBuf::from("/proc/self/fd").join(std::os::fd::AsRawFd::as_raw_fd(file).to_string());
    without_locks(&path).map_err(AppError::Io).and_then(|bare| lock_audit(&bare))
}


#[test]
fn a_lock_that_fails_for_another_reason_refuses_the_start_before_any_repair() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_cut(&path)?;
    assert!(
        matches!(open_locked_log(&path, lock_without_locks), Err(AppError::AuditLocked(error)) if error.kind() != std::io::ErrorKind::WouldBlock)
    );
    check_untouched(&path, &content)
}
