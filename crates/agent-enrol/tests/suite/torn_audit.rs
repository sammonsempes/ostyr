use crate::held_log::{check_repaired, check_untouched, is_locked_out, plant_cut, plant_damaged, replace, without_locks};
use crate::support::fill_pattern;
use agent_enrol::cli::{open_audit_file, open_issue_audit, Deps};
use agent_enrol::error::CliError;
use agent_enrol::types::OpenFn;
use core_audit::error::AuditError;
use core_audit::log::{append_declared, AuditLog};
use std::error::Error;
use std::fs::File;
use std::path::Path;


fn open_with(path: &Path, open: OpenFn) -> Result<AuditLog<File>, CliError> {
    let mut deps = Deps {
        fill: fill_pattern,
        open,
        append: append_declared::<File>,
        lock_attempts: 1,
        pause: &mut || {},
    };
    open_issue_audit(path, &mut deps)
}


#[test]
fn a_cut_log_is_repaired_once_and_the_lock_stays_exclusive() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_cut(&path)?;
    let log = open_with(&path, open_audit_file)?;
    check_repaired(&path, &content)?;
    assert!(is_locked_out(&path)?);
    assert!(matches!(open_with(&path, open_audit_file), Err(CliError::AuditLockBusy)));
    check_repaired(&path, &content)?;
    drop(log);
    Ok(())
}


#[test]
fn a_cut_log_another_handle_holds_is_refused_before_any_repair() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_cut(&path)?;
    let holder = File::open(&path)?;
    holder.try_lock_shared()?;
    assert!(matches!(open_with(&path, open_audit_file), Err(CliError::AuditLockBusy)));
    check_untouched(&path, &content)
}


#[test]
fn a_damaged_line_before_the_cut_still_refuses_the_command() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_damaged(&path)?;
    assert!(matches!(
        open_with(&path, open_audit_file),
        Err(CliError::Audit(AuditError::Broken { .. }))
    ));
    check_untouched(&path, &content)
}


fn open_then_replace(path: &Path) -> Result<File, CliError> {
    let file = open_audit_file(path)?;
    replace(path).map(|()| file).map_err(CliError::Lock)
}


#[test]
fn a_cut_log_replaced_after_the_open_is_refused_and_neither_file_is_repaired() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_cut(&path)?;
    assert!(matches!(open_with(&path, open_then_replace), Err(CliError::Audit(AuditError::Replaced))));
    assert_eq!(std::fs::read(dir.path().join("moved"))?, content);
    let other = std::fs::read(&path)?;
    check_untouched(&path, &other)?;
    assert!(!String::from_utf8(other)?.contains("audit.torn_tail"));
    Ok(())
}


fn open_without_locks(path: &Path) -> Result<File, CliError> {
    without_locks(path).map_err(|error| CliError::Audit(AuditError::Io(error)))
}


#[test]
fn a_lock_that_fails_for_another_reason_refuses_the_command_before_any_repair() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("audit.log");
    let content = plant_cut(&path)?;
    assert!(matches!(open_with(&path, open_without_locks), Err(CliError::Lock(_))));
    check_untouched(&path, &content)
}
