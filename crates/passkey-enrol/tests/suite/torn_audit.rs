use crate::cli::deps;
use crate::held_log::{check_repaired, check_untouched, is_locked_out, plant_cut, plant_damaged, replace, without_locks};
use crate::serve::env;
use crate::support::USER;
use core_audit::error::AuditError;
use core_audit::log::AuditLog;
use passkey_enrol::cli::{open_audit_file, open_cli_audit, parse_arguments, prepare, Deps, Prepared};
use passkey_enrol::error::CliError;
use passkey_enrol::types::OpenFn;
use std::error::Error;
use std::fs::File;
use std::path::Path;
use tempfile::{tempdir, TempDir};


async fn prepared() -> Result<(TempDir, Prepared), Box<dyn Error>> {
    let dir = tempdir()?;
    let mut arguments = vec!["issue".to_owned()];
    arguments.extend(env(dir.path()).await?.arguments);
    arguments.extend(["acme".to_owned(), USER.to_owned()]);
    let ready = prepare(&parse_arguments(&arguments)?)?;
    Ok((dir, ready))
}


fn open_with(ready: &Prepared, open: OpenFn) -> Result<AuditLog<File>, CliError> {
    open_cli_audit(
        ready,
        &Deps {
            open,
            lock_attempts: 1,
            ..deps()
        },
    )
}


#[tokio::test(flavor = "multi_thread")]
async fn a_cut_log_is_repaired_once_and_the_lock_stays_exclusive() -> Result<(), Box<dyn Error>> {
    let (_dir, ready) = prepared().await?;
    let content = plant_cut(&ready.cli_log)?;
    let log = open_with(&ready, open_audit_file)?;
    check_repaired(&ready.cli_log, &content)?;
    assert!(is_locked_out(&ready.cli_log)?);
    assert!(matches!(open_with(&ready, open_audit_file), Err(CliError::AuditBusy)));
    check_repaired(&ready.cli_log, &content)?;
    drop(log);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_cut_log_another_handle_holds_is_refused_before_any_repair() -> Result<(), Box<dyn Error>> {
    let (_dir, ready) = prepared().await?;
    let content = plant_cut(&ready.cli_log)?;
    let holder = File::open(&ready.cli_log)?;
    holder.try_lock_shared()?;
    assert!(matches!(open_with(&ready, open_audit_file), Err(CliError::AuditBusy)));
    check_untouched(&ready.cli_log, &content)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_line_before_the_cut_still_refuses_the_command() -> Result<(), Box<dyn Error>> {
    let (_dir, ready) = prepared().await?;
    let content = plant_damaged(&ready.cli_log)?;
    assert!(matches!(
        open_with(&ready, open_audit_file),
        Err(CliError::Audit(AuditError::Broken { .. }))
    ));
    check_untouched(&ready.cli_log, &content)
}


#[tokio::test(flavor = "multi_thread")]
async fn the_cut_log_of_the_service_is_refused_before_any_repair() -> Result<(), Box<dyn Error>> {
    let (_dir, mut ready) = prepared().await?;
    ready.cli_log.clone_from(&ready.service_log);
    let content = plant_cut(&ready.service_log)?;
    assert!(matches!(open_with(&ready, open_audit_file), Err(CliError::AuditPath)));
    check_untouched(&ready.service_log, &content)
}


fn open_then_replace(path: &Path) -> Result<File, CliError> {
    let file = open_audit_file(path)?;
    replace(path).map(|()| file).map_err(CliError::Lock)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_cut_log_replaced_after_the_open_is_refused_and_neither_file_is_repaired() -> Result<(), Box<dyn Error>> {
    let (_dir, ready) = prepared().await?;
    let content = plant_cut(&ready.cli_log)?;
    assert!(matches!(open_with(&ready, open_then_replace), Err(CliError::Audit(AuditError::Replaced))));
    assert_eq!(std::fs::read(ready.cli_log.with_file_name("moved"))?, content);
    let other = std::fs::read(&ready.cli_log)?;
    check_untouched(&ready.cli_log, &other)?;
    assert!(!String::from_utf8(other)?.contains("audit.torn_tail"));
    Ok(())
}


fn open_without_locks(path: &Path) -> Result<File, CliError> {
    without_locks(path).map_err(|error| CliError::Audit(AuditError::Io(error)))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_lock_that_fails_for_another_reason_refuses_the_command_before_any_repair() -> Result<(), Box<dyn Error>> {
    let (_dir, ready) = prepared().await?;
    let content = plant_cut(&ready.cli_log)?;
    assert!(matches!(open_with(&ready, open_without_locks), Err(CliError::Lock(_))));
    check_untouched(&ready.cli_log, &content)
}
