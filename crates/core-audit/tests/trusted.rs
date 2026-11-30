#![cfg(unix)]


#[path = "support/types.rs"]
mod types;


use core_audit::error::AuditError;
use core_audit::log::open_file_log;
use core_audit::trusted::{judge_directory, open_trusted_parent, NOT_OWNED, WRITABLE};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use tempfile::tempdir;
use types::TestResult;


const OWN_UID: u32 = 1000;


const OTHER_UID: u32 = 1001;


const PRIVATE_DIRECTORY: u32 = 0o700;


const GROUP_WRITABLE_DIRECTORY: u32 = 0o770;


const OTHER_WRITABLE_DIRECTORY: u32 = 0o707;


const STICKY_WORLD_WRITABLE: u32 = 0o1777;


fn refusal(result: Result<impl Sized, AuditError>) -> Option<&'static str> {
    match result {
        Err(AuditError::UntrustedDirectory { reason }) => Some(reason),
        _ => None,
    }
}


#[test]
fn a_directory_owned_by_root_or_the_service_user_passes() -> TestResult {
    assert!(judge_directory(0, PRIVATE_DIRECTORY, OWN_UID, false).is_ok());
    assert!(judge_directory(OWN_UID, PRIVATE_DIRECTORY, OWN_UID, true).is_ok());
    Ok(())
}


#[test]
fn a_directory_owned_by_another_user_is_refused() -> TestResult {
    assert_eq!(refusal(judge_directory(OTHER_UID, PRIVATE_DIRECTORY, OWN_UID, true)), Some(NOT_OWNED));
    assert_eq!(refusal(judge_directory(OTHER_UID, PRIVATE_DIRECTORY, OWN_UID, false)), Some(NOT_OWNED));
    Ok(())
}


#[test]
fn a_group_or_other_writable_directory_is_refused() -> TestResult {
    assert_eq!(refusal(judge_directory(OWN_UID, GROUP_WRITABLE_DIRECTORY, OWN_UID, true)), Some(WRITABLE));
    assert_eq!(refusal(judge_directory(0, OTHER_WRITABLE_DIRECTORY, OWN_UID, false)), Some(WRITABLE));
    Ok(())
}


#[test]
fn only_an_ancestor_may_be_sticky_and_writable() -> TestResult {
    assert!(judge_directory(0, STICKY_WORLD_WRITABLE, OWN_UID, true).is_ok());
    assert_eq!(refusal(judge_directory(0, STICKY_WORLD_WRITABLE, OWN_UID, false)), Some(WRITABLE));
    Ok(())
}


#[test]
fn a_log_below_a_writable_directory_is_refused_and_not_created() -> TestResult {
    let dir = tempdir()?;
    let shared = dir.path().join("shared");
    fs::create_dir(&shared)?;
    fs::set_permissions(&shared, fs::Permissions::from_mode(GROUP_WRITABLE_DIRECTORY))?;
    let result = open_file_log(&shared.join("audit.log"));
    assert_eq!(refusal(result), Some(WRITABLE));
    assert!(!shared.join("audit.log").exists());
    Ok(())
}


#[test]
fn a_writable_ancestor_further_up_is_refused() -> TestResult {
    let dir = tempdir()?;
    let shared = dir.path().join("shared");
    let inner = shared.join("inner");
    fs::create_dir_all(&inner)?;
    fs::set_permissions(&shared, fs::Permissions::from_mode(OTHER_WRITABLE_DIRECTORY))?;
    let result = open_file_log(&inner.join("audit.log"));
    assert_eq!(refusal(result), Some(WRITABLE));
    Ok(())
}


#[test]
fn a_symlinked_directory_component_is_refused() -> TestResult {
    let dir = tempdir()?;
    let real = dir.path().join("real");
    fs::create_dir(&real)?;
    symlink(&real, dir.path().join("link"))?;
    let result = open_file_log(&dir.path().join("link").join("audit.log"));
    assert!(matches!(result, Err(AuditError::Io(_))));
    assert!(!real.join("audit.log").exists());
    Ok(())
}


#[test]
fn a_parent_dir_component_is_judged_and_the_same_log_opens() -> TestResult {
    let dir = tempdir()?;
    let sub = dir.path().join("sub");
    fs::create_dir(&sub)?;
    drop(open_file_log(&sub.join("..").join("audit.log"))?);
    assert!(dir.path().join("audit.log").exists());
    Ok(())
}


#[test]
fn a_parent_dir_component_cannot_hide_a_writable_directory() -> TestResult {
    let dir = tempdir()?;
    let shared = dir.path().join("shared");
    fs::create_dir(&shared)?;
    fs::set_permissions(&shared, fs::Permissions::from_mode(OTHER_WRITABLE_DIRECTORY))?;
    let result = open_file_log(&shared.join("..").join("shared").join("audit.log"));
    assert_eq!(refusal(result), Some(WRITABLE));
    Ok(())
}


#[test]
fn a_missing_directory_is_an_io_error_and_nothing_is_created() -> TestResult {
    let dir = tempdir()?;
    let result = open_file_log(&dir.path().join("absent").join("audit.log"));
    assert!(matches!(result, Err(AuditError::Io(_))));
    Ok(())
}


#[test]
fn a_path_without_a_parent_is_refused() -> TestResult {
    assert!(matches!(open_trusted_parent(Path::new("/"), OWN_UID), Err(AuditError::Io(_))));
    Ok(())
}


#[test]
fn a_directory_form_path_is_refused_before_any_io() -> TestResult {
    assert!(matches!(open_trusted_parent(Path::new("/var/log/"), OWN_UID), Err(AuditError::Io(_))));
    Ok(())
}


#[test]
fn a_good_private_directory_opens_and_the_log_is_created() -> TestResult {
    let dir = tempdir()?;
    let log_dir = dir.path().join("logs");
    fs::create_dir(&log_dir)?;
    fs::set_permissions(&log_dir, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    let log = open_file_log(&log_dir.join("audit.log"))?;
    drop(log);
    assert!(log_dir.join("audit.log").exists());
    Ok(())
}
