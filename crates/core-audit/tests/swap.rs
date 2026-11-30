#![cfg(unix)]


#[path = "support/types.rs"]
mod types;


use core_audit::cli::{export_file, verify_file};
use core_audit::error::AuditError;
use core_audit::log::{open_file_log, open_file_log_with, open_read_checked, open_read_with, Opener, SYSTEM_OPENER};
use core_audit::trusted::WRITABLE;
use core_audit::types::Walked;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use types::TestResult;


const MOVED_NAME: &str = "moved";


const PRIVATE_DIRECTORY: u32 = 0o700;


const GROUP_WRITABLE_DIRECTORY: u32 = 0o770;


const OPEN_DIRECTORY: u32 = 0o777;


fn directory_of(path: &Path) -> std::io::Result<&Path> {
    path.parent().ok_or_else(|| std::io::Error::other("no parent"))
}


fn swap_directory(path: &Path) -> std::io::Result<()> {
    let directory = directory_of(path)?;
    fs::rename(directory, directory.with_file_name(MOVED_NAME))?;
    fs::create_dir(directory)?;
    fs::set_permissions(directory, fs::Permissions::from_mode(OPEN_DIRECTORY))
}


fn remove_directory(path: &Path) -> std::io::Result<()> {
    let directory = directory_of(path)?;
    fs::remove_dir_all(directory)?;
    fs::create_dir(directory)?;
    fs::set_permissions(directory, fs::Permissions::from_mode(OPEN_DIRECTORY))
}


fn failing_hook(path: &Path) -> std::io::Result<()> {
    fs::remove_dir(path.join("missing"))
}


fn pausing(walked: Walked) -> Opener {
    Opener { walked, ..SYSTEM_OPENER }
}


fn private_subdirectory(root: &Path) -> Result<PathBuf, std::io::Error> {
    let directory = root.join("d");
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    Ok(directory)
}


#[test]
fn a_directory_swapped_after_the_walk_never_receives_the_log() -> TestResult {
    let root = tempdir()?;
    let directory = private_subdirectory(root.path())?;
    drop(open_file_log_with(&directory.join("audit.log"), &pausing(swap_directory))?);
    assert!(root.path().join(MOVED_NAME).join("audit.log").exists());
    assert!(fs::read_dir(&directory)?.next().is_none());
    Ok(())
}


#[test]
fn a_directory_removed_after_the_walk_fails_the_open_and_the_new_one_stays_empty() -> TestResult {
    let root = tempdir()?;
    let directory = private_subdirectory(root.path())?;
    assert!(matches!(
        open_file_log_with(&directory.join("audit.log"), &pausing(remove_directory)),
        Err(AuditError::Io(_))
    ));
    assert!(fs::read_dir(&directory)?.next().is_none());
    Ok(())
}


#[test]
fn a_directory_swapped_after_the_walk_never_serves_a_read() -> TestResult {
    let root = tempdir()?;
    let directory = private_subdirectory(root.path())?;
    let path = directory.join("audit.log");
    drop(open_file_log(&path)?);
    drop(open_read_with(&path, &pausing(swap_directory))?);
    assert!(fs::read_dir(&directory)?.next().is_none());
    assert!(root.path().join(MOVED_NAME).join("audit.log").exists());
    Ok(())
}


#[test]
fn a_failing_hook_fails_the_open() -> TestResult {
    let root = tempdir()?;
    let directory = private_subdirectory(root.path())?;
    assert!(matches!(
        open_file_log_with(&directory.join("audit.log"), &pausing(failing_hook)),
        Err(AuditError::Io(_))
    ));
    Ok(())
}


#[test]
fn verify_and_export_refuse_a_writable_directory() -> TestResult {
    let root = tempdir()?;
    let directory = private_subdirectory(root.path())?;
    let path = directory.join("audit.log");
    drop(open_file_log(&path)?);
    fs::set_permissions(&directory, fs::Permissions::from_mode(GROUP_WRITABLE_DIRECTORY))?;
    let name = path.to_str().ok_or("path")?;
    assert!(matches!(open_read_checked(&path), Err(AuditError::UntrustedDirectory { reason }) if reason == WRITABLE));
    assert!(matches!(
        verify_file(name, None, &mut Vec::new()),
        Err(AuditError::UntrustedDirectory { .. })
    ));
    assert!(matches!(
        export_file(name, None, &mut Vec::new()),
        Err(AuditError::UntrustedDirectory { .. })
    ));
    Ok(())
}


#[test]
fn a_path_without_a_leaf_is_refused() -> TestResult {
    assert!(matches!(open_read_with(Path::new("/"), &SYSTEM_OPENER), Err(AuditError::Io(_))));
    Ok(())
}


const SERVICE_ID: u32 = 65534;


const SEARCH_ONLY_DIRECTORY: u32 = 0o711;


fn as_service<Output: Send + 'static>(work: fn(&Path) -> Output, path: PathBuf) -> Result<Output, Box<dyn std::error::Error>> {
    let service = rustix::thread::Uid::from_raw(SERVICE_ID);
    let group = rustix::thread::Gid::from_raw(SERVICE_ID);
    let handle = std::thread::spawn(move || -> Result<Output, std::io::Error> {
        rustix::thread::set_thread_res_gid(Some(group), Some(group), Some(group))?;
        rustix::thread::set_thread_res_uid(Some(service), Some(service), Some(service))?;
        Ok(work(&path))
    });
    Ok(handle.join().map_err(|_| "the service thread panicked")??)
}


fn open_as_service(path: &Path) -> Result<(), AuditError> {
    open_file_log(path).map(drop)
}


#[test]
fn a_service_crosses_a_root_directory_it_can_only_search() -> TestResult {
    let root = tempdir()?;
    fs::set_permissions(root.path(), fs::Permissions::from_mode(SEARCH_ONLY_DIRECTORY))?;
    let directory = private_subdirectory(root.path())?;
    std::os::unix::fs::chown(&directory, Some(SERVICE_ID), Some(SERVICE_ID))?;
    let opened = as_service(open_as_service, directory.join("audit.log"))?;
    assert!(opened.is_ok(), "{opened:?}");
    Ok(())
}
