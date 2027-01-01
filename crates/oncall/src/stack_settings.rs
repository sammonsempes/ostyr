//! The settings file of the stack watch, read again at each run.

use crate::error::{OncallError, StackError};
use crate::limits::{
    MAX_FILE_AGE_SECONDS, MAX_FREE_BYTES, MAX_PATH_LEN, MAX_WATCH_DISKS, MAX_WATCH_FILES, MAX_WATCH_FILE_PATH, MAX_WATCH_NAMES, MAX_WATCH_SECONDS,
    MAX_WATCH_SETTINGS_BYTES, MIN_FILE_AGE_SECONDS, MIN_FREE_BYTES, MIN_WATCH_SECONDS,
};
use crate::stack_judge::{file_record, DOCKER_NAME, ENDS_NAME, EVENTS_NAME, LINES_NAME, SETTINGS_NAME};
use crate::stack_model::{StackSettings, WatchedDisk, WatchedFile};
use crate::stack_read::is_service_name;
use crate::validate::check_between;
use core_config::parse::{parse_document, read_bytes_capped};
use std::collections::BTreeSet;
use std::path::Path;


pub fn check_services(field: &'static str, names: &[String]) -> Result<(), OncallError> {
    check_between(field, names.len() as u64, 0, MAX_WATCH_NAMES)?;
    let distinct: BTreeSet<&String> = names.iter().collect();
    if distinct.len() == names.len() && names.iter().all(|name| is_service_name(name)) {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field })
    }
}


pub fn check_ca_file(path: &str) -> Result<(), OncallError> {
    check_between("ca_file", path.chars().count() as u64, 1, MAX_PATH_LEN)?;
    if Path::new(path).is_absolute() {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field: "ca_file" })
    }
}


/// A name in parentheses must not be one of the five reserved ones.
pub fn is_file_name(name: &str) -> bool {
    is_service_name(name) && ![DOCKER_NAME, ENDS_NAME, EVENTS_NAME, LINES_NAME, SETTINGS_NAME].contains(&file_record(name).as_str())
}


/// Absolute, with no empty, `.` or `..` component: with a trailing slash the kernel follows a link before its type is read.
pub fn is_file_path(path: &str) -> bool {
    path.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
        && path
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(|part| !matches!(part, "" | "." | "..")))
}


pub fn check_file(file: &WatchedFile) -> Result<(), OncallError> {
    check_between("files.path", file.path.len() as u64, 1, MAX_WATCH_FILE_PATH)?;
    check_between("files.max_age_seconds", file.max_age_seconds, MIN_FILE_AGE_SECONDS, MAX_FILE_AGE_SECONDS)?;
    if !is_file_name(&file.name) {
        Err(OncallError::InvalidSetting { field: "files.name" })
    } else if !is_file_path(&file.path) {
        Err(OncallError::InvalidSetting { field: "files.path" })
    } else {
        Ok(())
    }
}


pub fn check_files(files: &[WatchedFile]) -> Result<(), OncallError> {
    check_between("files", files.len() as u64, 0, MAX_WATCH_FILES)?;
    files.iter().try_for_each(check_file)?;
    let distinct: BTreeSet<&String> = files.iter().map(|file| &file.name).collect();
    if distinct.len() == files.len() {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field: "files.name" })
    }
}


pub fn check_ends_file(path: &str) -> Result<(), OncallError> {
    check_between("ends_file", path.len() as u64, 1, MAX_WATCH_FILE_PATH)?;
    if is_file_path(path) {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field: "ends_file" })
    }
}


/// The root of the host is a disk, and never a file.
pub fn is_disk_path(path: &str) -> bool {
    path == "/" || is_file_path(path)
}


pub fn check_disk(disk: &WatchedDisk) -> Result<(), OncallError> {
    check_between("disks.path", disk.path.len() as u64, 1, MAX_WATCH_FILE_PATH)?;
    check_between("disks.min_free_bytes", disk.min_free_bytes, MIN_FREE_BYTES, MAX_FREE_BYTES)?;
    if !is_file_name(&disk.name) {
        Err(OncallError::InvalidSetting { field: "disks.name" })
    } else if !is_disk_path(&disk.path) {
        Err(OncallError::InvalidSetting { field: "disks.path" })
    } else {
        Ok(())
    }
}


/// A disk and a file share the parentheses, so a name is used once in the two lists together.
pub fn check_disks(disks: &[WatchedDisk], files: &[WatchedFile]) -> Result<(), OncallError> {
    check_between("disks", disks.len() as u64, 0, MAX_WATCH_DISKS)?;
    disks.iter().try_for_each(check_disk)?;
    let distinct: BTreeSet<&String> = disks.iter().map(|disk| &disk.name).chain(files.iter().map(|file| &file.name)).collect();
    if distinct.len() == disks.len().saturating_add(files.len()) {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field: "disks.name" })
    }
}


/// The disk of NATS is one of the watched ones: another name would never be read, and NATS never restarted.
pub fn check_bus_disk(name: &str, disks: &[WatchedDisk]) -> Result<(), OncallError> {
    if disks.iter().any(|disk| disk.name == name) {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting {
            field: "restart_nats_after_full_disk",
        })
    }
}


pub fn check_watch(settings: &StackSettings) -> Result<(), OncallError> {
    check_services("expected", &settings.expected)?;
    check_services("ignored", &settings.ignored)?;
    [
        ("unhealthy_after_seconds", settings.unhealthy_after_seconds),
        ("not_serving_after_seconds", settings.not_serving_after_seconds),
        ("settled_after_seconds", settings.settled_after_seconds),
        ("repeat_after_seconds", settings.repeat_after_seconds),
    ]
    .into_iter()
    .try_for_each(|(field, value)| check_between(field, value, MIN_WATCH_SECONDS, MAX_WATCH_SECONDS))?;
    settings.ca_file.iter().try_for_each(|path| check_ca_file(path))?;
    check_files(&settings.files)?;
    check_disks(&settings.disks, &settings.files)?;
    settings.ends_file.iter().try_for_each(|path| check_ends_file(path))?;
    settings
        .restart_nats_after_full_disk
        .iter()
        .try_for_each(|name| check_bus_disk(name, &settings.disks))
}


pub fn read_watch_settings(path: &Path) -> Result<StackSettings, StackError> {
    let bytes = read_bytes_capped(path, MAX_WATCH_SETTINGS_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|_refused| StackError::NotUtf8)?;
    let settings: StackSettings = parse_document(&text, "settings")?;
    check_watch(&settings)?;
    Ok(settings)
}


/// The names of the fields that differ: the audit trail of a settings change.
pub fn changed_fields(before: &StackSettings, after: &StackSettings) -> Vec<&'static str> {
    [
        ("expected", before.expected != after.expected),
        ("language", before.language != after.language),
        ("ignored", before.ignored != after.ignored),
        ("unhealthy_after_seconds", before.unhealthy_after_seconds != after.unhealthy_after_seconds),
        (
            "not_serving_after_seconds",
            before.not_serving_after_seconds != after.not_serving_after_seconds,
        ),
        ("settled_after_seconds", before.settled_after_seconds != after.settled_after_seconds),
        ("repeat_after_seconds", before.repeat_after_seconds != after.repeat_after_seconds),
        ("ca_file", before.ca_file != after.ca_file),
        (
            "restart_nats_after_full_disk",
            before.restart_nats_after_full_disk != after.restart_nats_after_full_disk,
        ),
        ("disks", before.disks != after.disks),
        ("files", before.files != after.files),
        ("ends_file", before.ends_file != after.ends_file),
    ]
    .into_iter()
    .filter(|(_, changed)| *changed)
    .map(|(field, _)| field)
    .collect()
}
