//! The settings file of the stack watch, read again at each run.

use crate::error::{OncallError, StackError};
use crate::limits::{MAX_PATH_LEN, MAX_WATCH_NAMES, MAX_WATCH_SECONDS, MAX_WATCH_SETTINGS_BYTES, MIN_WATCH_SECONDS};
use crate::stack_model::StackSettings;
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
    settings.ca_file.iter().try_for_each(|path| check_ca_file(path))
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
        ("ignored", before.ignored != after.ignored),
        ("unhealthy_after_seconds", before.unhealthy_after_seconds != after.unhealthy_after_seconds),
        (
            "not_serving_after_seconds",
            before.not_serving_after_seconds != after.not_serving_after_seconds,
        ),
        ("settled_after_seconds", before.settled_after_seconds != after.settled_after_seconds),
        ("repeat_after_seconds", before.repeat_after_seconds != after.repeat_after_seconds),
        ("ca_file", before.ca_file != after.ca_file),
    ]
    .into_iter()
    .filter(|(_, changed)| *changed)
    .map(|(field, _)| field)
    .collect()
}
