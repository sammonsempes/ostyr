//! The service settings file with live reload: a strict ASCII reader, typed checks, start-only keys refused on reload.

use crate::limits::{MAX_CLAIM_SECONDS, MAX_SETTINGS_BYTES, MAX_VALIDITY_DAYS, MIN_CLAIM_SECONDS};
use crate::settings::{is_clean_path, refused, ACTOR, SETTINGS_RULES};
use core_config::error::ConfigError;
use core_config::parse::{open_regular, parse_document, read_text_capped};
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::strict::{refuse_features, refuse_forbidden_bytes};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};


pub const AUDIT_TENANT: &str = "default";


pub const RELOAD_REQUEST: &str = "agent-enrol-reload";


/// `pg_settings`, `ca_file` (the platform CA handed to the device), `device_ca_file` and `device_ca_key_file` are absolute paths read at start only; the two numbers reload live.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub pg_settings: PathBuf,
    pub ca_file: PathBuf,
    pub device_ca_file: PathBuf,
    pub device_ca_key_file: PathBuf,
    pub validity_days: u32,
    pub claim_seconds: u64,
}


/// Paths clean and distinct, validity 1 to 825 days, claim hold 10 to 300 seconds.
pub fn validate_service_settings(settings: &ServiceSettings, file: &str) -> Result<(), ConfigError> {
    let paths = [
        &settings.pg_settings,
        &settings.ca_file,
        &settings.device_ca_file,
        &settings.device_ca_key_file,
    ];
    if !paths.into_iter().all(|path| is_clean_path(path)) {
        Err(refused(
            file,
            "pg_settings, ca_file, device_ca_file and device_ca_key_file must be clean absolute paths",
        ))
    } else if !(1..=MAX_VALIDITY_DAYS).contains(&settings.validity_days) {
        Err(refused(file, "validity_days must be 1 to 825"))
    } else if !(MIN_CLAIM_SECONDS..=MAX_CLAIM_SECONDS).contains(&settings.claim_seconds) {
        Err(refused(file, "claim_seconds must be 10 to 300"))
    } else {
        Ok(())
    }
}


/// The bytes are checked (ASCII, no tag, anchor, alias, escape or block scalar), then parsed typed and validated.
pub fn parse_service_settings(text: &str, file: &str) -> Result<ServiceSettings, ConfigError> {
    refuse_forbidden_bytes(text, file)?;
    refuse_features(text, file, SETTINGS_RULES)?;
    let settings: ServiceSettings = parse_document(text, file)?;
    validate_service_settings(&settings, file)?;
    Ok(settings)
}


/// One capped read of a regular file, judged on the opened handle.
pub fn load_service_settings(path: &Path) -> Result<ServiceSettings, ConfigError> {
    let file = path.display().to_string();
    let mut handle = open_regular(path, &file)?;
    let text = read_text_capped(&mut handle, &file, MAX_SETTINGS_BYTES)?;
    parse_service_settings(&text, &file)
}


/// One entry per setting, so the diff of a reload names what changed.
pub fn service_state(settings: &ServiceSettings) -> ConfigState {
    [
        ("pg_settings", settings.pg_settings.display().to_string()),
        ("ca_file", settings.ca_file.display().to_string()),
        ("device_ca_file", settings.device_ca_file.display().to_string()),
        ("device_ca_key_file", settings.device_ca_key_file.display().to_string()),
        ("validity_days", settings.validity_days.to_string()),
        ("claim_seconds", settings.claim_seconds.to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// The first call returns the baseline the caller read; a later one reads the file and refuses a changed start-only key.
pub fn service_loader(path: PathBuf, baseline: ServiceSettings) -> Box<LoaderFn<ServiceSettings>> {
    let seeded = AtomicBool::new(false);
    Box::new(move || {
        if seeded.swap(true, Ordering::SeqCst) {
            let current = load_service_settings(&path)?;
            if current.pg_settings == baseline.pg_settings
                && current.ca_file == baseline.ca_file
                && current.device_ca_file == baseline.device_ca_file
                && current.device_ca_key_file == baseline.device_ca_key_file
            {
                Ok(current)
            } else {
                Err(refused(
                    "settings",
                    "pg_settings, ca_file, device_ca_file and device_ca_key_file are read at start only, restart the service to change them",
                ))
            }
        } else {
            Ok(baseline.clone())
        }
    })
}


/// The reload engine over a baseline already read; an invalid or start-only-changing file is refused and the old settings stay.
pub fn open_service_engine(
    path: PathBuf,
    baseline: ServiceSettings,
    audit: Box<SharedAuditFn>,
) -> Result<ReloadEngine<ServiceSettings>, ConfigError> {
    let context = ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: ACTOR.to_owned(),
        target: path.display().to_string(),
        request_id: RELOAD_REQUEST.to_owned(),
    };
    open_engine(service_loader(path, baseline), service_state, Vec::new(), audit, context)
}
