use crate::store::STORE_DEADLINE;
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::trusted_dir::{open_trusted_dir, TrustedDirError};
use core_config::trusted_file::read_trusted_utf8;
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};


pub const MODULE: &str = "posture";


pub const SETTINGS_REQUEST: &str = "settings";


pub const MIN_INTERVAL_SECONDS: u64 = 60;


pub const MAX_INTERVAL_SECONDS: u64 = 86_400;


pub const MAX_DEADLINE_SECONDS: u64 = 900;


pub const MAX_STATEMENT_DEADLINE_SECONDS: u64 = 600;


/// Start-only: the tenant and every path. Live: the interval, the scan deadline and the statement deadline.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostureSettings {
    pub tenant: String,
    pub pg_settings: PathBuf,
    pub audit_file: PathBuf,
    pub secrets_directory: PathBuf,
    pub work_directory: PathBuf,
    pub declarations_file: PathBuf,
    pub interval_seconds: u64,
    pub deadline_seconds: u64,
    pub statement_deadline_seconds: u64,
}


pub fn setting_error(field: &str, reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: format!("settings.{field}"),
        reason: reason.to_owned(),
    }
}


pub fn within(field: &str, value: u64, low: u64, high: u64) -> Result<(), ConfigError> {
    if (low..=high).contains(&value) {
        Ok(())
    } else {
        Err(setting_error(field, &format!("must be between {low} and {high}")))
    }
}


pub fn absolute(field: &str, path: &Path) -> Result<(), ConfigError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(setting_error(field, "must be an absolute path"))
    }
}


/// How many clusters one cycle can scan when each may run to its deadline.
pub fn clusters_that_fit(deadline_seconds: u64, interval_seconds: u64) -> u64 {
    interval_seconds.checked_div(deadline_seconds).unwrap_or(0)
}


/// True when `clusters` scans, each running to its deadline, end inside one interval.
pub fn budget_fits(clusters: usize, deadline_seconds: u64, interval_seconds: u64) -> bool {
    u64::try_from(clusters).is_ok_and(|count| count <= clusters_that_fit(deadline_seconds, interval_seconds))
}


pub fn validate_settings(settings: &PostureSettings) -> Result<(), ConfigError> {
    tenant_scope(&settings.tenant).map_err(|_refused| setting_error("tenant", "is not a valid tenant name"))?;
    absolute("secrets_directory", &settings.secrets_directory)?;
    absolute("work_directory", &settings.work_directory)?;
    absolute("declarations_file", &settings.declarations_file)?;
    within("interval_seconds", settings.interval_seconds, MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS)?;
    within("deadline_seconds", settings.deadline_seconds, 1, MAX_DEADLINE_SECONDS)?;
    within(
        "statement_deadline_seconds",
        settings.statement_deadline_seconds,
        STORE_DEADLINE.as_secs(),
        MAX_STATEMENT_DEADLINE_SECONDS,
    )?;
    if settings.deadline_seconds > settings.interval_seconds {
        Err(setting_error("deadline_seconds", "must not exceed interval_seconds"))
    } else {
        Ok(())
    }
}


/// Everything except the three live values must equal the start-up snapshot.
pub fn start_only_changed(baseline: &PostureSettings, current: &PostureSettings) -> bool {
    let same_live = PostureSettings {
        interval_seconds: baseline.interval_seconds,
        deadline_seconds: baseline.deadline_seconds,
        statement_deadline_seconds: baseline.statement_deadline_seconds,
        ..current.clone()
    };
    same_live != *baseline
}


pub const MAX_SETTINGS_BYTES: u64 = 65_536;


/// One read through the trusted-file check (owner, mode, link count, symlink, size), as the declarations file.
pub fn load_settings(file: &Path) -> Result<PostureSettings, ConfigError> {
    let text = read_trusted_utf8(file, MAX_SETTINGS_BYTES).map_err(|refusal| ConfigError::WatchedFile {
        file: file.display().to_string(),
        reason: refusal.to_string(),
    })?;
    let settings: PostureSettings = parse_document(&text, &file.display().to_string())?;
    validate_settings(&settings)?;
    Ok(settings)
}


pub fn settings_state(settings: &PostureSettings) -> ConfigState {
    [
        ("tenant", settings.tenant.clone()),
        ("pg_settings", settings.pg_settings.display().to_string()),
        ("audit_file", settings.audit_file.display().to_string()),
        ("secrets_directory", settings.secrets_directory.display().to_string()),
        ("work_directory", settings.work_directory.display().to_string()),
        ("declarations_file", settings.declarations_file.display().to_string()),
        ("interval_seconds", settings.interval_seconds.to_string()),
        ("deadline_seconds", settings.deadline_seconds.to_string()),
        ("statement_deadline_seconds", settings.statement_deadline_seconds.to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


pub fn settings_loader(file: PathBuf, baseline: PostureSettings) -> Box<LoaderFn<PostureSettings>> {
    Box::new(move || {
        let current = load_settings(&file)?;
        if start_only_changed(&baseline, &current) {
            Err(setting_error(
                "start-only",
                "tenant and every path are read at start only, restart the service to change them",
            ))
        } else {
            Ok(current)
        }
    })
}


/// Every record of the service goes under the non-customer tenant `all`.
pub fn context_for(target: &Path, request: &str) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: target.display().to_string(),
        origin: request.to_owned(),
    }
}


/// The baseline is the one read of the settings file the caller already made.
pub fn open_settings_engine(file: &Path, baseline: PostureSettings, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<PostureSettings>, ConfigError> {
    open_engine(
        settings_loader(file.to_path_buf(), baseline),
        settings_state,
        Vec::new(),
        audit,
        context_for(file, SETTINGS_REQUEST),
    )
}


/// The secrets directory, opened once at start; the handle is kept for every later open beneath it.
pub fn open_secrets_directory(settings: &PostureSettings, trusted_uid: u32) -> Result<OwnedFd, TrustedDirError> {
    open_trusted_dir(&settings.secrets_directory, trusted_uid)
}
