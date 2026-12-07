//! The service settings file and the reload engines of the settings and of the report definitions.

use crate::error::ScheduleError;
use crate::heartbeat::check_heartbeat;
use crate::model::ReportFile;
use crate::schedule::load_report_file;
use crate::store::{default_max_reports, MAX_REPORTS_LIMIT};
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::load::load_file;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use metric_alerts::service::{setting_error, within};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;


pub const MODULE: &str = "sla-report";


pub const SETTINGS_REQUEST: &str = "settings";


pub const REPORTS_REQUEST: &str = "reports";


pub const MIN_ROUND_SECONDS: u64 = 60;


pub const MAX_ROUND_SECONDS: u64 = 3600;


pub const MAX_GAP_SECONDS: u64 = 86_400;


/// Start-only: `heartbeat_file`, `reports_file`, `output_dir`, `state_file`, `audit_file`, `pg_settings` and `tenant`. Live: `fetch_settings`, `round_seconds`, `max_gap_seconds` and `max_reports`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub fetch_settings: PathBuf,
    pub reports_file: PathBuf,
    pub output_dir: PathBuf,
    pub state_file: PathBuf,
    pub audit_file: PathBuf,
    pub pg_settings: PathBuf,
    pub tenant: String,
    pub round_seconds: u64,
    pub max_gap_seconds: i64,
    #[serde(default = "default_max_reports")]
    pub max_reports: u64,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
}


/// One round's snapshot: the settings and the definitions in force when it starts, and the stop flag the signal path sets.
#[derive(Debug, Clone)]
pub struct Live {
    pub settings: Arc<ServiceSettings>,
    pub reports: Arc<ReportFile>,
    pub stop: Arc<AtomicBool>,
}


pub fn validate_settings(settings: &ServiceSettings) -> Result<(), ConfigError> {
    within("round_seconds", settings.round_seconds, MIN_ROUND_SECONDS, MAX_ROUND_SECONDS)?;
    within("max_gap_seconds", settings.max_gap_seconds.max(0).unsigned_abs(), 1, MAX_GAP_SECONDS)?;
    within("max_reports", settings.max_reports, 1, MAX_REPORTS_LIMIT)?;
    let paths = [
        ("reports_file", &settings.reports_file),
        ("output_dir", &settings.output_dir),
        ("state_file", &settings.state_file),
        ("audit_file", &settings.audit_file),
        ("pg_settings", &settings.pg_settings),
    ];
    match paths.iter().find(|(_, path)| !path.is_absolute()) {
        Some((field, _)) => Err(setting_error(field, "must be an absolute path")),
        None => Ok(()),
    }
}


pub fn load_settings(file: &Path) -> Result<ServiceSettings, ConfigError> {
    let settings: ServiceSettings = load_file(file)?;
    validate_settings(&settings)?;
    check_heartbeat(&settings, file)?;
    Ok(settings)
}


/// Everything except the three live values must equal the start-up snapshot.
pub fn start_only_changed(baseline: &ServiceSettings, current: &ServiceSettings) -> bool {
    let same_live = ServiceSettings {
        fetch_settings: baseline.fetch_settings.clone(),
        round_seconds: baseline.round_seconds,
        max_gap_seconds: baseline.max_gap_seconds,
        max_reports: baseline.max_reports,
        ..current.clone()
    };
    same_live != *baseline
}


pub fn settings_state(settings: &ServiceSettings) -> ConfigState {
    [
        ("fetch_settings", settings.fetch_settings.display().to_string()),
        ("reports_file", settings.reports_file.display().to_string()),
        ("output_dir", settings.output_dir.display().to_string()),
        ("state_file", settings.state_file.display().to_string()),
        ("audit_file", settings.audit_file.display().to_string()),
        ("pg_settings", settings.pg_settings.display().to_string()),
        ("tenant", settings.tenant.clone()),
        ("round_seconds", settings.round_seconds.to_string()),
        ("max_gap_seconds", settings.max_gap_seconds.to_string()),
        ("max_reports", settings.max_reports.to_string()),
        (
            "heartbeat_file",
            settings
                .heartbeat_file
                .as_ref()
                .map_or_else(String::new, |path| path.display().to_string()),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


pub fn settings_loader(file: PathBuf, baseline: ServiceSettings) -> Box<LoaderFn<ServiceSettings>> {
    Box::new(move || {
        let current = load_settings(&file)?;
        if start_only_changed(&baseline, &current) {
            Err(setting_error(
                "start-only",
                "heartbeat_file, reports_file, output_dir, state_file, audit_file, pg_settings and tenant are read at start only, restart the service to change them",
            ))
        } else {
            Ok(current)
        }
    })
}


pub fn reload_context(file: &Path, request: &str) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: file.display().to_string(),
        request_id: request.to_owned(),
    }
}


/// The engine of one settings snapshot: the caller read the file once and that value is the baseline.
pub fn open_service_settings_from(
    file: &Path,
    baseline: ServiceSettings,
    audit: Box<SharedAuditFn>,
) -> Result<ReloadEngine<ServiceSettings>, ConfigError> {
    open_engine(
        settings_loader(file.to_path_buf(), baseline),
        settings_state,
        Vec::new(),
        audit,
        reload_context(file, SETTINGS_REQUEST),
    )
}


pub fn reports_error(file: &Path, error: ScheduleError) -> ConfigError {
    match error {
        ScheduleError::Config(config) => config,
        other => ConfigError::WatchedFile {
            file: file.display().to_string(),
            reason: other.to_string(),
        },
    }
}


pub fn reports_loader(file: PathBuf) -> Box<LoaderFn<ReportFile>> {
    Box::new(move || load_report_file(&file).map_err(|error| reports_error(&file, error)))
}


/// One entry per report id, so a reload audit names the reports that changed.
pub fn reports_state(reports: &ReportFile) -> ConfigState {
    reports
        .reports
        .iter()
        .map(|report| (format!("report.{}", report.id), format!("{report:?}")))
        .collect()
}


pub fn open_reports(file: &Path, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<ReportFile>, ConfigError> {
    open_engine(
        reports_loader(file.to_path_buf()),
        reports_state,
        Vec::new(),
        audit,
        reload_context(file, REPORTS_REQUEST),
    )
}
