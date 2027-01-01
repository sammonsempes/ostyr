use crate::intel_trigger::{validate_intel_trigger, IntelTrigger, IntelTriggerError};
use crate::schedule::MAX_GRACE_SECONDS;
use crate::stat_model::{validate_stat_hunts, StatHunt};
use crate::tick::{check_limits, TickError, TickLimits, DEFAULT_MAX_RUNS, DEFAULT_MAX_RUNS_PER_TICK, DEFAULT_MAX_TENANTS};
use core_config::error::ConfigError;
use core_config::heartbeat::check_heartbeat_path;
use core_config::load::load_file;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine, Subscriber};
use core_config::types::{ConfigState, SharedAuditFn};
use intel_feeds::config::ClickhouseConfig;
use metric_alerts::fetch::{load_fetch_settings, FetchError};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;


pub const HUNT_SECTION: &str = "hunt";


pub const MIN_TICK_SECONDS: u64 = 10;


pub const MAX_TICK_SECONDS: u64 = 3_600;


pub fn default_max_runs_per_tick() -> usize {
    DEFAULT_MAX_RUNS_PER_TICK
}


/// The service settings. `tenants` are checked by the tick one by one (a refused one is counted); `pg_settings` and `audit_file` are start-only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HuntSettings {
    pub pg_settings: PathBuf,
    pub clickhouse_settings: PathBuf,
    pub packs_dir: PathBuf,
    pub audit_file: PathBuf,
    pub tenants: Vec<String>,
    pub tick_seconds: u64,
    #[serde(default)]
    pub grace_seconds: i64,
    #[serde(default = "default_max_runs_per_tick")]
    pub max_runs_per_tick: usize,
    #[serde(default)]
    pub stat_hunts: Vec<StatHunt>,
    #[serde(default)]
    pub intel_trigger: Option<IntelTrigger>,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
}


#[derive(Debug, Error)]
pub enum HuntSettingsError {
    #[error("tick_seconds must be {MIN_TICK_SECONDS} to {MAX_TICK_SECONDS}")]
    TickSeconds,
    #[error("grace_seconds must be 0 to {MAX_GRACE_SECONDS}")]
    Grace,
    #[error("pg_settings and audit_file can only change with a restart")]
    StartOnly,
    #[error("audit_file must be an absolute path")]
    AuditFile,
    #[error("stat_hunts: invalid `{0}`")]
    StatHunt(&'static str),
    #[error("intel_trigger.readers can only change with a restart")]
    IntelStartOnly,
    #[error("intel_trigger: invalid")]
    Intel(#[from] IntelTriggerError),
    #[error("intel_trigger: the hunt ClickHouse settings could not be read")]
    LoaderSettings(#[source] FetchError),
    #[error("heartbeat_file can only change with a restart")]
    HeartbeatStartOnly,
    #[error("heartbeat_file {0}")]
    Heartbeat(&'static str),
    #[error("tick limits refused")]
    Limits(#[from] TickError),
}


#[derive(Debug, Error)]
pub enum OpenError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Invalid(#[from] HuntSettingsError),
}


/// The limits one tick runs under, from the settings.
pub fn tick_limits(settings: &HuntSettings) -> TickLimits {
    TickLimits {
        grace_seconds: settings.grace_seconds,
        max_runs: DEFAULT_MAX_RUNS,
        max_tenants: DEFAULT_MAX_TENANTS,
        max_runs_per_tick: settings.max_runs_per_tick,
    }
}


pub fn validate_hunt(settings: &HuntSettings) -> Result<(), HuntSettingsError> {
    if !(MIN_TICK_SECONDS..=MAX_TICK_SECONDS).contains(&settings.tick_seconds) {
        Err(HuntSettingsError::TickSeconds)
    } else if !(0..=MAX_GRACE_SECONDS).contains(&settings.grace_seconds) {
        Err(HuntSettingsError::Grace)
    } else if !settings.audit_file.is_absolute() {
        Err(HuntSettingsError::AuditFile)
    } else {
        validate_stat_hunts(&settings.stat_hunts).map_err(HuntSettingsError::StatHunt)?;
        check_limits(&tick_limits(settings), settings.tenants.len()).map_err(HuntSettingsError::from)?;
        validate_intel(settings)
    }
}


/// The intel trigger, when present, against the tenants and the user of the hunt's own ClickHouse settings (read here).
pub fn validate_intel(settings: &HuntSettings) -> Result<(), HuntSettingsError> {
    settings.intel_trigger.as_ref().map_or(Ok(()), |trigger| {
        let loader = load_fetch_settings(&settings.clickhouse_settings).map_err(HuntSettingsError::LoaderSettings)?;
        validate_intel_trigger(trigger, &settings.tenants, &loader.user).map_err(HuntSettingsError::from)
    })
}


/// The path rules of `heartbeat_file`: absolute, bounded, and neither the settings file nor `pg_settings` nor `audit_file`.
pub fn validate_heartbeat(settings: &HuntSettings, settings_file: &Path) -> Result<(), HuntSettingsError> {
    settings.heartbeat_file.as_ref().map_or(Ok(()), |path| {
        check_heartbeat_path(path, settings_file, &[&settings.pg_settings, &settings.audit_file]).map_err(HuntSettingsError::Heartbeat)
    })
}


/// The readers the settings name, none when the trigger is off.
pub fn readers_of(settings: &HuntSettings) -> Vec<ClickhouseConfig> {
    settings.intel_trigger.as_ref().map_or_else(Vec::new, |trigger| trigger.readers.clone())
}


pub fn hunt_state(settings: &HuntSettings) -> ConfigState {
    [
        ("pg_settings", format!("{:?}", settings.pg_settings)),
        ("clickhouse_settings", format!("{:?}", settings.clickhouse_settings)),
        ("packs_dir", format!("{:?}", settings.packs_dir)),
        ("audit_file", format!("{:?}", settings.audit_file)),
        ("tenants", format!("{:?}", settings.tenants)),
        ("tick_seconds", settings.tick_seconds.to_string()),
        ("grace_seconds", settings.grace_seconds.to_string()),
        ("max_runs_per_tick", settings.max_runs_per_tick.to_string()),
        ("stat_hunts", format!("{:?}", settings.stat_hunts)),
        ("intel_trigger", format!("{:?}", settings.intel_trigger)),
        ("heartbeat_file", format!("{:?}", settings.heartbeat_file)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// What a reload must leave as the service started: the start-only values.
#[derive(Debug, Clone)]
pub struct StartedWith {
    pub settings_file: PathBuf,
    pub pg_settings: PathBuf,
    pub audit_file: PathBuf,
    pub readers: Vec<ClickhouseConfig>,
    pub heartbeat_file: Option<PathBuf>,
}


/// Validates a reload: the bounds, and `pg_settings`, `audit_file`, the intel readers and `heartbeat_file` equal to the ones the service started with.
pub fn hunt_subscriber(started: StartedWith) -> Subscriber<HuntSettings> {
    Subscriber {
        section: HUNT_SECTION.to_owned(),
        validate: Box::new(move |config| {
            validate_hunt(config)?;
            validate_heartbeat(config, &started.settings_file)?;
            (config.pg_settings == started.pg_settings && config.audit_file == started.audit_file)
                .then_some(())
                .ok_or(HuntSettingsError::StartOnly)?;
            (readers_of(config) == started.readers)
                .then_some(())
                .ok_or(HuntSettingsError::IntelStartOnly)?;
            (config.heartbeat_file == started.heartbeat_file)
                .then_some(())
                .ok_or(HuntSettingsError::HeartbeatStartOnly)?;
            Ok(())
        }),
        apply: Box::new(|_config| ()),
    }
}


/// Loads and validates the first settings; later reloads go through the subscriber and are refused (and audited `denied`) when invalid.
pub fn open_hunt(path: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> Result<ReloadEngine<HuntSettings>, OpenError> {
    let first = load_file::<HuntSettings>(&path)?;
    open_hunt_from(path, first, audit, context)
}


/// Opens the engine on settings the caller already read: that value is the baseline, the file is read again only by reloads.
pub fn open_hunt_from(
    path: PathBuf,
    first: HuntSettings,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<HuntSettings>, OpenError> {
    validate_hunt(&first)?;
    validate_heartbeat(&first, &path)?;
    let started = StartedWith {
        settings_file: path.clone(),
        pg_settings: first.pg_settings.clone(),
        audit_file: first.audit_file.clone(),
        readers: readers_of(&first),
        heartbeat_file: first.heartbeat_file.clone(),
    };
    let seeded = AtomicBool::new(false);
    let seed = first.clone();
    let loader = move || {
        if seeded.swap(true, Ordering::SeqCst) {
            load_file::<HuntSettings>(&path)
        } else {
            Ok(seed.clone())
        }
    };
    let mut engine = open_engine(Box::new(loader), hunt_state, Vec::new(), audit, context)?;
    engine.subscribers.push(hunt_subscriber(started));
    Ok(engine)
}
