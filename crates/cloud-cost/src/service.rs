//! The `ostyr-cost` settings: the service file, the live snapshot of its three files, and the reload engine over them.

use crate::budget::load_budgets;
use crate::fetch_model::FetchSettings;
use crate::fetch_settings::{parse_fetch_settings, validate_settings};
use crate::heartbeat::check_snapshot;
use crate::model::Budgets;
use crate::settings::{validate_config, CostLoadConfig};
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::load::load_file;
use core_config::parse::read_file;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use tracing::warn;


pub const MODULE: &str = "cost";


pub const SETTINGS_REQUEST: &str = "settings";


pub const MIN_INTERVAL_SECONDS: u64 = 60;


pub const MAX_INTERVAL_SECONDS: u64 = 86_400;


pub const STATE_DIGEST_CHARS: usize = 16;


/// Start-only: every key but `interval_seconds`, the optional `heartbeat_file` included. The three named files are read again at each reload; their paths are fixed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub tenant: String,
    pub pg_settings: PathBuf,
    pub audit_file: PathBuf,
    pub sources_file: PathBuf,
    pub budgets_file: PathBuf,
    pub clickhouse_settings: PathBuf,
    pub interval_seconds: u64,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
}


/// One whole snapshot: the service file, the sources of this tenant, the ids of the sources of another tenant (refused), the budgets and the ClickHouse settings.
#[derive(Debug, Clone)]
pub struct LiveConfig {
    pub settings: ServiceSettings,
    pub fetch: FetchSettings,
    pub foreign: Vec<String>,
    pub budgets: Budgets,
    pub load: CostLoadConfig,
}


pub fn setting_error(field: &str, reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: format!("settings.{field}"),
        reason: reason.to_owned(),
    }
}


pub fn validate_service(settings: &ServiceSettings) -> Result<(), ConfigError> {
    let paths = [
        ("pg_settings", &settings.pg_settings),
        ("audit_file", &settings.audit_file),
        ("sources_file", &settings.sources_file),
        ("budgets_file", &settings.budgets_file),
        ("clickhouse_settings", &settings.clickhouse_settings),
    ];
    paths.iter().try_for_each(|(field, path)| {
        if path.is_absolute() {
            Ok(())
        } else {
            Err(setting_error(field, "must be an absolute path"))
        }
    })?;
    tenant_scope(&settings.tenant).map_err(|_bad| setting_error("tenant", "not a valid tenant name"))?;
    if (MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&settings.interval_seconds) {
        Ok(())
    } else {
        Err(setting_error(
            "interval_seconds",
            &format!("must be between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS}"),
        ))
    }
}


pub fn load_service(file: &Path) -> Result<ServiceSettings, ConfigError> {
    let settings: ServiceSettings = load_file(file)?;
    validate_service(&settings)?;
    Ok(settings)
}


/// Everything but the live interval must equal the start snapshot.
pub fn start_only_changed(baseline: &ServiceSettings, current: &ServiceSettings) -> bool {
    let live_interval = ServiceSettings {
        interval_seconds: baseline.interval_seconds,
        ..current.clone()
    };
    live_interval != *baseline
}


/// The three files of one snapshot, each read once through core-config's bounded regular-file read and validated; a source of another tenant is set aside by id.
pub fn read_live(settings: &ServiceSettings) -> Result<LiveConfig, ConfigError> {
    let sources_text = read_file(&settings.sources_file)?;
    let all = parse_fetch_settings(&sources_text, "sources_file")?;
    validate_settings(&all).map_err(|error| setting_error("sources_file", &error.to_string()))?;
    let budgets_text = read_file(&settings.budgets_file)?;
    let budgets = load_budgets(&budgets_text, "budgets_file").map_err(|error| setting_error("budgets_file", &error.to_string()))?;
    let load: CostLoadConfig = load_file(&settings.clickhouse_settings)?;
    validate_config(&load).map_err(|error| setting_error("clickhouse_settings", &error.to_string()))?;
    if load.tenant == settings.tenant {
        let (own, foreign): (Vec<_>, Vec<_>) = all.sources.into_iter().partition(|source| source.tenant == settings.tenant);
        Ok(LiveConfig {
            settings: settings.clone(),
            fetch: FetchSettings {
                secrets_dir: all.secrets_dir,
                sources: own,
            },
            foreign: foreign.into_iter().map(|source| source.id).collect(),
            budgets,
            load,
        })
    } else {
        Err(setting_error("clickhouse_settings", "the tenant must equal the service tenant"))
    }
}


pub fn digest_of(value: &dyn Debug) -> String {
    let digest = Sha256::digest(format!("{value:?}").as_bytes());
    digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        .chars()
        .take(STATE_DIGEST_CHARS)
        .collect()
}


/// Counts and digests only: no path, name, amount or credential reference reaches the audit.
pub fn live_state(live: &LiveConfig) -> ConfigState {
    [
        ("interval_seconds", live.settings.interval_seconds.to_string()),
        ("sources", live.fetch.sources.len().to_string()),
        ("sources_digest", digest_of(&live.fetch)),
        ("foreign_sources", live.foreign.len().to_string()),
        ("budgets", live.budgets.budgets.len().to_string()),
        ("budgets_digest", digest_of(&live.budgets)),
        ("clickhouse_digest", digest_of(&live.load)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// A start-only difference, a changed `secrets_dir` (remembered from the first load) or a tenant mismatch refuses the whole reload.
pub fn live_loader(file: PathBuf, baseline: ServiceSettings) -> Box<LoaderFn<LiveConfig>> {
    let secrets = Mutex::new(None::<PathBuf>);
    Box::new(move || {
        let settings = load_service(&file)?;
        if start_only_changed(&baseline, &settings) {
            Err(setting_error(
                "start-only",
                "tenant, pg_settings, audit_file, sources_file, budgets_file, clickhouse_settings and heartbeat_file are read at start only, restart the service to change them",
            ))
        } else {
            let live = read_live(&settings)?;
            check_snapshot(&file, &settings, &live, None).map_err(|reason| setting_error("heartbeat_file", reason))?;
            let mut held = secrets.lock().unwrap_or_else(PoisonError::into_inner);
            let start_dir = held.get_or_insert_with(|| live.fetch.secrets_dir.clone());
            if *start_dir == live.fetch.secrets_dir {
                live.foreign
                    .iter()
                    .for_each(|source_id| warn!(source_id, "foreign_sources: a source of another tenant is refused"));
                Ok(live)
            } else {
                Err(setting_error("secrets_dir", "is read at start only, restart the service to change it"))
            }
        }
    })
}


/// `baseline` is the one start read: the engine's own first load must equal it or the start is refused.
pub fn open_live(file: &Path, baseline: ServiceSettings, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<LiveConfig>, ConfigError> {
    let context = ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: file.display().to_string(),
        request_id: SETTINGS_REQUEST.to_owned(),
    };
    open_engine(live_loader(file.to_path_buf(), baseline), live_state, Vec::new(), audit, context)
}
