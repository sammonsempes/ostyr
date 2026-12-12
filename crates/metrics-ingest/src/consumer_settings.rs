use crate::agent_writer::log_notice_on_change;
use crate::model::Limits;
use crate::settings::{validate_limits, validated_statement, MetricsSettings, SettingsError};
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::load::load_file;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine, Subscriber};
use core_config::types::{BoxError, ConfigState, LoaderFn, SharedAuditFn};
use core_pg::settings::{settings_state as pg_state, PgSettings};
use serde::Deserialize;
use siem_ingest::error::SettingsError as IngestSettingsError;
use siem_ingest::settings::{settings_state, validate_settings, IngestSettings};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use thiserror::Error;


pub const MODULE: &str = "metrics-ingest";


pub const RELOAD_REQUEST_ID: &str = "metrics-consumer-reload";


pub const INGEST_SECTION: &str = "ingest";


pub const LIMITS_SECTION: &str = "limits";


pub const CMDB_SECTION: &str = "cmdb_postgres";


pub const AUDIT_FILE_KEY: &str = "audit_file";


pub const MAX_METRICS_BATCH_MESSAGES: usize = 1_000;


pub const MAX_RELAY_NAME_BYTES: usize = 63;


pub const OTHER_DURABLES: [&str; 2] = ["siem-ingest", "detection"];


/// The consumer's settings file: `ingest` is siem-ingest's own settings (NATS and ClickHouse, nothing copied), `limits` the decode and batch caps, `audit_file` the append-only audit log (read at start only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ConsumerFile {
    pub ingest: IngestSettings,
    pub limits: Limits,
    pub cmdb_postgres: Option<PgSettings>,
    pub audit_file: PathBuf,
    pub heartbeat_file: Option<PathBuf>,
    pub relay_spool: Option<SpoolSettings>,
}


/// The relay's window-sample spool: the read-only mounted directory and the relay name every row must carry (start only; the row tenant is always `default`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolSettings {
    pub dir: PathBuf,
    pub relay_name: String,
}


#[derive(Debug, Error)]
pub enum ConsumerSettingsError {
    #[error(transparent)]
    Ingest(#[from] IngestSettingsError),
    #[error(transparent)]
    Metrics(#[from] SettingsError),
    #[error("{field} {reason}")]
    Refused { field: &'static str, reason: &'static str },
}


#[derive(Debug, Error)]
pub enum OpenError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Ingest(#[from] ConsumerSettingsError),
    #[error(transparent)]
    Limits(#[from] SettingsError),
}


/// The two settings engines of one file, each reloaded on its own and each keeping its old value when the new file is refused.
#[derive(Clone)]
pub struct Engines {
    pub ingest: Arc<ReloadEngine<IngestSettings>>,
    pub limits: Arc<ReloadEngine<Limits>>,
    pub cmdb: Arc<ReloadEngine<Option<PgSettings>>>,
}


/// The sender's settings for one cycle: the ClickHouse part of the ingest snapshot and the limits snapshot.
pub fn metrics_view(ingest: &IngestSettings, limits: &Limits) -> MetricsSettings {
    MetricsSettings {
        url: ingest.clickhouse_url.clone(),
        user: ingest.clickhouse_user.clone(),
        password_file: ingest.clickhouse_password_file.clone(),
        ca_file: ingest.clickhouse_ca_file.clone(),
        database: ingest.clickhouse_database.clone(),
        table: ingest.clickhouse_table.clone(),
        timeout_ms: ingest.insert_timeout_ms,
        limits: limits.clone(),
    }
}


/// siem-ingest's rules, then the consumer's own: its durable is not another service's, its fetch is below its message ceiling, its sender settings are valid.
pub fn validate_consumer(ingest: &IngestSettings) -> Result<(), ConsumerSettingsError> {
    validate_settings(ingest)?;
    if ingest.heartbeat_file.is_some() {
        Err(ConsumerSettingsError::Refused {
            field: "ingest.heartbeat_file",
            reason: "is not read by this service, set the top-level heartbeat_file",
        })
    } else if OTHER_DURABLES.contains(&ingest.nats_consumer.as_str()) {
        Err(ConsumerSettingsError::Refused {
            field: "nats_consumer",
            reason: "must not be the durable of siem-ingest or detection",
        })
    } else if ingest.max_batch_messages > MAX_METRICS_BATCH_MESSAGES {
        Err(ConsumerSettingsError::Refused {
            field: "max_batch_messages",
            reason: "is above the metrics consumer ceiling of 1000",
        })
    } else {
        validated_statement(&metrics_view(ingest, &Limits::default()))
            .map(drop)
            .map_err(ConsumerSettingsError::from)
    }
}


/// An absolute directory and a relay name of `[a-z0-9-]`, 1 to 63 bytes, no leading `-` (the relay's own grammar).
pub fn validate_spool(spool: &Option<SpoolSettings>) -> Result<(), ConsumerSettingsError> {
    match spool {
        None => Ok(()),
        Some(settings) if !settings.dir.is_absolute() => Err(ConsumerSettingsError::Refused {
            field: "relay_spool.dir",
            reason: "must be an absolute path",
        }),
        Some(settings) if !valid_relay_name(&settings.relay_name) => Err(ConsumerSettingsError::Refused {
            field: "relay_spool.relay_name",
            reason: "must be 1 to 63 characters of a-z, 0-9 and -, not starting with -",
        }),
        Some(_valid) => Ok(()),
    }
}


pub fn valid_relay_name(name: &str) -> bool {
    (1..=MAX_RELAY_NAME_BYTES).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}


pub fn limits_state(limits: &Limits) -> ConfigState {
    ConfigState::from([("limits".to_owned(), format!("{limits:?}"))])
}


pub fn cmdb_state(settings: &Option<PgSettings>) -> ConfigState {
    match settings {
        Some(pg) => pg_state(pg),
        None => ConfigState::from([(CMDB_SECTION.to_owned(), "absent".to_owned())]),
    }
}


pub fn context_for(path: &Path, section: &str) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: format!("{} {section}", path.display()),
        origin: RELOAD_REQUEST_ID.to_owned(),
    }
}


pub fn shared_audit(audit: &Arc<SharedAuditFn>) -> Box<SharedAuditFn> {
    let shared = Arc::clone(audit);
    Box::new(move |entry| shared(entry))
}


/// The paths read at start only: the audit log and the optional heartbeat file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPaths {
    pub audit_file: PathBuf,
    pub heartbeat_file: Option<PathBuf>,
}


pub fn fixed_paths(file: &ConsumerFile) -> FixedPaths {
    FixedPaths {
        audit_file: file.audit_file.clone(),
        heartbeat_file: file.heartbeat_file.clone(),
    }
}


/// A reload whose file names another audit log or heartbeat file is refused whole: both are opened once at start.
pub fn same_fixed_paths(loaded: &ConsumerFile, running: &FixedPaths) -> Result<(), ConfigError> {
    if fixed_paths(loaded) == *running {
        Ok(())
    } else {
        Err(ConfigError::WatchedFile {
            file: "audit_file, heartbeat_file".to_owned(),
            reason: "read at start only, restart to change it".to_owned(),
        })
    }
}


/// The audit log must be an absolute path: a relative one would follow the working directory.
pub fn validate_audit_file(audit_file: &Path) -> Result<(), ConsumerSettingsError> {
    if audit_file.is_absolute() {
        Ok(())
    } else {
        Err(ConsumerSettingsError::Refused {
            field: AUDIT_FILE_KEY,
            reason: "is required and must be an absolute path",
        })
    }
}


/// The first load of an engine is the part already parsed and validated, so the file is read once at open; later loads read the file again.
pub fn first_then_file<Part: Send + 'static>(
    first: Part,
    (path, fixed): (PathBuf, FixedPaths),
    pick: fn(ConsumerFile) -> Part,
) -> Box<LoaderFn<Part>> {
    let pending = Mutex::new(Some(first));
    Box::new(move || match pending.lock().unwrap_or_else(PoisonError::into_inner).take() {
        Some(part) => Ok(part),
        None => load_file::<ConsumerFile>(&path)
            .and_then(|loaded| same_fixed_paths(&loaded, &fixed).map(|()| loaded))
            .map(pick),
    })
}


/// Both engines start from one read of the file; a first file that is unreadable or invalid fails here, a later one is refused by `reload`.
pub fn open_consumer(path: PathBuf, audit: &Arc<SharedAuditFn>) -> Result<Engines, OpenError> {
    let file = load_file::<ConsumerFile>(&path)?;
    validate_audit_file(&file.audit_file)?;
    open_engines(path, file, audit)
}


/// The engines of an already parsed file, so a caller that needs `audit_file` first reads the file once.
pub fn open_engines(path: PathBuf, file: ConsumerFile, audit: &Arc<SharedAuditFn>) -> Result<Engines, OpenError> {
    validate_consumer(&file.ingest)?;
    let fixed = fixed_paths(&file);
    validate_spool(&file.relay_spool)?;
    validate_limits(&file.limits)?;
    let ingest = open_engine(
        first_then_file(file.ingest, (path.clone(), fixed.clone()), |loaded| loaded.ingest),
        settings_state,
        vec![Subscriber {
            section: INGEST_SECTION.to_owned(),
            validate: Box::new(|settings| validate_consumer(settings).map_err(BoxError::from)),
            apply: Box::new(|_| ()),
        }],
        shared_audit(audit),
        context_for(&path, INGEST_SECTION),
    )
    .map_err(OpenError::from);
    let limits = open_engine(
        first_then_file(file.limits, (path.clone(), fixed.clone()), |loaded| loaded.limits),
        limits_state,
        vec![Subscriber {
            section: LIMITS_SECTION.to_owned(),
            validate: Box::new(|limits| validate_limits(limits).map_err(BoxError::from)),
            apply: Box::new(|_| ()),
        }],
        shared_audit(audit),
        context_for(&path, LIMITS_SECTION),
    )
    .map_err(OpenError::from);
    let known = AtomicBool::new(file.cmdb_postgres.is_some());
    let cmdb = open_engine(
        first_then_file(file.cmdb_postgres, (path.clone(), fixed), |loaded| loaded.cmdb_postgres),
        cmdb_state,
        vec![Subscriber {
            section: CMDB_SECTION.to_owned(),
            validate: Box::new(|_| Ok(())),
            apply: Box::new(move |settings| {
                log_notice_on_change(&known, settings);
            }),
        }],
        shared_audit(audit),
        context_for(&path, CMDB_SECTION),
    )
    .map_err(OpenError::from);
    ingest.and_then(|opened| {
        limits.and_then(|limited| {
            cmdb.map(|cmdb_opened| Engines {
                ingest: Arc::new(opened),
                limits: Arc::new(limited),
                cmdb: Arc::new(cmdb_opened),
            })
        })
    })
}
