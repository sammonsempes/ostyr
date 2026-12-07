use crate::config::load_config;
use crate::error::StatusPageError;
use crate::heartbeat::{new_heartbeat, prepare_heartbeat, Heartbeat};
use crate::limiter::{new_state, system_millis};
use crate::model::{ComponentState, IncidentInput, PageConfig, ServiceState, DEFAULT_LIMITS};
use crate::publish::{publish_read, run_rounds_beating, UNLIMITED_TICKS};
use crate::render::render;
use crate::serve::serve;
use crate::server::status_router;
use crate::settings::open_settings_engine;
use crate::snapshot::{publish, snapshot_of};
use crate::store_model::PublishedRead;
use crate::types::{IncidentReadFn, SharedState, ShutdownSignal, StateConnectFn};
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_config::reload::{ReloadContext, RELOAD_DECLARED_KEYS};
#[cfg(unix)]
use core_config::signal::reload_on_signals;
use core_config::types::SharedAuditFn;
use core_config::watch::watch_files;
use core_pg::scope::tenant_scope;
use serde::Deserialize;
use std::fs::File;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::TcpListenerStream;


pub const APP_MODULE: &str = "status_page";


pub const DEBOUNCE_MILLIS: u64 = 300;


pub const SAMPLE_INCIDENT_TITLE: &str = "Sample incident";


/// The example server file: the page layout, the settings file (reloaded live), the audit log of reloads and optionally the core-pg settings of the incident store.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppFile {
    pub page_file: PathBuf,
    pub settings_file: PathBuf,
    pub audit_file: PathBuf,
    #[serde(default)]
    pub pg_file: Option<PathBuf>,
    #[serde(default)]
    pub checks_fetch: Option<PathBuf>,
    #[serde(default)]
    pub listen_address: Option<SocketAddr>,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
    #[serde(skip)]
    pub server_file: Option<PathBuf>,
}


pub const AUDIT_DECLARED_KEYS: &[&str] = &RELOAD_DECLARED_KEYS;


/// An audit function appending declared keys only (values are already cut by `reload_entry`) to the audit log file.
pub fn file_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let shared = Arc::clone(log);
    Box::new(move |entry| append_declared(&shared, entry, AUDIT_DECLARED_KEYS))
}


pub fn reload_context(file: &AppFile, tenant: &str) -> ReloadContext {
    ReloadContext {
        actor_id: APP_MODULE.to_owned(),
        tenant: tenant.to_owned(),
        module: APP_MODULE.to_owned(),
        target: file.settings_file.display().to_string(),
        request_id: "settings-reload".to_owned(),
    }
}


/// Sample inputs for the example: the first component degraded with one published incident, the others operational.
pub fn sample_inputs(config: &PageConfig) -> (Vec<ServiceState>, Vec<IncidentInput>) {
    let states = config
        .components
        .iter()
        .enumerate()
        .map(|(position, component)| ServiceState {
            tenant: config.tenant.clone(),
            service: component.service.clone(),
            state: if position == 0 {
                ComponentState::Degraded
            } else {
                ComponentState::Operational
            },
        })
        .collect();
    let incidents = config
        .components
        .first()
        .map(|component| IncidentInput {
            tenant: config.tenant.clone(),
            service: component.service.clone(),
            published: true,
            public_title: SAMPLE_INCIDENT_TITLE.to_owned(),
            started_at: 0,
            resolved_at: None,
            updates: Vec::new(),
            omitted_updates: 0,
            internal_note: String::new(),
            assignee: String::new(),
            asset_ids: Vec::new(),
            addresses: Vec::new(),
        })
        .into_iter()
        .collect();
    (states, incidents)
}


/// Serves the sample page until `shutdown` completes; see `run_app_with`.
pub async fn run_app(file: AppFile, listener: TcpListener, shutdown: ShutdownSignal) -> Result<(), StatusPageError> {
    run_app_with(file, listener, shutdown, (None, None)).await
}


/// Publishes the fixed page without incidents at once, then reads the store in a spawned task (the first read, then the rounds) until it is aborted; the heartbeat file is touched after each healthy round.
pub fn start_publisher_beating(
    config: Arc<PageConfig>,
    state: SharedState,
    (read, checks): (IncidentReadFn, Option<StateConnectFn>),
    heartbeat: Heartbeat,
) -> Result<JoinHandle<()>, StatusPageError> {
    let scope = tenant_scope(&config.tenant)?;
    publish_read(&config, &state, &PublishedRead::default(), true)?;
    Ok(tokio::spawn(run_rounds_beating(
        config,
        state,
        read,
        scope,
        (checks, UNLIMITED_TICKS, heartbeat),
    )))
}


/// Serves until `shutdown` completes; with a reader the page comes from the store (`pg_file` is then required), otherwise from the sample.
pub async fn run_app_with(
    file: AppFile,
    listener: TcpListener,
    shutdown: ShutdownSignal,
    (read, checks): (Option<IncidentReadFn>, Option<StateConnectFn>),
) -> Result<(), StatusPageError> {
    if file.pg_file.is_some() != read.is_some() {
        Err(StatusPageError::ReaderMismatch)?;
    }
    if checks.is_some() && read.is_none() {
        Err(StatusPageError::ChecksWithoutStore)?;
    }
    if file.heartbeat_file.is_some() && file.pg_file.is_none() {
        Err(StatusPageError::HeartbeatWithoutStore)?;
    }
    let beat_path = prepare_heartbeat(&file)?;
    let config = Arc::new(load_config(&file.page_file, &DEFAULT_LIMITS)?);
    let log = Arc::new(open_file_log(&file.audit_file)?);
    let (opened, settings) = open_settings_engine(file.settings_file.clone(), file_audit(&log), reload_context(&file, &config.tenant))?;
    let engine = Arc::new(opened);
    let _watch = watch_files(
        Arc::clone(&engine),
        std::slice::from_ref(&file.settings_file),
        Duration::from_millis(DEBOUNCE_MILLIS),
    )?;
    #[cfg(unix)]
    let _signals = reload_on_signals(Arc::clone(&engine), &[signal_hook::consts::SIGHUP])?;
    let state = Arc::new(new_state(config.tenant.clone(), settings, Box::new(system_millis)));
    let publishing = match read {
        Some(reader) => Some(start_publisher_beating(
            Arc::clone(&config),
            Arc::clone(&state),
            (reader, checks),
            new_heartbeat(beat_path),
        )?),
        None => {
            let (states, incidents) = sample_inputs(&config);
            let rendered = render(&config, &states, &incidents, &[], 0, &DEFAULT_LIMITS)?;
            publish(&state, snapshot_of(&config.tenant, &rendered))?;
            None
        }
    };
    serve(
        Box::pin(TcpListenerStream::new(listener)),
        status_router(Arc::clone(&state)),
        state,
        shutdown,
    )
    .await;
    publishing.iter().for_each(JoinHandle::abort);
    Ok(())
}
