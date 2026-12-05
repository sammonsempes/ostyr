//! The HTTP shell of the enrolment service on core-api: one public route, TLS from the module file, live settings, the module audit log.

use crate::admission::{new_admission, Admission};
use crate::enrol::device_endpoint;
use crate::error::ServeError;
use crate::issuer::{load_issuer, load_platform_ca, DeviceIssuer};
use crate::limits::ENROL_DB_PERMITS;
use crate::service_settings::{load_service_settings, open_service_engine, ServiceSettings, AUDIT_TENANT};
use crate::settings::ACTOR;
use crate::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use axum::routing::post;
use axum::{Extension, Router};
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::logging::reloadable_dispatch;
use core_api::reload::current_entry;
use core_api::routes::{route_key, PUBLIC_RULE};
use core_api::server::{listening_address, new_listener, run_loaded, stop_listener};
use core_api::types::{AccessTable, LogLevelHandle, SharedListener, SharedState, StartupReloadFn};
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_config::load::load_module;
use core_config::reload::{current_config, reload, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::types::{InterruptWait, SharedAuditFn};
use core_config::watch::watch_files;
use core_pg::connect::connect_current;
use core_pg::migrate::migrate;
use core_pg::settings::{open_settings, PgSettings};
use std::io::stdout;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const DEVICE_PATH: &str = "/enrol/device";


pub const SHUTDOWN_GRACE_SECONDS: u64 = 5;


pub const DEBOUNCE: Duration = Duration::from_millis(300);


pub const NOT_OPEN: &str = "the module audit log is not open yet";


pub const PG_REQUEST: &str = "agent-enrol-pg-reload";


pub const SIGHUP: i32 = 1;


pub const SERVE_COMMAND: &str = "serve";


/// What the handler shares: the two live engines, the signing authority (read once at start), the platform CA text and the admission.
pub struct Runtime {
    pub service: Arc<ReloadEngine<ServiceSettings>>,
    pub pg: Arc<ReloadEngine<PgSettings>>,
    pub issuer: DeviceIssuer,
    pub platform_ca: String,
    pub admission: Admission,
}


/// The one route and no other; core-api's own routes stay mounted and refuse without a session.
pub fn enrol_router() -> Router<SharedState> {
    Router::new().route(DEVICE_PATH, post(device_endpoint))
}


/// The route is `Public`: the single-use code, not a session, is the credential.
pub fn enrol_access() -> AccessTable {
    [("POST", DEVICE_PATH)]
        .into_iter()
        .map(|(method, path)| (route_key(method, path), PUBLIC_RULE))
        .collect()
}


/// True when the first argument asks for the service rather than the issue command.
pub fn is_serve(arguments: &[String]) -> bool {
    arguments.first().is_some_and(|first| first == SERVE_COMMAND)
}


/// Logs the bound address once the server listens, so a caller that asked for port 0 finds it.
pub async fn announce(listener: SharedListener) {
    let address = listening_address(&listener).await;
    address.iter().for_each(|bound| {
        let text = bound.to_string();
        tracing::info!(address = text, "serving");
    });
}


/// Appends to the module audit log once `run_loaded` has opened it; an entry before that is an error the engine logs.
pub fn module_audit(listener: SharedListener) -> Box<SharedAuditFn> {
    Box::new(move |entry| match listener.state.get() {
        Some(state) => append_declared(&state.audit, current_entry(state, entry), &RELOAD_DECLARED_KEYS),
        None => Err(AuditError::Io(std::io::Error::other(NOT_OPEN))),
    })
}


pub fn pg_context(file: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: ACTOR.to_owned(),
        target: file.display().to_string(),
        request_id: PG_REQUEST.to_owned(),
    }
}


/// The service's own table, created on a fresh database as every service of the stack does.
pub async fn migrate_store(pg: &ReloadEngine<PgSettings>) -> Result<(), ServeError> {
    let client = connect_current(pg).await?;
    let deadline = Duration::from_secs(current_config(pg).statement_timeout_secs);
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, deadline).await?;
    Ok(())
}


/// Replays a reload the engine refused before the audit log was open.
pub fn startup_reload<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>) -> StartupReloadFn {
    let owned = Arc::clone(engine);
    Box::new(move || reload(&owned))
}


#[cfg(unix)]
pub fn keep_signals<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>) -> Result<impl Sized, ServeError> {
    Ok(core_config::signal::reload_on_signals(Arc::clone(engine), &[SIGHUP])?)
}


#[cfg(not(unix))]
pub struct NoSignals;


#[cfg(not(unix))]
pub fn keep_signals<Config>(_engine: &Arc<ReloadEngine<Config>>) -> Result<NoSignals, ServeError> {
    Ok(NoSignals)
}


/// A settings file reloads on a change and on `SIGHUP`; the guards live as long as the returned value.
pub fn keep_reloading<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>, file: &Path) -> Result<impl Sized, ServeError> {
    let watch = watch_files(Arc::clone(engine), &[PathBuf::from(file)], DEBOUNCE)?;
    let signals = keep_signals(engine)?;
    Ok((watch, signals))
}


/// Both files are live: the service file (except its four paths) and the core-pg file reload on change and `SIGHUP`, audited in the module audit log.
pub async fn serve_enrol(arguments: &[String], listener: SharedListener, log: Option<LogLevelHandle>) -> Result<(), ServeError> {
    let (module_file, service_file) = match arguments {
        [command, module_file, service_file] if command == SERVE_COMMAND => Ok((module_file, service_file)),
        _ => Err(ServeError::Usage),
    }?;
    let loaded = load_module(Path::new(module_file))?;
    let baseline = load_service_settings(Path::new(service_file))?;
    let issuer = load_issuer(&baseline.device_ca_file, &baseline.device_ca_key_file)?;
    let platform_ca = load_platform_ca(&baseline.ca_file)?;
    let pg_file = baseline.pg_settings.clone();
    let service = Arc::new(open_service_engine(
        PathBuf::from(service_file),
        baseline,
        module_audit(listener.clone()),
    )?);
    let pg = Arc::new(open_settings(pg_file.clone(), module_audit(listener.clone()), pg_context(&pg_file))?);
    migrate_store(&pg).await?;
    let _service_reload = keep_reloading(&service, Path::new(service_file))?;
    let _pg_reload = keep_reloading(&pg, &pg_file)?;
    let startup = vec![startup_reload(&service), startup_reload(&pg)];
    let runtime = Arc::new(Runtime {
        service,
        pg,
        issuer,
        platform_ca,
        admission: new_admission(ENROL_DB_PERMITS),
    });
    tokio::spawn(announce(listener.clone()));
    run_loaded(
        Path::new(module_file),
        loaded,
        (enrol_router().layer(Extension(runtime)), enrol_access(), Vec::new()),
        &[],
        listener,
        log,
        startup,
    )
    .await?;
    Ok(())
}


/// Stops the listener once `stop` resolves.
pub async fn stop_on(listener: SharedListener, stop: InterruptWait) {
    stop.await;
    stop_listener(&listener, Some(Duration::from_secs(SHUTDOWN_GRACE_SECONDS)));
}


/// The binary: the reloadable log on stdout (no `log` bridge, so no `log` record of tokio-postgres or rustls reaches it), then `serve_enrol` until `stop`.
pub async fn run_service(arguments: &[String], stop: InterruptWait) -> Result<(), ServeError> {
    let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
    tracing::dispatcher::set_global_default(dispatch)?;
    let listener = new_listener();
    tokio::spawn(stop_on(listener.clone(), stop));
    serve_enrol(arguments, listener, Some(log)).await
}
