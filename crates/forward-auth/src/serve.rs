//! The HTTP shell on core-api: one public route, TLS and trusted forwarders from the module file, three live engines, the module audit log.

use crate::admission::default_admission;
use crate::endpoint::{verify_endpoint, Runtime};
use crate::exchange::exchange_endpoint;
use crate::keyfile::{keys_loader, keys_state, unloaded_keys};
use crate::limits::VERIFY_PERMITS;
use crate::load::{rights_loader, unloaded_rights};
use crate::login::{index_endpoint, login_endpoint, logout_endpoint, script_endpoint, LoginRuntime};
use crate::login_config::{login_loader, login_state, unloaded_login};
use crate::login_flow::{finish_endpoint, start_endpoint};
use crate::login_page::LOGIN_SCRIPT_PATH;
use crate::rights::rights_state;
use crate::serve_error::ServeError;
use crate::service_settings::{key_files_of, load_service_settings, open_service_engine, ACTOR, AUDIT_TENANT};
use crate::types::{KeyFiles, ReloadGuards, ReloadJob};
use arc_swap::ArcSwap;
use axum::routing::{get, post};
use axum::{Extension, Router};
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::logging::reloadable_dispatch;
use core_api::reload::current_entry;
use core_api::routes::{route_key, PUBLIC_RULE, SENSITIVE_PUBLIC_RULE};
use core_api::server::{listening_address, new_listener, run_loaded, stop_listener};
use core_api::types::{AccessTable, LogLevelHandle, SharedListener, SharedState, StartupReloadFn};
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_auth::random::os_random;
use core_config::error::ConfigError;
use core_config::load::load_module;
use core_config::reload::{reload, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::signal::reload_on_signals_with;
use core_config::signal::spawn_named;
use core_config::types::{InterruptWait, LoaderFn, SharedAuditFn, SpawnFn, StateFn};
use core_config::watch::watch_files;
use std::collections::BTreeMap;
use std::io::stdout;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use waf::limits::SSO_EXCHANGE_PATH;


pub const VERIFY_PATH: &str = "/verify";


pub const SHUTDOWN_GRACE_SECONDS: u64 = 5;


pub const DEBOUNCE: Duration = Duration::from_millis(300);


pub const NOT_OPEN: &str = "the module audit log is not open yet";


pub const RIGHTS_REQUEST: &str = "forward-auth-rights-reload";


pub const KEYS_REQUEST: &str = "forward-auth-keys-reload";


pub const LOGIN_REQUEST: &str = "forward-auth-login-reload";


pub const ROOT_PATH: &str = "/";


pub const LOGIN_PATH: &str = "/login";


pub const START_PATH: &str = "/login/start";


pub const FINISH_PATH: &str = "/login/finish";


pub const LOGOUT_PATH: &str = "/logout";


pub const SIGHUP: i32 = 1;


/// The wall clock in unix seconds.
pub fn unix_now() -> u64 {
    OffsetDateTime::now_utc().unix_timestamp().unsigned_abs()
}


/// The one route and no other; core-api's own routes stay mounted and refuse without a session.
pub fn verify_router() -> Router<SharedState> {
    Router::new().route(VERIFY_PATH, get(verify_endpoint))
}


/// The reserved exchange route of every protected host: `GET` only.
pub fn exchange_router() -> Router<SharedState> {
    Router::new().route(SSO_EXCHANGE_PATH, get(exchange_endpoint))
}


/// The exchange route is `Public` and `sensitive`: the single-use code and the start cookie are the credentials.
pub fn exchange_access() -> AccessTable {
    std::iter::once((route_key("GET", SSO_EXCHANGE_PATH), SENSITIVE_PUBLIC_RULE)).collect()
}


/// The login routes of the auth host; each answers 404 for any other host.
pub fn login_router() -> Router<SharedState> {
    Router::new()
        .route(ROOT_PATH, get(index_endpoint))
        .route(LOGIN_PATH, get(login_endpoint))
        .route(LOGIN_SCRIPT_PATH, get(script_endpoint))
        .route(START_PATH, post(start_endpoint))
        .route(FINISH_PATH, post(finish_endpoint))
        .route(LOGOUT_PATH, post(logout_endpoint))
}


/// Every login route is `Public` and `sensitive`: core-api's edge, limiter and body deadline run before any handler.
pub fn login_access() -> AccessTable {
    [
        ("GET", ROOT_PATH),
        ("HEAD", ROOT_PATH),
        ("GET", LOGIN_PATH),
        ("HEAD", LOGIN_PATH),
        ("GET", LOGIN_SCRIPT_PATH),
        ("HEAD", LOGIN_SCRIPT_PATH),
    ]
    .into_iter()
    .chain([("POST", START_PATH), ("POST", FINISH_PATH), ("POST", LOGOUT_PATH)])
    .map(|(method, path)| (route_key(method, path), SENSITIVE_PUBLIC_RULE))
    .collect()
}


/// The route is `Public`: the session cookie it reads, not a core-api session, is the credential. `HEAD` is the same route.
pub fn verify_access() -> AccessTable {
    ["GET", "HEAD"]
        .into_iter()
        .map(|method| (route_key(method, VERIFY_PATH), PUBLIC_RULE))
        .collect()
}


/// The files the login engine watches: the service file and every file it names.
pub fn watched_login_files(settings: &crate::service_settings::ServiceSettings, service_file: &Path) -> Vec<PathBuf> {
    std::iter::once(service_file.to_path_buf())
        .chain(
            [
                &settings.oidc_file,
                &settings.oidc_secret_file,
                &settings.oidc_ca_file,
                &settings.zitadel_file,
            ]
            .into_iter()
            .flatten()
            .cloned(),
        )
        .collect()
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


pub fn engine_context(file: &Path, origin: &str) -> ReloadContext {
    ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: ACTOR.to_owned(),
        target: file.display().to_string(),
        origin: origin.to_owned(),
    }
}


/// Replays a reload the engine refused before the audit log was open.
pub fn startup_reload<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>) -> StartupReloadFn {
    let owned = Arc::clone(engine);
    Box::new(move || reload(&owned))
}


/// A settings file reloads on a change of any of `files` and on `SIGHUP`; `spawn` starts the signal thread and a test refuses it.
pub fn keep_reloading_with<Config: Send + Sync + 'static>(
    engine: &Arc<ReloadEngine<Config>>,
    files: &[PathBuf],
    spawn: SpawnFn,
) -> Result<ReloadGuards, ServeError> {
    let watch = watch_files(Arc::clone(engine), files, DEBOUNCE)?;
    let signals = reload_on_signals_with(Arc::clone(engine), &[SIGHUP], spawn)?;
    Ok((watch, signals))
}


/// One reload registration to run at start; its guards live as long as the returned value.
pub fn reload_job<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>, files: Vec<PathBuf>, spawn: SpawnFn) -> ReloadJob {
    let owned = Arc::clone(engine);
    Box::new(move || keep_reloading_with(&owned, &files, spawn))
}


/// The service engine whose first load failed is logged by fixed word and stays `None`: every verify request answers 503 until a restart.
pub fn first_engine<Config>(opened: Result<ReloadEngine<Config>, ConfigError>, what: &str) -> Option<Arc<ReloadEngine<Config>>> {
    opened
        .inspect_err(|error| tracing::error!(%error, what, "the first load failed, every request answers 503"))
        .ok()
        .map(Arc::new)
}


/// The engine's first load; a failed one is logged by fixed word and leaves the unloaded placeholder, so the watch and `SIGHUP` still apply a later good file.
pub fn engine_or_pending<Config>(
    loader: Box<LoaderFn<Config>>,
    to_state: StateFn<Config>,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
    unloaded: fn() -> Config,
) -> Arc<ReloadEngine<Config>> {
    let first = loader().unwrap_or_else(|error| {
        tracing::error!(%error, "the first load failed, every request answers 503 until a good file loads");
        unloaded()
    });
    Arc::new(ReloadEngine {
        current: ArcSwap::from_pointee(first),
        loader,
        to_state,
        subscribers: Vec::new(),
        audit,
        context,
        gate: Mutex::new(()),
        stopping: AtomicBool::new(false),
    })
}


/// The files the keys engine watches: both key files and the service file that names them.
pub fn watched_key_files(key_files: &KeyFiles, service_file: &Path) -> Vec<PathBuf> {
    std::iter::once(&key_files.current)
        .chain(key_files.previous.as_ref())
        .map(|key| key.path.clone())
        .chain(std::iter::once(service_file.to_path_buf()))
        .collect()
}


/// `serve_with` with the real signal thread.
pub async fn serve_forward_auth(arguments: &[String], listener: SharedListener, log: Option<LogLevelHandle>) -> Result<(), ServeError> {
    serve_with(arguments, listener, log, spawn_named).await
}


/// The module and service files, then the three engines; the service file reloads live (except `rights_file`), the rights file and both key files too.
pub async fn serve_with(arguments: &[String], listener: SharedListener, log: Option<LogLevelHandle>, spawn: SpawnFn) -> Result<(), ServeError> {
    let (module_file, service_file) = match arguments {
        [module_file, service_file] => Ok((Path::new(module_file), PathBuf::from(service_file))),
        _ => Err(ServeError::Usage),
    }?;
    let loaded = load_module(module_file)?;
    let baseline = load_service_settings(&service_file)?;
    let login_baseline = baseline.clone();
    let rights_file = baseline.rights_file.clone();
    let watched_keys = watched_key_files(&key_files_of(&baseline), &service_file);
    let service = first_engine(
        open_service_engine(service_file.clone(), baseline, module_audit(listener.clone())),
        "service",
    );
    let rights = engine_or_pending(
        rights_loader(rights_file.clone()),
        rights_state,
        module_audit(listener.clone()),
        engine_context(&rights_file, RIGHTS_REQUEST),
        unloaded_rights,
    );
    let keys_path = service_file.clone();
    let keys = engine_or_pending(
        keys_loader(Box::new(move || {
            load_service_settings(&keys_path).map(|settings| key_files_of(&settings))
        })),
        keys_state,
        module_audit(listener.clone()),
        engine_context(&service_file, KEYS_REQUEST),
        unloaded_keys,
    );
    let login_engine = engine_or_pending(
        login_loader(service_file.clone()),
        login_state,
        module_audit(listener.clone()),
        engine_context(&service_file, LOGIN_REQUEST),
        unloaded_login,
    );
    let watched_login = watched_login_files(&login_baseline, &service_file);
    let jobs: Vec<ReloadJob> = service
        .iter()
        .map(|engine| reload_job(engine, vec![service_file.clone()], spawn))
        .chain([
            reload_job(&rights, vec![rights_file.clone()], spawn),
            reload_job(&keys, watched_keys.clone(), spawn),
            reload_job(&login_engine, watched_login, spawn),
        ])
        .collect();
    let _guards = jobs.iter().map(|job| job()).collect::<Result<Vec<_>, ServeError>>()?;
    let startup: Vec<StartupReloadFn> = service
        .iter()
        .map(startup_reload)
        .chain([startup_reload(&rights), startup_reload(&keys), startup_reload(&login_engine)])
        .collect();
    let runtime = Arc::new(Runtime {
        service,
        rights: Some(rights),
        keys: Some(keys),
        admission: default_admission(VERIFY_PERMITS),
        counts: Mutex::new(BTreeMap::new()),
        clock: unix_now,
        random: os_random,
        codes: Mutex::new(BTreeMap::new()),
    });
    let login = Arc::new(LoginRuntime {
        config: login_engine,
        contexts: Mutex::new(BTreeMap::new()),
        ceremonies: Mutex::new(BTreeMap::new()),
    });
    tokio::spawn(announce(listener.clone()));
    run_loaded(
        module_file,
        loaded,
        (
            verify_router()
                .merge(exchange_router())
                .merge(login_router())
                .layer(Extension(runtime))
                .layer(Extension(login)),
            verify_access().into_iter().chain(exchange_access()).chain(login_access()).collect(),
            Vec::new(),
        ),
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


/// The binary: the reloadable log on stdout (no `log` bridge, so no `log` record of rustls reaches it), then `serve_forward_auth` until `stop`.
pub async fn run_service(arguments: &[String], stop: InterruptWait) -> Result<(), ServeError> {
    let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
    tracing::dispatcher::set_global_default(dispatch)?;
    let listener = new_listener();
    tokio::spawn(stop_on(listener.clone(), stop));
    serve_forward_auth(arguments, listener, Some(log)).await
}
