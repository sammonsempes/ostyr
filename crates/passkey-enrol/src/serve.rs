//! The HTTP shell of the enrolment service on core-api: four public routes, the page and its script, the start route, finish answering a fixed 503.

use crate::drift::{run_ticker, tick_audited};
use crate::error::ServeError;
use crate::finish::finish_endpoint;
use crate::limits::SELFCHECK_ROUNDS;
use crate::limits::{ENROL_DB_PERMITS, ENROL_FINISH_MAX};
use crate::registry::{new_admission, new_finish_admission, Admission, FinishAdmission, Registry};
use crate::selfcheck::{new_selfcheck, SelfCheck};
use crate::settings::{load_enrol_settings, open_enrol_engine, zitadel_origin, EnrolSettings};
use crate::start::start_endpoint;
use crate::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use crate::types::{HttpBuilder, InterruptWait, WaitFn};
use crate::zitadel::ZitadelTarget;
use alerts::store::{MIGRATIONS as ALERT_MIGRATIONS, MIGRATION_NAMESPACE as ALERT_NAMESPACE};
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::http::HeaderValue;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::logging::reloadable_dispatch;
use core_api::middleware::PAGE_CSP;
use core_api::oidc::provider_agent;
use core_api::reload::current_entry;
use core_api::routes::{route_key, PUBLIC_RULE};
use core_api::server::{listening_address, new_listener, read_public, run_loaded, stop_listener};
use core_api::types::{AccessTable, LogLevelHandle, SharedListener, SharedState, StartupReloadFn, TokenFn, ZitadelHttpFn};
use core_api::zitadel_login::{read_token, zitadel_call};
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_config::error::ConfigError;
use core_config::load::load_module;
use core_config::reload::{current_config, reload, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use core_config::watch::watch_files;
use core_pg::connect::connect_current;
use core_pg::migrate::migrate;
use core_pg::settings::{open_settings, PgSettings};
use std::borrow::Cow;
use std::io::stdout;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const PAGE_PATH: &str = "/enrol";


pub const SCRIPT_PATH: &str = "/enrol/enrol.js";


pub const START_PATH: &str = "/enrol/start";


pub const FINISH_PATH: &str = "/enrol/finish";


pub const PAGE_HTML: &str = include_str!("../static/enrol.html");


/// The one tag of the page that `page_html` rewrites.
pub const MAIN_TAG: &str = "<main>";


pub const PAGE_SCRIPT: &str = include_str!("../static/enrol.js");


pub const HTML_TYPE: &str = "text/html; charset=utf-8";


pub const SCRIPT_TYPE: &str = "text/javascript; charset=utf-8";


pub const JSON_TYPE: &str = "application/json";


pub const UNAVAILABLE_BODY: &str = "{\"error\":{\"code\":\"enrolment_unavailable\",\"message\":\"enrolment is not available\"}}";


pub const SHUTDOWN_GRACE_SECONDS: u64 = 5;


pub const DEBOUNCE: Duration = Duration::from_millis(300);


pub const NOT_OPEN: &str = "the module audit log is not open yet";


pub const PG_REQUEST: &str = "passkey-enrol-pg-reload";


pub const SIGHUP: i32 = 1;


/// The page policy is exactly `PAGE_CSP`: core-api keeps no other handler policy.
pub fn page_reply(body: Cow<'static, str>, content_type: &'static str) -> Response {
    (
        [
            (CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (CONTENT_SECURITY_POLICY, HeaderValue::from_static(PAGE_CSP)),
        ],
        body,
    )
        .into_response()
}


/// The page with the checked `sign_in_url` of one settings snapshot in the `data-sign-in` attribute of `main`, or the fixed text without it.
pub fn page_html(settings: &EnrolSettings) -> Cow<'static, str> {
    settings.sign_in_url.as_ref().map_or(Cow::Borrowed(PAGE_HTML), |url| {
        Cow::Owned(PAGE_HTML.replacen(MAIN_TAG, &format!("<main data-sign-in=\"{url}\">"), 1))
    })
}


pub async fn page_endpoint(Extension(runtime): Extension<Arc<Runtime>>) -> Response {
    page_reply(page_html(&current_config(&runtime.enrol)), HTML_TYPE)
}


pub async fn script_endpoint() -> Response {
    page_reply(Cow::Borrowed(PAGE_SCRIPT), SCRIPT_TYPE)
}


/// The four routes and no other; core-api's own routes stay mounted; `/health` is public, every other core route needs a session.
pub fn enrol_router() -> Router<SharedState> {
    Router::new()
        .route(PAGE_PATH, get(page_endpoint))
        .route(SCRIPT_PATH, get(script_endpoint))
        .route(START_PATH, post(start_endpoint))
        .route(FINISH_PATH, post(finish_endpoint))
}


/// All four routes are `Public`: the link, not a session, is the credential.
pub fn enrol_access() -> AccessTable {
    [("GET", PAGE_PATH), ("GET", SCRIPT_PATH), ("POST", START_PATH), ("POST", FINISH_PATH)]
        .into_iter()
        .map(|(method, path)| (route_key(method, path), PUBLIC_RULE))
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


/// What every handler shares: the two live engines and the Zitadel transport (built once from the start settings).
pub struct Runtime {
    pub enrol: Arc<ReloadEngine<EnrolSettings>>,
    pub pg: Arc<ReloadEngine<PgSettings>>,
    pub http: ZitadelHttpFn,
    pub registry: Registry,
    pub admission: Admission,
    pub finish: FinishAdmission,
    pub selfcheck: SelfCheck,
}


/// One use of the settings: the whole file as it was when taken, the Zitadel origin from `bare_https_origin` and the token read per call from that file's path.
pub struct Snapshot {
    pub settings: Arc<EnrolSettings>,
    pub origin: String,
    pub token: TokenFn,
}


/// The Zitadel transport: the private CA of `ca_file` (read through the checked public reader) or the system roots, no redirect followed.
pub fn real_http(settings: &EnrolSettings) -> Result<ZitadelHttpFn, ServeError> {
    let pem = settings.ca_file.as_deref().map(read_public).transpose()?;
    let agent = provider_agent(pem.as_deref())?;
    Ok(Box::new(move |request, limits| zitadel_call(&agent, request, limits)))
}


/// One snapshot of the enrol settings for a ceremony; a reload afterwards changes nothing in it.
pub fn take_snapshot(runtime: &Runtime) -> Result<Snapshot, ConfigError> {
    let settings = current_config(&runtime.enrol);
    let origin = zitadel_origin(&settings)?;
    let token_file = settings.credential_token_file.clone();
    Ok(Snapshot {
        settings,
        origin,
        token: Box::new(move || read_token(&token_file)),
    })
}


/// The Zitadel target of one tenant of the snapshot, built from its origin and its organisation; `None` for a tenant the file does not list.
pub fn snapshot_target<'a>(runtime: &'a Runtime, snapshot: &'a Snapshot, tenant: &str) -> Option<ZitadelTarget<'a>> {
    snapshot
        .settings
        .tenants
        .iter()
        .find(|entry| entry.tenant == tenant)
        .map(|entry| ZitadelTarget {
            origin: &snapshot.origin,
            organisation_id: &entry.organisation_id,
            http: &runtime.http,
            token: &snapshot.token,
        })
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
        actor_id: crate::settings::ACTOR.to_owned(),
        tenant: crate::settings::AUDIT_TENANT.to_owned(),
        module: crate::settings::ACTOR.to_owned(),
        target: file.display().to_string(),
        origin: PG_REQUEST.to_owned(),
    }
}


/// The service's own table and the alert store's, created on a fresh database as every service of the stack does.
pub async fn migrate_store(pg: &ReloadEngine<PgSettings>) -> Result<(), ServeError> {
    let client = connect_current(pg).await?;
    let deadline = Duration::from_secs(current_config(pg).statement_timeout_secs);
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, deadline).await?;
    migrate(&client, ALERT_NAMESPACE, &ALERT_MIGRATIONS, deadline).await?;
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


/// Both settings files reload on a change and on `SIGHUP`; the guards live as long as the returned value.
pub fn keep_reloading<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>, file: &Path) -> Result<impl Sized, ServeError> {
    let watch = watch_files(Arc::clone(engine), &[PathBuf::from(file)], DEBOUNCE)?;
    let signals = keep_signals(engine)?;
    Ok((watch, signals))
}


/// Both files are live: the enrol file (except `pg_settings` and `ca_file`) and the core-pg file reload on change and `SIGHUP`, audited in the module audit log; the module file is core-api's.
pub async fn serve_enrol(arguments: &[String], listener: SharedListener, log: Option<LogLevelHandle>) -> Result<(), ServeError> {
    serve_with(arguments, listener, log, real_http, None).await
}


/// As `serve_enrol` with the Zitadel transport builder and the first-check signal injected.
pub async fn serve_with(
    arguments: &[String],
    listener: SharedListener,
    log: Option<LogLevelHandle>,
    build_http: HttpBuilder,
    ready: Option<Arc<Notify>>,
) -> Result<(), ServeError> {
    let (module_file, enrol_file) = match arguments {
        [module_file, enrol_file] => Ok((module_file, enrol_file)),
        _ => Err(ServeError::Usage),
    }?;
    let loaded = load_module(Path::new(module_file))?;
    let baseline = load_enrol_settings(Path::new(enrol_file))?;
    let http = build_http(&baseline)?;
    let pg_file = baseline.pg_settings.clone();
    let tenants = baseline.tenants.len();
    let enrol = Arc::new(open_enrol_engine(PathBuf::from(enrol_file), baseline, module_audit(listener.clone()))?);
    let pg = Arc::new(open_settings(pg_file.clone(), module_audit(listener.clone()), pg_context(&pg_file))?);
    migrate_store(&pg).await?;
    let _enrol_reload = keep_reloading(&enrol, Path::new(enrol_file))?;
    let _pg_reload = keep_reloading(&pg, &pg_file)?;
    let startup = vec![startup_reload(&enrol), startup_reload(&pg)];
    let runtime = Arc::new(Runtime {
        enrol,
        pg,
        http,
        registry: Registry::default(),
        admission: new_admission(ENROL_DB_PERMITS),
        finish: new_finish_admission(ENROL_FINISH_MAX),
        selfcheck: new_selfcheck(time::OffsetDateTime::now_utc),
    });
    tracing::info!(tenants, "enrolment settings loaded");
    tokio::spawn(announce(listener.clone()));
    tokio::spawn(start_selfcheck(Arc::clone(&runtime), listener.clone(), SELFCHECK_ROUNDS, pause, ready));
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


/// One pause of the self-check ticker.
pub fn pause(duration: Duration) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(tokio::time::sleep(duration))
}


/// A check as soon as the server listens (so its audit log is open), then one a minute for `rounds` rounds; `ready` is told after the first.
pub async fn start_selfcheck(runtime: Arc<Runtime>, listener: SharedListener, rounds: u64, wait: WaitFn, ready: Option<Arc<Notify>>) {
    let listening = listening_address(&listener).await.is_some();
    tracing::debug!(listening, "enrolment credential check starts");
    tick_audited(&runtime, &listener).await;
    ready.iter().for_each(|signal| signal.notify_one());
    run_ticker(runtime, listener, rounds, wait).await;
}


/// Stops the listener once `stop` resolves; a failed wait is logged and the service keeps running.
pub async fn stop_on(listener: SharedListener, stop: InterruptWait) {
    match stop.await {
        Ok(()) => stop_listener(&listener, Some(Duration::from_secs(SHUTDOWN_GRACE_SECONDS))),
        Err(error) => tracing::error!(%error, "cannot wait for the stop signal"),
    }
}


/// The binary: the reloadable log on stdout (no `log` bridge, so no `log` record of tokio-postgres or rustls reaches it), then `serve_enrol` until `stop`.
pub async fn run_service(arguments: &[String], stop: InterruptWait) -> Result<(), ServeError> {
    let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
    tracing::dispatcher::set_global_default(dispatch)?;
    let listener = new_listener();
    tokio::spawn(stop_on(listener.clone(), stop));
    serve_enrol(arguments, listener, Some(log)).await
}


/// SIGINT and SIGTERM, both registered before this returns, so a signal sent once the service logs `serving` is never lost.
#[cfg(unix)]
pub fn interrupt_wait() -> InterruptWait {
    use tokio::signal::unix::{signal, SignalKind};
    let registered = signal(SignalKind::interrupt()).and_then(|interrupt| signal(SignalKind::terminate()).map(|terminate| (interrupt, terminate)));
    wait_for_signals(registered)
}


/// A registration that failed is the error of the wait itself.
#[cfg(unix)]
pub fn wait_for_signals(registered: std::io::Result<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>) -> InterruptWait {
    Box::pin(async move {
        let (mut interrupt, mut terminate) = registered?;
        tokio::select! {
            _ = interrupt.recv() => Ok(()),
            _ = terminate.recv() => Ok(()),
        }
    })
}


#[cfg(not(unix))]
pub fn interrupt_wait() -> InterruptWait {
    Box::pin(tokio::signal::ctrl_c())
}


/// The exit code: 0 for a clean stop, 1 with one line on `out` for an error.
pub fn finish_code<Output: std::io::Write + ?Sized>(result: Result<(), ServeError>, out: &mut Output) -> std::io::Result<u8> {
    match result {
        Ok(()) => Ok(0),
        Err(failure) => writeln!(out, "{failure}").map(|()| 1),
    }
}
