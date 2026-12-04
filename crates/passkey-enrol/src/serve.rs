//! The HTTP shell of the enrolment service on core-api: four public routes, the page and its script served, start and finish answering a fixed 503.

use crate::error::ServeError;
use crate::settings::load_enrol_settings;
use crate::types::InterruptWait;
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::logging::reloadable_dispatch;
use core_api::middleware::PAGE_CSP;
use core_api::routes::{route_key, PUBLIC_RULE};
use core_api::server::{listening_address, new_listener, run_loaded, stop_listener};
use core_api::types::{AccessTable, LogLevelHandle, SharedListener, SharedState};
use core_config::load::load_module;
use std::io::stdout;
use std::path::Path;
use std::time::Duration;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const PAGE_PATH: &str = "/enrol";


pub const SCRIPT_PATH: &str = "/enrol/enrol.js";


pub const START_PATH: &str = "/enrol/start";


pub const FINISH_PATH: &str = "/enrol/finish";


pub const PAGE_HTML: &str = include_str!("../static/enrol.html");


pub const PAGE_SCRIPT: &str = include_str!("../static/enrol.js");


pub const HTML_TYPE: &str = "text/html; charset=utf-8";


pub const SCRIPT_TYPE: &str = "text/javascript; charset=utf-8";


pub const JSON_TYPE: &str = "application/json";


pub const UNAVAILABLE_BODY: &str = "{\"error\":{\"code\":\"enrolment_unavailable\",\"message\":\"enrolment is not available\"}}";


pub const SHUTDOWN_GRACE_SECONDS: u64 = 5;


/// The page policy is exactly `PAGE_CSP`: core-api keeps no other handler policy.
pub fn page_reply(body: &'static str, content_type: &'static str) -> Response {
    (
        [
            (CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (CONTENT_SECURITY_POLICY, HeaderValue::from_static(PAGE_CSP)),
        ],
        body,
    )
        .into_response()
}


pub async fn page_endpoint() -> Response {
    page_reply(PAGE_HTML, HTML_TYPE)
}


pub async fn script_endpoint() -> Response {
    page_reply(PAGE_SCRIPT, SCRIPT_TYPE)
}


pub async fn unavailable_endpoint() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, [(CONTENT_TYPE, JSON_TYPE)], UNAVAILABLE_BODY).into_response()
}


/// The four routes and no other; core-api's own routes stay mounted and refuse without a session.
pub fn enrol_router() -> Router<SharedState> {
    Router::new()
        .route(PAGE_PATH, get(page_endpoint))
        .route(SCRIPT_PATH, get(script_endpoint))
        .route(START_PATH, post(unavailable_endpoint))
        .route(FINISH_PATH, post(unavailable_endpoint))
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


/// Both files are read once, at start (the settings are not reloaded in this slice); the module file is core-api's and reloads as usual.
pub async fn serve_enrol(arguments: &[String], listener: SharedListener, log: Option<LogLevelHandle>) -> Result<(), ServeError> {
    let (module_file, enrol_file) = match arguments {
        [module_file, enrol_file] => Ok((module_file, enrol_file)),
        _ => Err(ServeError::Usage),
    }?;
    let loaded = load_module(Path::new(module_file))?;
    let settings = load_enrol_settings(Path::new(enrol_file))?;
    let tenants = settings.tenants.len();
    tracing::info!(tenants, "enrolment settings loaded");
    tokio::spawn(announce(listener.clone()));
    run_loaded(
        Path::new(module_file),
        loaded,
        (enrol_router(), enrol_access(), Vec::new()),
        &[],
        listener,
        log,
        Vec::new(),
    )
    .await?;
    Ok(())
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
pub fn finish_code<Output: std::io::Write>(result: Result<(), ServeError>, out: &mut Output) -> std::io::Result<u8> {
    match result {
        Ok(()) => Ok(0),
        Err(failure) => writeln!(out, "{failure}").map(|()| 1),
    }
}
