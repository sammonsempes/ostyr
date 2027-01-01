use crate::client::prepare;
use crate::config::{config_state, load_web_config, tls_files, watched_files, DEFAULT_LIMITS};
use crate::error::WebError;
use crate::meanings::{next_table, LoadedMeanings};
use crate::model::{ApiClient, LoginMode, WebConfig, WebLimits, WebState, DEFAULT_SESSIONS, DEFAULT_USER_SESSIONS};
use crate::routes::build_router;
use crate::terminal::{next_origin, tell_terminal};
use crate::types::{ClockFn, PendingRuntime, Random, WallFn};
use alert_meanings::model::Meanings;
use arc_swap::ArcSwap;
use axum_server::tls_rustls::RustlsConfig;
use core_api::model::Limits;
use core_api::server::{bind_socket, check_transport, serve_socket};
use core_api::types::{ConnectionTable, ServerHandle};
use core_audit::log::{append_declared, open_file_log};
use core_audit::tenant::PLATFORM_TENANT;
use core_auth::random::os_random;
use core_config::error::WatchError;
use core_config::reload::{ReloadContext, ReloadEngine, Subscriber, RELOAD_DECLARED_KEYS};
use core_config::types::{BoxError, SharedAuditFn, WatchGuard};
use core_config::watch::watch_files;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tracing::warn;


pub const RELOAD_DEBOUNCE: Duration = Duration::from_millis(500);


pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);


pub const RELOAD_ACTOR: &str = "web-ui";


pub const RELOAD_REQUEST_ID: &str = "reload";


pub const CONNECTION_LIMITS: Limits = Limits {
    rate_max_requests: 0,
    rate_window_seconds: 0,
    max_sources: 0,
    max_attempts: 0,
    body_read_timeout: Duration::ZERO,
    max_connections_per_source: 64,
};


static STARTED: LazyLock<Instant> = LazyLock::new(Instant::now);


/// Seconds since the first call: monotonic, so a clock step cannot extend or cut a session.
pub fn monotonic_seconds() -> u64 {
    STARTED.elapsed().as_secs()
}


/// Unix seconds now, for the one filter that needs a date; sessions never use it.
pub fn wall_seconds() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}


pub fn new_state(client: ApiClient, limits: WebLimits, clock: ClockFn, wall: WallFn, random: Random) -> WebState {
    WebState {
        api: ArcSwap::from_pointee(client),
        sessions: Default::default(),
        attempts: Default::default(),
        user_sessions_max: AtomicUsize::new(DEFAULT_USER_SESSIONS),
        sessions_max: AtomicUsize::new(DEFAULT_SESSIONS),
        passkey: AtomicBool::new(false),
        forwarders: ArcSwap::from_pointee(Vec::new()),
        workstations: ArcSwap::from_pointee(Vec::new()),
        hidden_links: ArcSwap::from_pointee(Vec::new()),
        absent_pages: ArcSwap::from_pointee(Vec::new()),
        meanings: ArcSwap::from_pointee(Meanings::default()),
        public_origin: ArcSwap::from_pointee(None),
        handles: Default::default(),
        relays: Default::default(),
        ignored_forwarding: AtomicU64::new(0),
        refused_forwarding: AtomicU64::new(0),
        limits,
        clock,
        wall,
        random,
    }
}


/// Listen address and TLS presence are fixed at start; everything else a reload may change.
pub fn validate_reload(startup: &WebConfig, pending: &PendingRuntime, config: &WebConfig) -> Result<(), BoxError> {
    if startup.listen != config.listen {
        Err(WebError::Fixed("listen").into())
    } else if startup.tls.is_some() != config.tls.is_some() {
        Err(WebError::Fixed("tls").into())
    } else {
        let prepared = prepare(config)?;
        *pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(prepared);
        Ok(())
    }
}


/// Swaps in what `validate_reload` prepared: the API client for new calls and the certificate for new handshakes.
pub fn apply_pending(state: &WebState, tls: &Option<RustlsConfig>, pending: &PendingRuntime) {
    let prepared = pending.lock().unwrap_or_else(PoisonError::into_inner).take();
    prepared.into_iter().for_each(|ready| {
        state.api.store(Arc::new(ready.client));
        state.user_sessions_max.store(ready.user_sessions, Ordering::SeqCst);
        state.sessions_max.store(ready.sessions, Ordering::SeqCst);
        state.passkey.store(ready.login == LoginMode::Passkey, Ordering::SeqCst);
        state.forwarders.store(Arc::new(ready.forwarders));
        state.workstations.store(Arc::new(ready.workstations));
        state.hidden_links.store(Arc::new(ready.hidden_links));
        state.absent_pages.store(Arc::new(ready.absent_pages));
        state.meanings.store(Arc::new(ready.meanings));
        state.public_origin.store(Arc::new(ready.public_origin));
        tls.iter().zip(ready.tls).for_each(|(handle, config)| handle.reload_from_config(config));
    });
}


pub fn reload_subscriber(startup: WebConfig, state: Arc<WebState>, tls: Option<RustlsConfig>, pending: PendingRuntime) -> Subscriber<WebConfig> {
    let validating = pending.clone();
    Subscriber {
        section: "web-ui".to_owned(),
        validate: Box::new(move |config| validate_reload(&startup, &validating, config)),
        apply: Box::new(move |_config| apply_pending(&state, &tls, &pending)),
    }
}


pub fn audit_into(path: &Path) -> Result<Box<SharedAuditFn>, WebError> {
    let log = Arc::new(open_file_log(path)?);
    Ok(Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)))
}


pub fn reload_context(settings_file: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: RELOAD_ACTOR.to_owned(),
        tenant: PLATFORM_TENANT.to_owned(),
        module: RELOAD_ACTOR.to_owned(),
        target: settings_file.display().to_string(),
        origin: RELOAD_REQUEST_ID.to_owned(),
    }
}


/// The engine starts from the configuration already loaded and checked: the file is not read a second time. Each load reads the table and the origin again and keeps the last good ones.
pub fn build_engine(
    config: WebConfig,
    settings_file: &Path,
    subscriber: Subscriber<WebConfig>,
    audit: Box<SharedAuditFn>,
) -> ReloadEngine<WebConfig> {
    let loader_file: PathBuf = settings_file.to_path_buf();
    let context = reload_context(settings_file);
    let table_context = context.clone();
    let audited: Arc<SharedAuditFn> = Arc::from(audit);
    let table_audit = Arc::clone(&audited);
    let kept = Mutex::new(config.meanings.clone());
    let kept_origin = Mutex::new(config.public_origin.clone());
    ReloadEngine {
        current: ArcSwap::from_pointee(config),
        loader: Box::new(move || {
            let current = load_web_config(&loader_file)?;
            let mut before = kept.lock().unwrap_or_else(PoisonError::into_inner);
            let meanings = next_table(current.meanings_file.as_deref(), &before, table_audit.as_ref(), &table_context);
            before.clone_from(&meanings);
            let mut origin_before = kept_origin.lock().unwrap_or_else(PoisonError::into_inner);
            let public_origin = next_origin(
                current.public_origin_file.as_deref(),
                Some(&origin_before),
                table_audit.as_ref(),
                &table_context,
            );
            origin_before.clone_from(&public_origin);
            Ok(WebConfig {
                meanings,
                public_origin,
                ..current
            })
        }),
        to_state: config_state,
        subscribers: vec![subscriber],
        audit: Box::new(move |entry| audited(entry)),
        context,
        gate: Mutex::new(()),
        stopping: AtomicBool::new(false),
    }
}


/// The next attempt to watch, without one file; a warning names it when the settings name it.
pub fn watch_without(
    named: bool,
    what: &str,
    failure: WatchError,
    again: &dyn Fn() -> Result<WatchGuard, WatchError>,
) -> Result<WatchGuard, WatchError> {
    if named {
        warn!("the files cannot all be watched, {what} is left out: {failure}");
        again()
    } else {
        Err(failure)
    }
}


/// Watches the files of the settings; an origin or a table whose folder cannot be watched is a warning, never a refused start.
pub fn watch_settings(engine: &Arc<ReloadEngine<WebConfig>>, settings_file: &Path, config: &WebConfig) -> Result<WatchGuard, WatchError> {
    let without_origin = WebConfig {
        public_origin_file: None,
        ..config.clone()
    };
    let without_both = WebConfig {
        meanings_file: None,
        ..without_origin.clone()
    };
    let attempt = |kept: &WebConfig| watch_files(engine.clone(), &watched_files(settings_file, kept), RELOAD_DEBOUNCE);
    attempt(config)
        .or_else(|failure| {
            watch_without(config.public_origin_file.is_some(), "the public origin", failure, &|| {
                attempt(&without_origin)
            })
        })
        .or_else(|failure| {
            watch_without(config.meanings_file.is_some(), "the table of the words", failure, &|| {
                attempt(&without_both)
            })
        })
}


/// Serves until `handle` stops the server; the file watch and `SIGHUP` reload the settings meanwhile.
pub async fn serve_web(settings_file: &Path, handle: ServerHandle) -> Result<(), WebError> {
    let loaded = load_web_config(settings_file)?;
    check_transport(loaded.listen, tls_files(&loaded).as_ref())?;
    let prepared = prepare(&loaded)?;
    let audit = audit_into(&loaded.audit_file)?;
    let meanings = next_table(
        loaded.meanings_file.as_deref(),
        &LoadedMeanings::default(),
        audit.as_ref(),
        &reload_context(settings_file),
    );
    let public_origin = next_origin(loaded.public_origin_file.as_deref(), None, audit.as_ref(), &reload_context(settings_file));
    let config = WebConfig {
        meanings,
        public_origin,
        ..loaded
    };
    let state = Arc::new(new_state(
        prepared.client,
        DEFAULT_LIMITS,
        Box::new(monotonic_seconds),
        Box::new(wall_seconds),
        os_random,
    ));
    state.user_sessions_max.store(prepared.user_sessions, Ordering::SeqCst);
    state.sessions_max.store(prepared.sessions, Ordering::SeqCst);
    state.passkey.store(prepared.login == LoginMode::Passkey, Ordering::SeqCst);
    state.forwarders.store(Arc::new(prepared.forwarders));
    state.workstations.store(Arc::new(prepared.workstations));
    state.hidden_links.store(Arc::new(prepared.hidden_links));
    state.absent_pages.store(Arc::new(prepared.absent_pages));
    state.meanings.store(Arc::new(config.meanings.table.clone()));
    state.public_origin.store(Arc::new(config.public_origin.origin.clone()));
    tell_terminal(&state);
    let tls = prepared.tls.map(RustlsConfig::from_config);
    let subscriber = reload_subscriber(config.clone(), state.clone(), tls.clone(), PendingRuntime::default());
    let engine = Arc::new(build_engine(config.clone(), settings_file, subscriber, audit));
    let _watch = watch_settings(&engine, settings_file, &config)?;
    #[cfg(unix)]
    let _signals = core_config::signal::reload_on_signals(engine, &[signal_hook::consts::SIGHUP])?;
    #[cfg(not(unix))]
    drop(engine);
    let socket = bind_socket(config.listen)?;
    serve_socket(
        socket,
        tls,
        build_router(state),
        handle,
        HEADER_READ_TIMEOUT,
        ConnectionTable::default(),
        Arc::new(ArcSwap::from_pointee(CONNECTION_LIMITS)),
    )
    .await?;
    Ok(())
}
