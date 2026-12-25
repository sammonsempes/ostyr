use crate::admission::new_pool;
use crate::error::AppError;
use crate::gate::{
    audit_purge, current_settings, enable_keepalive, new_table, purge_keys, refuse_tokenless, serve, settings_state, switch_tenant, tcp_connect,
    unix_now, DECLARED_KEYS, KEYS_PURGED_ACTION, TENANT_PURGED_ACTION, TOKENLESS_PURGED_ACTION,
};
pub use crate::gate_model::GateSettings;
use crate::gate_model::{
    Gate, Limits, ListenSwitch, RefusalBook, UpstreamWindow, ALLOWED_PUNCTUATION, DEBOUNCE_MILLIS, HEARTBEAT_KEY_REFUSAL, MAX_RELAY_KEY_BYTES,
    MAX_SETTINGS_BYTES, MODULE, RELAY_KEY_REFUSAL, SETTINGS_FILE_CLASS,
};
pub use crate::heartbeat::is_local_address;
use crate::keys::{load_keys, open_shared_keys_engine};
use crate::model::{KeyPaths, RelayKeys, Verifier, DEFAULT_LIVE_TOKENS};
use crate::sign::os_random;
use crate::token::open_verifier;
use crate::types::{BindFn, BoxError, GateCell, RuntimeFn, ShutdownSignal, WatchHolder};
use core_audit::log::{append_declared, continue_locked_log, open_checked, AuditLog, SYSTEM_OPENER};
use core_audit::tenant::PLATFORM_TENANT;
use core_config::error::{ConfigError, WatchError};
use core_config::heartbeat::{check_heartbeat_path, remove_stale};
use core_config::main_helpers::runtime_workers;
use core_config::parse::{parse_document, read_bytes_capped};
use core_config::reload::{current_config, open_engine, reload, ReloadContext, ReloadEngine, Subscriber};
use core_config::signal::reload_on_signals;
use core_config::types::{LoaderFn, SharedAuditFn};
use core_config::watch::watch_files;
use core_pg::scope::tenant_scope;
use futures_util::FutureExt;
use rustix::fs::{flock, FlockOperation};
use std::fs::File;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{error, info, warn};


#[derive(Debug, Clone)]
pub struct Paths {
    pub settings: PathBuf,
    pub audit: PathBuf,
    pub heartbeat: Option<PathBuf>,
}


/// What the reload hooks reach: the gate (once built), the key files and their engine and watcher, the listener switch, the settings in force.
pub struct LiveContext {
    pub gate: GateCell,
    pub paths: Arc<Mutex<KeyPaths>>,
    pub keys_engine: Arc<ReloadEngine<RelayKeys>>,
    pub keys_watch: WatchHolder,
    pub switch: Arc<ListenSwitch>,
    pub applied: Mutex<GateSettings>,
    pub bind: BindFn,
}


/// The relay public key read at start: a reload that points elsewhere or finds other bytes is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayKeyInForce {
    pub path: PathBuf,
    pub text: String,
}


/// Everything one run holds: the gate, the live context, the settings engine (for its watcher and signal) and the audit lock.
pub struct Runtime {
    pub gate: Arc<Gate>,
    pub context: Arc<LiveContext>,
    pub settings_engine: Arc<ReloadEngine<GateSettings>>,
    pub settings_path: PathBuf,
    pub relay_key_path: PathBuf,
    pub audit_lock: File,
}


pub fn parse_args(args: &[String]) -> Result<Paths, AppError> {
    match args {
        [settings, audit] => Ok(Paths {
            settings: PathBuf::from(settings),
            audit: PathBuf::from(audit),
            heartbeat: None,
        }),
        [settings, audit, heartbeat] => Ok(Paths {
            settings: PathBuf::from(settings),
            audit: PathBuf::from(audit),
            heartbeat: Some(PathBuf::from(heartbeat)),
        }),
        _ => Err(AppError::Usage),
    }
}


/// The gate holds no secret and needs no capability: a root process is refused.
pub fn refuse_root(euid: u32) -> Result<(), AppError> {
    if euid == 0 {
        Err(AppError::Root)
    } else {
        Ok(())
    }
}


/// The listener, the upstream (an address of this host: hbbr treats a loopback peer as its admin console, so the gate connects from the host address) and the tenant must be usable, and the gate must not connect to itself.
pub fn invalid_settings(settings: &GateSettings) -> Vec<&'static str> {
    [
        ("listen", settings.listen.port() == 0 || settings.listen.ip().is_multicast()),
        ("upstream", settings.upstream.port() == 0 || !is_local_address(settings.upstream.ip())),
        (
            "upstream is the gate itself",
            settings.listen.port() == settings.upstream.port()
                && (settings.listen.ip().is_unspecified() || settings.listen.ip() == settings.upstream.ip()),
        ),
        ("tenant", tenant_scope(&settings.tenant).is_err()),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


pub fn validate_settings(settings: &GateSettings) -> Result<(), AppError> {
    let invalid = invalid_settings(settings);
    if invalid.is_empty() {
        Ok(())
    } else {
        Err(AppError::Invalid(invalid.join(", ")))
    }
}


/// The position of the first byte off the ASCII allowlist: no tag, anchor, alias, merge key, escape, comment or block scalar.
pub fn check_allowlist(bytes: &[u8], file: &str) -> Result<(), ConfigError> {
    match bytes
        .iter()
        .position(|byte| !(byte.is_ascii_alphanumeric() || ALLOWED_PUNCTUATION.contains(byte)))
    {
        Some(offset) => Err(ConfigError::WatchedFile {
            file: file.to_owned(),
            reason: format!("a byte at offset {offset} is outside the {SETTINGS_FILE_CLASS} ASCII allowlist"),
        }),
        None => Ok(()),
    }
}


/// Reads the file once, checks those bytes against the allowlist, then parses the same bytes.
pub fn read_settings(path: &Path) -> Result<GateSettings, ConfigError> {
    let file = path.display().to_string();
    let bytes = read_bytes_capped(path, MAX_SETTINGS_BYTES)?;
    check_allowlist(&bytes, &file)?;
    let text: String = bytes.iter().map(|byte| char::from(*byte)).collect();
    parse_document(&text, &file)
}


/// The relay's public key text (hbbs `id_ed25519.pub`): one line of base64 characters, read once at start.
pub fn read_relay_key(path: &Path) -> Result<String, AppError> {
    let bytes = read_bytes_capped(path, MAX_RELAY_KEY_BYTES)?;
    let text = String::from_utf8(bytes).map_err(|_error| AppError::RelayKey)?;
    let key = text.trim_end_matches(['\n', '\r']);
    if !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')) {
        Ok(key.to_owned())
    } else {
        Err(AppError::RelayKey)
    }
}


/// One writer per audit file: a non-blocking exclusive `flock` on the opened handle.
pub fn lock_audit(file: &File) -> Result<(), AppError> {
    flock(file, FlockOperation::NonBlockingLockExclusive).map_err(|errno| AppError::AuditLocked(io::Error::from(errno)))
}


/// Opens the audit log (the path judged on its handle), locks it and continues its chain; the second value keeps the lock.
pub fn open_locked_log(path: &Path, lock: fn(&File) -> Result<(), AppError>) -> Result<(AuditLog<File>, File), AppError> {
    let file = open_checked(path, &SYSTEM_OPENER)?;
    lock(&file)?;
    let held = file.try_clone()?;
    Ok((continue_locked_log(path, file)?, held))
}


pub fn shared_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let shared = Arc::clone(log);
    Box::new(move |entry| append_declared(&shared, entry, &DECLARED_KEYS))
}


pub fn context_named(target: &Path, request_id: &str) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: PLATFORM_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: target.display().to_string(),
        origin: request_id.to_owned(),
    }
}


pub fn reload_context(target: &Path) -> ReloadContext {
    context_named(target, "relay-keys-reload")
}


pub fn settings_context(target: &Path) -> ReloadContext {
    context_named(target, "relay-settings-reload")
}


pub fn new_gate(
    live: Arc<ReloadEngine<GateSettings>>,
    relay_key: String,
    verifier: Verifier,
    audit: Box<SharedAuditFn>,
    limits: Limits,
    heartbeat: Option<PathBuf>,
) -> Gate {
    let tenant = current_config(&live).tenant.clone();
    Gate {
        live,
        relay_key,
        verifier,
        limits,
        handshakes: new_pool(limits.max_handshakes, limits.max_handshakes_per_source),
        pending_pool: new_pool(limits.max_pending, limits.max_pending_per_source),
        sessions: new_pool(limits.max_sessions, limits.max_sessions_per_source),
        tokenless_pool: new_pool(limits.max_tokenless, limits.max_tokenless_per_source),
        pending: Mutex::new(new_table(&tenant)),
        book: Mutex::new(RefusalBook::default()),
        audit,
        connect: tcp_connect(),
        now: unix_now,
        fill: os_random,
        keepalive: enable_keepalive,
        window: UpstreamWindow::default(),
        heartbeat,
    }
}


/// The three key files of a settings snapshot, which the heartbeat file must never be.
pub fn key_paths_of(settings: &GateSettings) -> Vec<&Path> {
    [
        Some(settings.keys_file.as_path()),
        settings.agent_keys_file.as_deref(),
        Some(settings.relay_public_key_file.as_path()),
    ]
    .into_iter()
    .flatten()
    .collect()
}


/// A reload is refused when the settings are invalid, when the relay public key moved or changed (hbbr reads it at start only) or when the key files do not load.
pub fn check_reloadable(path: &Path, settings: &GateSettings, relay: &RelayKeyInForce, heartbeat: Option<&Path>) -> Result<(), ConfigError> {
    let refused = |reason: String| ConfigError::WatchedFile {
        file: path.display().to_string(),
        reason,
    };
    let invalid = invalid_settings(settings);
    if !invalid.is_empty() {
        Err(refused(format!("invalid settings: {}", invalid.join(", "))))
    } else if heartbeat.is_some_and(|file| key_paths_of(settings).contains(&file)) {
        Err(refused(HEARTBEAT_KEY_REFUSAL.to_owned()))
    } else if settings.relay_public_key_file != relay.path || !read_relay_key(&relay.path).is_ok_and(|text| text == relay.text) {
        Err(refused(RELAY_KEY_REFUSAL.to_owned()))
    } else {
        load_keys(&settings.keys_file, settings.agent_keys_file.as_deref()).map(|_keys| ())
    }
}


/// The first call hands back the settings already read and judged at start (one read), later calls read the file again through the allowlist.
pub fn settings_loader(path: PathBuf, first: GateSettings, relay: RelayKeyInForce, heartbeat: Option<PathBuf>) -> Box<LoaderFn<GateSettings>> {
    let preloaded = Mutex::new(Some(first));
    Box::new(move || {
        let taken = preloaded.lock().unwrap_or_else(PoisonError::into_inner).take();
        let settings = taken.map_or_else(|| read_settings(&path), Ok)?;
        check_reloadable(&path, &settings, &relay, heartbeat.as_deref())?;
        Ok(settings)
    })
}


/// The gate, when it still exists.
pub fn live_gate(cell: &GateCell) -> Option<Arc<Gate>> {
    cell.get().and_then(Weak::upgrade)
}


/// After a keys swap: pending halves and live sessions whose key is gone are refused or cancelled, and audited.
pub fn apply_keys(cell: &GateCell, keys: &RelayKeys) {
    match live_gate(cell) {
        Some(gate) => {
            let (tenant, refused, cancelled) = purge_keys(&gate, keys);
            audit_purge(&gate, &tenant, KEYS_PURGED_ACTION, (refused, cancelled));
        }
        None => warn!("keys changed before the gate exists"),
    }
}


pub fn keys_subscriber(cell: &GateCell) -> Subscriber<RelayKeys> {
    let applying = Arc::clone(cell);
    Subscriber {
        section: "keys".to_owned(),
        validate: Box::new(|_keys| Ok(())),
        apply: Box::new(move |keys| apply_keys(&applying, keys)),
    }
}


/// A listening socket bound now and already non-blocking.
pub fn bind_nonblocking(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}


/// Before the swap: a changed `listen` is bound (the old socket stays), and a bind that fails refuses the whole reload.
pub fn stage_listener(context: &LiveContext, new: &GateSettings) -> Result<(), BoxError> {
    let current = context.applied.lock().unwrap_or_else(PoisonError::into_inner).listen;
    if new.listen != current {
        let mut staged = context.switch.staged.lock().unwrap_or_else(PoisonError::into_inner);
        drop(staged.take());
        *staged = Some((context.bind)(new.listen)?);
    }
    Ok(())
}


pub fn key_files(paths: &Mutex<KeyPaths>) -> Vec<PathBuf> {
    let current = paths.lock().unwrap_or_else(PoisonError::into_inner).clone();
    std::iter::once(current.keys).chain(current.agent).collect()
}


/// Watches the key files in force now; the previous watcher is dropped only after the new one runs.
pub fn rewatch_keys(context: &LiveContext) -> Result<(), WatchError> {
    let watcher = watch_files(
        Arc::clone(&context.keys_engine),
        &key_files(&context.paths),
        Duration::from_millis(DEBOUNCE_MILLIS),
    )?;
    *context.keys_watch.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(watcher));
    Ok(())
}


/// New key files: the same engine (and the verifier's replay set) reads them, the watcher follows, the swap purges what the new keys refuse.
pub fn repoint_keys(context: &LiveContext, new: &GateSettings) {
    *context.paths.lock().unwrap_or_else(PoisonError::into_inner) = KeyPaths {
        keys: new.keys_file.clone(),
        agent: new.agent_keys_file.clone(),
    };
    if let Err(error) = rewatch_keys(context) {
        error!(%error, "cannot watch the new key files");
    }
    let outcome = reload(&context.keys_engine);
    info!(?outcome, "keys reloaded after a settings change");
}


/// After the swap: the tenant, the listener and the key files each change only what they own; accepted connections and the replay set are untouched.
pub fn apply_settings(context: &LiveContext, new: &GateSettings) {
    let old = std::mem::replace(&mut *context.applied.lock().unwrap_or_else(PoisonError::into_inner), new.clone());
    if old.tenant != new.tenant {
        match live_gate(&context.gate) {
            Some(gate) => {
                let (old_tenant, refused, cancelled) = switch_tenant(&gate, &new.tenant);
                audit_purge(&gate, &old_tenant, TENANT_PURGED_ACTION, (refused, cancelled));
            }
            None => warn!("tenant changed before the gate exists"),
        }
    }
    if !new.allow_tokenless_viewer {
        if let Some(gate) = live_gate(&context.gate) {
            let refused = refuse_tokenless(&gate);
            let tenant = current_settings(&gate).tenant.clone();
            audit_purge(&gate, &tenant, TOKENLESS_PURGED_ACTION, (refused, 0));
        }
    }
    if old.listen != new.listen {
        context.switch.notify.notify_one();
    }
    if (&old.keys_file, &old.agent_keys_file) != (&new.keys_file, &new.agent_keys_file) {
        repoint_keys(context, new);
    }
}


pub fn settings_subscriber(context: &Arc<LiveContext>) -> Subscriber<GateSettings> {
    let (validating, applying) = (Arc::clone(context), Arc::clone(context));
    Subscriber {
        section: "gate".to_owned(),
        validate: Box::new(move |settings| stage_listener(&validating, settings)),
        apply: Box::new(move |settings| apply_settings(&applying, settings)),
    }
}


/// The heartbeat path rules against every file the gate reads or appends to, then the removal of a stale file, before any listener binds.
pub fn prepare_heartbeat(paths: &Paths, settings: &GateSettings) -> Result<(), AppError> {
    match &paths.heartbeat {
        None => Ok(()),
        Some(heartbeat) => {
            let others: Vec<&Path> = std::iter::once(paths.audit.as_path()).chain(key_paths_of(settings)).collect();
            check_heartbeat_path(heartbeat, &paths.settings, &others).map_err(AppError::HeartbeatPath)?;
            let identities: Vec<&Path> = std::iter::once(paths.settings.as_path()).chain(others).collect();
            Ok(remove_stale(heartbeat, &identities)?)
        }
    }
}


/// Opens the audit log under its lock, the settings, the relay key and the live engines; the first load must be valid.
pub fn open_runtime(paths: &Paths, limits: Limits, bind: BindFn) -> Result<(Runtime, GateSettings), AppError> {
    let (opened_log, audit_lock) = open_locked_log(&paths.audit, lock_audit)?;
    let log = Arc::new(opened_log);
    let settings = read_settings(&paths.settings)?;
    validate_settings(&settings)?;
    prepare_heartbeat(paths, &settings)?;
    let relay = RelayKeyInForce {
        text: read_relay_key(&settings.relay_public_key_file)?,
        path: settings.relay_public_key_file.clone(),
    };
    let cell: GateCell = Arc::new(OnceLock::new());
    let key_paths = Arc::new(Mutex::new(KeyPaths {
        keys: settings.keys_file.clone(),
        agent: settings.agent_keys_file.clone(),
    }));
    let keys_engine = Arc::new(open_shared_keys_engine(
        Arc::clone(&key_paths),
        vec![keys_subscriber(&cell)],
        shared_audit(&log),
        reload_context(&settings.keys_file),
    )?);
    let verifier = open_verifier(Arc::clone(&keys_engine), DEFAULT_LIVE_TOKENS)?;
    let context = Arc::new(LiveContext {
        gate: Arc::clone(&cell),
        paths: key_paths,
        keys_engine,
        keys_watch: Mutex::new(None),
        switch: Arc::new(ListenSwitch::default()),
        applied: Mutex::new(settings.clone()),
        bind,
    });
    let settings_engine = Arc::new(open_engine(
        settings_loader(paths.settings.clone(), settings.clone(), relay.clone(), paths.heartbeat.clone()),
        settings_state,
        vec![settings_subscriber(&context)],
        shared_audit(&log),
        settings_context(&paths.settings),
    )?);
    let gate = Arc::new(new_gate(
        Arc::clone(&settings_engine),
        relay.text,
        verifier,
        shared_audit(&log),
        limits,
        paths.heartbeat.clone(),
    ));
    drop(cell.set(Arc::downgrade(&gate)));
    let runtime = Runtime {
        gate,
        context,
        settings_engine,
        settings_path: paths.settings.clone(),
        relay_key_path: relay.path,
        audit_lock,
    };
    Ok((runtime, settings))
}


/// Watches the settings and relay key files, the key files and `SIGHUP` (which reloads both engines), serves on `listener` until `stop`.
pub async fn run_runtime(runtime: Runtime, listener: TcpListener, stop: ShutdownSignal) -> Result<(), AppError> {
    let debounce = Duration::from_millis(DEBOUNCE_MILLIS);
    let _settings_watch = watch_files(
        Arc::clone(&runtime.settings_engine),
        &[runtime.settings_path.clone(), runtime.relay_key_path.clone()],
        debounce,
    )?;
    rewatch_keys(&runtime.context)?;
    let _settings_signals = reload_on_signals(Arc::clone(&runtime.settings_engine), &[signal_hook::consts::SIGHUP])?;
    let _keys_signals = reload_on_signals(Arc::clone(&runtime.context.keys_engine), &[signal_hook::consts::SIGHUP])?;
    serve(
        runtime.gate,
        listener,
        Arc::clone(&runtime.context.switch),
        TcpListener::from_std,
        stop.shared(),
    )
    .await;
    Ok(())
}


pub async fn run_from_args(args: &[String], euid: u32, stop: ShutdownSignal) -> Result<(), AppError> {
    run_from_args_with(args, euid, stop, bind_nonblocking, Limits::default()).await
}


/// `run_from_args` with the listener binder and the limits injected: production passes `bind_nonblocking`, which binds exactly the configured address, and `Limits::default()`.
pub async fn run_from_args_with(args: &[String], euid: u32, stop: ShutdownSignal, bind: BindFn, limits: Limits) -> Result<(), AppError> {
    refuse_root(euid)?;
    let paths = parse_args(args)?;
    let (runtime, settings) = open_runtime(&paths, limits, bind)?;
    let listener = TcpListener::from_std((runtime.context.bind)(settings.listen)?)?;
    run_runtime(runtime, listener, stop).await
}


/// Completes on `SIGTERM` or `SIGINT`; both handlers are installed when this returns.
pub fn stop_signals() -> io::Result<ShutdownSignal> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
    }))
}


pub fn exit_code(result: Result<(), AppError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "relay gate stopped");
            ExitCode::FAILURE
        }
    }
}


pub async fn run_main(args: &[String], euid: u32) -> Result<(), AppError> {
    let stop = stop_signals()?;
    run_from_args(args, euid, stop).await
}


pub async fn main_exit(args: Vec<String>) -> ExitCode {
    let subscriber = tracing_subscriber::fmt().with_writer(io::stderr).finish();
    let installed = tracing::subscriber::set_global_default(subscriber).is_ok();
    tracing::debug!(installed, "log subscriber");
    let euid = rustix::process::geteuid().as_raw();
    exit_code(run_main(&args, euid).await)
}


/// Builds the runtime with `build`; a refused worker is one line on `out` and a failure exit, never a hang.
pub fn serve_with(args: Vec<String>, build: RuntimeFn, out: &mut dyn Write) -> ExitCode {
    match build(runtime_workers()).map_err(AppError::Runtime) {
        Ok(runtime) => runtime.block_on(main_exit(args)),
        Err(error) => {
            if let Err(failure) = writeln!(out, "{error}") {
                let reason = failure.to_string();
                warn!(reason, "cannot report the refused runtime");
            }
            ExitCode::FAILURE
        }
    }
}
