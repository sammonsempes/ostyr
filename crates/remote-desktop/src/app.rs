use crate::admission::new_pool;
use crate::error::AppError;
use crate::gate::{enable_keepalive, serve, tcp_connect, unix_now, DECLARED_KEYS};
use crate::gate_model::{
    Gate, Limits, RefusalBook, ALLOWED_PUNCTUATION, DEBOUNCE_MILLIS, MAX_RELAY_KEY_BYTES, MAX_SETTINGS_BYTES, MODULE, SETTINGS_FILE_CLASS,
};
use crate::keys::open_keys_engine;
use crate::model::{RelayKeys, Verifier, DEFAULT_LIVE_TOKENS};
use crate::sign::os_random;
use crate::token::open_verifier;
use crate::types::ShutdownSignal;
use core_audit::log::{append_declared, continue_log, open_checked, AuditLog, SYSTEM_OPENER};
use core_audit::tenant::PLATFORM_TENANT;
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_bytes_capped};
use core_config::reload::{ReloadContext, ReloadEngine};
use core_config::signal::reload_on_signals;
use core_config::types::SharedAuditFn;
use core_config::watch::watch_files;
use core_pg::scope::tenant_scope;
use futures_util::FutureExt;
use rustix::fs::{flock, FlockOperation};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};


/// The settings file: read once at start, except the relay keys file it names, which reloads live.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateSettings {
    #[serde(deserialize_with = "deserialize_address")]
    pub listen: SocketAddr,
    #[serde(deserialize_with = "deserialize_address")]
    pub upstream: SocketAddr,
    pub tenant: String,
    pub keys_file: PathBuf,
    #[serde(default)]
    pub agent_keys_file: Option<PathBuf>,
    pub relay_public_key_file: PathBuf,
}


#[derive(Debug, Clone)]
pub struct Paths {
    pub settings: PathBuf,
    pub audit: PathBuf,
}


/// Everything one run holds: the gate, its keys engine (for the watcher) and the audit lock.
pub struct Runtime {
    pub gate: Arc<Gate>,
    pub keys_path: PathBuf,
    pub engine: Arc<ReloadEngine<RelayKeys>>,
    pub audit_lock: File,
}


/// A socket address, folded so an IPv4-mapped IPv6 address compares as IPv4; the error never repeats the text.
pub fn deserialize_address<'de, Source: Deserializer<'de>>(deserializer: Source) -> Result<SocketAddr, Source::Error> {
    let text = String::deserialize(deserializer)?;
    text.parse::<SocketAddr>()
        .map(|parsed| SocketAddr::new(parsed.ip().to_canonical(), parsed.port()))
        .map_err(|_error| Source::Error::custom("not a socket address"))
}


pub fn parse_args(args: &[String]) -> Result<Paths, AppError> {
    match args {
        [settings, audit] => Ok(Paths {
            settings: PathBuf::from(settings),
            audit: PathBuf::from(audit),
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


/// An address this host owns: not unspecified or multicast, and a UDP socket can bind it (the kernel refuses an address no interface holds).
pub fn is_local_address(address: IpAddr) -> bool {
    !address.is_unspecified() && !address.is_multicast() && UdpSocket::bind((address, 0)).is_ok()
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
pub fn open_locked_log(path: &Path) -> Result<(AuditLog<File>, File), AppError> {
    let file = open_checked(path, &SYSTEM_OPENER)?;
    lock_audit(&file)?;
    let held = file.try_clone()?;
    Ok((continue_log(file)?, held))
}


pub fn shared_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let shared = Arc::clone(log);
    Box::new(move |entry| append_declared(&shared, entry, &DECLARED_KEYS))
}


pub fn reload_context(target: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: PLATFORM_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: target.display().to_string(),
        request_id: "relay-keys-reload".to_owned(),
    }
}


pub fn new_gate(settings: &GateSettings, relay_key: String, verifier: Verifier, audit: Box<SharedAuditFn>, limits: Limits) -> Gate {
    Gate {
        tenant: settings.tenant.clone(),
        relay_key,
        upstream: settings.upstream,
        verifier,
        limits,
        handshakes: new_pool(limits.max_handshakes, limits.max_handshakes_per_source),
        pending_pool: new_pool(limits.max_pending, limits.max_pending_per_source),
        sessions: new_pool(limits.max_sessions, limits.max_sessions_per_source),
        pending: Mutex::new(HashMap::new()),
        book: Mutex::new(RefusalBook::default()),
        audit,
        connect: tcp_connect(),
        now: unix_now,
        fill: os_random,
        keepalive: enable_keepalive,
    }
}


/// Opens the audit log under its lock, the settings, the relay key and the live keys engine; the first load must be valid.
pub fn open_runtime(paths: &Paths, limits: Limits) -> Result<(Runtime, GateSettings), AppError> {
    let (opened_log, audit_lock) = open_locked_log(&paths.audit)?;
    let log = Arc::new(opened_log);
    let settings = read_settings(&paths.settings)?;
    validate_settings(&settings)?;
    let relay_key = read_relay_key(&settings.relay_public_key_file)?;
    let engine = Arc::new(open_keys_engine(
        settings.keys_file.clone(),
        settings.agent_keys_file.clone(),
        shared_audit(&log),
        reload_context(&settings.keys_file),
    )?);
    let verifier = open_verifier(Arc::clone(&engine), DEFAULT_LIVE_TOKENS)?;
    let gate = Arc::new(new_gate(&settings, relay_key, verifier, shared_audit(&log), limits));
    let runtime = Runtime {
        gate,
        keys_path: settings.keys_file.clone(),
        engine,
        audit_lock,
    };
    Ok((runtime, settings))
}


/// Watches the keys file and `SIGHUP`, serves on `listener` until `stop`.
pub async fn run_runtime(runtime: Runtime, listener: TcpListener, stop: ShutdownSignal) -> Result<(), AppError> {
    let _watch = watch_files(
        Arc::clone(&runtime.engine),
        std::slice::from_ref(&runtime.keys_path),
        Duration::from_millis(DEBOUNCE_MILLIS),
    )?;
    let _signals = reload_on_signals(Arc::clone(&runtime.engine), &[signal_hook::consts::SIGHUP])?;
    serve(runtime.gate, listener, stop.shared()).await;
    Ok(())
}


pub async fn run_from_args(args: &[String], euid: u32, stop: ShutdownSignal) -> Result<(), AppError> {
    refuse_root(euid)?;
    let paths = parse_args(args)?;
    let (runtime, settings) = open_runtime(&paths, Limits::default())?;
    let listener = TcpListener::bind(settings.listen).await?;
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
