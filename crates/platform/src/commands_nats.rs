//! The NATS publisher of the commands module: one lazy JetStream session rebuilt after a drop, one publish and its confirmation per order.
#![cfg(unix)]


use async_nats::header::NATS_MESSAGE_ID;
use async_nats::jetstream::context::{ContextBuilder, PublishAckFuture, PublishError, PublishErrorKind};
use async_nats::jetstream::{Context, Error as StreamError, ErrorCode};
use async_nats::{ConnectOptions, HeaderMap};
use bytes::Bytes;
use command_issue::order::{Order, PublishRefusal};
use core_config::error::ConfigError;
use core_config::load::load_file;
use core_config::reload::{current_config, ReloadEngine};
use core_config::types::{ConfigState, LoaderFn};
use serde::Deserialize;
use siem_ingest::error::{NatsError, SettingsError};
use siem_ingest::nats::{bounded, mark_dropped, millis, read_bounded, read_secret_bounded, tls_config, with_inbox, MAX_NATS_FILE_BYTES};
use siem_ingest::nats_settings::{check_name, check_nats_url, check_optional_path, DEFAULT_NATS_URL, LIMIT_NATS_MS};
use siem_ingest::settings::{check_order, check_range};
use std::error::Error;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::{timeout, Instant};
use tracing::warn;


pub const MODULE: &str = "ostyr-platform";


pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5000;


pub const DEFAULT_PUBLISH_TIMEOUT_MS: u64 = 5000;


pub const DEFAULT_BACKOFF_INITIAL_MS: u64 = 500;


pub const DEFAULT_BACKOFF_MAX_MS: u64 = 30_000;


pub const PING_INTERVAL_MS: u64 = 10_000;


pub const BACKOFF_FACTOR: u64 = 2;


pub const MAX_BACKOFF_SHIFT: u32 = 20;


/// The error code JetStream answers when the store refuses a message (a full subject, stream or byte budget).
pub const STORE_REFUSED: ErrorCode = ErrorCode(10077);


/// The start of the description JetStream gives when one subject holds its cap (`discard new` per subject).
pub const SUBJECT_FULL_TEXT: &str = "maximum messages per subject exceeded";


/// The publisher settings: secrets are files, never values.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NatsSettings {
    pub url: String,
    pub tls_first: bool,
    pub ca_file: Option<PathBuf>,
    pub user: Option<String>,
    pub password_file: Option<PathBuf>,
    pub connect_timeout_ms: u64,
    pub publish_timeout_ms: u64,
    pub backoff_initial_ms: u64,
    pub backoff_max_ms: u64,
}


impl Default for NatsSettings {
    fn default() -> Self {
        Self {
            url: DEFAULT_NATS_URL.to_owned(),
            tls_first: false,
            ca_file: None,
            user: None,
            password_file: None,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            publish_timeout_ms: DEFAULT_PUBLISH_TIMEOUT_MS,
            backoff_initial_ms: DEFAULT_BACKOFF_INITIAL_MS,
            backoff_max_ms: DEFAULT_BACKOFF_MAX_MS,
        }
    }
}


/// One live connection with the settings snapshot it was built from.
pub struct Session {
    pub jetstream: Context,
    pub dropped: Arc<AtomicBool>,
    pub settings: Arc<NatsSettings>,
}


/// The lazily opened session and the backoff after failed connects.
#[derive(Default)]
pub struct Link {
    pub session: Option<Session>,
    pub failures: u32,
    pub retry_at: Option<Instant>,
}


pub struct Publisher {
    pub settings: Arc<ReloadEngine<NatsSettings>>,
    pub link: Mutex<Link>,
}


/// Which half of the publish failed: before the message left, or while its confirmation was awaited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Send,
    Confirm,
}


/// A user and its password file go together.
pub fn check_auth(settings: &NatsSettings) -> Result<(), SettingsError> {
    let user = settings.user.as_deref();
    if user.is_some() == settings.password_file.is_some() {
        user.map_or(Ok(()), |name| check_name("user", name))
    } else {
        Err(SettingsError::Invalid {
            field: "user",
            reason: "needs password_file, and password_file needs user",
        })
    }
}


/// Every bound is nonzero and capped; the backoff starts below its ceiling.
pub fn validate_settings(settings: &NatsSettings) -> Result<(), SettingsError> {
    check_nats_url(&settings.url, settings.tls_first)?;
    check_range("connect_timeout_ms", settings.connect_timeout_ms, LIMIT_NATS_MS)?;
    check_range("publish_timeout_ms", settings.publish_timeout_ms, LIMIT_NATS_MS)?;
    check_range("backoff_initial_ms", settings.backoff_initial_ms, LIMIT_NATS_MS)?;
    check_range("backoff_max_ms", settings.backoff_max_ms, LIMIT_NATS_MS)?;
    check_order(
        ("backoff_initial_ms", settings.backoff_initial_ms),
        ("backoff_max_ms", settings.backoff_max_ms),
    )?;
    check_optional_path("ca_file", settings.ca_file.as_ref())?;
    check_optional_path("password_file", settings.password_file.as_ref())?;
    check_auth(settings)
}


pub fn path_text(path: Option<&PathBuf>) -> String {
    path.map_or_else(String::new, |present| present.display().to_string())
}


/// The audited state: paths and numbers, never a secret.
pub fn settings_state(settings: &NatsSettings) -> ConfigState {
    [
        ("url", settings.url.clone()),
        ("tls_first", settings.tls_first.to_string()),
        ("ca_file", path_text(settings.ca_file.as_ref())),
        ("user", settings.user.as_ref().map_or_else(String::new, Clone::clone)),
        ("password_file", path_text(settings.password_file.as_ref())),
        ("connect_timeout_ms", settings.connect_timeout_ms.to_string()),
        ("publish_timeout_ms", settings.publish_timeout_ms.to_string()),
        ("backoff_initial_ms", settings.backoff_initial_ms.to_string()),
        ("backoff_max_ms", settings.backoff_max_ms.to_string()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// A refused file keeps the fixed text of the check and names the file.
pub fn nats_loader(path: PathBuf) -> Box<LoaderFn<NatsSettings>> {
    Box::new(move || {
        let loaded = load_file::<NatsSettings>(&path)?;
        validate_settings(&loaded).map_err(|error| ConfigError::WatchedFile {
            file: path.display().to_string(),
            reason: error.to_string(),
        })?;
        Ok(loaded)
    })
}


pub fn new_publisher(settings: Arc<ReloadEngine<NatsSettings>>) -> Publisher {
    Publisher {
        settings,
        link: Mutex::new(Link::default()),
    }
}


/// Connection options from one settings snapshot: the files are read once, bounded, and the password never leaves this function.
pub fn connect_options(settings: &NatsSettings, dropped: Arc<AtomicBool>) -> Result<ConnectOptions, NatsError> {
    let tls = settings
        .ca_file
        .as_deref()
        .map(|path| read_bounded(path, "CA", MAX_NATS_FILE_BYTES).and_then(|pem| tls_config(&pem)))
        .transpose()?;
    let password = settings
        .password_file
        .as_deref()
        .map(|path| read_secret_bounded(path, "password", MAX_NATS_FILE_BYTES))
        .transpose()?;
    let base = ConnectOptions::new()
        .name(MODULE)
        .ping_interval(millis(PING_INTERVAL_MS))
        .connection_timeout(millis(settings.connect_timeout_ms))
        .request_timeout(Some(millis(settings.publish_timeout_ms)))
        .ignore_discovered_servers()
        .event_callback(move |event| {
            let flag = Arc::clone(&dropped);
            async move { mark_dropped(&flag, &event) }
        });
    let first = if settings.tls_first { base.tls_first() } else { base };
    let trusted = match tls {
        Some(config) => first.tls_client_config(config),
        None => first,
    };
    let authenticated = match (settings.user.as_ref(), password) {
        (Some(user), Some(bytes)) => trusted.user_and_password(user.clone(), String::from_utf8_lossy(&bytes).trim_end().to_owned()),
        _ => trusted,
    };
    Ok(with_inbox(authenticated, settings.user.as_deref()))
}


/// Connects under the connect deadline; the confirmation of a publish waits at most `publish_timeout_ms`.
pub async fn open_session(settings: &Arc<NatsSettings>) -> Result<Session, NatsError> {
    let dropped = Arc::new(AtomicBool::new(false));
    let options = connect_options(settings, Arc::clone(&dropped))?;
    let client = bounded(millis(settings.connect_timeout_ms), options.connect(settings.url.as_str())).await?;
    let jetstream = ContextBuilder::new().timeout(millis(settings.publish_timeout_ms)).build(client);
    Ok(Session {
        jetstream,
        dropped,
        settings: Arc::clone(settings),
    })
}


/// A dropped connection, or any changed setting, makes the live session stale.
pub fn is_fresh(session: &Session, settings: &NatsSettings) -> bool {
    !session.dropped.load(Ordering::SeqCst) && *session.settings == *settings
}


/// Doubles from the initial delay with each failure, up to the ceiling.
pub fn backoff_delay(settings: &NatsSettings, failures: u32) -> Duration {
    let doubled = settings
        .backoff_initial_ms
        .saturating_mul(BACKOFF_FACTOR.saturating_pow(failures.saturating_sub(1).min(MAX_BACKOFF_SHIFT)));
    millis(doubled.min(settings.backoff_max_ms))
}


/// Opens a session unless the last failure is still inside its backoff; records the outcome for the next caller.
pub async fn connect_or_back_off(link: &mut Link, settings: &Arc<NatsSettings>) -> Result<Session, PublishRefusal> {
    let now = Instant::now();
    if link.retry_at.is_some_and(|at| now < at) {
        Err(PublishRefusal::Unavailable)
    } else {
        match open_session(settings).await {
            Ok(session) => {
                link.failures = 0;
                link.retry_at = None;
                Ok(session)
            }
            Err(error) => {
                link.failures = link.failures.saturating_add(1);
                link.retry_at = Some(now + backoff_delay(settings, link.failures));
                warn!(failures = link.failures, %error, "the orders NATS connection failed, backing off");
                Err(PublishRefusal::Unavailable)
            }
        }
    }
}


/// The live JetStream handle, or a new session; a stale one is dropped first. The lock is held only here, never while publishing.
pub async fn session_for(publisher: &Publisher, settings: &Arc<NatsSettings>) -> Result<Context, PublishRefusal> {
    let mut link = publisher.link.lock().await;
    let kept = link.session.take().filter(|session| is_fresh(session, settings));
    let session = match kept {
        Some(live) => live,
        None => connect_or_back_off(&mut link, settings).await?,
    };
    let handle = session.jetstream.clone();
    link.session = Some(session);
    Ok(handle)
}


/// A refusal of the store: only the per-subject cap is a full agent queue; any other refusal is the stream or its byte budget.
pub fn stream_refusal(error: &StreamError) -> PublishRefusal {
    if error.error_code() == STORE_REFUSED && error.to_string().starts_with(SUBJECT_FULL_TEXT) {
        PublishRefusal::Full
    } else {
        PublishRefusal::Unavailable
    }
}


/// Only the fixed kind and the numeric server code are used; the error text and the ack bytes are peer text and are dropped.
pub fn classify(phase: Phase, error: &PublishError) -> PublishRefusal {
    let stream = error.source().and_then(|source| source.downcast_ref::<StreamError>());
    match (error.kind(), stream, phase) {
        (PublishErrorKind::TimedOut, _, _) => PublishRefusal::TimedOut,
        (PublishErrorKind::StreamNotFound, _, _) => PublishRefusal::Unavailable,
        (_, Some(refused), _) => stream_refusal(refused),
        (_, None, Phase::Confirm) => PublishRefusal::Unconfirmed,
        (_, None, Phase::Send) => PublishRefusal::Unavailable,
    }
}


pub fn log_refusal(refusal: PublishRefusal, phase: Phase) -> PublishRefusal {
    warn!(%refusal, ?phase, "the orders publish was refused");
    refusal
}


pub async fn send(jetstream: &Context, order: Order) -> Result<PublishAckFuture, PublishRefusal> {
    let mut headers = HeaderMap::new();
    headers.insert(NATS_MESSAGE_ID, order.message_id.as_str());
    jetstream
        .publish_with_headers(order.subject, headers, Bytes::from(order.payload))
        .await
        .map_err(|error| log_refusal(classify(Phase::Send, &error), Phase::Send))
}


/// The confirmation of a stored message; a message the stream already held is a reused number.
pub async fn confirm(pending: PublishAckFuture) -> Result<(), PublishRefusal> {
    let acknowledged = pending
        .await
        .map_err(|error| log_refusal(classify(Phase::Confirm, &error), Phase::Confirm))?;
    if acknowledged.duplicate {
        Err(log_refusal(PublishRefusal::Duplicate, Phase::Confirm))
    } else {
        Ok(())
    }
}


pub async fn deliver(publisher: &Publisher, settings: &Arc<NatsSettings>, order: Order) -> Result<(), PublishRefusal> {
    let jetstream = session_for(publisher, settings).await?;
    let pending = send(&jetstream, order).await?;
    confirm(pending).await
}


/// The whole publish under one deadline: a pending connect or confirmation ends as `TimedOut` and the caller's lock is released.
pub async fn within<Work>(limit: Duration, work: Work) -> Result<(), PublishRefusal>
where
    Work: Future<Output = Result<(), PublishRefusal>>,
{
    timeout(limit, work).await.unwrap_or_else(|_elapsed| {
        warn!("the orders publish passed its deadline");
        Err(PublishRefusal::TimedOut)
    })
}


/// One publish on one settings snapshot, under `connect_timeout_ms + publish_timeout_ms`.
pub async fn publish_order(publisher: &Publisher, settings: &Arc<NatsSettings>, order: Order) -> Result<(), PublishRefusal> {
    let limit = millis(settings.connect_timeout_ms).saturating_add(millis(settings.publish_timeout_ms));
    within(limit, deliver(publisher, settings, order)).await
}


pub fn settings_of(publisher: &Publisher) -> Arc<NatsSettings> {
    current_config(&publisher.settings)
}
