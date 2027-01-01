//! The `ostyr-intel` service: every feed polled and loaded into ClickHouse on a schedule until the interrupt (Unix only).

use crate::budget::{read_stored, Stored};
use crate::config::{feeds_loader, feeds_state, feeds_subscriber, validate_feeds, ClickhouseConfig, FeedConfig, FeedsError, FeedsFile};
use crate::error::TaxiiError;
use crate::heartbeat::{adopt_retro, check_heartbeat, conclude_round, guarded_of, heartbeat_for, pause_beating, pause_of, Heartbeat};
use crate::limits::{MAX_INTERVAL_SECONDS, MAX_PG_SETTINGS_BYTES, MAX_ROUNDS, MIN_INTERVAL_SECONDS, ROUND_CAP_EXIT_CODE};
use crate::load::{fresh_token, load_rows, migrate_legacy, LoadError, LoadOutcome};
use crate::model::Ioc;
use crate::read::ReadError;
use crate::retro_thread::{production_retro_edges, retro_health, start_retro, stop_retro, RetroEdges, RetroInputs, RetroThread};
use crate::round::{run_round, RoundHooks};
use crate::run::open_file;
use crate::state_path::{check_state_path, pg_files, state_others};
use crate::taxii::{poll_feed, PollOutcome};
use crate::types::{Cursors, EndFn, OpenStopFn, RetroProbeFn, SharedClockFn, StopWaitFn};
use core_audit::error::AuditError;
use core_audit::log::{append_declared, open_file_log};
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::heartbeat::{remove_stale, HeartbeatError};
use core_config::load::load_file;
use core_config::reload::{current_config, open_engine, reload, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::signal::{stream_only_guard, SignalGuard};
use core_config::types::{LoaderFn, SharedAuditFn};
use core_pg::error::PgError;
use core_pg::password::read_limited;
use core_pg::settings::{parse_settings, PgSettings};
use serde::Deserialize;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::{Handle, Signals};
use std::io;
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;
use time::OffsetDateTime;
use tracing::{debug, error, info};


pub const MODULE: &str = "intel-feeds";


pub const REQUEST_ID: &str = "intel-feeds-reload";


pub const STOP_SIGNALS: [c_int; 2] = [SIGINT, SIGTERM];


/// Every field is start-only: the feeds file has its own reload path.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub feeds_file: PathBuf,
    pub audit_file: PathBuf,
    pub interval_seconds: u64,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
    #[serde(default)]
    pub retro_state_file: Option<PathBuf>,
}


#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("usage: ostyr-intel <settings.yaml>")]
    Usage,
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("feeds_file and audit_file must be absolute paths")]
    Paths,
    #[error("interval_seconds must be within {MIN_INTERVAL_SECONDS}..={MAX_INTERVAL_SECONDS}")]
    Interval,
    #[error("the audit log could not be opened")]
    Audit(#[from] AuditError),
    #[error("the feeds file is invalid")]
    Feeds(#[from] FeedsError),
    #[error("the feeds file has no clickhouse section")]
    NoClickhouse,
    #[error("a signal handler could not be installed")]
    Signals(#[from] io::Error),
    #[error("the legacy rows could not be copied: {0}")]
    Migrate(#[source] LoadError),
    #[error("the stale heartbeat file could not be cleared")]
    Heartbeat(#[from] HeartbeatError),
    #[error("retro_state_file is required: the feeds file has a retro section")]
    RetroStateMissing,
    #[error("retro_state_file is set but the feeds file has no retro section")]
    RetroStateUnused,
    #[error("retro.pg_settings cannot be read: {0}")]
    RetroPgRead(#[source] PgError),
    #[error("retro.pg_settings refused: {0}")]
    RetroPgParse(#[source] ConfigError),
    #[error("the retro thread could not be started")]
    RetroThread(#[source] io::Error),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopEnd {
    Stopped,
    RoundCap,
}


/// `retro_pg` is the PostgreSQL file of `retro`, read once at start; `None` when the feeds file has no `retro` section.
pub struct Service {
    pub settings: ServiceSettings,
    pub engine: Arc<ReloadEngine<FeedsFile>>,
    pub retro_pg: Option<PgSettings>,
}


/// The injected edges of the loop: the round's, the interruptible wait, the record of the stop and the health of the retro thread.
pub struct ServeHooks<'a> {
    pub round: RoundHooks<'a>,
    pub wait: &'a StopWaitFn<'a>,
    pub end: &'a EndFn<'a>,
    pub retro: &'a RetroProbeFn<'a>,
}


/// The edges of the whole service that a test replaces: the clock of the feed rounds, the wait for a stop signal and the edges of the retro thread.
#[derive(Clone)]
pub struct ServiceEdges {
    pub clock: SharedClockFn,
    pub open_stop: Arc<OpenStopFn>,
    pub retro: RetroEdges,
}


pub static PRODUCTION_EDGES: LazyLock<ServiceEdges> = LazyLock::new(production_edges);


pub fn parse_args(args: &[String]) -> Result<PathBuf, ServiceError> {
    match args {
        [settings] => Ok(PathBuf::from(settings)),
        _ => Err(ServiceError::Usage),
    }
}


pub fn validate_settings(settings: &ServiceSettings) -> Result<(), ServiceError> {
    if !settings.feeds_file.is_absolute() || !settings.audit_file.is_absolute() {
        Err(ServiceError::Paths)
    } else if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&settings.interval_seconds) {
        Err(ServiceError::Interval)
    } else {
        Ok(())
    }
}


/// The `clickhouse` fields read at start only: where the rows go and who they belong to; a TAXII cursor never outlives a table move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartOnly {
    pub tenant: String,
    pub url: String,
    pub password_file: PathBuf,
    pub ca_file: Option<PathBuf>,
    pub database: String,
    pub table: String,
    pub dictionary: String,
}


pub fn start_only_of(config: &FeedsFile) -> Option<StartOnly> {
    config.clickhouse.as_ref().map(|clickhouse| StartOnly {
        tenant: clickhouse.tenant.clone(),
        url: clickhouse.url.clone(),
        password_file: clickhouse.password_file.clone(),
        ca_file: clickhouse.ca_file.clone(),
        database: clickhouse.database.clone(),
        table: clickhouse.table.clone(),
        dictionary: clickhouse.dictionary.clone(),
    })
}


/// The name of the first start-only field that differs, `clickhouse` when the whole section appeared or went.
pub fn changed_field(old: &Option<StartOnly>, new: &Option<StartOnly>) -> Option<&'static str> {
    match (old, new) {
        (Some(before), Some(after)) => {
            if before.tenant != after.tenant {
                Some("clickhouse.tenant")
            } else if before.url != after.url {
                Some("clickhouse.url")
            } else if before.password_file != after.password_file {
                Some("clickhouse.password_file")
            } else if before.ca_file != after.ca_file {
                Some("clickhouse.ca_file")
            } else if before.database != after.database {
                Some("clickhouse.database")
            } else if before.table != after.table {
                Some("clickhouse.table")
            } else if before.dictionary != after.dictionary {
                Some("clickhouse.dictionary")
            } else {
                None
            }
        }
        (None, None) => None,
        _ => Some("clickhouse"),
    }
}


/// The tenant, URL, password file, CA file, database, table and dictionary are fixed by the first load (absent included): a later load that differs is refused with the old file kept.
pub fn check_start_only(baseline: &OnceLock<Option<StartOnly>>, config: &FeedsFile) -> Result<(), ConfigError> {
    let current = start_only_of(config);
    match changed_field(baseline.get_or_init(|| current.clone()), &current) {
        None => Ok(()),
        Some(field) => Err(ConfigError::WatchedFile {
            file: field.to_owned(),
            reason: "read at start only, restart the service to change it".to_owned(),
        }),
    }
}


/// The first field of the retro reader that names other rows than the loader's: the search reads the indicators this service loads and alerts for its tenant only.
pub fn reader_difference(reader: &ClickhouseConfig, loader: &ClickhouseConfig) -> Option<&'static str> {
    if reader.tenant != loader.tenant {
        Some("retro.reader.tenant")
    } else if reader.database != loader.database {
        Some("retro.reader.database")
    } else if reader.table != loader.table {
        Some("retro.reader.table")
    } else if reader.dictionary != loader.dictionary {
        Some("retro.reader.dictionary")
    } else {
        None
    }
}


/// `retro.reader` and `clickhouse` name the same tenant, database, table and dictionary; a file that lacks one of the sections has nothing to compare.
pub fn check_reader_scope(config: &FeedsFile) -> Result<(), ConfigError> {
    let sections = config.retro.as_ref().zip(config.clickhouse.as_ref());
    match sections.and_then(|(retro, loader)| reader_difference(&retro.reader, loader)) {
        None => Ok(()),
        Some(field) => Err(ConfigError::WatchedFile {
            file: field.to_owned(),
            reason: "must equal the same field of the clickhouse section".to_owned(),
        }),
    }
}


pub fn reload_context(target: &str) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: target.to_owned(),
        origin: REQUEST_ID.to_owned(),
    }
}


/// The engine over `inner`: the start-only baseline comes from the same parse as the first configuration, which must hold a valid `clickhouse` section.
pub fn service_engine(inner: Box<LoaderFn<FeedsFile>>, audit: Box<SharedAuditFn>, target: &str) -> Result<ReloadEngine<FeedsFile>, ServiceError> {
    let baseline = OnceLock::new();
    let loader: Box<LoaderFn<FeedsFile>> = Box::new(move || {
        let config = inner()?;
        check_start_only(&baseline, &config)?;
        check_reader_scope(&config)?;
        Ok(config)
    });
    let engine = open_engine(loader, feeds_state, vec![feeds_subscriber()], audit, reload_context(target))?;
    let first = current_config(&engine);
    validate_feeds(&first)?;
    first.clickhouse.as_ref().ok_or(ServiceError::NoClickhouse)?;
    Ok(engine)
}


/// The loader of the feeds file with the heartbeat rules on top: a load, the first one included, that would put a file the service reads or writes on the heartbeat path is refused.
pub fn heartbeat_loader(inner: Box<LoaderFn<FeedsFile>>, settings: &ServiceSettings, settings_file: &Path) -> Box<LoaderFn<FeedsFile>> {
    let (heartbeat, audit, feeds, own) = (
        settings.heartbeat_file.clone(),
        settings.audit_file.clone(),
        settings.feeds_file.clone(),
        settings_file.to_path_buf(),
    );
    Box::new(move || {
        let config = inner()?;
        heartbeat.iter().try_for_each(|path| {
            check_heartbeat(path, &guarded_of(&own, &audit, &feeds, &config)).map_err(|reason| ConfigError::WatchedFile {
                file: "heartbeat_file".to_owned(),
                reason: reason.to_owned(),
            })
        })?;
        Ok(config)
    })
}


pub fn state_refused(reason: &'static str) -> ConfigError {
    ConfigError::WatchedFile {
        file: "retro_state_file".to_owned(),
        reason: reason.to_owned(),
    }
}


/// The loader with the rules of `retro_state_file` on top, judged at every load against the files of that load and the files `known` holds (those the PostgreSQL settings name, known once the service has read them).
pub fn state_loader(
    inner: Box<LoaderFn<FeedsFile>>,
    settings: &ServiceSettings,
    settings_file: &Path,
    known: Arc<OnceLock<Vec<PathBuf>>>,
) -> Box<LoaderFn<FeedsFile>> {
    let (service, own) = (settings.clone(), settings_file.to_path_buf());
    Box::new(move || {
        let config = inner()?;
        service.retro_state_file.iter().try_for_each(|path| {
            let others: Vec<PathBuf> = state_others(&service, &own, &config)
                .into_iter()
                .chain(known.get().into_iter().flatten().cloned())
                .collect();
            check_state_path(path, &own, &others).map_err(state_refused)
        })?;
        Ok(config)
    })
}


/// The PostgreSQL settings of `retro`, one bounded read; an error names the file, never its content.
pub fn read_pg_settings(path: &Path) -> Result<PgSettings, ServiceError> {
    let file = path.display().to_string();
    let bytes = read_limited(path, MAX_PG_SETTINGS_BYTES as u64).map_err(ServiceError::RetroPgRead)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|error| ConfigError::NotUtf8 {
            file: file.clone(),
            valid_up_to: error.valid_up_to(),
        })
        .map_err(ServiceError::RetroPgParse)?;
    parse_settings(text, &file).map_err(ServiceError::RetroPgParse)
}


/// `retro` and `retro_state_file` come together or not at all; with both, the PostgreSQL file is read and the state path judged against the files it names, which `known` keeps for the reloads.
pub fn open_retro(
    settings: &ServiceSettings,
    settings_file: &Path,
    config: &FeedsFile,
    known: &OnceLock<Vec<PathBuf>>,
) -> Result<Option<PgSettings>, ServiceError> {
    match (&config.retro, &settings.retro_state_file) {
        (Some(section), Some(path)) => {
            let pg = read_pg_settings(&section.pg_settings)?;
            check_state_path(path, settings_file, known.get_or_init(|| pg_files(&pg))).map_err(state_refused)?;
            info!("retro on");
            Ok(Some(pg))
        }
        (None, None) => {
            info!("retro off");
            Ok(None)
        }
        (Some(_), None) => Err(ServiceError::RetroStateMissing),
        (None, Some(_)) => Err(ServiceError::RetroStateUnused),
    }
}


/// Removes a stale heartbeat file before serving, judged against the files of the first configuration.
pub fn clear_stale_heartbeat(settings: &ServiceSettings, settings_file: &Path, engine: &ReloadEngine<FeedsFile>) -> Result<(), HeartbeatError> {
    let guarded = guarded_of(settings_file, &settings.audit_file, &settings.feeds_file, &current_config(engine));
    let others: Vec<&Path> = std::iter::once(guarded.settings.as_path())
        .chain(guarded.files.iter().map(PathBuf::as_path))
        .collect();
    settings.heartbeat_file.iter().try_for_each(|path| remove_stale(path, &others))
}


/// Reads the settings once, opens the audit log at the path of that read and the engine over the feeds file.
pub fn open_service(args: &[String]) -> Result<Service, ServiceError> {
    let settings_file = parse_args(args)?;
    let settings: ServiceSettings = load_file(&settings_file)?;
    validate_settings(&settings)?;
    let log = open_file_log(&settings.audit_file)?;
    let audit: Box<SharedAuditFn> = Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS));
    let target = settings.feeds_file.display().to_string();
    let known = Arc::new(OnceLock::new());
    let feeds = heartbeat_loader(feeds_loader(settings.feeds_file.clone()), &settings, &settings_file);
    let loader = state_loader(feeds, &settings, &settings_file, Arc::clone(&known));
    let engine = Arc::new(service_engine(loader, audit, &target)?);
    let retro_pg = open_retro(&settings, &settings_file, &current_config(&engine), &known)?;
    clear_stale_heartbeat(&settings, &settings_file, &engine)?;
    Ok(Service { settings, engine, retro_pg })
}


/// The start step: the legacy table's live rows are copied into the per-feed table before the first round; a refusal stops the start.
pub fn migrate_start(engine: &ReloadEngine<FeedsFile>) -> Result<(), ServiceError> {
    let config = current_config(engine);
    let clickhouse = config.clickhouse.as_ref().ok_or(ServiceError::NoClickhouse)?;
    let started = Instant::now();
    migrate_legacy(clickhouse, OffsetDateTime::now_utc(), &fresh_token(), &|| started.elapsed()).map_err(ServiceError::Migrate)
}


/// What is left of the interval after a round that began at `started`; a clock that went back waits the whole interval.
pub fn left_of(interval: Duration, started: OffsetDateTime, finished: OffsetDateTime) -> Duration {
    interval.saturating_sub(Duration::from_secs((finished - started).whole_seconds().max(0).unsigned_abs()))
}


/// Rounds one at a time until a stop or the cap; a round in flight finishes, `end` records the stop (the round cap included, so a SIGHUP after the gate cannot block the join), then the reload gate is taken once and handed to the caller, so no window separates it from the join.
pub fn serve_rounds<'a>(
    engine: &'a ReloadEngine<FeedsFile>,
    interval: Duration,
    hooks: &ServeHooks,
    max_rounds: u64,
) -> (LoopEnd, MutexGuard<'a, ()>) {
    serve_beating(engine, interval, hooks, max_rounds, &mut heartbeat_for(None))
}


/// `serve_rounds` with a heartbeat: touched after a healthy round and every heartbeat period of its pause; an unhealthy round is followed by a pause of at most `UNREACHED_RETRY_SECONDS`.
pub fn serve_beating<'a>(
    engine: &'a ReloadEngine<FeedsFile>,
    interval: Duration,
    hooks: &ServeHooks,
    max_rounds: u64,
    heartbeat: &mut Heartbeat,
) -> (LoopEnd, MutexGuard<'a, ()>) {
    let mut cursors = Cursors::new();
    let stopped = (0..max_rounds)
        .try_fold((), |(), _| {
            let started = (hooks.round.clock)();
            let report = run_round(&current_config(engine), &mut cursors, &hooks.round);
            adopt_retro(heartbeat, (hooks.retro)());
            conclude_round(heartbeat, &report);
            let pause = pause_of(heartbeat.health, left_of(interval, started, (hooks.round.clock)()));
            if pause_beating(hooks.wait, hooks.retro, pause, heartbeat) {
                Err(())
            } else {
                Ok(())
            }
        })
        .is_err();
    (hooks.end)();
    let drained = engine.gate.lock().unwrap_or_else(PoisonError::into_inner);
    if stopped {
        (LoopEnd::Stopped, drained)
    } else {
        (LoopEnd::RoundCap, drained)
    }
}


/// A guard that only closes its stream: it has no reload thread.
pub fn hand_guard(handle: Handle) -> SignalGuard {
    stream_only_guard(handle)
}


/// A wait that ends early, reporting a stop, when one of `signals` arrives; the guard closes the stream when dropped.
pub fn signal_waiter(signals: &[c_int]) -> io::Result<(Box<StopWaitFn<'static>>, SignalGuard)> {
    let mut stream = Signals::new(signals)?;
    let handle = stream.handle();
    let (sender, receiver) = channel();
    thread::spawn(move || {
        stream.forever().for_each(|signal| {
            let sent = sender.send(signal).is_ok();
            info!(signal, sent, "stop signal");
        });
    });
    let wait = move |interval: Duration| !matches!(receiver.recv_timeout(interval), Err(RecvTimeoutError::Timeout));
    Ok((Box::new(wait), hand_guard(handle)))
}


pub fn production_poll(feed: &FeedConfig, cursor: Option<OffsetDateTime>, now: OffsetDateTime) -> Result<PollOutcome, TaxiiError> {
    let started = Instant::now();
    poll_feed(feed, cursor, now, &|| started.elapsed())
}


pub fn production_stored(config: &ClickhouseConfig, feeds: &[FeedConfig], now: OffsetDateTime) -> Result<Stored, ReadError> {
    read_stored(config, feeds, now)
}


pub fn production_load(config: &ClickhouseConfig, iocs: &[Ioc], feeds: &[FeedConfig], now: OffsetDateTime) -> Result<LoadOutcome, LoadError> {
    let started = Instant::now();
    load_rows(config, iocs, feeds, now, &|| started.elapsed())
}


/// The SIGHUP reload thread: its stream guard, the stop flag (reloads run under its lock) and the thread to join.
pub struct ReloadThread {
    pub guard: SignalGuard,
    pub stopped: Arc<Mutex<bool>>,
    pub thread: JoinHandle<()>,
}


/// A reload that starts only while no stop was recorded; the flag is read under the lock the reload runs in.
pub fn reload_unless_stopped(stopped: &Mutex<bool>, engine: &ReloadEngine<FeedsFile>) -> bool {
    let state = stopped.lock().unwrap_or_else(PoisonError::into_inner);
    let runs = !*state;
    if runs {
        let outcome = reload(engine);
        debug!(?outcome, "reload after signal");
    }
    runs
}


/// Records the stop once any reload in flight has finished its store, publish and audit; none starts after it.
pub fn record_stop(stopped: &Mutex<bool>) {
    let mut state = stopped.lock().unwrap_or_else(PoisonError::into_inner);
    *state = true;
}


/// Passes the wait's answer through, recording the stop first when it is one.
pub fn record_if_stop(stop: bool, stopped: &Mutex<bool>) -> bool {
    if stop {
        record_stop(stopped);
    }
    stop
}


/// A reload per SIGHUP read from a stream opened before the service started, so an early SIGHUP queues instead of killing the process.
pub fn reload_from(mut stream: Signals, engine: Arc<ReloadEngine<FeedsFile>>) -> ReloadThread {
    let guard = hand_guard(stream.handle());
    let stopped = Arc::new(Mutex::new(false));
    let seen = Arc::clone(&stopped);
    let thread = thread::spawn(move || {
        stream.forever().for_each(|signal| {
            let ran = reload_unless_stopped(&seen, &engine);
            debug!(signal, ran, "signal handled");
        });
    });
    ReloadThread { guard, stopped, thread }
}


/// Closes the SIGHUP stream and joins the reload thread, so nothing reloads once this returns.
pub fn join_reload(reload_thread: ReloadThread) {
    let ReloadThread { guard, thread, .. } = reload_thread;
    drop(guard);
    let joined = thread.join().is_ok();
    debug!(joined, "reload thread joined");
}


/// The stop wait of the service: `SIGINT` or `SIGTERM`.
pub fn open_stop_signals() -> io::Result<(Box<StopWaitFn<'static>>, Option<SignalGuard>)> {
    let (wait, guard) = signal_waiter(&STOP_SIGNALS)?;
    Ok((wait, Some(guard)))
}


pub fn production_edges() -> ServiceEdges {
    ServiceEdges {
        clock: Arc::new(OffsetDateTime::now_utc),
        open_stop: Arc::new(open_stop_signals),
        retro: production_retro_edges(),
    }
}


/// The retro thread of a service whose feeds file has a `retro` section, `None` without one.
pub fn retro_of(service: &Service, stopped: &Arc<Mutex<bool>>, edges: &RetroEdges) -> Result<Option<RetroThread>, ServiceError> {
    let config = current_config(&service.engine);
    let reader_tenant = config.retro.as_ref().map(|section| section.reader.tenant.clone());
    let files = service.retro_pg.clone().zip(service.settings.retro_state_file.clone());
    reader_tenant
        .zip(files)
        .map(|(tenant, (pg, state_file))| {
            start_retro(RetroInputs {
                engine: Arc::clone(&service.engine),
                pg,
                state_file,
                tenant,
                stopped: Arc::clone(stopped),
                edges: edges.clone(),
            })
        })
        .transpose()
        .map_err(ServiceError::RetroThread)
}


pub fn run_main(args: &[String]) -> Result<LoopEnd, ServiceError> {
    run_service(args, &PRODUCTION_EDGES)
}


/// Runs until the interrupt (SIGHUP reloads the feeds file); every signal is registered first, the stop is recorded before the drain, the gate is held to the return, and the retro thread is stopped before the reload thread.
pub fn run_service(args: &[String], edges: &ServiceEdges) -> Result<LoopEnd, ServiceError> {
    let hangup = Signals::new([SIGHUP])?;
    let (wait, _stop_guard) = (edges.open_stop)()?;
    let service = open_service(args)?;
    migrate_start(&service.engine)?;
    let base = service.settings.feeds_file.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    let open = move |path: &Path, room: u64| open_file(&base.join(path), room);
    let reload_thread = reload_from(hangup, Arc::clone(&service.engine));
    let stopped = Arc::clone(&reload_thread.stopped);
    let recorder = Arc::clone(&reload_thread.stopped);
    let stopping = move |interval: Duration| record_if_stop((*wait)(interval), &stopped);
    let recording = move || record_stop(&recorder);
    let retro = retro_of(&service, &reload_thread.stopped, &edges.retro)?;
    let probe = || retro_health(retro.as_ref(), (edges.retro.uptime)());
    let hooks = ServeHooks {
        round: RoundHooks {
            clock: &*edges.clock,
            open: &open,
            poll: &production_poll,
            load: &production_load,
            stored: &production_stored,
        },
        wait: &stopping,
        end: &recording,
        retro: &probe,
    };
    info!("intel service started");
    let mut heartbeat = heartbeat_for(service.settings.heartbeat_file.clone());
    let (ended, _drained) = serve_beating(
        &service.engine,
        Duration::from_secs(service.settings.interval_seconds),
        &hooks,
        MAX_ROUNDS,
        &mut heartbeat,
    );
    retro.into_iter().for_each(stop_retro);
    join_reload(reload_thread);
    Ok(ended)
}


pub fn exit_code(result: Result<LoopEnd, ServiceError>) -> ExitCode {
    match result {
        Ok(LoopEnd::Stopped) => ExitCode::SUCCESS,
        Ok(LoopEnd::RoundCap) => {
            error!("round cap reached, restart the service");
            ExitCode::from(ROUND_CAP_EXIT_CODE)
        }
        Err(failure) => {
            error!(%failure, "intel service stopped");
            ExitCode::FAILURE
        }
    }
}


/// Plain logs on stderr through the global `tracing` subscriber; `log` records are dropped.
pub fn main_exit(args: Vec<String>) -> ExitCode {
    let subscriber = tracing_subscriber::fmt().with_writer(io::stderr).with_ansi(false).finish();
    let installed = tracing::subscriber::set_global_default(subscriber).is_ok();
    debug!(installed, "log subscriber");
    exit_code(run_main(&args))
}
