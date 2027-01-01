//! The `ostyr-cost` service: rounds of one tenant until the stop flag is set; logs on stderr, reloads audited in a core-audit file.

use crate::alerting::store_budget_alerts;
use crate::error::ReloadThreadError;
use crate::fetch_error::LedgerFailure;
use crate::heartbeat::{conclude_round, next_wait, prepare_heartbeat, touch_if_healthy, Heartbeat, SLICES_PER_BEAT};
use crate::ledger::LEDGER_DDL;
use crate::load::load_table;
use crate::read::read_daily;
use crate::round::{log_round, run_round, RoundReport, World};
use crate::service::{load_service, open_live, LiveConfig};
use crate::transport::send;
use crate::types::{EarlyReload, HttpFn, LoadTableFn, NowMsFn, ReadConfigFn, ReloadGuard, ReloadSpawn, Sleep, StartRead, StopSource};
use alerts::model::Alert;
use alerts::pg::pg_executor;
use alerts::store::{MIGRATIONS as ALERT_MIGRATIONS, MIGRATION_NAMESPACE as ALERT_NAMESPACE};
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_config::reload::{current_config, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use core_config::watch::{stop_watcher, watch_files};
use core_pg::connect::connect_with_driver;
use core_pg::error::PgError;
use core_pg::migrate::migrate;
use core_pg::query::{column_text, execute_script, run_query};
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::{load_settings as load_pg_settings, PgSettings};
use core_pg::types::SqlParameter;
use std::error::Error;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};
use time::Date;
use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinHandle;
use tokio_postgres::Client;
use tracing::{error, info, warn, Dispatch};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::prelude::*;


pub const USAGE: &str = "usage: ostyr-cost <service.yaml>";


pub const DEBOUNCE: Duration = Duration::from_millis(300);


pub const MAX_ROUNDS: usize = 1_000_000;


pub const ROUND_CAP_EXIT_CODE: u8 = 75;


pub const FAILURE_EXIT_CODE: u8 = 1;


pub const PAUSE_SLICE: Duration = Duration::from_millis(100);


/// How `start` ended: the stop flag, or the round cap (the supervisor restarts the process).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    Interrupted,
    RoundCap,
}


/// The injected transports of the real round: the S3 step, the ClickHouse load and read, the clock and the sleep of one pause slice.
pub struct Tools<'a> {
    pub http: &'a HttpFn<'a>,
    pub load: &'a LoadTableFn<'a>,
    pub read: &'a ReadConfigFn<'a>,
    pub now_ms: &'a NowMsFn<'a>,
    pub sleep: &'a Sleep<'a>,
}


/// The round cap and the stop flag.
pub struct RunControl<'a> {
    pub rounds: usize,
    pub stop: &'a AtomicBool,
}


/// One connection of the ledger and the alert store, its driver task aborted on drop so a stuck peer's socket is closed.
pub struct Session {
    pub client: Client,
    pub driver: JoinHandle<()>,
}


impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}


#[cfg(not(unix))]
pub struct NoSignals;


pub fn boxed_reload_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let owned = Arc::clone(log);
    Box::new(move |entry| append_declared(&owned, entry, &RELOAD_DECLARED_KEYS))
}


/// Registers SIGHUP synchronously: a signal that arrives before the engine exists is queued, not lost.
#[cfg(unix)]
pub fn early_reload() -> std::io::Result<EarlyReload> {
    core_config::signal::early_signals()
}


#[cfg(not(unix))]
pub fn early_reload() -> std::io::Result<EarlyReload> {
    Ok(NoSignals)
}


#[cfg(unix)]
pub fn keep_signals(early: EarlyReload, engine: &Arc<ReloadEngine<LiveConfig>>, spawn: ReloadSpawn) -> std::io::Result<ReloadGuard> {
    core_config::signal::start_reload_thread(early.reload, Arc::clone(engine), spawn)
}


#[cfg(not(unix))]
pub fn keep_signals(_early: EarlyReload, _engine: &Arc<ReloadEngine<LiveConfig>>, _spawn: ReloadSpawn) -> std::io::Result<ReloadGuard> {
    Ok(NoSignals)
}


#[cfg(unix)]
pub const PRODUCTION_SPAWN: ReloadSpawn = core_config::signal::spawn_named;


#[cfg(not(unix))]
pub const PRODUCTION_SPAWN: ReloadSpawn = false;


/// The fixed name of the reload thread, for the one log line of a refusal.
#[cfg(unix)]
pub const RELOAD_THREAD: &str = core_config::signal::RELOAD_THREAD_NAME;


#[cfg(not(unix))]
pub const RELOAD_THREAD: &str = "core-config-reload";


/// The running reload sources: the SIGHUP thread guard and the function that stops the file watcher.
pub struct Reloads<'a> {
    pub guard: ReloadGuard,
    pub stop_watch: Box<dyn FnOnce() + Send + 'a>,
}


/// Starts the SIGHUP thread; a refusal stops the file watcher first and is the named `ReloadThreadError`, never a run without SIGHUP.
pub fn keep_reloads<'a>(
    early: EarlyReload,
    engine: &Arc<ReloadEngine<LiveConfig>>,
    spawn: ReloadSpawn,
    stop_watch: Box<dyn FnOnce() + Send + 'a>,
) -> Result<Reloads<'a>, ReloadThreadError> {
    match keep_signals(early, engine, spawn) {
        Ok(guard) => Ok(Reloads { guard, stop_watch }),
        Err(refused) => {
            stop_watch();
            error!(thread = RELOAD_THREAD, "reload thread refused, start stopped");
            Err(ReloadThreadError { source: refused })
        }
    }
}


/// Joins the reload thread; a reload in flight finishes its audit first. True when it ended cleanly.
#[cfg(unix)]
pub fn stop_guard(guard: ReloadGuard) -> bool {
    core_config::signal::stop_signals(guard)
}


#[cfg(not(unix))]
pub fn stop_guard(_guard: ReloadGuard) -> bool {
    true
}


/// Stops the reload sources in the fixed order: the watcher, then the SIGHUP worker, then the gate (a reload in flight is over once it is taken).
pub fn stop_reloads(reloads: Reloads<'_>, engine: &ReloadEngine<LiveConfig>) -> bool {
    (reloads.stop_watch)();
    let joined = stop_guard(reloads.guard);
    drop(engine.gate.lock().unwrap_or_else(PoisonError::into_inner));
    info!(joined, "reload sources stopped");
    joined
}


/// Sets the flag at SIGINT and SIGTERM themselves, so a blocking load sees a stop that nothing polls.
#[cfg(unix)]
pub fn stop_on_signals() -> std::io::Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    let registered = [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT]
        .iter()
        .try_for_each(|signal| signal_hook::flag::register(*signal, Arc::clone(&stop)).map(|_id| ()));
    registered?;
    Ok(stop)
}


#[cfg(not(unix))]
pub fn stop_on_signals() -> std::io::Result<Arc<AtomicBool>> {
    Ok(Arc::new(AtomicBool::new(false)))
}


pub fn log_dispatch(writer: BoxMakeWriter) -> Dispatch {
    Dispatch::new(
        tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .with_filter(LevelFilter::INFO),
        ),
    )
}


/// A fixed word for a failed connection: a TLS failure can list the peer certificate's names, so no `Debug` of the error is logged.
pub fn pg_class(failure: &PgError) -> &'static str {
    match failure {
        PgError::ConnectTimeout { .. } => "connect_timeout",
        PgError::Handshake(_) => "tls",
        PgError::Server { .. } => "server",
        PgError::Io { .. }
        | PgError::NotRegular { .. }
        | PgError::SecretSymlink { .. }
        | PgError::SecretMode { .. }
        | PgError::SecretOwner { .. } => "credentials_file",
        _other => "connect_failed",
    }
}


pub async fn open_session(pg: &PgSettings) -> Result<Session, PgError> {
    connect_with_driver(pg).await.map(|(client, driver)| Session { client, driver })
}


/// A failed ledger statement keeps no text: the fixed failure of the library, the database error's own reduced `Debug` logged.
pub fn ledger_failed(failure: &PgError) -> LedgerFailure {
    warn!(?failure, "a ledger statement failed");
    LedgerFailure
}


/// One ledger statement under core-pg's deadlines; every column is text.
pub fn ledger_query(runtime: &Runtime, client: &Client, sql: &str, params: &[String], deadline: Duration) -> Result<Vec<Vec<String>>, LedgerFailure> {
    let bound: Vec<SqlParameter<'_>> = params.iter().map(|text| text as SqlParameter<'_>).collect();
    let rows = runtime
        .block_on(run_query(client, sql, &bound, deadline))
        .map_err(|failure| ledger_failed(&failure))?;
    rows.iter()
        .map(|row| (0..row.len()).map(|index| column_text(row, index)).collect::<Result<Vec<_>, _>>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|failure| ledger_failed(&failure))
}


/// A clock before the epoch reads 0 (the round then refuses to run) and is logged.
pub fn millis_since_epoch(reading: Result<Duration, SystemTimeError>) -> u64 {
    match reading {
        Ok(elapsed) => u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        Err(failure) => {
            let reason = failure.to_string();
            warn!(reason, "the clock is before the epoch");
            0
        }
    }
}


pub fn system_now_ms() -> u64 {
    millis_since_epoch(SystemTime::now().duration_since(UNIX_EPOCH))
}


/// One round over one session; a store that cannot be reached runs nothing and is retried after the pause.
pub fn one_round(
    tools: &Tools<'_>,
    runtime: &Runtime,
    pg: &PgSettings,
    live: &LiveConfig,
    scope: &TenantScope,
    stop: &AtomicBool,
    retry: &[Date],
) -> RoundReport {
    match runtime.block_on(open_session(pg)) {
        Ok(session) => {
            let deadline = Duration::from_secs(pg.statement_timeout_secs);
            let exec = |sql: &str, params: &[String]| ledger_query(runtime, &session.client, sql, params, deadline);
            let store = |alerts: &[Alert]| runtime.block_on(store_budget_alerts(&pg_executor(&session.client, deadline), scope, alerts));
            let stopped = || stop.load(Ordering::Relaxed);
            let world = World {
                http: tools.http,
                exec: &exec,
                load: tools.load,
                read: tools.read,
                store: &store,
                stop: &stopped,
            };
            run_round(&world, live, scope, (tools.now_ms)(), retry)
        }
        Err(failure) => {
            let class = pg_class(&failure);
            warn!(class, "store_unreachable: the store cannot be reached, retrying after the pause");
            RoundReport {
                store_unreachable: true,
                ..RoundReport::default()
            }
        }
    }
}


/// Sleeps `total` in slices, reading the stop flag before each, so a stop is seen within one slice.
pub fn pause(control: &RunControl, tools: &Tools<'_>, heartbeat: &mut Heartbeat, total: Duration) {
    let slices = total.as_millis() / PAUSE_SLICE.as_millis();
    (0..slices).take_while(|_slice| !control.stop.load(Ordering::Relaxed)).for_each(|slice| {
        (tools.sleep)(PAUSE_SLICE);
        if (slice + 1) % SLICES_PER_BEAT == 0 && !control.stop.load(Ordering::Relaxed) {
            touch_if_healthy(heartbeat);
        }
    });
}


/// The months to evaluate again: a round that evaluated nothing (store unreachable, clock refused) keeps the incoming list.
pub fn next_retry(report: RoundReport, previous: &[Date]) -> Vec<Date> {
    if report.store_unreachable || report.clock_refused {
        previous.to_vec()
    } else {
        report.evaluation.retry
    }
}


/// Rounds until the stop flag is set or the cap is reached; a round in flight is never cut, it reads the flag between units of work. The next round starts one interval after the previous ended.
pub fn serve_rounds(
    tools: &Tools<'_>,
    runtime: &Runtime,
    pg: &PgSettings,
    engine: &ReloadEngine<LiveConfig>,
    scope: &TenantScope,
    control: &RunControl,
) -> Finish {
    let mut retry: Vec<Date> = Vec::new();
    let mut heartbeat = Heartbeat {
        path: current_config(engine).settings.heartbeat_file.clone(),
        ..Heartbeat::default()
    };
    let limit = control.rounds.min(MAX_ROUNDS);
    (0..limit).take_while(|_round| !control.stop.load(Ordering::Relaxed)).for_each(|_round| {
        let live = current_config(engine);
        let report = one_round(tools, runtime, pg, &live, scope, control.stop, &retry);
        log_round(&report);
        conclude_round(&mut heartbeat, &report);
        retry = next_retry(report, &retry);
        let wait = next_wait(heartbeat.health, Duration::from_secs(live.settings.interval_seconds));
        pause(control, tools, &mut heartbeat, wait);
    });
    if control.stop.load(Ordering::Relaxed) {
        Finish::Interrupted
    } else {
        warn!("round_cap_reached, exiting so the supervisor restarts the service");
        Finish::RoundCap
    }
}


pub fn run_service(arguments: &[String], stop_source: StopSource) -> Result<Finish, Box<dyn Error>> {
    let settings_file = match arguments {
        [file] => Ok(file),
        _ => Err(USAGE),
    }?;
    let stop = stop_source()?;
    tracing::dispatcher::set_global_default(log_dispatch(BoxMakeWriter::new(std::io::stderr)))?;
    start(Path::new(settings_file), MAX_ROUNDS, &stop)
}


pub fn start(settings_file: &Path, rounds: usize, stop: &AtomicBool) -> Result<Finish, Box<dyn Error>> {
    let tools = Tools {
        http: &send,
        load: &load_table,
        read: &read_daily,
        now_ms: &system_now_ms,
        sleep: &std::thread::sleep,
    };
    start_with(load_service, settings_file, &RunControl { rounds, stop }, &tools)
}


/// `first_read` is the one start read; the audit path and the start-only baseline both come from it, and a test swaps the file inside it.
pub fn start_with(first_read: StartRead, settings_file: &Path, control: &RunControl, tools: &Tools<'_>) -> Result<Finish, Box<dyn Error>> {
    start_spawning(first_read, settings_file, control, tools, PRODUCTION_SPAWN)
}


/// `start_with` with the reload thread spawn injected, so a test refuses it.
pub fn start_spawning(
    first_read: StartRead,
    settings_file: &Path,
    control: &RunControl,
    tools: &Tools<'_>,
    spawn: ReloadSpawn,
) -> Result<Finish, Box<dyn Error>> {
    let early = early_reload()?;
    let baseline = first_read(settings_file)?;
    let scope = tenant_scope(&baseline.tenant)?;
    let log = Arc::new(open_file_log(&baseline.audit_file)?);
    let engine = Arc::new(open_live(settings_file, baseline.clone(), boxed_reload_audit(&log))?);
    let pg = load_pg_settings(&baseline.pg_settings)?;
    let started = current_config(&engine);
    prepare_heartbeat(settings_file, &baseline, &started, &pg)?;
    let watched = [
        settings_file.to_path_buf(),
        baseline.sources_file.clone(),
        baseline.budgets_file.clone(),
        baseline.clickhouse_settings.clone(),
    ];
    let watch = watch_files(Arc::clone(&engine), &watched, DEBOUNCE)?;
    let reloads = keep_reloads(early, &engine, spawn, Box::new(move || stop_watcher(watch)))?;
    let outcome = serve_store(&pg, tools, &engine, &scope, control);
    stop_reloads(reloads, &engine);
    outcome
}


/// Connects, creates the ledger, migrates the alert store and serves the rounds: the part of the start that can fail once the reload sources run.
pub fn serve_store(
    pg: &PgSettings,
    tools: &Tools<'_>,
    engine: &ReloadEngine<LiveConfig>,
    scope: &TenantScope,
    control: &RunControl,
) -> Result<Finish, Box<dyn Error>> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let deadline = Duration::from_secs(pg.statement_timeout_secs);
    let first = runtime.block_on(open_session(pg))?;
    runtime.block_on(execute_script(&first.client, LEDGER_DDL, deadline))?;
    runtime.block_on(migrate(&first.client, ALERT_NAMESPACE, &ALERT_MIGRATIONS, deadline))?;
    drop(first);
    info!("serving");
    Ok(serve_rounds(tools, &runtime, pg, engine, scope, control))
}


/// The exit code of a finished run: 0 after a stop, `ROUND_CAP_EXIT_CODE` at the round cap, `FAILURE_EXIT_CODE` and one line on `out` for an error.
pub fn finish_code(result: Result<Finish, Box<dyn Error>>, out: &mut dyn Write) -> std::io::Result<u8> {
    match result {
        Ok(Finish::Interrupted) => Ok(0),
        Ok(Finish::RoundCap) => Ok(ROUND_CAP_EXIT_CODE),
        Err(failure) => writeln!(out, "{failure}").map(|()| FAILURE_EXIT_CODE),
    }
}
