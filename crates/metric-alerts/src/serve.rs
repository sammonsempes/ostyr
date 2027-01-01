//! The `ostyr-metric-alerts` service: rounds over every listed tenant until the interrupt wait resolves; logs on stderr.

use crate::fetch::{agent_for, fetch_points, fetch_sets, load_fetch_settings, read_key, FetchError};
use crate::model::RuleFile;
use crate::round::Fetches;
use crate::service::{
    coming_pause, load_settings, note_call, note_connect_if_quiet, note_fetch, open_rules, open_service_settings_from, recording_executor, run_pass,
    serve, touch_heartbeat, Heartbeat, Live, PassReport, ServeEnd, ServiceSettings, MAX_ROUNDS,
};
use crate::signals::{drain_reloads, production_spawn, signal_stoppers, stop_reloaders, watch_stopper, Reloaders};
use crate::types::{InterruptWait, NowFn, PassFuture, ReloadStart, ReloadStreams, StartRead, TenantStates, Timestamp, WaitFn};
use alerts::pg::pg_executor;
use alerts::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_config::heartbeat::{remove_stale, round_start, HeartbeatState, RoundRecord, StoreName, VerdictState};
use core_config::reload::{current_config, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::migrate::migrate;
use core_pg::settings::{load_settings as load_pg_settings, PgSettings};
use std::error::Error;
use std::fs::File;
use std::future::Future;
use std::io::stderr;
use std::path::Path;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex as RecordLock, PoisonError};
use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{error, info, warn};


pub const USAGE: &str = "usage: ostyr-metric-alerts <service.yaml>";


pub const EXIT_ROUND_CAP: u8 = 3;


pub const DEBOUNCE: Duration = Duration::from_millis(300);


#[derive(Debug, Error)]
pub enum ServeError {
    #[error("{USAGE}")]
    Usage,
    #[error("stopped at the round cap of {MAX_ROUNDS} rounds, restart the service")]
    RoundCap,
    #[error("{0}")]
    Failed(#[source] Box<dyn Error>),
}


#[derive(Debug, Error)]
pub enum PassFault {
    #[error("the metric store could not be read")]
    Fetch(#[from] FetchError),
    #[error("the alerts store is unreachable")]
    Pg(#[from] PgError),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Interrupted,
    Capped(ServeEnd),
}


pub fn pause(duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(tokio::time::sleep(duration))
}


/// A clock before the epoch reads 0, which `next_now` never runs.
pub fn seconds_since_epoch(reading: Result<Duration, SystemTimeError>) -> Timestamp {
    match reading {
        Ok(elapsed) => elapsed.as_secs(),
        Err(error) => {
            warn!(%error, "the clock is before the epoch");
            0
        }
    }
}


pub fn system_now() -> Timestamp {
    seconds_since_epoch(SystemTime::now().duration_since(UNIX_EPOCH))
}


pub fn exit_code(result: &Result<(), ServeError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(ServeError::RoundCap) => ExitCode::from(EXIT_ROUND_CAP),
        Err(_) => ExitCode::FAILURE,
    }
}


/// Sets the flag at the signal itself, so blocking fetches see a stop that the runtime cannot poll.
#[cfg(unix)]
pub fn flag_on_stop_signals(stop: &Arc<AtomicBool>) -> std::io::Result<()> {
    [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT]
        .iter()
        .try_for_each(|signal| signal_hook::flag::register(*signal, Arc::clone(stop)).map(|_id| ()))
}


#[cfg(not(unix))]
pub fn flag_on_stop_signals(_stop: &Arc<AtomicBool>) -> std::io::Result<()> {
    Ok(())
}


/// Completes on `SIGTERM` or `SIGINT`; both handlers are installed when this returns.
#[cfg(unix)]
pub fn stop_signals() -> std::io::Result<InterruptWait> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
        Ok(())
    }))
}


#[cfg(not(unix))]
pub fn stop_signals() -> std::io::Result<InterruptWait> {
    Ok(Box::pin(tokio::signal::ctrl_c()))
}


pub fn install_logging() -> Result<(), Box<dyn Error>> {
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(stderr).with_ansi(false).finish())?;
    Ok(())
}


pub fn boxed_reload_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let owned = Arc::clone(log);
    Box::new(move |entry| append_declared(&owned, entry, &RELOAD_DECLARED_KEYS))
}


pub fn pass_fault_class(fault: &PassFault) -> &'static str {
    match fault {
        PassFault::Fetch(_) => "metric_store",
        PassFault::Pg(_) => "alerts_store",
    }
}


/// Settings are read again every pass, so a swapped `fetch_settings` file applies to the next round.
pub async fn connected_pass(
    pg: &PgSettings,
    states: &Mutex<TenantStates>,
    live: &Live,
    now: Timestamp,
    record: &RecordLock<RoundRecord>,
) -> Result<PassReport, PassFault> {
    let fetch_settings = load_fetch_settings(&live.settings.fetch_settings)?;
    let agent = agent_for(&fetch_settings)?;
    let password = read_key(&fetch_settings)?;
    let client = connect(pg).await.inspect_err(|_| note_call::<(), ()>(record, StoreName::Pg, &Err(())))?;
    let exec = recording_executor(pg_executor(&client, Duration::from_secs(pg.statement_timeout_secs)), record);
    let timeout = Duration::from_millis(fetch_settings.timeout_ms);
    let series = |query: &_| note_fetch(record, fetch_points(&agent, &fetch_settings, &password, query, timeout));
    let sets = |query: &_| note_fetch(record, fetch_sets(&agent, &fetch_settings, &password, query, timeout));
    let fetch = Fetches {
        series: &series,
        sets: &sets,
    };
    let mut tenant_states = states.lock().await;
    let report = run_pass(&exec, fetch, live, now, &mut tenant_states).await;
    note_connect_if_quiet(record);
    Ok(report)
}


/// A pass that cannot reach a store runs nothing and is retried after the next pause; the report carries what the pass called on each store.
pub async fn one_pass(pg: Arc<PgSettings>, states: Arc<Mutex<TenantStates>>, live: Live, now: Timestamp) -> PassReport {
    let record = RecordLock::new(round_start());
    let outcome = connected_pass(&pg, &states, &live, now, &record).await;
    let finished = *record.lock().unwrap_or_else(PoisonError::into_inner);
    match outcome {
        Ok(report) => PassReport {
            record: Some(finished),
            ..report
        },
        Err(fault) => {
            let class = pass_fault_class(&fault);
            warn!(class, "round not run, retrying after the pause");
            PassReport {
                unavailable: 1,
                record: Some(finished),
                ..PassReport::default()
            }
        }
    }
}


pub async fn serving(
    settings_file: &Path,
    max_rounds: u64,
    now: &NowFn<'_>,
    wait: &WaitFn<'_>,
    interrupt: InterruptWait,
    streams: ReloadStreams,
) -> Result<Stop, Box<dyn Error>> {
    serving_with(load_settings, settings_file, max_rounds, now, wait, interrupt, streams).await
}


/// The store start and the rounds; the reload sources are already running and are stopped by the caller.
pub async fn serve_started(
    settings_engine: &Arc<ReloadEngine<ServiceSettings>>,
    rules_engine: &Arc<ReloadEngine<RuleFile>>,
    max_rounds: u64,
    now: &NowFn<'_>,
    wait: &WaitFn<'_>,
    mut interrupt: InterruptWait,
) -> Result<Stop, Box<dyn Error>> {
    let first = current_config(settings_engine);
    let pg = Arc::new(load_pg_settings(&first.pg_settings)?);
    migrate(
        &connect(&pg).await?,
        MIGRATION_NAMESPACE,
        &MIGRATIONS,
        Duration::from_secs(pg.statement_timeout_secs),
    )
    .await?;
    let states = Arc::new(Mutex::new(TenantStates::new()));
    let stop = Arc::new(AtomicBool::new(false));
    flag_on_stop_signals(&stop)?;
    let live = || Live {
        settings: current_config(settings_engine),
        rules: current_config(rules_engine),
        stop: Arc::clone(&stop),
    };
    let mut pass = |snapshot: Live, at: Timestamp| -> PassFuture { Box::pin(one_pass(Arc::clone(&pg), Arc::clone(&states), snapshot, at)) };
    let tenants = first.tenants.len();
    info!(tenants, "serving");
    let mut heartbeat = Heartbeat {
        path: first.heartbeat_file.clone(),
        state: HeartbeatState::default(),
        verdict: VerdictState::default(),
    };
    touch_heartbeat(&mut heartbeat);
    let end = serve(max_rounds, &live, now, &mut pass, wait, &mut interrupt, &mut heartbeat).await?;
    Ok(if end.interrupted { Stop::Interrupted } else { Stop::Capped(end) })
}


/// `serving_with_spawn` with the production thread spawn.
pub async fn serving_with(
    first_read: StartRead,
    settings_file: &Path,
    max_rounds: u64,
    now: &NowFn<'_>,
    wait: &WaitFn<'_>,
    interrupt: InterruptWait,
    streams: ReloadStreams,
) -> Result<Stop, Box<dyn Error>> {
    serving_with_spawn(
        first_read,
        settings_file,
        max_rounds,
        now,
        wait,
        interrupt,
        ReloadStart {
            streams,
            spawn: production_spawn(),
        },
    )
    .await
}


/// `first_read` is the one start read; a test swaps the file inside it to show where the audit path and the baseline come from. The reload sources stop, in order, after the work: watches, signal threads, then both gates.
pub async fn serving_with_spawn(
    first_read: StartRead,
    settings_file: &Path,
    max_rounds: u64,
    now: &NowFn<'_>,
    wait: &WaitFn<'_>,
    interrupt: InterruptWait,
    reload: ReloadStart,
) -> Result<Stop, Box<dyn Error>> {
    let start_settings = first_read(settings_file)?;
    start_settings
        .heartbeat_file
        .iter()
        .try_for_each(|path| remove_stale(path, &[settings_file, &start_settings.pg_settings, &start_settings.audit_file]))?;
    let log = Arc::new(open_file_log(&start_settings.audit_file)?);
    let settings_engine = Arc::new(open_service_settings_from(settings_file, start_settings, boxed_reload_audit(&log))?);
    let first = current_config(&settings_engine);
    let rules_engine = Arc::new(open_rules(
        &first.rules_file,
        coming_pause(Arc::clone(&settings_engine)),
        boxed_reload_audit(&log),
    )?);
    let mut reloaders = Reloaders {
        stoppers: signal_stoppers(reload.streams, Arc::clone(&settings_engine), Arc::clone(&rules_engine), reload.spawn)?,
    };
    reloaders
        .stoppers
        .push(watch_stopper(Arc::clone(&settings_engine), &[settings_file.to_path_buf()], DEBOUNCE)?);
    reloaders.stoppers.push(watch_stopper(
        Arc::clone(&rules_engine),
        std::slice::from_ref(&first.rules_file),
        DEBOUNCE,
    )?);
    let outcome = serve_started(&settings_engine, &rules_engine, max_rounds, now, wait, interrupt).await;
    stop_reloaders(reloaders).await;
    drain_reloads(&settings_engine);
    drain_reloads(&rules_engine);
    outcome
}


/// Answers `Ok` on an interrupt, `RoundCap` when `max_rounds` rounds ran, `Failed` for anything that stopped the start.
pub async fn start(
    settings_file: &Path,
    max_rounds: u64,
    now: &NowFn<'_>,
    wait: &WaitFn<'_>,
    interrupt: InterruptWait,
    streams: ReloadStreams,
) -> Result<(), ServeError> {
    let stop = serving(settings_file, max_rounds, now, wait, interrupt, streams)
        .await
        .map_err(ServeError::Failed)?;
    match stop {
        Stop::Interrupted => Ok(()),
        Stop::Capped(end) => {
            let rounds = end.rounds;
            error!(rounds, "round_cap_reached, exiting");
            Err(ServeError::RoundCap)
        }
    }
}


pub async fn run(arguments: &[String], interrupt: InterruptWait, streams: ReloadStreams) -> Result<(), ServeError> {
    let settings_file = match arguments {
        [file] => Ok(file),
        _ => Err(ServeError::Usage),
    }?;
    install_logging().map_err(ServeError::Failed)?;
    start(Path::new(settings_file), MAX_ROUNDS, &system_now, &pause, interrupt, streams).await
}
