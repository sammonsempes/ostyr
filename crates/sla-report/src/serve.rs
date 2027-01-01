//! The `ostyr-sla-report` service: rounds of `run_due` over the report definitions until a stop signal; logs on stderr.

use crate::error::{ReloadThreadError, StateError, StoreError};
use crate::figures::period_figure;
use crate::heartbeat::{adopt_class, classify, pause_beating, prepare_heartbeat, touch_if_healthy, wait_for, Health};
use crate::model::{Period, ReportDefinition, RunSummary};
use crate::report::default_report_limits;
use crate::run::run_due;
use crate::schedule::id_ok;
use crate::session::{migrate_store, open_session, session_store, StoreLink};
use crate::settings::{load_settings, open_reports, open_service_settings_from, Live, ServiceSettings};
use crate::state::{read_state, write_state};
use crate::types::{EarlyStream, FiguresError, LiveFn, NowFn, PassFn, ReloadSpawn, StateMap, StoreFn, WaitFn};
use core_audit::log::open_file_log;
use core_config::reload::{current_config, ReloadEngine};
use core_config::watch::watch_files;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use core_pg::settings::load_settings as load_pg_settings;
use metric_alerts::fetch::{agent_for, fetch_points, load_fetch_settings, read_key, FetchError};
use metric_alerts::query::MetricQuery;
use metric_alerts::serve::{boxed_reload_audit, flag_on_stop_signals, install_logging, system_now, DEBOUNCE};
use metric_alerts::service::{guarded_fetch, next_now};
use metric_alerts::types::FetchFn;
use std::cell::Cell;
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tracing::{error, info, warn};


pub const USAGE: &str = "usage: ostyr-sla-report <service.yaml>";


pub const MAX_ROUNDS: u64 = 10_000_000;


pub const EXIT_ROUND_CAP: u8 = 3;


pub const ONE_SECOND: Duration = Duration::from_secs(1);


#[derive(Debug, Error)]
pub enum ServeError {
    #[error("{USAGE}")]
    Usage,
    #[error("stopped at the round cap of {MAX_ROUNDS} rounds, restart the service")]
    RoundCap,
    #[error("cannot register the reload signal")]
    Signals(#[from] std::io::Error),
    #[error("{0}")]
    Failed(#[source] Box<dyn Error>),
}


#[derive(Debug, Error)]
pub enum PassFault {
    #[error("the clock reading does not fit a 64-bit integer")]
    Clock(#[source] std::num::TryFromIntError),
    #[error("the metric store settings could not be used")]
    Fetch(#[from] FetchError),
    #[error("the report store could not be reached")]
    Store(#[from] StoreError),
}


/// Counts of one round: files, definitions, state writes, rounds not run, and the reports stored, already stored and evicted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassReport {
    pub written: usize,
    pub already_written: usize,
    pub failed: usize,
    pub refused: usize,
    pub state_failed: usize,
    pub unavailable: usize,
    pub stored: usize,
    pub already_stored: usize,
    pub evicted: usize,
    pub unhealthy: usize,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServeEnd {
    pub rounds: u64,
    pub clock_skips: u64,
}


pub fn exit_code(result: &Result<(), ServeError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(ServeError::RoundCap) => ExitCode::from(EXIT_ROUND_CAP),
        Err(_) => ExitCode::FAILURE,
    }
}


/// Sleeps in one-second slices so a stop signal ends the wait at the next slice.
pub fn pause(duration: Duration, stop: &AtomicBool) {
    (0..duration.as_secs())
        .take_while(|_| !stop.load(Ordering::SeqCst))
        .for_each(|_| sleep(ONE_SECOND));
}


/// Only the definitions of the service tenant run, each with its own objective; the others are counted and skipped.
pub fn run_round(fetch: FetchFn<'_>, scope: &TenantScope, live: &Live, state: &StateMap, (now, store): (i64, &StoreFn<'_>)) -> (RunSummary, usize) {
    let own: Vec<&ReportDefinition> = live.reports.reports.iter().filter(|report| report.tenant == tenant_of(scope)).collect();
    let refused = live.reports.reports.len() - own.len();
    let limits = default_report_limits();
    let gap = live.settings.max_gap_seconds;
    let summary = own.iter().fold(RunSummary::default(), |mut total, definition| {
        let figures = |service: &str, period: &Period| {
            period_figure(fetch, scope, service, period, definition.objective_ppm, gap, now).map_err(FiguresError::from)
        };
        let run = run_due(
            std::slice::from_ref(*definition),
            &figures,
            (&live.settings.output_dir, Some(store)),
            state,
            now,
            &limits,
        );
        total.written += run.written;
        total.already_written += run.already_written;
        total.failed += run.failed;
        total.stored += run.stored;
        total.already_stored += run.already_stored;
        total.evicted += run.evicted;
        total.unhealthy += run.unhealthy;
        total.last_done.extend(run.last_done);
        total
    });
    (summary, refused)
}


/// The state file is rewritten only when a definition moved forward; a write failure is retried next round and the files already written stay.
pub fn store_state(path: &Path, state: &mut StateMap, last_done: StateMap) -> Result<(), StateError> {
    let mut next = state.clone();
    next.extend(last_done);
    if next == *state {
        Ok(())
    } else {
        write_state(path, &next)?;
        *state = next;
        Ok(())
    }
}


pub fn run_pass(fetch: FetchFn<'_>, scope: &TenantScope, live: &Live, state: &mut StateMap, (now, store): (i64, &StoreFn<'_>)) -> PassReport {
    let (summary, refused) = run_round(fetch, scope, live, state, (now, store));
    let (written, already_written, failed) = (summary.written, summary.already_written, summary.failed);
    let saved = store_state(&live.settings.state_file, state, summary.last_done);
    let state_failed = usize::from(saved.is_err());
    if let Err(fault) = saved {
        warn!(%fault, "state not written, retrying next round");
    }
    let (stored, already_stored, evicted) = (summary.stored, summary.already_stored, summary.evicted);
    info!(written, already_written, failed, refused, state_failed, "round done");
    info!(stored, already_stored, evicted, "round stored");
    PassReport {
        written,
        already_written,
        failed,
        refused,
        state_failed,
        unavailable: 0,
        stored,
        already_stored,
        evicted,
        unhealthy: summary.unhealthy,
    }
}


pub fn pass_fault_class(fault: &PassFault) -> &'static str {
    match fault {
        PassFault::Clock(_) => "clock",
        PassFault::Fetch(_) => "metric_store_settings",
        PassFault::Store(_) => "store_unreachable",
    }
}


/// Settings are read again every round, so a swapped `fetch_settings` file applies to the next round.
pub fn connected_pass(scope: &TenantScope, live: &Live, link: &StoreLink, state: &mut StateMap, at: u64) -> Result<PassReport, PassFault> {
    let now = i64::try_from(at).map_err(PassFault::Clock)?;
    let session = open_session(link)?;
    let store = session_store(link, &session, scope, &live.stop, live.settings.max_reports);
    let fetch_settings = load_fetch_settings(&live.settings.fetch_settings)?;
    let agent = agent_for(&fetch_settings)?;
    let password = read_key(&fetch_settings)?;
    let timeout = Duration::from_millis(fetch_settings.timeout_ms);
    let fetch = |query: &MetricQuery| fetch_points(&agent, &fetch_settings, &password, query, timeout);
    let guarded = |query: &MetricQuery| guarded_fetch(&live.stop, &fetch, query);
    Ok(run_pass(&guarded, scope, live, state, (now, &store)))
}


/// A round that cannot read its store settings runs nothing and is retried after the pause.
pub fn one_pass(scope: &TenantScope, live: &Live, link: &StoreLink, state: &mut StateMap, at: u64) -> PassReport {
    connected_pass(scope, live, link, state, at).unwrap_or_else(|fault| {
        let class = pass_fault_class(&fault);
        warn!(class, "round not run, retrying after the pause");
        PassReport {
            unavailable: 1,
            ..PassReport::default()
        }
    })
}


/// Runs at most `max_rounds` rounds, one clock reading each, pausing between them, until the stop flag is set.
pub fn serve(max_rounds: u64, stop: &AtomicBool, live: &LiveFn<'_>, now: &NowFn<'_>, pass: &mut PassFn<'_>, wait: &WaitFn<'_>) -> ServeEnd {
    let mut rounds = 0;
    let mut clock_skips = 0;
    let mut previous: Option<u64> = None;
    while rounds < MAX_ROUNDS.min(max_rounds) && !stop.load(Ordering::SeqCst) {
        let snapshot = live();
        let pause_for = Duration::from_secs(snapshot.settings.round_seconds);
        let reading = now();
        match next_now(previous, reading) {
            Some(at) => {
                pass(&snapshot, at);
                previous = Some(at);
            }
            None => {
                clock_skips += 1;
                warn!(reading, clock_skips, "clock_not_advancing, round not run");
            }
        }
        rounds += 1;
        wait(pause_for, stop);
    }
    ServeEnd { rounds, clock_skips }
}


/// The SIGHUP streams registered before any read, one per engine, queued until the engines exist.
pub struct EarlyReload {
    pub settings: EarlyStream,
    pub reports: EarlyStream,
}


/// Registers SIGHUP now, so a reload signal during the start is queued and never kills the process: call it first, before any read.
#[cfg(unix)]
pub fn early_reload() -> std::io::Result<EarlyReload> {
    Ok(EarlyReload {
        settings: core_config::signal::early_signals()?,
        reports: core_config::signal::early_signals()?,
    })
}


#[cfg(not(unix))]
pub struct NoSignals;


#[cfg(not(unix))]
pub fn early_reload() -> std::io::Result<EarlyReload> {
    Ok(EarlyReload {
        settings: NoSignals,
        reports: NoSignals,
    })
}


/// The spawn of each of the two reload threads, injected so that a refusal can be tested.
pub struct ReloadSpawns {
    pub settings: ReloadSpawn,
    pub reports: ReloadSpawn,
}


#[cfg(unix)]
pub const PRODUCTION_SPAWNS: ReloadSpawns = ReloadSpawns {
    settings: core_config::signal::spawn_named,
    reports: core_config::signal::spawn_named,
};


#[cfg(not(unix))]
pub const PRODUCTION_SPAWNS: ReloadSpawns = ReloadSpawns {
    settings: false,
    reports: false,
};


/// The fixed name of the reload thread, for the one log line of a refusal.
#[cfg(unix)]
pub const RELOAD_THREAD: &str = core_config::signal::RELOAD_THREAD_NAME;


#[cfg(not(unix))]
pub const RELOAD_THREAD: &str = "core-config-reload";


pub const SETTINGS_STREAM: &str = "settings";


pub const REPORTS_STREAM: &str = "reports";


#[cfg(unix)]
pub fn keep_signals<Config: Send + Sync + 'static>(
    early: EarlyStream,
    engine: &Arc<ReloadEngine<Config>>,
    spawn: ReloadSpawn,
) -> std::io::Result<impl Sized> {
    core_config::signal::start_reload_thread(early.reload, Arc::clone(engine), spawn)
}


#[cfg(not(unix))]
pub fn keep_signals<Config>(_early: EarlyStream, _engine: &Arc<ReloadEngine<Config>>, _spawn: ReloadSpawn) -> std::io::Result<NoSignals> {
    Ok(NoSignals)
}


/// Names a refused reload thread: one `error` line with the fixed thread name and the stream word, never the OS text.
pub fn refused_reload(stream: &'static str, refused: std::io::Error) -> ReloadThreadError {
    error!(thread = RELOAD_THREAD, stream, "reload thread refused, start stopped");
    ReloadThreadError { stream, source: refused }
}


/// Logs each stored definition's `last_done_end` once at start, so a hand edit of the state file leaves a trace; ids failing `id_ok` are only counted.
pub fn log_state_at_start(state: &StateMap) {
    state.iter().filter(|(id, _)| id_ok(id)).for_each(|(id, last_done_end)| {
        info!(definition_id = id.as_str(), last_done_end, "state at start");
    });
    let ignored = state.keys().filter(|id| !id_ok(id)).count();
    info!(ignored, "state ids refused at start");
}


/// One start read of the settings; its tenant, audit file, report file and state file are fixed for the life of the process.
pub fn serving(
    settings_file: &Path,
    max_rounds: u64,
    early: EarlyReload,
    now: &NowFn<'_>,
    wait: &WaitFn<'_>,
) -> Result<(ServeEnd, bool), Box<dyn Error>> {
    serving_spawning(settings_file, max_rounds, early, &PRODUCTION_SPAWNS, now, wait)
}


/// `serving` with the two reload thread spawns injected: a refusal is the named `ReloadThreadError`, the first thread is stopped first.
pub fn serving_spawning(
    settings_file: &Path,
    max_rounds: u64,
    early: EarlyReload,
    spawns: &ReloadSpawns,
    now: &NowFn<'_>,
    wait: &WaitFn<'_>,
) -> Result<(ServeEnd, bool), Box<dyn Error>> {
    let start_settings: ServiceSettings = load_settings(settings_file)?;
    let scope = tenant_scope(&start_settings.tenant)?;
    let log = Arc::new(open_file_log(&start_settings.audit_file)?);
    let settings_engine = Arc::new(open_service_settings_from(settings_file, start_settings, boxed_reload_audit(&log))?);
    let first = current_config(&settings_engine);
    let reports_engine = Arc::new(open_reports(&first.reports_file, boxed_reload_audit(&log))?);
    let _settings_watch = watch_files(Arc::clone(&settings_engine), &[settings_file.to_path_buf()], DEBOUNCE)?;
    let _reports_watch = watch_files(Arc::clone(&reports_engine), std::slice::from_ref(&first.reports_file), DEBOUNCE)?;
    let _settings_signals =
        keep_signals(early.settings, &settings_engine, spawns.settings).map_err(|refused| refused_reload(SETTINGS_STREAM, refused))?;
    let _reports_signals = keep_signals(early.reports, &reports_engine, spawns.reports).map_err(|refused| refused_reload(REPORTS_STREAM, refused))?;
    let link = StoreLink {
        runtime: tokio::runtime::Builder::new_current_thread().enable_all().build()?,
        settings: load_pg_settings(&first.pg_settings)?,
    };
    migrate_store(&link)?;
    let mut state = read_state(&first.state_file)?;
    log_state_at_start(&state);
    let stop = Arc::new(AtomicBool::new(false));
    flag_on_stop_signals(&stop)?;
    let live = || Live {
        settings: current_config(&settings_engine),
        reports: current_config(&reports_engine),
        stop: Arc::clone(&stop),
    };
    let beat_path = prepare_heartbeat(&first, settings_file)?;
    let health = Cell::new(Health::default());
    let mut pass = |snapshot: &Live, at: u64| {
        let report = one_pass(&scope, snapshot, &link, &mut state, at);
        let judged = adopt_class(health.get(), classify(&report));
        health.set(touch_if_healthy(judged, beat_path.as_deref(), SystemTime::now()));
        report
    };
    let beating_wait = |duration: Duration, stop_flag: &AtomicBool| {
        let step_done = || health.set(touch_if_healthy(health.get(), beat_path.as_deref(), SystemTime::now()));
        pause_beating(wait_for(health.get(), duration), stop_flag, wait, &step_done);
    };
    let reports = first.reports_file.display().to_string();
    info!(reports, "serving");
    let end = serve(max_rounds, &stop, &live, now, &mut pass, &beating_wait);
    Ok((end, stop.load(Ordering::SeqCst)))
}


/// `Ok` after a stop signal, `RoundCap` when `max_rounds` rounds ran, `Failed` for anything that stopped the start.
pub fn start(settings_file: &Path, max_rounds: u64, early: EarlyReload, now: &NowFn<'_>, wait: &WaitFn<'_>) -> Result<(), ServeError> {
    let (end, stopped) = serving(settings_file, max_rounds, early, now, wait).map_err(ServeError::Failed)?;
    if stopped {
        Ok(())
    } else {
        let rounds = end.rounds;
        error!(rounds, "round_cap_reached, exiting");
        Err(ServeError::RoundCap)
    }
}


pub fn run(arguments: &[String]) -> Result<(), ServeError> {
    let early = early_reload()?;
    let settings_file = match arguments {
        [file] => Ok(file),
        _ => Err(ServeError::Usage),
    }?;
    install_logging().map_err(ServeError::Failed)?;
    start(Path::new(settings_file), MAX_ROUNDS, early, &system_now, &pause)
}
