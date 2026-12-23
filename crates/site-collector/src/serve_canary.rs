use crate::agent_dir::open_agent_spool;
use crate::canary::{canary_round, finish, totals_summary, CURSOR_NAME};
use crate::canary_follow::follow_limits;
use crate::canary_model::{CanaryCounts, CanaryIo, CanaryRuntime, CanarySettings, CanaryTotals, DedupeTable, LogReader, SummaryWindow};
use crate::error::CanaryServeError;
use crate::kea::append_lines;
use crate::kea_model::{MAX_INTERVAL_SECONDS, MAX_ROUNDS, MIN_INTERVAL_SECONDS};
use crate::listen_settings::is_subject_tenant;
use crate::serve::{absolute_target, elapsed_millis, error_chain, signal_events};
use crate::serve_model::ServiceEvent;
use crate::types::EventFn;
use arc_swap::ArcSwap;
use core_audit::log::{append_declared, open_file_log};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_audit::tenant::AUDIT_TENANT;
use core_audit::types::ParameterMap;
use core_config::load::load_file;
use core_config::reload::{current_config, fresh_request_id, reload, ReloadContext, ReloadEngine, Subscriber, RELOAD_DECLARED_KEYS};
use core_config::types::{BoxError, ConfigState, SharedAuditFn};
use core_export::collector_line::CANARY_SUMMARY_LABELS;
use ndr::error::NdrError;
use ndr::follow::{cursor_is_valid, load_state, open_state_dir, store_state};
use ndr::scan::validate_limits;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tracing::{debug, error, info};


const PROGRAM: &str = "ostyr-site-canary";


const SETTINGS_SECTION: &str = "canary";


const ACTOR_ID: &str = "site-canary";


const LOG_FILE_NAME: &str = "opencanary.log";


pub const START_ACTION: &str = "canary.start";


pub const WINDOW_ACTION: &str = "canary.window";


pub fn parse_args(args: &[String]) -> Result<PathBuf, CanaryServeError> {
    match args {
        [settings] => Ok(PathBuf::from(settings)),
        _ => Err(CanaryServeError::Usage),
    }
}


fn require(valid: bool, name: &'static str) -> Result<(), CanaryServeError> {
    valid.then_some(()).ok_or(CanaryServeError::Invalid(name))
}


/// An absolute path of `[A-Za-z0-9._/-]` with no empty, `.` or `..` component, that ends in OpenCanary's log name.
pub fn is_log_path(path: &str) -> bool {
    let allowed = path.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._/-".contains(&byte));
    let named = path.strip_suffix(LOG_FILE_NAME).is_some_and(|parent| parent.ends_with('/'));
    let plain = path
        .strip_prefix('/')
        .is_some_and(|rest| rest.split('/').all(|part| !["", ".", ".."].contains(&part)));
    allowed && named && plain
}


/// Every setting checked before anything is opened; the address of the settings is returned parsed.
pub fn validate_settings(settings: &CanarySettings) -> Result<Ipv4Addr, CanaryServeError> {
    require(is_subject_tenant(&settings.tenant), "tenant")?;
    let address = settings.address.parse::<Ipv4Addr>().map_err(|_| CanaryServeError::Invalid("address"))?;
    require(is_log_path(&settings.log_file), "log_file")?;
    require(Path::new(&settings.agent_spool_file).is_absolute(), "agent_spool_file")?;
    require(Path::new(&settings.audit_file).is_absolute(), "audit_file")?;
    require(Path::new(&settings.state_dir).is_absolute(), "state_dir")?;
    require(
        (MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&settings.interval_seconds),
        "interval_seconds",
    )?;
    Ok(address)
}


/// The reader at its stored cursor behind the judged outbox and state directory; a bad cursor file is an error, a missing log is not.
pub fn open_runtime(settings: &CanarySettings) -> Result<CanaryRuntime, CanaryServeError> {
    let address = validate_settings(settings)?;
    let limits = follow_limits();
    validate_limits(&limits)?;
    let agent = open_agent_spool(Path::new(&settings.agent_spool_file))?;
    let state_dir = open_state_dir(Path::new(&settings.state_dir))?;
    let saved = load_state(&state_dir, CURSOR_NAME)?;
    let usable = saved.as_ref().is_none_or(|cursor| cursor_is_valid(cursor, &limits));
    usable.then_some(()).ok_or(NdrError::CursorInvalid)?;
    Ok(CanaryRuntime {
        log_file: PathBuf::from(&settings.log_file),
        address,
        reader: LogReader {
            follower: None,
            saved: saved.clone(),
        },
        fault: None,
        table: DedupeTable::default(),
        window: SummaryWindow::default(),
        pending: Vec::new(),
        awaiting: None,
        written: saved,
        paused: false,
        totals: CanaryTotals::default(),
        state_dir,
        agent,
    })
}


/// The name of the first start-only setting that differs from the one the process started with.
pub fn start_only_change(started: &CanarySettings, candidate: &CanarySettings) -> Option<&'static str> {
    [
        ("tenant", started.tenant != candidate.tenant),
        ("address", started.address != candidate.address),
        ("log_file", started.log_file != candidate.log_file),
        ("agent_spool_file", started.agent_spool_file != candidate.agent_spool_file),
        ("audit_file", started.audit_file != candidate.audit_file),
        ("state_dir", started.state_dir != candidate.state_dir),
    ]
    .into_iter()
    .find_map(|(name, changed)| changed.then_some(name))
}


/// A reload is refused whole when it moves a start-only setting or carries an invalid value: the fixed reason names the setting only.
pub fn check_reload(started: &CanarySettings, candidate: &CanarySettings) -> Result<(), CanaryServeError> {
    start_only_change(started, candidate).map_or(Ok(()), |name| Err(CanaryServeError::StartOnly(name)))?;
    validate_settings(candidate).map(|_| ())
}


/// One line per field, so a reload's diff and audit entry show which setting changed.
pub fn settings_state(settings: &CanarySettings) -> ConfigState {
    [
        ("tenant", format!("{:?}", settings.tenant)),
        ("address", format!("{:?}", settings.address)),
        ("log_file", format!("{:?}", settings.log_file)),
        ("agent_spool_file", format!("{:?}", settings.agent_spool_file)),
        ("audit_file", format!("{:?}", settings.audit_file)),
        ("state_dir", format!("{:?}", settings.state_dir)),
        ("interval_seconds", settings.interval_seconds.to_string()),
    ]
    .into_iter()
    .map(|(name, value)| (format!("{SETTINGS_SECTION}.{name}"), value))
    .collect()
}


/// The reload engine over the one start read, which is the start-only baseline; `audit` writes every applied and refused reload.
pub fn open_canary_engine(first: CanarySettings, path: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> ReloadEngine<CanarySettings> {
    let started = Arc::new(first);
    ReloadEngine {
        current: ArcSwap::new(Arc::clone(&started)),
        loader: Box::new(move || load_file::<CanarySettings>(&path)),
        to_state: settings_state,
        subscribers: vec![Subscriber {
            section: SETTINGS_SECTION.to_owned(),
            validate: Box::new(move |candidate| check_reload(&started, candidate).map_err(BoxError::from)),
            apply: Box::new(|_applied| ()),
        }],
        audit,
        context,
        gate: Mutex::new(()),
        stopping: AtomicBool::new(false),
    }
}


pub fn canary_context(settings_file: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: ACTOR_ID.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: ACTOR_ID.to_owned(),
        target: absolute_target(settings_file).display().to_string(),
        origin: format!("{ACTOR_ID}-reload"),
    }
}


/// The audit file opened with the usual trust checks; it accepts the reload keys and the five counters of a window.
pub fn open_canary_audit(path: &Path) -> Result<Box<SharedAuditFn>, CanaryServeError> {
    let log = open_file_log(path)?;
    let declared = RELOAD_DECLARED_KEYS.into_iter().chain(CANARY_SUMMARY_LABELS).collect::<Vec<_>>();
    Ok(Box::new(move |entry| append_declared(&log, entry, &declared)))
}


fn service_entry(context: &ReloadContext, action: &str, now: OffsetDateTime, parameters: ParameterMap) -> NewEntry {
    NewEntry {
        timestamp: now,
        actor: Actor {
            kind: ActorKind::System,
            id: context.actor_id.clone(),
        },
        tenant: context.tenant.clone(),
        module: context.module.clone(),
        action: action.to_owned(),
        target: context.target.clone(),
        outcome: Outcome::Success,
        request_id: fresh_request_id(),
        justification: None,
        parameters,
    }
}


fn window_parameters(counts: CanaryCounts) -> ParameterMap {
    CANARY_SUMMARY_LABELS
        .into_iter()
        .zip([counts.suppressed, counts.skipped, counts.oversize, counts.capped, counts.missed])
        .map(|(key, value)| (key.to_owned(), value.to_string()))
        .collect()
}


/// The five numbers of a summary, in the audit; a failure is logged and the reader goes on.
pub fn audit_window(engine: &ReloadEngine<CanarySettings>, now: OffsetDateTime, counts: CanaryCounts) {
    let entry = service_entry(&engine.context, WINDOW_ACTION, now, window_parameters(counts));
    if let Err(failure) = (engine.audit)(entry) {
        let cause = error_chain(&failure);
        error!(cause, "the summary cannot be audited");
    }
}


/// Rounds until a stop; the wait between two rounds is the event source's, so a stop is seen at once, and a reload runs through the engine.
pub fn serve_loop(
    runtime: &mut CanaryRuntime,
    engine: &ReloadEngine<CanarySettings>,
    events: &EventFn,
    io: &CanaryIo,
    rounds: u64,
) -> Result<(), CanaryServeError> {
    let outcome = (0..rounds).try_fold((), |(), _| {
        canary_round(runtime, io)
            .into_iter()
            .for_each(|counts| audit_window(engine, (io.wall)(), counts));
        match events(Duration::from_secs(current_config(engine).interval_seconds)) {
            ServiceEvent::Stop => ControlFlow::Break(()),
            ServiceEvent::Reload => {
                let outcome = reload(engine);
                debug!(?outcome, "reload on signal");
                ControlFlow::Continue(())
            }
            ServiceEvent::Idle => ControlFlow::Continue(()),
        }
    });
    finish(runtime, io)
        .into_iter()
        .for_each(|counts| audit_window(engine, (io.wall)(), counts));
    match outcome {
        ControlFlow::Break(()) => Ok(()),
        ControlFlow::Continue(()) => Err(CanaryServeError::RoundCap),
    }
}


/// Starts from the one argument and serves until the event source reports a stop.
pub fn run_canary(args: &[String], events: &EventFn, io: &CanaryIo) -> Result<(), CanaryServeError> {
    let settings_path = parse_args(args)?;
    let settings: CanarySettings = load_file(&settings_path)?;
    let mut runtime = open_runtime(&settings)?;
    let audit = open_canary_audit(Path::new(&settings.audit_file))?;
    let engine = open_canary_engine(settings, settings_path.clone(), audit, canary_context(&settings_path));
    (engine.audit)(service_entry(&engine.context, START_ACTION, (io.wall)(), ParameterMap::new()))?;
    info!("site canary reader started");
    let served = serve_loop(&mut runtime, &engine, events, io, MAX_ROUNDS);
    let totals = totals_summary(&runtime);
    let uptime_ms = (io.monotonic)();
    info!(totals, uptime_ms, "site canary reader stopped");
    served
}


/// The production run: the locked outbox append, the atomic cursor write, the process clock and the wall clock.
pub fn run_main(args: &[String]) -> Result<(), CanaryServeError> {
    let (events, _guard) = signal_events()?;
    let started = Instant::now();
    run_canary(
        args,
        &*events,
        &CanaryIo {
            append: append_lines,
            store_cursor: store_state,
            monotonic: &|| elapsed_millis(started),
            wall: &OffsetDateTime::now_utc,
        },
    )
}


/// The one-line error on the given writer; a failing writer is logged, never swallowed.
pub fn report_failure(out: &mut dyn Write, failure: &CanaryServeError) {
    if let Err(write_error) = writeln!(out, "{PROGRAM}: {}", error_chain(failure)) {
        error!(%write_error, "cannot write the error line");
    }
}


pub fn exit_code(outcome: Result<(), CanaryServeError>) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            report_failure(&mut io::stderr(), &failure);
            ExitCode::FAILURE
        }
    }
}


pub fn main_exit(args: Vec<String>) -> ExitCode {
    let subscriber = tracing_subscriber::fmt().with_writer(io::stderr).with_ansi(false).finish();
    let installed = tracing::subscriber::set_global_default(subscriber).is_ok();
    debug!(installed, "log subscriber");
    exit_code(run_main(&args))
}
