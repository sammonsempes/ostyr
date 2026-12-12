use crate::agent_dir::open_agent_spool;
use crate::dirfs::{directory_facts, open_directory, write_text_atomic};
use crate::error::KeaServeError;
use crate::kea::{append_lines, kea_round, log_counts, start_follower};
use crate::kea_model::{KeaIo, KeaLimits, KeaRuntime, KeaSettings, MAX_INTERVAL_SECONDS, MAX_LEASE_FILES, MAX_ROUNDS, MIN_INTERVAL_SECONDS};
use crate::serve::{error_chain, signal_events};
use crate::serve_model::ServiceEvent;
use crate::spool::check_directory;
use crate::types::{ClockFn, DirHandle, EventFn};
use core_audit::log::open_file_log;
use core_audit::tenant::{is_reserved_tenant, is_valid_tenant_grammar};
use core_config::load::load_file;
use std::io::{self, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};


const PROGRAM: &str = "ostyr-site-kea";


/// The production side effects: the locked outbox append and the atomic cursor write.
pub const PRODUCTION_IO: KeaIo = KeaIo {
    append: append_lines,
    write_cursor: write_text_atomic,
};


pub fn parse_args(args: &[String]) -> Result<PathBuf, KeaServeError> {
    match args {
        [settings] => Ok(PathBuf::from(settings)),
        _ => Err(KeaServeError::Usage),
    }
}


fn check_absolute(name: &'static str, path: &str) -> Result<(), KeaServeError> {
    Path::new(path).is_absolute().then_some(()).ok_or(KeaServeError::Invalid(name))
}


/// Every setting checked before anything is opened: tenant grammar with no dot (a NATS subject token), absolute paths, one or two distinct lease files.
pub fn validate_settings(settings: &KeaSettings) -> Result<(), KeaServeError> {
    let tenant_ok = is_valid_tenant_grammar(&settings.tenant) && !is_reserved_tenant(&settings.tenant) && !settings.tenant.contains('.');
    let files = settings.lease_files.len();
    let distinct = settings
        .lease_files
        .iter()
        .enumerate()
        .all(|(index, file)| settings.lease_files.iter().skip(index + 1).all(|other| other != file));
    tenant_ok.then_some(()).ok_or(KeaServeError::Invalid("tenant"))?;
    (1..=MAX_LEASE_FILES)
        .contains(&files)
        .then_some(())
        .ok_or(KeaServeError::Invalid("lease_files"))?;
    distinct.then_some(()).ok_or(KeaServeError::Invalid("lease_files"))?;
    settings.lease_files.iter().try_for_each(|file| check_absolute("lease_files", file))?;
    check_absolute("agent_spool_file", &settings.agent_spool_file)?;
    check_absolute("audit_file", &settings.audit_file)?;
    check_absolute("state_dir", &settings.state_dir)?;
    (MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS)
        .contains(&settings.interval_seconds)
        .then_some(())
        .ok_or(KeaServeError::Invalid("interval_seconds"))
}


/// The cursor file name and its temporary name for the lease file at `index`.
pub fn cursor_names(index: usize) -> (String, String) {
    (format!("lease{index}.cursor"), format!("lease{index}.cursor.tmp"))
}


pub fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
}


/// The state directory, opened once without following a link and judged on that handle.
pub fn open_state_dir(path: &Path) -> Result<DirHandle, KeaServeError> {
    let handle = open_directory(path)?;
    check_directory(&directory_facts(&handle).map_err(KeaServeError::StateIo)?)?;
    Ok(handle)
}


/// The followers at their stored cursors, behind the judged outbox and state directory.
pub fn open_runtime(settings: &KeaSettings, now: i64) -> Result<KeaRuntime, KeaServeError> {
    let agent = open_agent_spool(Path::new(&settings.agent_spool_file))?;
    let state_dir = open_state_dir(Path::new(&settings.state_dir))?;
    let followers = settings
        .lease_files
        .iter()
        .enumerate()
        .map(|(index, file)| start_follower(PathBuf::from(file), cursor_names(index), &state_dir, now))
        .collect();
    Ok(KeaRuntime { followers, state_dir, agent })
}


fn start_only_unchanged(candidate: &KeaSettings, started: &KeaSettings) -> bool {
    let normal = |settings: &KeaSettings| KeaSettings {
        interval_seconds: 0,
        ..settings.clone()
    };
    normal(candidate) == normal(started)
}


/// The interval after a SIGHUP: the new one when the file is valid and moves no start-only setting, else the current one.
pub fn reloaded_interval(path: &Path, started: &KeaSettings, current: u64) -> u64 {
    match load_file::<KeaSettings>(path) {
        Ok(candidate) if start_only_unchanged(&candidate, started) && validate_settings(&candidate).is_ok() => {
            info!("the settings were reloaded");
            candidate.interval_seconds
        }
        Ok(_) => {
            warn!("the settings reload is refused: a start-only setting moved or a value is invalid, the old settings stay");
            current
        }
        Err(_) => {
            warn!("the settings reload failed, the old settings stay");
            current
        }
    }
}


/// Rounds until a stop; the wait between two rounds is the event source's, so a stop is seen at once.
pub fn serve_loop(
    runtime: &mut KeaRuntime,
    started: &KeaSettings,
    settings_path: &Path,
    events: &EventFn,
    deps: (&KeaIo, &KeaLimits, ClockFn),
    rounds: u64,
) -> Result<(), KeaServeError> {
    let (io, limits, clock) = deps;
    let outcome = (0..rounds).try_fold(started.interval_seconds, |interval, _| {
        kea_round(runtime, io, limits, clock());
        match events(Duration::from_secs(interval)) {
            ServiceEvent::Stop => ControlFlow::Break(()),
            ServiceEvent::Reload => ControlFlow::Continue(reloaded_interval(settings_path, started, interval)),
            ServiceEvent::Idle => ControlFlow::Continue(interval),
        }
    });
    match outcome {
        ControlFlow::Break(()) => Ok(()),
        ControlFlow::Continue(_) => Err(KeaServeError::RoundCap),
    }
}


/// Starts from the one argument and serves until the event source reports a stop.
pub fn run_kea(args: &[String], events: &EventFn, deps: (&KeaIo, &KeaLimits, ClockFn)) -> Result<(), KeaServeError> {
    let settings_path = parse_args(args)?;
    let settings: KeaSettings = load_file(&settings_path)?;
    validate_settings(&settings)?;
    let mut runtime = open_runtime(&settings, (deps.2)())?;
    let _audit = open_file_log(Path::new(&settings.audit_file))?;
    info!(files = settings.lease_files.len(), "site kea collector started");
    let served = serve_loop(&mut runtime, &settings, &settings_path, events, deps, MAX_ROUNDS);
    log_counts(&runtime);
    info!("site kea collector stopped");
    served
}


pub fn run_main(args: &[String]) -> Result<(), KeaServeError> {
    let (events, _guard) = signal_events()?;
    run_kea(args, &*events, (&PRODUCTION_IO, &KeaLimits::default(), now_seconds))
}


/// The one-line error on the given writer; a failing writer is logged, never swallowed.
pub fn report_failure(out: &mut dyn Write, failure: &KeaServeError) {
    if let Err(write_error) = writeln!(out, "{PROGRAM}: {}", error_chain(failure)) {
        tracing::error!(%write_error, "cannot write the error line");
    }
}


pub fn exit_code(outcome: Result<(), KeaServeError>) -> ExitCode {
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
