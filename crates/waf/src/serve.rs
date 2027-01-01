use crate::admin::id_status;
use crate::apply::{directory_identity, load_trusted_settings_file, open_apply_audited_guarded, production_program};
use crate::error::ServeError;
use crate::front_directory::watch_front;
use crate::limits::{AUDIT_DECLARED_KEYS, DEBOUNCE_MILLIS, FINAL_NAME, SERVICE_ACTOR, SERVICE_MODULE, SERVICE_REQUEST_ID, SIGNAL_QUEUE};
use crate::model::{Applied, ApplySettings, SignalFeed};
use crate::recheck::{run_rechecks, tick_source, wait_for_tick};
use crate::runner::run_with_deadline;
use crate::types::{AuditIdentity, AuditProbeFn, PathIdentityFn, RunnerFn, SignalSourceFn, StatusFn, StopAction, TickWaitFn};
use core_audit::error::AuditError;
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_audit::tenant::AUDIT_TENANT;
use core_audit::trusted::open_trusted_parent;
use core_config::reload::{begin_stop, current_config, reload, ReloadContext, ReloadEngine};
use core_config::trusted_dir::open_trusted_dir;
use core_config::types::SharedAuditFn;
use core_config::watch::{parent_of, watch_directory, watch_files};
use rustix::process::geteuid;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, stderr, Write};
use std::os::raw::c_int;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;
use tracing::subscriber::{set_global_default, SetGlobalDefaultError};
use tracing::{debug, error, info, Level};


/// The one settings file named on the command line.
pub fn parse_args(arguments: &[String]) -> Result<PathBuf, ServeError> {
    match arguments {
        [settings] => Ok(PathBuf::from(settings)),
        _ => Err(ServeError::Usage),
    }
}


/// Plain logs on stderr (journald or a file), installed as the global default; `log` records are not bridged.
pub fn install_logging() -> Result<(), SetGlobalDefaultError> {
    let subscriber = tracing_subscriber::fmt()
        .with_writer(stderr)
        .with_ansi(false)
        .with_max_level(Level::INFO)
        .finish();
    set_global_default(subscriber)
}


/// Queues one signal: a hangup never waits (one already queued covers it), a stop raises the flag and runs the stop action first, then waits for room; false once the loop is gone.
pub fn forward(sender: &SyncSender<c_int>, (stopping, on_stop): (&AtomicBool, &OnceLock<Box<StopAction>>), signal: c_int) -> bool {
    if signal == SIGHUP {
        !matches!(sender.try_send(signal), Err(TrySendError::Disconnected(_)))
    } else {
        stopping.store(true, Ordering::SeqCst);
        on_stop.get().iter().for_each(|action| action());
        sender.send(signal).is_ok()
    }
}


/// Registers SIGHUP, SIGINT and SIGTERM at once, so none of them kills the process, and queues each for the service loop.
pub fn signal_source() -> io::Result<SignalFeed> {
    let mut signals = Signals::new([SIGHUP, SIGINT, SIGTERM])?;
    let (sender, events) = sync_channel(SIGNAL_QUEUE);
    let stopping = Arc::new(AtomicBool::new(false));
    let on_stop = Arc::new(OnceLock::new());
    let (raised, action) = (Arc::clone(&stopping), Arc::clone(&on_stop));
    thread::spawn(move || {
        signals
            .forever()
            .take_while(|signal| forward(&sender, (&raised, &action), *signal))
            .for_each(drop)
    });
    Ok(SignalFeed { events, stopping, on_stop })
}


/// Every audit record of this service carries the non-customer tenant `all`.
pub fn service_context(settings_file: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: SERVICE_ACTOR.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: SERVICE_MODULE.to_owned(),
        target: settings_file.display().to_string(),
        origin: SERVICE_REQUEST_ID.to_owned(),
    }
}


/// The append-only audit file as a shared sink, and the probe that reads the identity of the sink's own writer handle.
pub fn open_sink(path: &str) -> Result<(Box<SharedAuditFn>, Arc<AuditProbeFn>), AuditError> {
    open_file_log(Path::new(path)).map(|opened| {
        let log = Arc::new(opened);
        let probe_log = Arc::clone(&log);
        let sink: Box<SharedAuditFn> = Box::new(move |entry| append_declared(&log, entry, &AUDIT_DECLARED_KEYS));
        let probe: Arc<AuditProbeFn> = Arc::new(move || sink_identity(&probe_log));
        (sink, probe)
    })
}


/// Device, inode and link count of the open audit file itself; a poisoned lock is read through, the handle is still the file.
pub fn sink_identity(log: &AuditLog<File>) -> io::Result<AuditIdentity> {
    let state = log.state.lock().unwrap_or_else(PoisonError::into_inner);
    state.writer.metadata().map(|meta| (meta.dev(), meta.ino(), meta.nlink()))
}


/// The audit file opened is the one the running settings name: both come from reads of the same file, so a swap between them is refused.
pub fn check_audit_path(running: &Applied, opened: &str) -> Result<(), ServeError> {
    (running.settings.audit_file.as_deref() == Some(opened))
        .then_some(())
        .ok_or(ServeError::AuditPathChanged)
}


/// True when both paths name the same file (same device and inode) or the same text; a missing file is only equal by text.
pub fn same_file(left: &str, right: &str) -> bool {
    let identity = |path: &str| fs::metadata(path).map(|meta| (meta.dev(), meta.ino()));
    left == right || matches!((identity(left), identity(right)), (Ok(first), Ok(second)) if first == second)
}


/// The audit file is never the settings file, the routes file or the published `caddy.json`.
pub fn check_audit_distinct(settings_file: &Path, settings: &ApplySettings, audit: &str) -> Result<(), ServeError> {
    let published = format!("{}/{FINAL_NAME}", settings.out_dir);
    let clash = [settings_file.display().to_string(), settings.routes_file.clone(), published]
        .iter()
        .any(|other| same_file(audit, other));
    (!clash).then_some(()).ok_or(ServeError::AuditPathClash)?;
    let routes_directory = Path::new(&settings.routes_file).parent();
    (Path::new(audit).parent() != routes_directory)
        .then_some(())
        .ok_or(ServeError::AuditInRoutesDirectory)
}


/// Device and inode of the directory holding the audit file (`true`) or the routes file (`false`), opened from `/` without following a link.
pub fn path_identity(path: &Path, audit_parent: bool) -> io::Result<(u64, u64)> {
    let owner = geteuid().as_raw();
    let directory = if audit_parent {
        open_trusted_parent(path, owner).map_err(io::Error::other)?
    } else {
        open_trusted_dir(&parent_of(path), owner).map_err(io::Error::other)?
    };
    directory_identity(&directory)
}


/// The audit file's directory is not the routes file's directory by device and inode, so an alias of it is refused too; a failed read is refused.
pub fn check_audit_directory(settings: &ApplySettings, audit: &str, identity: PathIdentityFn) -> Result<(), ServeError> {
    let audit_directory = identity(Path::new(audit), true).map_err(ServeError::AuditDirectoryUnreadable)?;
    let routes_directory = identity(Path::new(&settings.routes_file), false).map_err(ServeError::AuditDirectoryUnreadable)?;
    (audit_directory != routes_directory)
        .then_some(())
        .ok_or(ServeError::AuditInRoutesDirectory)
}


/// One reload on SIGHUP unless a stop was already raised: the stop wins and no new delivery starts; the engine audits a reload.
pub fn reload_on_hangup(engine: &ReloadEngine<Applied>, stopping: &AtomicBool) {
    if stopping.load(Ordering::SeqCst) {
        debug!("hangup skipped, a stop is pending");
    } else {
        let outcome = reload(engine);
        debug!(?outcome, "reload after SIGHUP");
    }
}


/// Each wait returns the signals queued so far as one batch, so a stop queued behind hangups is seen before any of them reloads.
pub fn signal_batches(events: &Receiver<c_int>) -> impl Iterator<Item = Vec<c_int>> + '_ {
    std::iter::from_fn(|| events.recv().ok().map(|first| std::iter::once(first).chain(events.try_iter()).collect()))
}


/// Applies the routes, then reloads on a file change or SIGHUP until a stop signal arrives; every signal sent from the first call on is queued, and a raised stop flag starts no new delivery.
pub fn serve_with_program(settings_file: &Path, program: &Path, runner: RunnerFn, source: &SignalSourceFn) -> Result<(), ServeError> {
    serve_with_recheck(settings_file, (program, runner), source, (id_status, wait_for_tick), path_identity)
}


/// `serve_with_program` with the recheck's status query and the tick wait injected (the wait also spaces the reloads of `front_directory`); the recheck redelivers when Caddy lost the configuration.
pub fn serve_with_recheck(
    settings_file: &Path,
    (program, runner): (&Path, RunnerFn),
    source: &SignalSourceFn,
    (status, wait): (StatusFn, TickWaitFn),
    identity: PathIdentityFn,
) -> Result<(), ServeError> {
    let feed = source()?;
    let first = load_trusted_settings_file(settings_file)?;
    let audit_path = first.audit_file.clone().ok_or(ServeError::NoAuditFile)?;
    check_audit_distinct(settings_file, &first, &audit_path)?;
    check_audit_directory(&first, &audit_path, identity)?;
    let (sink, probe) = match open_sink(&audit_path) {
        Ok((opened_sink, opened_probe)) => (Ok(opened_sink), Some(opened_probe)),
        Err(failure) => (Err(failure), None),
    };
    let opened = open_apply_audited_guarded(settings_file, (program, runner), (sink, probe.clone()), service_context(settings_file))?;
    let engine = Arc::new(opened);
    let running = current_config(&engine);
    check_audit_path(&running, &audit_path)?;
    check_audit_distinct(settings_file, &running.settings, &audit_path)?;
    check_audit_directory(&running.settings, &audit_path, identity)?;
    let watched = [PathBuf::from(&running.settings.routes_file), settings_file.to_path_buf()];
    let watcher = watch_files(Arc::clone(&engine), &watched, Duration::from_millis(DEBOUNCE_MILLIS))?;
    let directory_watcher = watch_directory(
        Arc::clone(&engine),
        &parent_of(Path::new(&running.settings.routes_file)),
        Duration::from_millis(DEBOUNCE_MILLIS),
        Arc::new(AtomicUsize::new(0)),
    )?;
    let (front_stop_sender, front_stop) = channel::<()>();
    let front_watcher = watch_front(&engine, front_stop, wait)?;
    let stopper = Arc::clone(&engine);
    let action_set = feed.on_stop.set(Box::new(move || begin_stop(&stopper))).is_ok();
    debug!(action_set, "stop action set");
    if feed.stopping.load(Ordering::SeqCst) {
        begin_stop(&engine);
    }
    let (stop_sender, stop_receiver) = channel::<()>();
    let rechecked = Arc::clone(&engine);
    thread::spawn(move || {
        run_rechecks(
            tick_source(&rechecked, &stop_receiver, wait),
            &rechecked,
            (runner, probe.as_deref(), status),
        )
    });
    info!("ostyr-waf running");
    signal_batches(&feed.events).find(|batch| {
        let stop = batch.iter().any(|signal| *signal != SIGHUP);
        if !stop {
            reload_on_hangup(&engine, &feed.stopping);
        }
        stop
    });
    info!("ostyr-waf stopping");
    begin_stop(&engine);
    drop(stop_sender);
    drop(watcher);
    drop(directory_watcher);
    drop(front_stop_sender);
    drop(front_watcher);
    let in_flight_reload = engine.gate.lock().unwrap_or_else(PoisonError::into_inner);
    std::mem::forget(in_flight_reload);
    Ok(())
}


/// The production entry: the Caddy program is the const, the wait is the signal wait.
pub fn serve(settings_file: &Path) -> Result<(), ServeError> {
    serve_with_program(settings_file, production_program(), run_with_deadline, &signal_source)
}


/// Logging, arguments, then the service.
pub fn run(arguments: &[String]) -> Result<(), ServeError> {
    install_logging()?;
    serve(&parse_args(arguments)?)
}


/// The error and every cause on one line.
pub fn error_line(failure: &dyn Error) -> String {
    let causes = std::iter::successors(failure.source(), |cause: &&dyn Error| (*cause).source()).map(ToString::to_string);
    std::iter::once(failure.to_string()).chain(causes).collect::<Vec<String>>().join(": ")
}


/// 0 after a stop, else 1 with one line on `report`; a failed write is logged.
pub fn exit_code(result: Result<(), ServeError>, report: &mut dyn Write) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let line = error_line(&failure);
            if let Err(write_failure) = writeln!(report, "ostyr-waf: {line}") {
                error!(%write_failure, "cannot write the error line");
            }
            ExitCode::FAILURE
        }
    }
}


/// The binary's exit.
pub fn main_exit(arguments: Vec<String>) -> ExitCode {
    exit_code(run(&arguments), &mut stderr())
}
