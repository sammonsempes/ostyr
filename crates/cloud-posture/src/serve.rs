//! The `ostyr-posture` service: signals armed before the first read, the start checks, then one cycle per interval until a stop.

use crate::cycle::{declared_keys, run_cycle, CycleInput, CycleState};
use crate::declared::open_declarations_engine;
use crate::error::{PrivilegeError, ScanError};
use crate::limits::Limits;
use crate::model::{Cluster, Declarations, Findings};
use crate::privilege::require_unprivileged;
use crate::run::cluster_scan;
use crate::settings::{load_settings, open_secrets_directory, open_settings_engine, PostureSettings};
use crate::store::migrate_store;
use crate::types::{ClusterScanFn, ElapsedFn, MicrosFn, WaitFn};
use alerts::pg::pg_executor;
use core_audit::error::AuditError;
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_config::error::{ConfigError, WatchError};
use core_config::main_helpers::{exit_code as shared_exit_code, install_logging};
use core_config::reload::{begin_stop, current_config, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::signal::{early_signals, spawn_named, start_reload_thread, stop_signals, EarlySignals, SignalGuard};
use core_config::trusted_dir::TrustedDirError;
use core_config::trusted_program::{open_trusted_program, same_program, TrustedProgramError};
use core_config::types::{SharedAuditFn, SpawnFn, WatchGuard};
use core_config::watch::{stop_watcher, watch_files};
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use core_pg::settings::{load_settings as load_pg_settings, PgSettings};
use std::fmt::Display;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, LazyLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, SystemTimeError, UNIX_EPOCH};
use thiserror::Error;
use tokio::signal::unix::Signal;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::watch;
use tracing::{error, info, warn};


pub const USAGE: &str = "usage: ostyr-posture <settings.yaml>";


/// Prowler is installed here by the deployment (a root-owned venv); it is never a setting or an argument.
pub const PROWLER_PROGRAM: &str = "/opt/ostyr/prowler/bin/prowler";


pub const PROGRAM_UID: u32 = 0;


pub const EXIT_CYCLE_CAP: u8 = 3;


pub const MAX_CYCLES: u64 = 1_000_000_000;


pub const MAX_STOPS: usize = 16;


pub const STOP_QUEUE: usize = 4;


pub const LOG_OFF_TARGETS: [&str; 1] = ["tokio_postgres"];


pub const DEBOUNCE: Duration = Duration::from_millis(300);


#[derive(Debug, Error)]
pub enum ServeError {
    #[error("{USAGE}")]
    Usage,
    #[error("stopped at the cycle cap of {MAX_CYCLES} cycles, restart the service")]
    CycleCap,
    #[error("{0}")]
    Privilege(#[from] PrivilegeError),
    #[error("settings: {0}")]
    Config(#[from] ConfigError),
    #[error("the secrets directory is refused: {0}")]
    Secrets(#[from] TrustedDirError),
    #[error("the prowler program is refused: {0}")]
    Program(#[from] TrustedProgramError),
    #[error("the audit log cannot be opened: {0}")]
    Audit(#[from] AuditError),
    #[error("the file watch cannot start: {0}")]
    Watch(#[source] WatchError),
    #[error("the findings store: {0}")]
    Store(#[from] PgError),
    #[error("the signals cannot be armed: {0}")]
    Signals(#[source] io::Error),
    #[error("the log cannot be installed: {0}")]
    Logging(#[source] tracing::subscriber::SetGlobalDefaultError),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Interrupted,
    Capped,
}


/// The Prowler program as the start judged it: the handle and the path, judged again before each spawn.
pub struct Program {
    pub handle: OwnedFd,
    pub path: PathBuf,
    pub trusted_uid: u32,
}


/// What the service takes from outside: the privilege check, the user id it trusts, the scan, both clocks and the sleep between cycles.
pub struct Environment<'a> {
    pub privilege: fn() -> Result<(), PrivilegeError>,
    pub service_uid: u32,
    pub scan: &'a ClusterScanFn<'a>,
    pub now_micros: &'a MicrosFn<'a>,
    pub uptime: &'a ElapsedFn<'a>,
    pub wait: &'a WaitFn<'a>,
    pub first_read: &'a (dyn Fn(&Path) -> Result<PostureSettings, ConfigError> + Sync),
    pub signals: fn() -> io::Result<EarlySignals>,
    pub spawn: SpawnFn,
}


/// Test seams of the start and the stop: the audit wrapper, the point where the reload paths are live, the point before the drain.
pub struct Hooks<'a> {
    pub wrap_audit: &'a dyn Fn(Box<SharedAuditFn>) -> Box<SharedAuditFn>,
    pub ready: &'a dyn Fn(),
    pub before_drain: &'a dyn Fn(),
}


pub fn same_audit(audit: Box<SharedAuditFn>) -> Box<SharedAuditFn> {
    audit
}


pub fn nothing() {}


pub fn plain_hooks() -> Hooks<'static> {
    Hooks {
        wrap_audit: &same_audit,
        ready: &nothing,
        before_drain: &nothing,
    }
}


/// Judges the program from `/`, once; a missing or untrusted one refuses the start.
pub fn open_program(path: &Path, trusted_uid: u32) -> Result<Program, TrustedProgramError> {
    open_trusted_program(path, trusted_uid).map(|handle| Program {
        handle,
        path: path.to_path_buf(),
        trusted_uid,
    })
}


/// Before each spawn: the path still names the program the start judged, and is still trusted.
pub fn check_program(program: &Program) -> Result<(), ScanError> {
    if same_program(&program.handle, &program.path, program.trusted_uid).map_err(ScanError::UntrustedProgram)? {
        Ok(())
    } else {
        Err(ScanError::ProgramReplaced)
    }
}


/// The production scan: the program is judged again, then Prowler runs while this worker thread is handed over (the store driver keeps running).
pub fn trusted_scan(program: &Program, settings: &PostureSettings, cluster: &Cluster) -> Result<Findings, ScanError> {
    check_program(program)?;
    tokio::task::block_in_place(|| {
        cluster_scan(
            &program.path,
            &settings.tenant,
            cluster,
            &settings.work_directory,
            &Limits::default(),
            Duration::from_secs(settings.deadline_seconds),
        )
    })
}


pub fn pause(duration: Duration) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(tokio::time::sleep(duration))
}


/// A clock before the epoch reads 0, which the store refuses; a time beyond `u64` microseconds saturates and is refused by the store.
pub fn micros_since_epoch(reading: Result<Duration, SystemTimeError>) -> u64 {
    match reading {
        Ok(elapsed) => u64::try_from(elapsed.as_micros()).unwrap_or_else(|refused| {
            warn!(error = %refused, "the clock is beyond the microsecond range");
            u64::MAX
        }),
        Err(refused) => {
            warn!(error = %refused, "the clock is before the epoch");
            0
        }
    }
}


pub fn system_now_micros() -> u64 {
    micros_since_epoch(SystemTime::now().duration_since(UNIX_EPOCH))
}


pub static START: LazyLock<Instant> = LazyLock::new(Instant::now);


/// Monotonic time since the first use of `START`.
pub fn uptime() -> Duration {
    START.elapsed()
}


/// The real clocks, the real privilege check, the real scan and the real sleep.
pub fn production_environment() -> Environment<'static> {
    LazyLock::force(&START);
    Environment {
        privilege: require_unprivileged,
        service_uid: rustix::process::geteuid().as_raw(),
        scan: &trusted_scan,
        now_micros: &system_now_micros,
        uptime: &uptime,
        wait: &pause,
        first_read: &load_settings,
        signals: early_signals,
        spawn: spawn_named,
    }
}


pub fn exit_with(result: &Result<(), ServeError>, out: &mut dyn Write) -> io::Result<ExitCode> {
    let special = match result {
        Err(ServeError::CycleCap) => Some(EXIT_CYCLE_CAP),
        _ => None,
    };
    shared_exit_code(result.as_ref().err().map(|refusal| refusal as &dyn Display), special, out)
}


/// SIGTERM and SIGINT, both armed when this returns, as a queue of stop requests.
pub fn stop_channel() -> io::Result<Receiver<()>> {
    signal(SignalKind::terminate()).and_then(|terminate| {
        signal(SignalKind::interrupt()).map(|interrupt| {
            let (sender, receiver) = channel(STOP_QUEUE);
            tokio::spawn(relay_signals(terminate, interrupt, sender, MAX_STOPS));
            receiver
        })
    })
}


/// One stop request per signal, at most `requests` of them.
pub async fn relay_signals(mut terminate: Signal, mut interrupt: Signal, sender: Sender<()>, requests: usize) {
    for _request in 0..requests {
        tokio::select! {
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
        send_stop(&sender).await;
    }
}


pub async fn send_stop(sender: &Sender<()>) {
    if sender.send(()).await.is_err() {
        warn!("the stop queue is closed");
    }
}


/// The first request sets the stop flag and ends the reloads; later ones are logged and ignored. `queued` is a request that arrived during the start.
pub async fn forward_stops(mut stops: Receiver<()>, queued: bool, flag: watch::Sender<bool>, begin: Box<dyn Fn() + Send + Sync>) {
    if queued || stops.recv().await.is_some() {
        info!("stop requested, the cluster in flight finishes");
        begin();
        flag.send_replace(true);
        for _request in 0..MAX_STOPS {
            if stops.recv().await.is_some() {
                warn!("stop already in progress, the cluster in flight runs to its end");
            }
        }
    }
}


pub fn stopped(flag: &watch::Receiver<bool>) -> bool {
    *flag.borrow()
}


/// Sleeps `duration` or until a stop is requested.
pub async fn pause_or_stop(wait: &WaitFn<'_>, duration: Duration, flag: &watch::Receiver<bool>) {
    let mut waiter = flag.clone();
    tokio::select! {
        () = wait(duration) => (),
        _ = waiter.wait_for(|requested| *requested) => (),
    }
}


/// What the cycles run on: both engines, the store, the audit, the environment, the program and the stop flag.
pub struct Running<'a> {
    pub settings_engine: &'a ReloadEngine<PostureSettings>,
    pub declarations_engine: &'a ReloadEngine<Declarations>,
    pub pg: &'a PgSettings,
    pub scope: &'a TenantScope,
    pub audit: &'a SharedAuditFn,
    pub environment: &'a Environment<'a>,
    pub program: &'a Program,
    pub flag: &'a watch::Receiver<bool>,
}


/// One cycle; a store that cannot be reached runs nothing and is retried after the pause.
pub async fn one_cycle(running: &Running<'_>, settings: &PostureSettings, state: &mut CycleState) {
    match connect(running.pg).await {
        Ok(client) => {
            let environment = running.environment;
            let exec = pg_executor(&client, Duration::from_secs(settings.statement_deadline_seconds));
            let begun = (environment.uptime)();
            let scan = |cluster: &Cluster| (environment.scan)(running.program, settings, cluster);
            let elapsed = || (environment.uptime)().saturating_sub(begun);
            let stop = || stopped(running.flag);
            let snapshot = || current_config(running.declarations_engine);
            let input = CycleInput {
                scope: running.scope,
                exec: &exec,
                scan: &scan,
                snapshot: &snapshot,
                audit: running.audit,
                now_micros: environment.now_micros,
                elapsed: &elapsed,
                stopped: &stop,
                budget: Duration::from_secs(settings.interval_seconds),
                deadline: Duration::from_secs(settings.deadline_seconds),
            };
            let report = run_cycle(&input, state).await;
            let (stored, failed, discarded) = (report.stored, report.failed, report.discarded);
            let (not_run, stale) = (report.not_run.len(), report.stale.len());
            info!(stored, failed, discarded, not_run, stale, "cycle done");
        }
        Err(_unreachable) => warn!("the findings store is unreachable, retrying after the pause"),
    }
}


/// Cycles until a stop is requested or `max_cycles` ran; a cycle in flight is never cut, it checks the stop between clusters.
pub async fn serve_cycles(running: &Running<'_>, max_cycles: u64) -> Stop {
    let mut state = CycleState::default();
    let environment = running.environment;
    for _cycle in (0..max_cycles.min(MAX_CYCLES)).take_while(|_| !stopped(running.flag)) {
        let settings = current_config(running.settings_engine);
        let begun = (environment.uptime)();
        one_cycle(running, &settings, &mut state).await;
        let spent = (environment.uptime)().saturating_sub(begun);
        pause_or_stop(
            environment.wait,
            Duration::from_secs(settings.interval_seconds).saturating_sub(spent),
            running.flag,
        )
        .await;
    }
    if stopped(running.flag) {
        Stop::Interrupted
    } else {
        Stop::Capped
    }
}


/// Takes the gate every reload holds from its audit to its swap, so a reload in flight finishes before the caller returns.
pub fn drain<Config>(engine: &ReloadEngine<Config>) {
    drop(engine.gate.lock().unwrap_or_else(PoisonError::into_inner));
}


pub fn cycle_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let owned = Arc::clone(log);
    Box::new(move |entry| append_declared(&owned, entry, &declared_keys()))
}


pub fn engine_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let owned = Arc::clone(log);
    Box::new(move |entry| append_declared(&owned, entry, &RELOAD_DECLARED_KEYS))
}


/// The reload thread and the file watch of one engine.
pub struct Reloads {
    pub thread: SignalGuard,
    pub watch: WatchGuard,
}


/// Starts the reload thread on the armed SIGHUP stream, then the watch of `file`.
pub fn start_reloads<Config: Send + Sync + 'static>(
    hup: EarlySignals,
    engine: &Arc<ReloadEngine<Config>>,
    file: &Path,
    spawn: SpawnFn,
) -> Result<Reloads, ServeError> {
    start_reload_thread(hup.reload, Arc::clone(engine), spawn)
        .map_err(ServeError::Signals)
        .and_then(|thread| {
            watch_files(Arc::clone(engine), std::slice::from_ref(&file.to_path_buf()), DEBOUNCE)
                .map_err(ServeError::Watch)
                .map(|watch| Reloads { thread, watch })
        })
}


/// The signals first, then the start checks in order, then the cycles; `stops` is the queue of stop requests.
pub async fn serve(
    settings_file: &Path,
    program_path: &Path,
    environment: &Environment<'_>,
    hooks: &Hooks<'_>,
    stops: Receiver<()>,
    max_cycles: u64,
) -> Result<Stop, ServeError> {
    let (settings_hup, declarations_hup) = (environment.signals)()
        .and_then(|settings| (environment.signals)().map(|declarations| (settings, declarations)))
        .map_err(ServeError::Signals)?;
    (environment.privilege)()?;
    let first = (environment.first_read)(settings_file)?;
    let log = Arc::new(open_file_log(&first.audit_file)?);
    let settings_engine = Arc::new(open_settings_engine(
        settings_file,
        first.clone(),
        (hooks.wrap_audit)(engine_audit(&log)),
    )?);
    let _secrets = open_secrets_directory(&first, environment.service_uid)?;
    let program = open_program(program_path, PROGRAM_UID)?;
    let declarations_engine = Arc::new(open_declarations_engine(&first, (hooks.wrap_audit)(engine_audit(&log)))?);
    let scope = current_config(&declarations_engine).tenant.clone();
    let pg = load_pg_settings(&first.pg_settings)?;
    let applied = migrate_store(&pg).await?.len();
    info!(applied, "migrations checked");
    let settings_reloads = start_reloads(settings_hup, &settings_engine, settings_file, environment.spawn)?;
    let declarations_reloads = start_reloads(declarations_hup, &declarations_engine, &first.declarations_file, environment.spawn)?;
    let mut pending = stops;
    let queued = pending.try_recv().is_ok();
    let (sender, flag) = watch::channel(queued);
    let (begin_settings, begin_declarations) = (Arc::clone(&settings_engine), Arc::clone(&declarations_engine));
    let begin = Box::new(move || {
        begin_stop(&begin_settings);
        begin_stop(&begin_declarations);
    });
    let forwarder = tokio::spawn(forward_stops(pending, queued, sender, begin));
    (hooks.ready)();
    info!(tenant = first.tenant, "serving");
    let audit = cycle_audit(&log);
    let running = Running {
        settings_engine: &settings_engine,
        declarations_engine: &declarations_engine,
        pg: &pg,
        scope: &scope,
        audit: &*audit,
        environment,
        program: &program,
        flag: &flag,
    };
    let ended = serve_cycles(&running, max_cycles).await;
    (hooks.before_drain)();
    forwarder.abort();
    stop_watcher(settings_reloads.watch);
    stop_watcher(declarations_reloads.watch);
    stop_signals(settings_reloads.thread);
    stop_signals(declarations_reloads.thread);
    drain(&settings_engine);
    drain(&declarations_engine);
    Ok(ended)
}


/// Answers `Ok` after a stop, `CycleCap` when `max_cycles` cycles ran, an error for anything that stopped the start.
pub async fn serve_arguments(
    arguments: &[String],
    program_path: &Path,
    environment: &Environment<'_>,
    hooks: &Hooks<'_>,
    stops: Receiver<()>,
    max_cycles: u64,
) -> Result<(), ServeError> {
    let settings_file = match arguments {
        [file] => Ok(file),
        _ => Err(ServeError::Usage),
    }?;
    match serve(Path::new(settings_file), program_path, environment, hooks, stops, max_cycles).await? {
        Stop::Interrupted => Ok(()),
        Stop::Capped => {
            error!(max_cycles, "cycle_cap_reached, exiting");
            Err(ServeError::CycleCap)
        }
    }
}


/// What `main` runs: the log, the stop signals armed first, then the service with the real program, clocks and scan.
pub async fn launch_service(arguments: &[String]) -> Result<(), ServeError> {
    let stops = install_logging(&LOG_OFF_TARGETS)
        .map_err(ServeError::Logging)
        .and_then(|()| stop_channel().map_err(ServeError::Signals))?;
    serve_arguments(
        arguments,
        Path::new(PROWLER_PROGRAM),
        &production_environment(),
        &plain_hooks(),
        stops,
        MAX_CYCLES,
    )
    .await
}
