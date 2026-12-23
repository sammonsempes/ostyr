//! The service mode: the bridge from the Service Control Manager's stop to the rounds, the stop budget and the exit code.

use crate::agent_log::{install_agent_log, LogGauge, MAX_LOG_BYTES};
use crate::deploy_slot::unsupported_body;
use crate::envelope::{own_line, run_stamp, OwnLine};
use crate::install::PROGRAM_PATH;
use crate::lock::{lock_path, take_lock_with, try_lock_exclusive};
use crate::metrics_system::production_metrics;
use crate::model::LOCK_ATTEMPTS;
use crate::run::run_process;
use crate::serve::{
    error_line, exit_number, judged_state_directory, keep_stage, parse_mode, seconds, start_with, Hooks, JudgedDirectory, Mode, ServeError,
    StartError, MAX_ROUNDS,
};
use crate::session::{boxed_cycles, sleep_pause, SessionConfig};
use crate::types::{BuildRuntimeFn, DeployBodyFn, InstallLogFn, InterruptWait, LocationFn, MetricsSource, Pace, RunFn, SpawnBridgeFn, StageHook};
use crate::update_confirm::{append_state_line, start_gate, ConfirmOps, Gate, PRODUCTION_CONFIRM};
use crate::update_install::location_matches;
use agent_channel::spool::{SPOOL_LOCK_PAUSE, SPOOL_REOPEN_ROUNDS};
use agent_channel::spool_dirs::platform_entries_judge;
use agent_channel::types::EntriesJudge;
use serde_json::{Map, Value};
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use sys_windows::types::StopReason;
use tokio::sync::oneshot;
use tracing::{error, warn};


pub const SERVICE_NAME: &str = "OstyrAgent";


pub const BRIDGE_THREAD: &str = "stop-bridge";


/// How often the bridge looks at the stop requests, the end of the body and the log losses.
pub const BRIDGE_POLL: Duration = Duration::from_millis(200);


pub const MAX_BRIDGE_POLLS: u64 = u64::MAX;


/// One child killed and reaped: the job ends and its output is drained, each within ten seconds.
pub const KILL_AND_REAP_SECONDS: u64 = 20;


/// After a stop the round in flight can still append once for the channel poll, once for the defender line and once for the winget summary.
pub const STOP_APPENDS: u32 = 3;


/// The outcome line the admin order in flight appends once settled, with the whole lock budget and one write.
pub const OUTCOME_APPENDS: u32 = 1;


/// One spool write with its fsync, or one cursor save.
pub const FILE_WRITE_SECONDS: u64 = 5;


/// The admin order in flight at a stop: a status read and its audit append, each within the file budget.
pub const ADMIN_ORDER_SECONDS: u64 = 2 * FILE_WRITE_SECONDS;


/// An `Isolate` in flight at a stop adds the WFP transaction wait (`txnWaitTimeoutInMSec` 10 s) and one filter enumeration read-back, each bounded here at 10 s.
pub const ISOLATE_WFP_SECONDS: u64 = 2 * ADMIN_ORDER_SECONDS;


/// The dynamic range read an Isolate order makes before its transaction (sys-windows `PORT_RANGE_DEADLINE`, pinned by a test).
pub const RANGE_READ_SECONDS: u64 = 10;


/// The wait of `terminate_judged` after `TerminateProcess`, in seconds (pinned to sys-windows `KILL_WAIT_MILLIS` by a test).
pub const KILL_WAIT_SECONDS: u64 = 3;


/// The judge of a `Kill` in flight at a stop (open, identity and image reads on one handle), bounded here.
pub const KILL_JUDGE_SECONDS: u64 = 7;


/// A `Kill` in flight at a stop: the judge plus the wait for the victim to end.
pub const KILL_ORDER_SECONDS: u64 = KILL_JUDGE_SECONDS + KILL_WAIT_SECONDS;


/// How long a stop may stay pending, the figure `run_service` and the runtime shutdown use; `computed_stop_budget` recomputes it.
pub const MAX_STOP_PENDING_MILLIS: u64 = 565_000;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeEnd {
    Stop,
    Done,
}


/// The pieces a service run takes from outside, so a test can replace each.
#[derive(Clone, Copy)]
pub struct ServiceConfig {
    pub max_rounds: u64,
    pub run_fn: RunFn,
    pub pace: Pace,
    pub judge: EntriesJudge,
    pub install_log: InstallLogFn,
    pub build_runtime: BuildRuntimeFn,
    pub spawn_bridge: SpawnBridgeFn,
    pub session: SessionConfig,
    pub location: LocationFn,
    pub stage: StageHook,
    pub metrics: MetricsSource,
    pub deploy: DeployBodyFn,
    pub confirm: ConfirmOps,
}


/// What the bridge thread runs on: the stop receiver, the end-of-body flag and the one-shot that carries the stop.
pub struct BridgeJob {
    pub stops: Receiver<StopReason>,
    pub done: Arc<AtomicBool>,
    pub notify: oneshot::Sender<()>,
}


pub const PRODUCTION: ServiceConfig = ServiceConfig {
    max_rounds: MAX_ROUNDS,
    run_fn: run_process,
    pace: seconds,
    judge: platform_entries_judge,
    install_log: install_agent_log,
    build_runtime: new_runtime,
    spawn_bridge: spawn_bridge_thread,
    session: SessionConfig {
        pause: sleep_pause,
        max_cycles: MAX_ROUNDS,
        cycles: boxed_cycles,
    },
    location: service_location,
    stage: keep_stage,
    metrics: production_metrics,
    deploy: unsupported_body,
    confirm: PRODUCTION_CONFIRM,
};


/// The service runs only from the installed program path (the text `GetModuleFileNameW` gives), else `unexpected_location`.
pub fn service_location() -> Result<(), ServeError> {
    check_location(std::env::current_exe(), PROGRAM_PATH)
}


/// The path text of the running executable must be the program path.
pub fn check_location(executable: std::io::Result<PathBuf>, expected: &str) -> Result<(), ServeError> {
    let path = executable.map_err(ServeError::Program)?;
    if location_matches(&path, expected) {
        Ok(())
    } else {
        Err(ServeError::UnexpectedLocation)
    }
}


pub fn new_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()
}


pub fn spawn_bridge_thread(job: BridgeJob) -> std::io::Result<JoinHandle<Option<BridgeEnd>>> {
    std::thread::Builder::new()
        .name(BRIDGE_THREAD.to_owned())
        .spawn(move || run_bridge(&job.stops, &job.done, job.notify))
}


/// The bridge's end; a bridge that panicked is a warning and no end.
pub fn join_bridge(bridge: JoinHandle<Option<BridgeEnd>>) -> Option<BridgeEnd> {
    bridge.join().unwrap_or_else(|_| {
        warn!("the stop bridge panicked");
        None
    })
}


pub fn stop_budget() -> Duration {
    Duration::from_millis(MAX_STOP_PENDING_MILLIS)
}


/// Two children (round and scan) killed and reaped, the appends a stop can still make, each with its lock budget, and the order in flight. The deploy thread is not waited for: the end of the process closes its job.
pub fn computed_stop_budget() -> Duration {
    let lock_budget = SPOOL_LOCK_PAUSE * (SPOOL_REOPEN_ROUNDS * LOCK_ATTEMPTS);
    Duration::from_secs(KILL_AND_REAP_SECONDS)
        + Duration::from_secs(KILL_AND_REAP_SECONDS)
        + (lock_budget + Duration::from_secs(FILE_WRITE_SECONDS)) * (STOP_APPENDS + OUTCOME_APPENDS + OUTCOME_APPENDS)
        + Duration::from_secs(ADMIN_ORDER_SECONDS)
        + Duration::from_secs(ISOLATE_WFP_SECONDS)
        + Duration::from_secs(RANGE_READ_SECONDS)
        + Duration::from_secs(KILL_ORDER_SECONDS)
}


/// The process exit number: a lost log write never changes it (the loss is counted and reported, the service keeps running).
pub fn service_exit_code(result: &Result<(), ServeError>) -> u32 {
    u32::from(exit_number(result))
}


/// One look: a stop request (or the sender gone) is a stop, the end of the body ends the bridge.
pub fn bridge_step(stops: &Receiver<StopReason>, done: &AtomicBool) -> Option<BridgeEnd> {
    match stops.recv_timeout(BRIDGE_POLL) {
        Ok(_) | Err(RecvTimeoutError::Disconnected) => Some(BridgeEnd::Stop),
        Err(RecvTimeoutError::Timeout) => done.load(Ordering::SeqCst).then_some(BridgeEnd::Done),
    }
}


/// The bridge thread: waits for a stop and hands it to the runtime through the one-shot, or ends when the body is done.
pub fn run_bridge(stops: &Receiver<StopReason>, done: &AtomicBool, notify: oneshot::Sender<()>) -> Option<BridgeEnd> {
    let ended = (0..MAX_BRIDGE_POLLS).find_map(|_| bridge_step(stops, done));
    if ended == Some(BridgeEnd::Stop) && notify.send(()).is_err() {
        warn!("the stop arrived after the rounds ended");
    }
    ended
}


/// The interrupt wait the rounds use: it resolves when the bridge forwards the stop.
pub fn stop_wait(notified: oneshot::Receiver<()>) -> InterruptWait {
    Box::pin(async move { notified.await.map_err(|_| std::io::Error::other("the stop bridge ended without a stop")) })
}


/// What the service has before it runs: the paths, the judged state directory (held) and the log's gauge.
pub struct Prepared {
    pub state_dir: PathBuf,
    pub spool: PathBuf,
    pub judged: JudgedDirectory,
    pub gauge: Arc<LogGauge>,
    pub lock: File,
}


/// Arguments, then the state directory judged, then the log opened inside it; nothing is written before the directory is judged.
pub fn prepare(arguments: &[String], config: &ServiceConfig) -> Result<Prepared, ServeError> {
    let (state_dir, spool) = match parse_mode(arguments)? {
        Mode::Service { state_dir, spool } => Ok((state_dir, spool)),
        Mode::Console { .. } | Mode::Install { .. } | Mode::Isolation { .. } | Mode::ConsentPrompt { .. } => Err(ServeError::Usage),
    }?;
    (config.location)()?;
    let judged = judged_state_directory(&state_dir).map_err(StartError::StateDir)?;
    let lock = take_lock_with(&lock_path(&state_dir), config.confirm.lock, try_lock_exclusive).map_err(StartError::Lock)?;
    let mut spool_line =
        |kind: OwnLine, fields: Map<String, Value>| append_state_line(&spool, own_line(kind, run_stamp((config.confirm.now)()), fields));
    match start_gate(&config.confirm, &state_dir, &mut spool_line) {
        Gate::Restart => Err(ServeError::UpdateRestart),
        Gate::Go => Ok(()),
    }?;
    let gauge = (config.install_log)(&judged, config.judge, MAX_LOG_BYTES)?;
    Ok(Prepared {
        state_dir,
        spool,
        judged,
        gauge,
        lock,
    })
}


/// The rounds on a runtime of their own, with the bridge thread forwarding the stop; the runtime ends within the stop budget.
pub fn run_prepared(prepared: Prepared, stops: Receiver<StopReason>, hooks: &Hooks<'_>, config: &ServiceConfig) -> Result<(), ServeError> {
    let Prepared {
        state_dir,
        spool,
        judged: _judged,
        gauge,
        lock,
    } = prepared;
    let runtime = (config.build_runtime)().map_err(ServeError::Runtime)?;
    let (notify, notified) = oneshot::channel::<()>();
    let done = Arc::new(AtomicBool::new(false));
    let job = BridgeJob {
        stops,
        done: Arc::clone(&done),
        notify,
    };
    let bridge = (config.spawn_bridge)(job).map_err(ServeError::Runtime)?;
    let result = runtime.block_on(start_with(
        &state_dir,
        &spool,
        config.max_rounds,
        (config.run_fn, config.pace, config.judge),
        (stop_wait(notified), hooks, Some(gauge), config.session, Some(lock)),
        (config.stage, config.metrics, config.deploy),
    ));
    done.store(true, Ordering::SeqCst);
    join_bridge(bridge);
    runtime.shutdown_timeout(stop_budget());
    result
}


/// The whole service body; returns the exit code the Service Control Manager shows. A failure is logged once the log exists.
pub fn service_run(arguments: &[String], stops: Receiver<StopReason>, hooks: &Hooks<'_>, config: &ServiceConfig) -> u32 {
    let result = match prepare(arguments, config) {
        Ok(prepared) => run_prepared(prepared, stops, hooks, config),
        Err(refused) => Err(refused),
    };
    if let Err(failure) = &result {
        let line = error_line(failure);
        error!(line, "the service stopped with an error");
    }
    service_exit_code(&result)
}


#[cfg(windows)]
pub fn service_body(mut control: sys_windows::types::ServiceControl) -> u32 {
    let (_unused_sender, unused_receiver) = std::sync::mpsc::channel::<StopReason>();
    let stops = std::mem::replace(&mut control.stops, unused_receiver);
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let running = || sys_windows::service_native::report_running(&control).map_err(ServeError::Service);
    let stopping = || sys_windows::service_native::report_stopping(&control).map_err(ServeError::Service);
    service_run(
        &arguments,
        stops,
        &Hooks {
            running: &running,
            stopping: &stopping,
        },
        &PRODUCTION,
    )
}


/// Hands the process to the Service Control Manager; returns when the service is STOPPED.
#[cfg(windows)]
pub fn run_service_mode() -> Result<(), ServeError> {
    sys_windows::service_native::run_service(SERVICE_NAME, service_body, stop_budget()).map_err(ServeError::Service)
}


#[cfg(not(windows))]
pub fn run_service_mode() -> Result<(), ServeError> {
    Err(ServeError::ServiceUnavailable)
}
