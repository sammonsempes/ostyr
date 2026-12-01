//! The service mode: the bridge from the Service Control Manager's stop to the rounds, the stop budget and the exit code.

use crate::agent_log::{install_agent_log, LogGauge, MAX_LOG_BYTES};
use crate::model::LOCK_ATTEMPTS;
use crate::run::run_process;
use crate::serve::{
    error_line, exit_number, judged_state_directory, parse_mode, seconds, start_with, Hooks, JudgedDirectory, Mode, ServeError, StartError,
    EXIT_LOG_REFUSED, MAX_ROUNDS,
};
use crate::types::{BuildRuntimeFn, InstallLogFn, InterruptWait, Pace, RunFn, SharedGauge, SpawnBridgeFn};
use agent_channel::spool::{SPOOL_LOCK_PAUSE, SPOOL_REOPEN_ROUNDS};
use agent_channel::spool_dirs::platform_entries_judge;
use agent_channel::types::EntriesJudge;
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


/// One spool write with its fsync, or one cursor save.
pub const FILE_WRITE_SECONDS: u64 = 5;


/// How long a stop may stay pending, the figure `run_service` and the runtime shutdown use; `computed_stop_budget` recomputes it.
pub const MAX_STOP_PENDING_MILLIS: u64 = 305_000;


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
}


/// What the bridge thread runs on: the stop receiver, the end-of-body flag, the log gauge and the one-shot that carries the stop.
pub struct BridgeJob {
    pub stops: Receiver<StopReason>,
    pub done: Arc<AtomicBool>,
    pub gauge: SharedGauge,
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
};


pub fn new_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()
}


pub fn spawn_bridge_thread(job: BridgeJob) -> std::io::Result<JoinHandle<Option<BridgeEnd>>> {
    std::thread::Builder::new()
        .name(BRIDGE_THREAD.to_owned())
        .spawn(move || run_bridge(&job.stops, &job.done, &job.gauge, job.notify))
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


/// Kill and reap one child, then the appends a stop can still make, each with its whole spool lock budget and one write.
pub fn computed_stop_budget() -> Duration {
    let lock_budget = SPOOL_LOCK_PAUSE * (SPOOL_REOPEN_ROUNDS * LOCK_ATTEMPTS);
    Duration::from_secs(KILL_AND_REAP_SECONDS) + (lock_budget + Duration::from_secs(FILE_WRITE_SECONDS)) * STOP_APPENDS
}


/// The process exit number, or `EXIT_LOG_REFUSED` when the service ended cleanly but the log lost events.
pub fn service_exit_code(result: &Result<(), ServeError>, lost: u64) -> u32 {
    let number = exit_number(result);
    u32::from(if number == 0 && lost > 0 { EXIT_LOG_REFUSED } else { number })
}


/// One look: a stop request (or the sender gone) or a lost log event is a stop, the end of the body ends the bridge.
pub fn bridge_step(stops: &Receiver<StopReason>, done: &AtomicBool, gauge: &LogGauge) -> Option<BridgeEnd> {
    match stops.recv_timeout(BRIDGE_POLL) {
        Ok(_) | Err(RecvTimeoutError::Disconnected) => Some(BridgeEnd::Stop),
        Err(RecvTimeoutError::Timeout) => {
            if done.load(Ordering::SeqCst) {
                Some(BridgeEnd::Done)
            } else {
                (gauge.lost.load(Ordering::SeqCst) > 0).then_some(BridgeEnd::Stop)
            }
        }
    }
}


/// The bridge thread: waits for a stop and hands it to the runtime through the one-shot, or ends when the body is done.
pub fn run_bridge(stops: &Receiver<StopReason>, done: &AtomicBool, gauge: &LogGauge, notify: oneshot::Sender<()>) -> Option<BridgeEnd> {
    let ended = (0..MAX_BRIDGE_POLLS).find_map(|_| bridge_step(stops, done, gauge));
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
}


/// Arguments, then the state directory judged, then the log opened inside it; nothing is written before the directory is judged.
pub fn prepare(arguments: &[String], config: &ServiceConfig) -> Result<Prepared, ServeError> {
    let (state_dir, spool) = match parse_mode(arguments)? {
        Mode::Service { state_dir, spool } => Ok((state_dir, spool)),
        Mode::Console { .. } => Err(ServeError::Usage),
    }?;
    let judged = judged_state_directory(&state_dir).map_err(StartError::StateDir)?;
    let gauge = (config.install_log)(&judged, config.judge, MAX_LOG_BYTES)?;
    Ok(Prepared {
        state_dir,
        spool,
        judged,
        gauge,
    })
}


/// The rounds on a runtime of their own, with the bridge thread forwarding the stop; the runtime ends within the stop budget.
pub fn run_prepared(prepared: &Prepared, stops: Receiver<StopReason>, hooks: &Hooks<'_>, config: &ServiceConfig) -> Result<(), ServeError> {
    let runtime = (config.build_runtime)().map_err(ServeError::Runtime)?;
    let (notify, notified) = oneshot::channel::<()>();
    let done = Arc::new(AtomicBool::new(false));
    let job = BridgeJob {
        stops,
        done: Arc::clone(&done),
        gauge: Arc::clone(&prepared.gauge),
        notify,
    };
    let bridge = (config.spawn_bridge)(job).map_err(ServeError::Runtime)?;
    let result = runtime.block_on(start_with(
        &prepared.state_dir,
        &prepared.spool,
        config.max_rounds,
        (config.run_fn, config.pace, config.judge),
        stop_wait(notified),
        hooks,
    ));
    done.store(true, Ordering::SeqCst);
    join_bridge(bridge);
    runtime.shutdown_timeout(stop_budget());
    result
}


/// The whole service body; returns the exit code the Service Control Manager shows. A failure is logged once the log exists.
pub fn service_run(arguments: &[String], stops: Receiver<StopReason>, hooks: &Hooks<'_>, config: &ServiceConfig) -> u32 {
    let (result, lost) = match prepare(arguments, config) {
        Ok(prepared) => {
            let result = run_prepared(&prepared, stops, hooks, config);
            (result, prepared.gauge.lost.load(Ordering::SeqCst))
        }
        Err(refused) => (Err(refused), 0),
    };
    if let Err(failure) = &result {
        let line = error_line(failure);
        error!(line, "the service stopped with an error");
    }
    if lost > 0 {
        error!(lost, "the log lost events, the service stops");
    }
    service_exit_code(&result, lost)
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
