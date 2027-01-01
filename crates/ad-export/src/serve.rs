//! The service: signals armed before the first read, the start checks, then one round every interval until a stop.

use crate::audit::{Audit, DECLARED_KEYS};
use crate::child::child_main;
use crate::credential::settings_sops;
use crate::error::ServiceError;
use crate::heartbeat::{conclude_round, prepare_heartbeat, start_pulse};
use crate::isolate::{check_programs, default_isolation_from, CHILD_ARGUMENT};
use crate::reload::{first_then_file, fresh_salt, load_served, reload_context, served_state, start_only_of, subscriber, Served};
use crate::round::{run_round, Context, Round, REAL_ROUND_STEPS};
use crate::settings::AdExportSettings;
use crate::types::{Classes, ClockFn, EngineCell, LiveFn, WaitFn};
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_config::reload::{begin_stop, current_config, open_engine, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::signal::{early_signals, spawn_named, start_reload_thread, stop_signals};
use core_config::sops_run::SopsRun;
use rustix::process::geteuid;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::{Handle, Signals};
use std::fs::File;
use std::io::{self, stderr, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};
use tracing::{error, info, warn};


pub const MAX_ROUNDS: u64 = 1_000_000_000;


pub const EXIT_OK: u8 = 0;


pub const EXIT_FAILED: u8 = 1;


pub const EXIT_USAGE: u8 = 2;


/// The stop flag and the channel that wakes the interval wait; dropping it closes the signal stream and joins its thread.
pub struct Listener {
    pub engine: EngineCell,
    pub stop: Arc<AtomicBool>,
    pub arrivals: Receiver<()>,
    pub handle: Handle,
    pub worker: Option<JoinHandle<()>>,
}


impl Drop for Listener {
    fn drop(&mut self) {
        self.handle.close();
        self.worker.take().into_iter().for_each(|worker| {
            if worker.join().is_err() {
                error!("the signal thread panicked");
            }
        });
    }
}


/// What the process runs on: the running executable, the euid test and the SOPS program; production passes the real ones.
pub struct Environment {
    pub current: io::Result<PathBuf>,
    pub euid: fn() -> u32,
    pub sops: SopsRun,
}


/// What `serve` waits with: the wait and the clock.
pub struct Control<'a> {
    pub wait: &'a WaitFn<'a>,
    pub clock: &'a ClockFn<'a>,
}


/// The first SIGTERM or SIGINT stops the service and calls `begin`, a later one is logged and ignored.
pub fn on_stop_signal(stop: &AtomicBool, notify: &Sender<()>, begin: &dyn Fn()) {
    if stop.swap(true, Ordering::SeqCst) {
        warn!("stop already in progress, the round in flight runs to its end");
    } else {
        info!("stop requested, the tenant in flight finishes");
        begin();
        if notify.send(()).is_err() {
            warn!("the stop wait is gone");
        }
    }
}


/// Registers SIGTERM and SIGINT now; the thread that reads them ends when the `Listener` is dropped.
pub fn install_signals() -> io::Result<Listener> {
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    let handle = signals.handle();
    let stop = Arc::new(AtomicBool::new(false));
    let engine = EngineCell::default();
    let (sender, arrivals) = channel();
    let flag = Arc::clone(&stop);
    let cell = Arc::clone(&engine);
    let begin = move || cell.get().iter().for_each(|started| begin_stop(started));
    let worker = thread::spawn(move || signals.forever().for_each(|_signal| on_stop_signal(&flag, &sender, &begin)));
    Ok(Listener {
        engine,
        stop,
        arrivals,
        handle,
        worker: Some(worker),
    })
}


/// Hands the engine to the signal thread; a stop that came first is passed on here, so no order loses it.
pub fn attach_engine(listener: &Listener, engine: &Arc<ReloadEngine<Served>>) {
    if listener.engine.set(Arc::clone(engine)).is_err() {
        warn!("the reload engine was attached twice");
    }
    if stopped(listener) {
        begin_stop(engine);
    }
}


pub fn stopped(listener: &Listener) -> bool {
    listener.stop.load(Ordering::SeqCst)
}


/// Waits at most `limit` and answers at once when a stop was requested.
pub fn wait_for_stop(listener: &Listener, limit: Duration) -> bool {
    stopped(listener) || listener.arrivals.recv_timeout(limit).is_ok()
}


/// The interval minus what the round took, never below zero.
pub fn remaining_wait(settings: &AdExportSettings, spent: Duration) -> Duration {
    Duration::from_secs(settings.interval_seconds).saturating_sub(spent)
}


/// At most `rounds` rounds, each on the settings `live` gives when it starts and keeps to its end: each round, then the wait for the rest of the interval; the answer is the number of rounds run.
pub fn serve(round: &Round, control: &Control, live: &LiveFn, rounds: u64) -> u64 {
    let mut classes = Classes::new();
    let mut pulse = start_pulse();
    let mut done = 0;
    let mut finished = (round.stop)();
    while !finished && done < rounds.min(MAX_ROUNDS) {
        let started = (control.clock)();
        let served = live();
        let summary = run_round(
            &Round {
                settings: &served.settings,
                ..*round
            },
            &mut classes,
        );
        pulse = conclude_round(pulse, &served.settings, summary, SystemTime::now());
        done += 1;
        let spent = (control.clock)().saturating_sub(started);
        finished = (control.wait)(remaining_wait(&served.settings, spent));
    }
    done
}


pub fn settings_argument(arguments: &[String]) -> Result<&String, ServiceError> {
    match arguments {
        [file] => Ok(file),
        _ => Err(ServiceError::Usage),
    }
}


/// The engine over the settings read at start; the audit of a reload goes to the same log.
pub fn start_engine(first: Served, path: &Path, log: &Arc<AuditLog<File>>) -> Result<Arc<ReloadEngine<Served>>, ServiceError> {
    let start = start_only_of(&first.settings);
    let owned = Arc::clone(log);
    open_engine(
        first_then_file(first, path.to_path_buf()),
        served_state,
        vec![subscriber(start)],
        Box::new(move |entry| append_declared(&owned, entry, &RELOAD_DECLARED_KEYS)),
        reload_context(),
    )
    .map(Arc::new)
    .map_err(ServiceError::Settings)
}


/// The checks before the first round, then the rounds with the real secret, search and write; SIGHUP reloads the settings.
pub fn serve_file(path: &Path, environment: Environment) -> Result<(), ServiceError> {
    ((environment.euid)() != 0).then_some(()).ok_or(ServiceError::Root)?;
    let listener = install_signals().map_err(ServiceError::Signals)?;
    let early = early_signals().map_err(ServiceError::Signals)?;
    let isolation = default_isolation_from(environment.current).or(Err(ServiceError::ProgramRefused))?;
    check_programs(&isolation).or(Err(ServiceError::ProgramRefused))?;
    let first = load_served(path, fresh_salt()?)?;
    let log = Arc::new(open_file_log(Path::new(&first.settings.audit_file)).map_err(ServiceError::Audit)?);
    prepare_heartbeat(&first.settings, path)?;
    let sops = settings_sops(&first.settings, Arc::new(AtomicUsize::new(0)));
    let engine = start_engine(first, path, &log)?;
    attach_engine(&listener, &engine);
    let reloader = start_reload_thread(early.reload, Arc::clone(&engine), spawn_named).map_err(ServiceError::Signals)?;
    let started = Instant::now();
    let context = Context {
        isolation,
        sops,
        run: environment.sops,
    };
    let append = |entry| append_declared(&log, entry, &DECLARED_KEYS);
    let failures = AtomicU64::new(0);
    let audit = Audit {
        append: &append,
        failures: &failures,
    };
    let stop = || stopped(&listener);
    let wait = |limit| wait_for_stop(&listener, limit);
    let clock = || started.elapsed();
    let live = || current_config(&engine);
    let template = live();
    let round = Round {
        settings: &template.settings,
        settings_file: path,
        euid: geteuid().as_raw(),
        steps: &REAL_ROUND_STEPS,
        context: &context,
        stop: &stop,
        audit: &audit,
    };
    let count = template.settings.tenants.len();
    info!(count, "serving");
    serve(&round, &Control { wait: &wait, clock: &clock }, &live, MAX_ROUNDS);
    stop_signals(reloader).then_some(()).ok_or(ServiceError::ReloadThread)
}


/// The binary's logic: the child argument first, otherwise exactly `<settings.yaml>`.
pub fn run_service(arguments: &[String], streams: (&mut dyn Read, &mut dyn Write), environment: Environment) -> Result<u8, ServiceError> {
    if arguments.first().map(String::as_str) == Some(CHILD_ARGUMENT) {
        let (input, output) = streams;
        Ok(child_main(input, output))
    } else {
        let file = settings_argument(arguments)?;
        serve_file(Path::new(file), environment).map(|()| EXIT_OK)
    }
}


pub fn start_logging() -> Result<(), ServiceError> {
    let subscriber = tracing_subscriber::fmt().with_writer(stderr).with_ansi(false).finish();
    tracing::subscriber::set_global_default(subscriber).or(Err(ServiceError::Logging))
}


/// The exit code: 0 after a stop, 2 for a bad command line, 1 for anything else (the reason is logged).
pub fn main_code(
    arguments: &[String],
    streams: (&mut dyn Read, &mut dyn Write),
    environment: Environment,
    init: fn() -> Result<(), ServiceError>,
) -> u8 {
    match init().and_then(|()| run_service(arguments, streams, environment)) {
        Ok(code) => code,
        Err(ServiceError::Usage) => {
            error!("usage: ostyr-ad-export <settings.yaml>");
            EXIT_USAGE
        }
        Err(failure) => {
            let reason = failure.to_string();
            error!(reason, "the exporter stopped");
            EXIT_FAILED
        }
    }
}
