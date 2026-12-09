//! The service: signals armed before the first read, the start checks, then one round every interval until a stop.

use crate::audit::{Audit, DECLARED_KEYS};
use crate::child::child_main;
use crate::credential::settings_sops;
use crate::error::ServiceError;
use crate::isolate::{check_programs, default_isolation_from, CHILD_ARGUMENT};
use crate::round::{run_round, Context, Round, REAL_ROUND_STEPS};
use crate::settings::{load_ad_export_settings, AdExportSettings};
use crate::types::{Classes, ClockFn, WaitFn};
use core_audit::log::{append_declared, open_file_log};
use core_config::sops_run::SopsRun;
use rustix::process::geteuid;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::{Handle, Signals};
use std::io::{self, stderr, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};


pub const MAX_ROUNDS: u64 = 1_000_000_000;


pub const EXIT_OK: u8 = 0;


pub const EXIT_FAILED: u8 = 1;


pub const EXIT_USAGE: u8 = 2;


/// The stop flag and the channel that wakes the interval wait; dropping it closes the signal stream and joins its thread.
pub struct Listener {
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


/// SIGHUP is logged and ignored; the first SIGTERM or SIGINT stops the service, a later one is logged and ignored.
pub fn on_signal(signal: i32, stop: &AtomicBool, notify: &Sender<()>) {
    if signal == SIGHUP {
        info!("SIGHUP ignored: the settings are read at start");
    } else if stop.swap(true, Ordering::SeqCst) {
        warn!("stop already in progress, the round in flight runs to its end");
    } else {
        info!("stop requested, the tenant in flight finishes");
        if notify.send(()).is_err() {
            warn!("the stop wait is gone");
        }
    }
}


/// Registers SIGTERM, SIGINT and SIGHUP now; the thread that reads them ends when the `Listener` is dropped.
pub fn install_signals() -> io::Result<Listener> {
    let mut signals = Signals::new([SIGTERM, SIGINT, SIGHUP])?;
    let handle = signals.handle();
    let stop = Arc::new(AtomicBool::new(false));
    let (sender, arrivals) = channel();
    let flag = Arc::clone(&stop);
    let worker = thread::spawn(move || signals.forever().for_each(|signal| on_signal(signal, &flag, &sender)));
    Ok(Listener {
        stop,
        arrivals,
        handle,
        worker: Some(worker),
    })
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


/// At most `rounds` rounds: each round, then the wait for the rest of the interval; the answer is the number of rounds run.
pub fn serve(round: &Round, control: &Control, rounds: u64) -> u64 {
    let mut classes = Classes::new();
    let mut done = 0;
    let mut finished = (round.stop)();
    while !finished && done < rounds.min(MAX_ROUNDS) {
        let started = (control.clock)();
        run_round(round, &mut classes);
        done += 1;
        let spent = (control.clock)().saturating_sub(started);
        finished = (control.wait)(remaining_wait(round.settings, spent));
    }
    done
}


pub fn settings_argument(arguments: &[String]) -> Result<&String, ServiceError> {
    match arguments {
        [file] => Ok(file),
        _ => Err(ServiceError::Usage),
    }
}


/// The checks before the first round, then the rounds with the real secret, search and write.
pub fn serve_file(path: &Path, environment: Environment) -> Result<(), ServiceError> {
    ((environment.euid)() != 0).then_some(()).ok_or(ServiceError::Root)?;
    let listener = install_signals().map_err(ServiceError::Signals)?;
    let isolation = default_isolation_from(environment.current).or(Err(ServiceError::ProgramRefused))?;
    check_programs(&isolation).or(Err(ServiceError::ProgramRefused))?;
    let settings = load_ad_export_settings(path)?;
    let log = open_file_log(Path::new(&settings.audit_file)).map_err(ServiceError::Audit)?;
    let sops = settings_sops(&settings, Arc::new(AtomicUsize::new(0)));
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
    let round = Round {
        settings: &settings,
        settings_file: path,
        euid: geteuid().as_raw(),
        steps: &REAL_ROUND_STEPS,
        context: &context,
        stop: &stop,
        audit: &audit,
    };
    let count = settings.tenants.len();
    info!(count, "serving");
    serve(&round, &Control { wait: &wait, clock: &clock }, MAX_ROUNDS);
    Ok(())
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
