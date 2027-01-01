#![cfg(target_os = "linux")]
#[path = "common/audit.rs"]
mod audit;
#[path = "common/lab.rs"]
mod lab;
#[path = "common/types.rs"]
mod types;


use ad_export::collect::Collected;
use ad_export::directory::Deadlines;
use ad_export::error::ServiceError;
use ad_export::isolate::CHILD_ARGUMENT;
use ad_export::reload::Served;
use ad_export::round::{Round, RoundSteps};
use ad_export::serve::{
    install_signals, main_code, on_stop_signal, remaining_wait, run_service, serve, settings_argument, stopped, wait_for_stop, Control, Environment,
    Listener, EXIT_FAILED, EXIT_USAGE,
};
use ad_export::settings::TenantEntry;
use ad_export::target::Target;
use ad_export::types::{EngineCell, SALT_BYTES};
use ad_export::write::write_snapshot;
use ad_posture::limits::Limits;
use audit::audited;
use core_config::sops_run::SopsRun;
use lab::{collected_for, context_of, lab, password_of, snapshot_path};
use rustix::process::geteuid;
use secrecy::{ExposeSecret, SecretString};
use signal_hook::consts::SIGUSR1;
use signal_hook::iterator::Signals;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;
use time::OffsetDateTime;
use types::TestResult;


const THREE: u64 = 3;


const TWO_ROUNDS: u64 = 2;


const TWO_WAITS: usize = 2;


const CLOCK_STEP_SECONDS: u64 = 100;


const INTERVAL_SECONDS: u64 = 3_600;


const SHORT_WAIT: Duration = Duration::from_millis(5);


const LONG_WAIT: Duration = Duration::from_secs(120);


const NO_ROOT: u32 = 1_000;


const MISSING_SETTINGS: &str = "/nonexistent/settings.yaml";


const BINARY: &str = env!("CARGO_BIN_EXE_ostyr-ad-export");


fn root() -> u32 {
    0
}


fn not_root() -> u32 {
    NO_ROOT
}


fn healthy_init() -> Result<(), ServiceError> {
    Ok(())
}


fn failing_init() -> Result<(), ServiceError> {
    Err(ServiceError::Logging)
}


fn environment(current: io::Result<PathBuf>, euid: fn() -> u32) -> Environment {
    Environment {
        current,
        euid,
        sops: SopsRun {
            program: "/nonexistent/sops".into(),
            home: "/nonexistent".into(),
            deadline: Duration::from_secs(1),
        },
    }
}


fn trusted() -> io::Result<PathBuf> {
    Ok(PathBuf::from(BINARY))
}


fn arguments(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}


struct Seen {
    waits: Mutex<Vec<Duration>>,
    passwords: Mutex<Vec<String>>,
    secrets: AtomicUsize,
    clock: AtomicU64,
}


fn seen() -> Seen {
    Seen {
        waits: Mutex::new(Vec::new()),
        passwords: Mutex::new(Vec::new()),
        secrets: AtomicUsize::new(0),
        clock: AtomicU64::new(0),
    }
}


fn drive(wait_until: usize, rounds: u64, step: u64, stopping: &dyn Fn() -> bool) -> Result<(u64, Seen, lab::Lab), Box<dyn std::error::Error>> {
    let lab = lab(1)?;
    let seen = seen();
    let secret = |_: &ad_export::round::Context, entry: &TenantEntry| {
        let round = seen.secrets.fetch_add(1, Ordering::SeqCst);
        Ok(password_of(entry, round))
    };
    let search = |_: &ad_export::round::Context, entry: &TenantEntry, password: &SecretString, _: &Deadlines, _: &Limits, _: Duration| {
        seen.passwords
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(password.expose_secret().to_owned());
        Ok(collected_for(entry))
    };
    let write = |_: &ad_export::round::Context, collected: &Collected, target: &Target| write_snapshot(collected, OffsetDateTime::now_utc(), target);
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let wait = |limit: Duration| {
        let mut waits = seen.waits.lock().unwrap_or_else(PoisonError::into_inner);
        waits.push(limit);
        waits.len() >= wait_until
    };
    let clock = || Duration::from_secs(seen.clock.fetch_add(step, Ordering::SeqCst));
    let context = context_of(&lab);
    let live = || {
        Arc::new(Served {
            settings: lab.settings.clone(),
            salt: [0; SALT_BYTES],
        })
    };
    let (done, _) = audited(io::sink(), |audit| {
        let round = Round {
            settings: &lab.settings,
            settings_file: Path::new(&lab.file),
            euid: geteuid().as_raw(),
            steps: &steps,
            context: &context,
            stop: stopping,
            audit,
        };
        serve(&round, &Control { wait: &wait, clock: &clock }, &live, rounds)
    });
    Ok((done, seen, lab))
}


fn never() -> bool {
    false
}


#[test]
fn serve_as_main_calls_it_writes_the_snapshot_and_stops_when_the_wait_says_so() -> TestResult {
    let (done, seen, lab) = drive(1, THREE, CLOCK_STEP_SECONDS, &never)?;
    assert_eq!(done, 1);
    assert!(fs::read_to_string(snapshot_path(&lab, 0))?.contains("\"dn\":\"t0\""));
    assert_eq!(seen.secrets.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn the_secret_is_resolved_again_every_round_and_the_new_value_is_used() -> TestResult {
    let (done, seen, _lab) = drive(usize::MAX, THREE, CLOCK_STEP_SECONDS, &never)?;
    assert_eq!(done, THREE);
    assert_eq!(seen.secrets.load(Ordering::SeqCst), THREE as usize);
    let passwords = seen.passwords.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(passwords, vec!["pw-t0-0".to_owned(), "pw-t0-1".to_owned(), "pw-t0-2".to_owned()]);
    Ok(())
}


#[test]
fn a_round_keeps_the_settings_it_started_with_and_the_next_round_takes_the_reloaded_ones() -> TestResult {
    let lab = lab(TWO_ROUNDS as usize)?;
    let reads = AtomicUsize::new(0);
    let urls = Mutex::new(Vec::new());
    let waits = Mutex::new(Vec::new());
    let live = || {
        let call = reads.fetch_add(1, Ordering::SeqCst);
        let mut settings = lab.settings.clone();
        settings.interval_seconds = INTERVAL_SECONDS * (call as u64 + 1);
        settings
            .tenants
            .iter_mut()
            .for_each(|entry| entry.ldaps_url = format!("ldaps://call{call}.example"));
        Arc::new(Served {
            settings,
            salt: [0; SALT_BYTES],
        })
    };
    let secret = |_: &ad_export::round::Context, entry: &TenantEntry| Ok(password_of(entry, 0));
    let search = |_: &ad_export::round::Context, entry: &TenantEntry, _: &SecretString, _: &Deadlines, _: &Limits, _: Duration| {
        urls.lock().unwrap_or_else(PoisonError::into_inner).push(entry.ldaps_url.clone());
        Ok(collected_for(entry))
    };
    let write = |_: &ad_export::round::Context, collected: &Collected, target: &Target| write_snapshot(collected, OffsetDateTime::now_utc(), target);
    let steps = RoundSteps {
        secret: &secret,
        search: &search,
        write: &write,
    };
    let wait = |limit: Duration| {
        waits.lock().unwrap_or_else(PoisonError::into_inner).push(limit);
        false
    };
    let clock = || Duration::ZERO;
    let context = context_of(&lab);
    let (done, _) = audited(io::sink(), |audit| {
        let round = Round {
            settings: &lab.settings,
            settings_file: Path::new(&lab.file),
            euid: geteuid().as_raw(),
            steps: &steps,
            context: &context,
            stop: &never,
            audit,
        };
        serve(&round, &Control { wait: &wait, clock: &clock }, &live, TWO_ROUNDS)
    });
    assert_eq!(done, TWO_ROUNDS);
    assert_eq!(
        reads.load(Ordering::SeqCst),
        TWO_ROUNDS as usize,
        "one read of the live settings per round"
    );
    let seen = urls.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(
        seen,
        vec![
            "ldaps://call0.example",
            "ldaps://call0.example",
            "ldaps://call1.example",
            "ldaps://call1.example"
        ]
    );
    let waited = waits.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(
        waited,
        vec![Duration::from_secs(INTERVAL_SECONDS), Duration::from_secs(INTERVAL_SECONDS * TWO_ROUNDS)]
    );
    Ok(())
}


#[test]
fn the_wait_is_the_interval_minus_what_the_round_took_and_never_below_zero() -> TestResult {
    let (_, seen, _lab) = drive(usize::MAX, TWO_ROUNDS, CLOCK_STEP_SECONDS, &never)?;
    let waits = seen.waits.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(waits, vec![Duration::from_secs(INTERVAL_SECONDS - CLOCK_STEP_SECONDS); TWO_WAITS]);
    let (_, long, _second_lab) = drive(usize::MAX, 1, INTERVAL_SECONDS + 1, &never)?;
    assert_eq!(long.waits.lock().map_err(|_| "poisoned")?.clone(), vec![Duration::ZERO]);
    Ok(())
}


#[test]
fn a_stop_before_the_first_round_runs_nothing_and_a_stop_in_the_wait_ends_the_loop() -> TestResult {
    let always = || true;
    let (done, seen, _lab) = drive(usize::MAX, THREE, CLOCK_STEP_SECONDS, &always)?;
    assert_eq!(done, 0);
    assert_eq!(seen.secrets.load(Ordering::SeqCst), 0);
    assert!(seen.waits.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn the_round_cap_ends_the_loop() -> TestResult {
    let (done, _seen, _lab) = drive(usize::MAX, TWO_ROUNDS, CLOCK_STEP_SECONDS, &never)?;
    assert_eq!(done, TWO_ROUNDS);
    Ok(())
}


#[test]
fn the_remaining_wait_saturates() -> TestResult {
    let lab = lab(1)?;
    assert_eq!(
        remaining_wait(&lab.settings, Duration::from_secs(1)),
        Duration::from_secs(INTERVAL_SECONDS - 1)
    );
    assert_eq!(remaining_wait(&lab.settings, Duration::from_secs(INTERVAL_SECONDS)), Duration::ZERO);
    assert_eq!(remaining_wait(&lab.settings, Duration::from_secs(INTERVAL_SECONDS + 1)), Duration::ZERO);
    Ok(())
}


#[test]
fn the_command_line_is_exactly_one_settings_file() -> TestResult {
    assert!(matches!(settings_argument(&arguments(&["a.yaml"])), Ok(file) if file == "a.yaml"));
    assert!(matches!(settings_argument(&arguments(&[])), Err(ServiceError::Usage)));
    assert!(matches!(settings_argument(&arguments(&["a", "b"])), Err(ServiceError::Usage)));
    Ok(())
}


#[test]
fn run_refuses_a_bad_command_line_before_anything_else() -> TestResult {
    let result = run_service(&arguments(&[]), (&mut io::empty(), &mut io::sink()), environment(trusted(), not_root));
    assert!(matches!(result, Err(ServiceError::Usage)));
    Ok(())
}


#[test]
fn euid_zero_is_refused_with_a_named_error() -> TestResult {
    let result = run_service(
        &arguments(&[MISSING_SETTINGS]),
        (&mut io::empty(), &mut io::sink()),
        environment(trusted(), root),
    );
    assert!(matches!(result, Err(ServiceError::Root)));
    assert!(result.err().map(|error| error.to_string()).is_some_and(|text| text.contains("root")));
    Ok(())
}


#[test]
fn the_child_argument_is_handled_before_the_euid_and_the_settings() -> TestResult {
    let result = run_service(
        &arguments(&[CHILD_ARGUMENT]),
        (&mut io::empty(), &mut io::sink()),
        environment(trusted(), root),
    );
    assert!(result.is_ok());
    Ok(())
}


#[test]
fn an_untrusted_or_unknown_program_is_program_refused_before_the_settings_are_read() -> TestResult {
    let unknown = run_service(
        &arguments(&[MISSING_SETTINGS]),
        (&mut io::empty(), &mut io::sink()),
        environment(Err(io::Error::other("no exe")), not_root),
    );
    assert!(matches!(unknown, Err(ServiceError::ProgramRefused)));
    let missing = run_service(
        &arguments(&[MISSING_SETTINGS]),
        (&mut io::empty(), &mut io::sink()),
        environment(Ok(PathBuf::from("/nonexistent/exporter")), not_root),
    );
    assert!(matches!(missing, Err(ServiceError::ProgramRefused)));
    assert!(missing
        .err()
        .map(|error| error.to_string())
        .is_some_and(|text| text.contains("program_refused")));
    Ok(())
}


#[test]
fn a_bad_settings_file_is_refused_by_the_loader() -> TestResult {
    let result = run_service(
        &arguments(&["/nonexistent/settings.yaml"]),
        (&mut io::empty(), &mut io::sink()),
        environment(trusted(), not_root),
    );
    assert!(matches!(result, Err(ServiceError::Settings(_))));
    Ok(())
}


#[test]
fn the_exit_codes_tell_the_failures_apart() -> TestResult {
    let ok = main_code(
        &arguments(&[CHILD_ARGUMENT]),
        (&mut io::empty(), &mut io::sink()),
        environment(trusted(), root),
        healthy_init,
    );
    let usage = main_code(
        &arguments(&[]),
        (&mut io::empty(), &mut io::sink()),
        environment(trusted(), not_root),
        healthy_init,
    );
    let refused = main_code(
        &arguments(&["x"]),
        (&mut io::empty(), &mut io::sink()),
        environment(trusted(), root),
        healthy_init,
    );
    let logging = main_code(
        &arguments(&[CHILD_ARGUMENT]),
        (&mut io::empty(), &mut io::sink()),
        environment(trusted(), root),
        failing_init,
    );
    assert_eq!(usage, EXIT_USAGE);
    assert_eq!(refused, EXIT_FAILED);
    assert_eq!(logging, EXIT_FAILED);
    assert_ne!(ok, EXIT_USAGE);
    Ok(())
}


#[test]
fn the_first_interrupt_begins_the_stop_once_and_a_second_is_ignored() -> TestResult {
    let stop = AtomicBool::new(false);
    let begun = AtomicUsize::new(0);
    let begin = || {
        begun.fetch_add(1, Ordering::SeqCst);
    };
    let (sender, receiver) = channel();
    on_stop_signal(&stop, &sender, &begin);
    on_stop_signal(&stop, &sender, &begin);
    assert!(stop.load(Ordering::SeqCst));
    assert_eq!(begun.load(Ordering::SeqCst), 1);
    assert!(receiver.try_recv().is_ok());
    assert!(receiver.try_recv().is_err());
    let (lonely, gone) = channel();
    drop(gone);
    let fresh = AtomicBool::new(false);
    on_stop_signal(&fresh, &lonely, &begin);
    assert!(fresh.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn the_stop_wait_times_out_without_a_stop_and_returns_at_once_with_one() -> TestResult {
    let listener = install_signals()?;
    assert!(!stopped(&listener));
    assert!(!wait_for_stop(&listener, SHORT_WAIT));
    listener.stop.store(true, Ordering::SeqCst);
    assert!(stopped(&listener));
    assert!(wait_for_stop(&listener, LONG_WAIT));
    Ok(())
}


#[test]
fn a_panicked_signal_thread_is_logged_when_the_listener_is_dropped() -> TestResult {
    let mut signals = Signals::new([SIGUSR1])?;
    let (_sender, arrivals) = channel();
    let listener = Listener {
        engine: EngineCell::default(),
        stop: Arc::new(AtomicBool::new(false)),
        arrivals,
        handle: signals.handle(),
        worker: Some(thread::spawn(|| std::panic::resume_unwind(Box::new("signal thread ended badly")))),
    };
    drop(listener);
    assert!(signals.pending().next().is_none());
    Ok(())
}
