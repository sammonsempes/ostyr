#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_config::reload::{current_config, ReloadEngine};
use core_config::signal::SignalGuard;
use core_config::types::ReloadBody;
use core_config::types::SharedAuditFn;
use signal_hook::iterator::Signals;
use signal_hook::low_level::raise;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use synthetic_checks::serve::{early_reload, keep_signals, load_service, open_live, stop_reloads, LiveConfig, PRODUCTION_SPAWN};
use tempfile::tempdir;
use types::TestResult;


const HANG_GUARD: Duration = Duration::from_secs(30);


const SETTLE: Duration = Duration::from_millis(500);


const TWO_CHECKS: usize = 2;


const POLLS: usize = 600;


const POLL: Duration = Duration::from_millis(50);


const OLD_CHECKS: &str =
    "scope: [127.0.0.0/8]\nchecks:\n  - name: one\n    kind: tcp\n    target: 127.0.0.1:80\n    interval_seconds: 10\n    locations: [paris]\n";


const NEW_CHECKS: &str = "scope: [127.0.0.0/8]\nchecks:\n  - name: one\n    kind: tcp\n    target: 127.0.0.1:80\n    interval_seconds: 10\n    locations: [paris]\n  - name: two\n    kind: tcp\n    target: 127.0.0.1:81\n    interval_seconds: 10\n    locations: [paris]\n";


struct Gate {
    audit: Box<SharedAuditFn>,
    entered: Receiver<()>,
    release: Sender<()>,
    audited: Arc<AtomicBool>,
}


fn gated_audit() -> Gate {
    let (entered_sender, entered) = channel::<()>();
    let (release_sender, release) = channel::<()>();
    let entered_slot = Mutex::new(entered_sender);
    let release_slot = Mutex::new(release);
    let audited = Arc::new(AtomicBool::new(false));
    let audited_in_audit = Arc::clone(&audited);
    let log = genesis_log(io::sink());
    let audit = move |entry| {
        entered_slot
            .lock()
            .map_err(|_| AuditError::LogPoisoned)?
            .send(())
            .map_err(|_| AuditError::LogPoisoned)?;
        release_slot
            .lock()
            .map_err(|_| AuditError::LogPoisoned)?
            .recv_timeout(HANG_GUARD)
            .map_err(|_| AuditError::LogPoisoned)?;
        audited_in_audit.store(true, Ordering::SeqCst);
        append(&log, entry)
    };
    Gate {
        audit: Box::new(audit),
        entered,
        release: release_sender,
        audited,
    }
}


fn engine_with(dir: &Path, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<LiveConfig>, Box<dyn std::error::Error>> {
    fs::write(dir.join("checks.yaml"), OLD_CHECKS)?;
    let service = dir.join("synthetic.yaml");
    fs::write(
        &service,
        format!(
            "tenant: acme\nlocation: paris\nchecks_file: {}\npg_settings: {}\naudit_file: {}\n",
            dir.join("checks.yaml").display(),
            dir.join("pg.yaml").display(),
            dir.join("audit.log").display()
        ),
    )?;
    let baseline = load_service(&service)?;
    Ok(open_live(&service, baseline, audit)?)
}


fn wait_until(condition: impl Fn() -> bool) -> bool {
    (0..POLLS).any(|_| {
        condition() || {
            thread::sleep(POLL);
            false
        }
    })
}


#[test]
fn a_hangup_queued_before_the_engine_exists_is_handled_after_it_and_the_stop_waits_for_the_reload() -> TestResult {
    let dir = tempdir()?;
    let Gate {
        audit,
        entered,
        release,
        audited,
    } = gated_audit();
    let early = early_reload()?;
    let engine = Arc::new(engine_with(dir.path(), audit)?);
    assert_eq!(current_config(&engine).checks.checks.len(), 1);
    fs::write(dir.path().join("checks.yaml"), NEW_CHECKS)?;
    raise(signal_hook::consts::SIGHUP)?;
    let guard = keep_signals(early, &engine, PRODUCTION_SPAWN)?;
    entered.recv_timeout(HANG_GUARD)?;
    let watch_stopped = Arc::new(AtomicBool::new(false));
    let watch_flag = Arc::clone(&watch_stopped);
    let stopped = Arc::new(AtomicBool::new(false));
    let stopped_flag = Arc::clone(&stopped);
    let engine_in_stop = Arc::clone(&engine);
    let stopper = thread::spawn(move || {
        let joined = stop_reloads(Box::new(move || watch_flag.store(true, Ordering::SeqCst)), guard, &engine_in_stop);
        stopped_flag.store(true, Ordering::SeqCst);
        joined
    });
    assert!(wait_until(|| watch_stopped.load(Ordering::SeqCst)));
    thread::sleep(SETTLE);
    assert!(!stopped.load(Ordering::SeqCst));
    assert!(!audited.load(Ordering::SeqCst));
    release.send(())?;
    assert!(wait_until(|| stopped.load(Ordering::SeqCst)));
    assert!(audited.load(Ordering::SeqCst));
    assert_eq!(current_config(&engine).checks.checks.len(), TWO_CHECKS);
    assert!(stopper.join().map_err(|_| io::Error::other("stopper panicked"))?);
    Ok(())
}


#[test]
fn a_reload_thread_that_panicked_is_reported_by_the_stop() -> TestResult {
    let dir = tempdir()?;
    let Gate { audit, .. } = gated_audit();
    let engine = engine_with(dir.path(), audit)?;
    let stream = Signals::new([signal_hook::consts::SIGHUP])?;
    let handle = stream.handle();
    let thread = thread::spawn(|| std::panic::resume_unwind(Box::new("test")));
    let guard = SignalGuard {
        handle,
        thread: Some(thread),
        in_flight: Arc::default(),
        drop_join_polls: 0,
    };
    assert!(!stop_reloads(Box::new(|| ()), guard, &engine));
    Ok(())
}


fn refuse_spawn(_body: ReloadBody) -> io::Result<thread::JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(OS_REFUSAL))
}


const OS_REFUSAL: i32 = 11;


#[test]
fn a_refused_reload_thread_is_an_error_and_leaves_no_handler() -> TestResult {
    let dir = tempdir()?;
    let Gate { audit, .. } = gated_audit();
    let early = early_reload()?;
    let engine = Arc::new(engine_with(dir.path(), audit)?);
    let refused = keep_signals(early, &engine, refuse_spawn).err().ok_or("the refusal was swallowed")?;
    assert_eq!(Arc::strong_count(&engine), 1);
    let rendered = format!("{refused} {refused:?}");
    assert!(!rendered.contains("os error"));
    assert!(!rendered.contains("temporarily"));
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
    Ok(())
}


#[test]
fn the_source_text_no_longer_names_the_panicking_spawn() -> TestResult {
    let source = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/serve.rs"))?;
    assert!(!source.contains(concat!("reload_on", "_stream")));
    Ok(())
}
