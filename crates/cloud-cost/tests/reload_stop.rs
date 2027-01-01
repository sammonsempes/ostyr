#![cfg(unix)]


#[path = "common/logging.rs"]
mod logging;
#[path = "common/rig.rs"]
mod rig_support;
#[path = "common/types.rs"]
mod types;


use cloud_cost::serve::{early_reload, keep_reloads, stop_reloads, Reloads, PRODUCTION_SPAWN};
use cloud_cost::service::{load_service, open_live, LiveConfig};
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_config::reload::{current_config, ReloadEngine};
use core_config::signal::SignalGuard;
use core_config::types::SharedAuditFn;
use logging::captured;
use rig_support::{at, put, rig, Rig};
use signal_hook::iterator::Signals;
use signal_hook::low_level::raise;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use types::TestResult;


const HANG_GUARD: Duration = Duration::from_secs(30);


const SETTLE: Duration = Duration::from_millis(500);


const POLLS: usize = 600;


const POLL: Duration = Duration::from_millis(50);


const ENDPOINT: &str = "http://127.0.0.1:9";


const INTERVAL: u64 = 60;


const NEW_BUDGET: &str =
    "budgets:\n  - name: cloud\n    scope: all\n    monthly: 200\n    currency: USD\n    thresholds: [50]\n    daily_change: {factor: 2, min_amount: 0}\n";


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
            .map_err(|_poisoned| AuditError::LogPoisoned)?
            .send(())
            .map_err(|_closed| AuditError::LogPoisoned)?;
        release_slot
            .lock()
            .map_err(|_poisoned| AuditError::LogPoisoned)?
            .recv_timeout(HANG_GUARD)
            .map_err(|_late| AuditError::LogPoisoned)?;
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


fn engine_with(site: &Rig, audit: Box<SharedAuditFn>) -> Result<ReloadEngine<LiveConfig>, Box<dyn std::error::Error>> {
    let service = at(site, "service.yaml");
    let baseline = load_service(&service)?;
    Ok(open_live(&service, baseline, audit)?)
}


fn wait_until(condition: impl Fn() -> bool) -> bool {
    (0..POLLS).any(|_poll| {
        condition() || {
            thread::sleep(POLL);
            false
        }
    })
}


fn monthly_of(engine: &ReloadEngine<LiveConfig>) -> Option<String> {
    current_config(engine).budgets.budgets.first().map(|budget| budget.monthly.to_string())
}


#[test]
fn a_hangup_queued_before_the_engine_exists_is_handled_after_it_and_the_stop_waits_for_the_reload() -> TestResult {
    logging::anchor();
    let site = rig(ENDPOINT, ENDPOINT, INTERVAL)?;
    let Gate {
        audit,
        entered,
        release,
        audited,
    } = gated_audit();
    let early = early_reload()?;
    let engine = Arc::new(engine_with(&site, audit)?);
    assert_eq!(monthly_of(&engine).as_deref(), Some("100"));
    put(&site, "budgets.yaml", NEW_BUDGET)?;
    raise(signal_hook::consts::SIGHUP)?;
    let watch_stopped = Arc::new(AtomicBool::new(false));
    let watch_flag = Arc::clone(&watch_stopped);
    let reloads = keep_reloads(
        early,
        &engine,
        PRODUCTION_SPAWN,
        Box::new(move || watch_flag.store(true, Ordering::SeqCst)),
    )?;
    entered.recv_timeout(HANG_GUARD)?;
    let stopped = Arc::new(AtomicBool::new(false));
    let stopped_flag = Arc::clone(&stopped);
    let engine_in_stop = Arc::clone(&engine);
    let stopper = thread::spawn(move || {
        let joined = stop_reloads(reloads, &engine_in_stop);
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
    assert_eq!(monthly_of(&engine).as_deref(), Some("200"));
    assert!(stopper.join().map_err(|_panic| io::Error::other("stopper panicked"))?);
    Ok(())
}


#[test]
fn a_reload_thread_that_panicked_is_reported_by_the_stop() -> TestResult {
    logging::anchor();
    let site = rig(ENDPOINT, ENDPOINT, INTERVAL)?;
    let Gate { audit, .. } = gated_audit();
    let engine = engine_with(&site, audit)?;
    let stream = Signals::new([signal_hook::consts::SIGHUP])?;
    let handle = stream.handle();
    let thread = thread::spawn(|| std::panic::resume_unwind(Box::new("test")));
    let guard = SignalGuard {
        handle,
        thread: Some(thread),
        in_flight: Arc::default(),
        drop_join_polls: 0,
    };
    let reloads = Reloads {
        guard,
        stop_watch: Box::new(|| ()),
    };
    let (joined, text) = captured(|| stop_reloads(reloads, &engine));
    assert!(!joined);
    assert!(text.contains("reload sources stopped"));
    Ok(())
}
