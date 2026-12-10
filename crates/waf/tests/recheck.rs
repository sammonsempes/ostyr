#![cfg(target_os = "linux")]

use core_audit::error::AuditError;
use core_config::reload::{begin_stop, current_config, reload, ReloadEngine, ReloadOutcome};
use core_config::types::SharedAuditFn;
use signal_hook::consts::SIGTERM;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Barrier, LazyLock, Mutex, Once, OnceLock, PoisonError};
use std::thread::{scope, sleep};
use std::time::Duration;
use waf::admin::AdminDirectory;
use waf::apply::{check_settings, load_trusted_settings_file, open_apply_audited_guarded};
use waf::limits::STATUS_NOT_FOUND;
use waf::model::{Applied, CommandStatus, RecheckOutcome, SignalFeed};
use waf::recheck::{classify, reason_of, recheck_once, recheck_step, run_rechecks, tick_source, wait_for_tick};
use waf::serve::{open_sink, path_identity, serve_with_recheck, service_context};
use waf::types::{AuditProbeFn, RunnerFn, StatusFn};


const ONE_ROUTE: &str = "routes:\n  - hosts: [a.example.test]\n    backends: [\"127.0.0.1:9001\"]\n";


const OPEN_DIRECTORY: u32 = 0o755;


const POLL_STEP: Duration = Duration::from_millis(10);


const POLL_ATTEMPTS: usize = 3_000;


const HANG_GUARD: Duration = Duration::from_secs(60);


const CALLS_PER_DELIVERY: usize = 2;


const SLEEPING: &str = ") S";


const STATUS_ODD: u16 = 500;


const SHORT_WAIT: Duration = Duration::from_millis(1);


const TOO_SHORT: u64 = 4;


const SHORTEST: u64 = 5;


const LONGEST: u64 = 300;


const TOO_LONG: u64 = 301;


const CHANGED_RECHECK: u64 = 20;


const FIVE_TICKS: usize = 5;


const TWO: usize = 2;


const THREE: usize = 3;


const TWO_DELIVERIES: usize = 4;


const THREE_DELIVERIES: usize = 6;


const PARAMETER_COUNT: usize = 3;


const LOGGED_COUNTS: [u64; 3] = [1, 2, 4];


const UNLOGGED_COUNT: u64 = 3;


const GROUP_WRITABLE: u32 = 0o777;


const THREE_TICKS: usize = 3;


const MARKER: &str = "RUNNER-FAILURE-MARKER";


struct Fixture {
    dir: tempfile::TempDir,
    settings_file: PathBuf,
    program: PathBuf,
}


struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn anchor() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(io::sink)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        if tracing::subscriber::set_global_default(subscriber).is_err() {
            tracing::debug!("a global subscriber was already set");
        }
    });
}


fn captured<Output>(body: impl FnOnce() -> Output) -> (Output, String) {
    anchor();
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Capture(Arc::clone(&writer)))
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let output = tracing::subscriber::with_default(subscriber, body);
    let text = String::from_utf8_lossy(&buffer.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    (output, text)
}


fn settings_text(dir: &Path, recheck: Option<u64>) -> String {
    let extra = recheck.map_or_else(String::new, |seconds| format!("recheck_seconds: {seconds}\n"));
    format!(
        "routes_file: {0}/routes.yaml\nout_dir: {0}/out\nadmin_socket: {0}/admin/sock\naudit_file: {0}/audit/audit.log\n{extra}",
        dir.display()
    )
}


fn fixture() -> Result<Fixture, Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    fs::write(dir.path().join("routes.yaml"), ONE_ROUTE)?;
    ["out", "admin", "audit"].iter().try_for_each(|name| -> io::Result<()> {
        fs::create_dir(dir.path().join(name))?;
        fs::set_permissions(dir.path().join(name), fs::Permissions::from_mode(OPEN_DIRECTORY))
    })?;
    let program = dir.path().join("fake");
    fs::write(&program, "")?;
    fs::set_permissions(&program, fs::Permissions::from_mode(OPEN_DIRECTORY))?;
    let settings_file = dir.path().join("settings.yaml");
    fs::write(&settings_file, settings_text(dir.path(), None))?;
    Ok(Fixture { dir, settings_file, program })
}


fn read_calls(path: &str) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(failure) if failure.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        other => other,
    }
}


fn fake(_handle: &OwnedFd, path: &Path, arguments: &[String], _deadline: Duration) -> io::Result<CommandStatus> {
    let calls = format!("{}.calls", path.display());
    let before = read_calls(&calls)?;
    fs::write(&calls, format!("{before}{}\n", arguments.join(" ")))?;
    let failing = Path::new(&format!("{}.fail", path.display())).exists();
    if failing {
        Err(io::Error::other(MARKER))
    } else {
        Ok(CommandStatus::Success)
    }
}


fn present(_admin: &AdminDirectory, _id: &str, _deadline: Duration) -> io::Result<u16> {
    Ok(waf::limits::STATUS_OK)
}


fn missing(_admin: &AdminDirectory, _id: &str, _deadline: Duration) -> io::Result<u16> {
    Ok(waf::limits::STATUS_NOT_FOUND)
}


fn odd(_admin: &AdminDirectory, _id: &str, _deadline: Duration) -> io::Result<u16> {
    Ok(STATUS_ODD)
}


fn silent(_admin: &AdminDirectory, _id: &str, _deadline: Duration) -> io::Result<u16> {
    Err(io::ErrorKind::TimedOut.into())
}


struct Started {
    engine: ReloadEngine<Applied>,
    probe: Arc<AuditProbeFn>,
}


fn started(fixture: &Fixture) -> Result<Started, Box<dyn Error>> {
    let audit = fixture.dir.path().join("audit").join("audit.log");
    let (sink, probe) = open_sink(&audit.display().to_string())?;
    let engine = open_apply_audited_guarded(
        &fixture.settings_file,
        (&fixture.program, fake as RunnerFn),
        (Ok(sink), Some(Arc::clone(&probe))),
        service_context(&fixture.settings_file),
    )?;
    Ok(Started { engine, probe })
}


fn calls(fixture: &Fixture) -> io::Result<usize> {
    read_calls(&format!("{}.calls", fixture.program.display())).map(|text| text.lines().count())
}


fn redeliveries(fixture: &Fixture) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    let text = read_calls(&fixture.dir.path().join("audit").join("audit.log").display().to_string())?;
    text.lines()
        .filter(|line| line.contains("waf.redeliver"))
        .map(|line| serde_json::from_str(line).map_err(Into::into))
        .collect()
}


fn wiring(started: &Started, status: StatusFn) -> (RunnerFn, Option<&AuditProbeFn>, StatusFn) {
    (fake, Some(started.probe.as_ref()), status)
}


fn parameter(record: &serde_json::Value, name: &str) -> Option<String> {
    record
        .pointer(&format!("/parameters/{name}"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}


fn recheck(engine: &ReloadEngine<Applied>, wiring: (RunnerFn, Option<&AuditProbeFn>, StatusFn)) -> RecheckOutcome {
    recheck_once(engine, wiring).0
}


#[test]
fn a_present_id_causes_no_delivery_and_no_audit() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let before = calls(&fixture)?;
    assert_eq!(before, CALLS_PER_DELIVERY);
    assert_eq!(recheck(&running.engine, wiring(&running, present)), RecheckOutcome::Present);
    assert_eq!(calls(&fixture)?, before);
    assert!(redeliveries(&fixture)?.is_empty());
    Ok(())
}


#[test]
fn a_404_causes_one_delivery_and_one_audit_record_with_the_reason() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let before = calls(&fixture)?;
    assert_eq!(recheck(&running.engine, wiring(&running, missing)), RecheckOutcome::Missing);
    assert_eq!(calls(&fixture)?, before + CALLS_PER_DELIVERY);
    let records = redeliveries(&fixture)?;
    assert_eq!(records.len(), 1);
    let record = records.first().ok_or("no record")?;
    assert_eq!(parameter(record, "reason").as_deref(), Some("missing"));
    assert_eq!(parameter(record, "result").as_deref(), Some("redelivered"));
    assert_eq!(record.pointer("/outcome").and_then(serde_json::Value::as_str), Some("success"));
    assert_eq!(
        record
            .pointer("/parameters")
            .and_then(serde_json::Value::as_object)
            .map(serde_json::Map::len),
        Some(PARAMETER_COUNT)
    );
    Ok(())
}


#[test]
fn no_answer_and_an_odd_status_each_cause_one_delivery_classed_no_answer() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let before = calls(&fixture)?;
    assert_eq!(recheck(&running.engine, wiring(&running, silent)), RecheckOutcome::NoAnswer);
    assert_eq!(calls(&fixture)?, before + CALLS_PER_DELIVERY);
    assert_eq!(recheck(&running.engine, wiring(&running, odd)), RecheckOutcome::NoAnswer);
    assert_eq!(calls(&fixture)?, before + TWO_DELIVERIES);
    let records = redeliveries(&fixture)?;
    assert!(records.iter().all(|record| parameter(record, "reason").as_deref() == Some("no_answer")));
    assert_eq!(records.len(), TWO);
    assert_eq!(reason_of(RecheckOutcome::NoAnswer), "no_answer");
    assert_eq!(reason_of(RecheckOutcome::Missing), "missing");
    assert_eq!(classify(Ok(waf::limits::STATUS_OK)), RecheckOutcome::Present);
    Ok(())
}


#[test]
fn two_ticks_with_caddy_still_missing_give_two_deliveries_never_two_in_one_tick() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let before = calls(&fixture)?;
    let one = run_rechecks(std::iter::repeat_n((), 1), &running.engine, wiring(&running, missing));
    assert_eq!((one, calls(&fixture)?), (1, before + CALLS_PER_DELIVERY));
    let two = run_rechecks(std::iter::repeat_n((), TWO), &running.engine, wiring(&running, missing));
    assert_eq!((two, calls(&fixture)?), (u64::try_from(TWO)?, before + THREE_DELIVERIES));
    assert_eq!(redeliveries(&fixture)?.len(), THREE);
    Ok(())
}


fn current_task() -> io::Result<String> {
    fs::read_link("/proc/thread-self")?
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| io::Error::other("no thread id"))
}


fn is_sleeping(task: &str) -> bool {
    fs::read_to_string(format!("/proc/self/task/{task}/stat")).is_ok_and(|stat| stat.contains(SLEEPING))
}


fn wait_until(what: &str, condition: &dyn Fn() -> bool) -> io::Result<()> {
    (0..POLL_ATTEMPTS)
        .find_map(|_| {
            let done = condition();
            if !done {
                sleep(POLL_STEP);
            }
            done.then_some(())
        })
        .ok_or_else(|| io::Error::other(format!("hang guard: never saw {what}")))
}


#[test]
fn a_recheck_waits_for_the_reload_gate_and_delivers_once_after_it() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let before = calls(&fixture)?;
    let held = running.engine.gate.lock().unwrap_or_else(PoisonError::into_inner);
    let (task_sender, task_receiver) = channel::<io::Result<String>>();
    let (outcome, waited) = scope(|scope| {
        let worker = scope.spawn(|| {
            let sent = task_sender.send(current_task()).is_ok();
            tracing::debug!(sent, "recheck thread started");
            recheck(&running.engine, wiring(&running, missing))
        });
        let waited = task_receiver
            .recv_timeout(HANG_GUARD)
            .map_err(io::Error::other)
            .and_then(|task| task)
            .and_then(|task| wait_until("the recheck blocked on the gate", &|| is_sleeping(&task)));
        let held_calls = calls(&fixture);
        drop(held);
        let outcome = worker.join();
        (outcome, waited.and(held_calls))
    });
    assert_eq!(waited?, before);
    assert_eq!(outcome.map_err(|_| "worker panicked")?, RecheckOutcome::Missing);
    assert_eq!(calls(&fixture)?, before + CALLS_PER_DELIVERY);
    Ok(())
}


#[test]
fn a_raised_stop_starts_no_delivery_and_the_ticks_end_with_the_channel() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let before = calls(&fixture)?;
    begin_stop(&running.engine);
    assert_eq!(recheck(&running.engine, wiring(&running, missing)), RecheckOutcome::Stopping);
    let (sender, receiver) = channel::<()>();
    (0..THREE_TICKS).try_for_each(|_| sender.send(()))?;
    drop(sender);
    let ticks = tick_source(&running.engine, &receiver, queued);
    assert_eq!(run_rechecks(ticks, &running.engine, wiring(&running, missing)), 0);
    assert_eq!(calls(&fixture)?, before);
    assert!(running.engine.stopping.load(Ordering::SeqCst));
    assert!(redeliveries(&fixture)?.is_empty());
    Ok(())
}


fn queued(stop: &Receiver<()>, _interval: Duration) -> bool {
    stop.recv().is_ok()
}


#[test]
fn the_wait_ends_on_a_stop_or_a_closed_channel_and_ticks_on_a_timeout() -> Result<(), Box<dyn Error>> {
    let (sender, receiver) = channel::<()>();
    assert!(wait_for_tick(&receiver, SHORT_WAIT));
    sender.send(())?;
    assert!(!wait_for_tick(&receiver, SHORT_WAIT));
    drop(sender);
    assert!(!wait_for_tick(&receiver, SHORT_WAIT));
    Ok(())
}


fn only_twenty(_stop: &Receiver<()>, interval: Duration) -> bool {
    interval == Duration::from_secs(CHANGED_RECHECK)
}


#[test]
fn the_interval_is_read_from_the_settings_again_after_a_reload() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let (_sender, receiver) = channel::<()>();
    assert_eq!(tick_source(&running.engine, &receiver, only_twenty).count(), 0);
    fs::write(&fixture.settings_file, settings_text(fixture.dir.path(), Some(CHANGED_RECHECK)))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { keys } if keys.contains(&"waf.recheck_seconds".to_owned())));
    assert_eq!(current_config(&running.engine).settings.recheck_seconds, CHANGED_RECHECK);
    assert_eq!(tick_source(&running.engine, &receiver, only_twenty).take(1).count(), 1);
    Ok(())
}


#[test]
fn a_recheck_interval_out_of_range_is_refused_on_reload_and_the_old_value_kept() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let old = current_config(&running.engine).settings.recheck_seconds;
    [TOO_SHORT, TOO_LONG].iter().try_for_each(|seconds| -> Result<(), Box<dyn Error>> {
        fs::write(&fixture.settings_file, settings_text(fixture.dir.path(), Some(*seconds)))?;
        let outcome = reload(&running.engine);
        assert!(matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("recheck_seconds is outside 5 to 300")));
        assert_eq!(current_config(&running.engine).settings.recheck_seconds, old);
        Ok(())
    })?;
    [SHORTEST, LONGEST].iter().try_for_each(|seconds| -> Result<(), Box<dyn Error>> {
        fs::write(&fixture.settings_file, settings_text(fixture.dir.path(), Some(*seconds)))?;
        let loaded = load_trusted_settings_file(&fixture.settings_file)?;
        assert_eq!(check_settings(loaded)?.recheck_seconds, *seconds);
        Ok(())
    })?;
    Ok(())
}


#[test]
fn failed_rechecks_log_at_counts_1_2_4_and_a_recovery_logs_once() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let (failures, text) = captured(|| run_rechecks(std::iter::repeat_n((), FIVE_TICKS), &running.engine, wiring(&running, silent)));
    let five = u64::try_from(FIVE_TICKS)?;
    assert_eq!(failures, five);
    let counted = |count: u64| text.contains(&format!("count={count} ")) || text.contains(&format!("count={count}\n"));
    assert!(LOGGED_COUNTS.iter().all(|count| counted(*count)));
    assert!(!counted(UNLOGGED_COUNT) && !counted(five));
    let (after, recovered) = captured(|| recheck_step(five, (RecheckOutcome::Present, false)));
    assert_eq!(after, 0);
    assert_eq!(recovered.matches("holds the configuration again").count(), 1);
    let (quiet, nothing) = captured(|| recheck_step(0, (RecheckOutcome::Present, false)));
    assert_eq!((quiet, nothing.contains("holds the configuration again")), (0, false));
    assert_eq!(recheck_step(UNLOGGED_COUNT, (RecheckOutcome::Stopping, false)), UNLOGGED_COUNT);
    Ok(())
}


#[test]
fn a_failed_redelivery_is_audited_as_failed_and_its_text_never_reaches_a_log_or_the_audit() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    fs::write(format!("{}.fail", fixture.program.display()), "")?;
    let (outcome, text) = captured(|| recheck(&running.engine, wiring(&running, missing)));
    assert_eq!(outcome, RecheckOutcome::Missing);
    let records = redeliveries(&fixture)?;
    let record = records.first().ok_or("no record")?;
    assert_eq!(parameter(record, "result").as_deref(), Some("failed"));
    assert_eq!(record.pointer("/outcome").and_then(serde_json::Value::as_str), Some("failure"));
    assert!(text.contains("redelivery failed"));
    let audit = fs::read_to_string(fixture.dir.path().join("audit").join("audit.log"))?;
    assert!(!audit.contains(MARKER));
    assert!(!text.contains(MARKER));
    Ok(())
}


#[test]
fn an_unjudged_admin_directory_counts_as_no_answer_and_redelivers() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    fs::set_permissions(fixture.dir.path().join("admin"), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    let before = calls(&fixture)?;
    assert_eq!(recheck(&running.engine, wiring(&running, present)), RecheckOutcome::NoAnswer);
    assert_eq!(calls(&fixture)?, before);
    assert_eq!(redeliveries(&fixture)?.len(), 1);
    Ok(())
}


fn blocked(stop: &Receiver<()>, _interval: Duration) -> bool {
    stop.recv().is_ok()
}


fn stop_source() -> io::Result<SignalFeed> {
    let (sender, events) = channel::<c_int>();
    sender.send(SIGTERM).map_err(io::Error::other)?;
    Ok(SignalFeed {
        events,
        stopping: Arc::new(AtomicBool::new(true)),
        on_stop: Arc::new(OnceLock::new()),
    })
}


#[test]
fn the_service_ends_its_recheck_thread_with_the_stop_and_serves_normally() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    serve_with_recheck(
        &fixture.settings_file,
        (&fixture.program, fake),
        &stop_source,
        (present, blocked),
        path_identity,
    )?;
    assert_eq!(calls(&fixture)?, CALLS_PER_DELIVERY);
    assert!(redeliveries(&fixture)?.is_empty());
    Ok(())
}


#[test]
fn an_audit_failure_of_the_redelivery_is_reported_and_the_delivery_still_happened() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let audit = fixture.dir.path().join("audit").join("audit.log");
    let (inner, probe) = open_sink(&audit.display().to_string())?;
    let failing = Arc::new(AtomicBool::new(false));
    let switch = Arc::clone(&failing);
    let sink: Box<SharedAuditFn> = Box::new(move |entry| {
        if switch.load(Ordering::SeqCst) {
            Err(AuditError::TooManyParameters { count: 0, max: 0 })
        } else {
            inner(entry)
        }
    });
    let engine = open_apply_audited_guarded(
        &fixture.settings_file,
        (&fixture.program, fake as RunnerFn),
        (Ok(sink), Some(Arc::clone(&probe))),
        service_context(&fixture.settings_file),
    )?;
    let before = calls(&fixture)?;
    failing.store(true, Ordering::SeqCst);
    let (outcome, text) = captured(|| recheck(&engine, (fake, Some(probe.as_ref()), missing)));
    assert_eq!(outcome, RecheckOutcome::Missing);
    assert_eq!(calls(&fixture)?, before + CALLS_PER_DELIVERY);
    assert!(text.contains("cannot audit the redelivery"));
    assert!(redeliveries(&fixture)?.is_empty());
    Ok(())
}


static ONE_TICK: OnceLock<()> = OnceLock::new();


fn one_tick(stop: &Receiver<()>, _interval: Duration) -> bool {
    ONE_TICK.set(()).is_ok() || stop.recv().is_ok()
}


#[test]
fn the_service_runs_one_recheck_per_tick_and_ends_the_thread_with_the_stop() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let (sender, receiver) = channel::<c_int>();
    let queue = Mutex::new(Some(receiver));
    let source = move || -> io::Result<SignalFeed> {
        let taken = queue.lock().unwrap_or_else(PoisonError::into_inner).take();
        taken.ok_or_else(|| io::Error::other("source called twice")).map(|events| SignalFeed {
            events,
            stopping: Arc::new(AtomicBool::new(false)),
            on_stop: Arc::new(OnceLock::new()),
        })
    };
    let served = scope(|scope| {
        let service = scope.spawn(|| {
            serve_with_recheck(
                &fixture.settings_file,
                (&fixture.program, fake),
                &source,
                (missing, one_tick),
                path_identity,
            )
        });
        let waited = wait_until("the recheck record before the stop", &|| {
            redeliveries(&fixture).is_ok_and(|records| records.len() == 1)
        });
        let sent = sender.send(SIGTERM);
        (service.join(), waited, sent)
    });
    let (result, waited, sent) = served;
    sent?;
    waited?;
    result.map_err(|_| "service panicked")??;
    assert_eq!(calls(&fixture)?, CALLS_PER_DELIVERY + CALLS_PER_DELIVERY);
    assert_eq!(redeliveries(&fixture)?.len(), 1);
    assert!(ONE_TICK.get().is_some());
    Ok(())
}


static HELD: LazyLock<Barrier> = LazyLock::new(|| Barrier::new(TWO));


fn held(_admin: &AdminDirectory, _id: &str, _deadline: Duration) -> io::Result<u16> {
    HELD.wait();
    HELD.wait();
    Ok(STATUS_NOT_FOUND)
}


#[test]
fn a_stop_raised_during_the_status_read_starts_no_delivery_and_writes_no_record() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let before = calls(&fixture)?;
    let outcome = scope(|scope| {
        let worker = scope.spawn(|| recheck(&running.engine, wiring(&running, held)));
        HELD.wait();
        begin_stop(&running.engine);
        HELD.wait();
        worker.join()
    });
    assert_eq!(outcome.map_err(|_| "worker panicked")?, RecheckOutcome::Stopping);
    assert_eq!(calls(&fixture)?, before);
    assert!(redeliveries(&fixture)?.is_empty());
    Ok(())
}


fn reload_refused(_handle: &OwnedFd, _path: &Path, arguments: &[String], _deadline: Duration) -> io::Result<CommandStatus> {
    if arguments.first().is_some_and(|step| step == "reload") {
        Ok(CommandStatus::Failed(Some(1)))
    } else {
        Ok(CommandStatus::Success)
    }
}


fn warnings(text: &str) -> Vec<&str> {
    text.lines().filter(|line| line.contains(" WARN ")).collect()
}


#[test]
fn a_caddy_missing_for_many_ticks_warns_only_at_power_of_two_counts_with_the_delivery_result() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let wired: (RunnerFn, Option<&AuditProbeFn>, StatusFn) = (reload_refused, Some(running.probe.as_ref()), silent);
    let (failures, text) = captured(|| run_rechecks(std::iter::repeat_n((), FIVE_TICKS), &running.engine, wired));
    assert_eq!(failures, u64::try_from(FIVE_TICKS)?);
    let lines = warnings(&text);
    assert_eq!(lines.len(), LOGGED_COUNTS.len());
    assert!(lines
        .iter()
        .all(|line| line.contains("result=\"failed\"") || line.contains("result=failed")));
    assert_eq!(redeliveries(&fixture)?.len(), FIVE_TICKS);
    let (_, good) = captured(|| recheck_step(0, (RecheckOutcome::Missing, true)));
    assert!(warnings(&good).iter().any(|line| line.contains("redelivered")));
    Ok(())
}


static STATUS_READ: OnceLock<()> = OnceLock::new();


fn counting(_admin: &AdminDirectory, _id: &str, _deadline: Duration) -> io::Result<u16> {
    STATUS_READ.set(()).map_err(|()| io::Error::other("read twice"))?;
    Ok(STATUS_NOT_FOUND)
}


#[test]
fn a_raised_stop_makes_no_status_read_at_all() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    begin_stop(&running.engine);
    assert_eq!(recheck(&running.engine, wiring(&running, counting)), RecheckOutcome::Stopping);
    assert!(STATUS_READ.get().is_none());
    Ok(())
}


static ENDED: OnceLock<()> = OnceLock::new();


fn observed(stop: &Receiver<()>, _interval: Duration) -> bool {
    let alive = stop.recv().is_ok();
    if !alive {
        ENDED.set(()).unwrap_or_else(|()| tracing::debug!("ended twice"));
    }
    alive
}


#[test]
fn the_recheck_thread_ends_when_the_service_stops() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    serve_with_recheck(
        &fixture.settings_file,
        (&fixture.program, fake),
        &stop_source,
        (present, observed),
        path_identity,
    )?;
    wait_until("the recheck thread ending", &|| ENDED.get().is_some())?;
    Ok(())
}


const LINKED_NAME: &str = "linked-audit";


static LINKS: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();


static LINK_TICK: OnceLock<()> = OnceLock::new();


fn link_then_tick(stop: &Receiver<()>, _interval: Duration) -> bool {
    if LINK_TICK.set(()).is_ok() {
        if let Some((from, to)) = LINKS.get() {
            if let Err(failure) = fs::hard_link(from, to) {
                tracing::debug!(%failure, "cannot link the audit file");
            }
        }
        true
    } else {
        stop.recv().is_ok()
    }
}


fn assert_refused_as_failed(fixture: &Fixture, caddy_before: &[u8], calls_before: usize) -> Result<(), Box<dyn Error>> {
    let records = redeliveries(fixture)?;
    let record = records.first().ok_or("no record")?;
    assert_eq!(parameter(record, "result").as_deref(), Some("failed"));
    assert_eq!(fs::read(fixture.dir.path().join("out").join("caddy.json"))?, caddy_before);
    assert_eq!(calls(fixture)?, calls_before);
    Ok(())
}


#[test]
fn a_recheck_with_the_audit_sink_hard_linked_into_the_out_dir_is_refused_and_caddy_json_stays() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let running = started(&fixture)?;
    let caddy_before = fs::read(fixture.dir.path().join("out").join("caddy.json"))?;
    let calls_before = calls(&fixture)?;
    fs::hard_link(
        fixture.dir.path().join("audit").join("audit.log"),
        fixture.dir.path().join("out").join(LINKED_NAME),
    )?;
    assert_eq!(recheck(&running.engine, wiring(&running, missing)), RecheckOutcome::Missing);
    assert_refused_as_failed(&fixture, &caddy_before, calls_before)
}


#[test]
fn the_service_recheck_refuses_a_delivery_when_the_audit_sink_is_hard_linked_into_the_out_dir() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    LINKS
        .set((
            fixture.dir.path().join("audit").join("audit.log"),
            fixture.dir.path().join("out").join(LINKED_NAME),
        ))
        .map_err(|_| "links set twice")?;
    let (sender, receiver) = channel::<c_int>();
    let queue = Mutex::new(Some(receiver));
    let source = move || -> io::Result<SignalFeed> {
        let taken = queue.lock().unwrap_or_else(PoisonError::into_inner).take();
        taken.ok_or_else(|| io::Error::other("source called twice")).map(|events| SignalFeed {
            events,
            stopping: Arc::new(AtomicBool::new(false)),
            on_stop: Arc::new(OnceLock::new()),
        })
    };
    let served = scope(|scope| {
        let service = scope.spawn(|| {
            serve_with_recheck(
                &fixture.settings_file,
                (&fixture.program, fake),
                &source,
                (missing, link_then_tick),
                path_identity,
            )
        });
        let waited = wait_until("the refused recheck record", &|| {
            redeliveries(&fixture).is_ok_and(|records| records.len() == 1)
        });
        let sent = sender.send(SIGTERM);
        (service.join(), waited, sent)
    });
    let (result, waited, sent) = served;
    sent?;
    waited?;
    result.map_err(|_| "service panicked")??;
    let first_delivery = fs::read(fixture.dir.path().join("out").join("caddy.json"))?;
    assert!(!first_delivery.is_empty());
    assert_refused_as_failed(&fixture, &first_delivery, CALLS_PER_DELIVERY)
}
