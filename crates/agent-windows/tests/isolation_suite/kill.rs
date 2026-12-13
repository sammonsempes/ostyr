#![cfg(unix)]


use crate::isolation_common as isolation;
use crate::types;
use agent_channel::model::ExecuteRefusal;
use agent_channel::types::SpawnFn;
use agent_command::model::{Command, KeyClass};
use agent_windows::dispatch::{
    admin_queue, command_entry, kill_blocked, kill_execute_fn, kill_settled, process_missing_terminate, run_admin_worker, settle_order, AdminEnv,
    AdminKind, AdminOrder, KillTarget, ADMIN_QUEUE, COMMAND_MODULE, KILL_THREAD, MAX_ORDER_POLLS, STATUS_FN, TERMINATE_FN,
};
use agent_windows::isolation::{REASON_WORKER_LOST, REASON_WORKER_UNAVAILABLE};
use agent_windows::service::KILL_WAIT_SECONDS;
use core_audit::log::genesis_log;
use core_config::reload::ReloadContext;
use isolation::{dropping_spawn, isolation_env, refusing_spawn};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sys_windows::process_judge::{outcome_word, KILL_WAIT_MILLIS, NIL_BOOT_ID};
use sys_windows::types::{ExpectedProcess, KillOutcome};
use tempfile::{tempdir, TempDir};
use types::TestResult;


const PID_KILLED: u32 = 4_242;


const PID_UNSTARTED: u32 = 4_252;


const PID_HELD: u32 = 4_256;


const PID_CHANGED: u32 = 4_244;


const PID_FAILED: u32 = 4_248;


const START_MILLIS: u64 = 1_765_000_123_456;


const SEQUENCE: u64 = 7;


const ISSUED_AT: u64 = 99;


const NONCE_BYTES: usize = 16;


const ZERO_BYTE: u8 = 0;


const LINUX_BOOT_ID: &str = "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f";


const BIG_BOOT_ID_BYTES: usize = 4_096;


const SYSTEM_CODE: u32 = 5;


const GUARD_SLICES: u32 = 200;


const GUARD_SLICE: Duration = Duration::from_millis(100);


const ENTERED_POLLS: u32 = 2_000;


const ENTERED_POLL: Duration = Duration::from_millis(5);


const OUTCOME_VARIANTS: usize = 19;


const MILLIS_PER_SECOND: u64 = 1_000;


const O_NONBLOCK: i32 = 0o4000;


const RELEASE_TRIES: u32 = 2_000;


const GOOD: &str = "audit_file: audit-log\n";


fn marker(process_id: u32, suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("w5b-kill-{}-{process_id}{suffix}", std::process::id()))
}


fn note_call(process_id: u32, expected: &ExpectedProcess) {
    let line = format!("{} {}", expected.start_millis, expected.boot_id);
    let written = OpenOptions::new()
        .create(true)
        .append(true)
        .open(marker(process_id, ""))
        .and_then(|mut file| writeln!(file, "{line}"));
    if let Err(failure) = written {
        tracing::error!(%failure, "the call note was not written");
    }
}


fn recording(process_id: u32, expected: &ExpectedProcess) -> KillOutcome {
    note_call(process_id, expected);
    match process_id {
        PID_KILLED => KillOutcome::Killed,
        PID_CHANGED => KillOutcome::ProcessChanged,
        _ => KillOutcome::TerminateFailed(SYSTEM_CODE),
    }
}


fn calls_of(process_id: u32) -> Vec<String> {
    fs::read_to_string(marker(process_id, "")).map_or_else(|_absent| Vec::new(), |text| text.lines().map(str::to_owned).collect())
}


fn expected_call() -> String {
    format!("{START_MILLIS} {NIL_BOOT_ID}")
}


fn kill_command(sequence: u64, process_id: u32, boot_id: &str) -> Result<Command, serde_json::Error> {
    serde_json::from_value(json!({
        "key_id": "k", "key_class": "sensitive", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": ISSUED_AT + 1, "sequence": sequence, "nonce": vec![ZERO_BYTE; NONCE_BYTES],
        "action": { "Kill": { "process_id": process_id, "start_ticks": START_MILLIS, "boot_id": boot_id } },
    }))
}


fn ping_command(sequence: u64) -> Result<Command, serde_json::Error> {
    serde_json::from_value(json!({
        "key_id": "k", "key_class": "routine", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": ISSUED_AT + 1, "sequence": sequence, "nonce": vec![ZERO_BYTE; NONCE_BYTES], "action": "Ping",
    }))
}


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: COMMAND_MODULE.to_owned(),
        tenant: "lab".to_owned(),
        module: COMMAND_MODULE.to_owned(),
        target: "settings.yaml".to_owned(),
        origin: "reload".to_owned(),
    }
}


struct Site {
    env: AdminEnv,
    log_path: PathBuf,
    spool: PathBuf,
    _root: TempDir,
}


fn site() -> Result<Site, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    fs::write(root.path().join("settings.yaml"), GOOD)?;
    let log_path = root.path().join("channel.log");
    let writer = OpenOptions::new().create(true).append(true).open(&log_path)?;
    let spool = root.path().join("spool");
    Ok(Site {
        env: AdminEnv {
            state_dir: root.path().to_path_buf(),
            status: STATUS_FN,
            audit: Arc::new(genesis_log(writer)),
            context: context(),
            isolation: isolation_env(root.path())?,
            restart: Arc::new(tokio::sync::Notify::new()),
            last_isolate: tokio::sync::Mutex::new(None),
            outcomes: isolation::sink_at(&spool),
            terminate: recording,
            policy: isolation::policy_env(root.path()),
            update: isolation::update_env(root.path()),
        },
        log_path,
        spool,
        _root: root,
    })
}


fn order(process_id: u32) -> AdminOrder {
    AdminOrder {
        kind: AdminKind::Kill(KillTarget {
            process_id,
            start_millis: START_MILLIS,
        }),
        key_class: KeyClass::Sensitive,
        sequence: SEQUENCE,
        issued_at: ISSUED_AT,
    }
}


fn audit_records(made: &Site) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(&made.log_path)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<Value>, _>>()?)
}


fn only_record(made: &Site) -> Result<Value, Box<dyn std::error::Error>> {
    let mut records = audit_records(made)?;
    assert_eq!(records.len(), 1, "{records:?}");
    Ok(records.remove(0))
}


fn spool_line(made: &Site) -> Result<Value, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(&made.spool)?;
    assert_eq!(text.lines().count(), 1, "{text}");
    Ok(serde_json::from_str(text.lines().next().ok_or("no line")?)?)
}


fn text_at<'a>(record: &'a Value, path: &str) -> Result<&'a str, Box<dyn std::error::Error>> {
    Ok(record
        .pointer(path)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no text at {path} in {record}"))?)
}


#[test]
fn the_order_built_from_a_kill_command_carries_the_pid_and_the_start_millis_and_no_boot_id() -> TestResult {
    let (queue, mut orders) = admin_queue();
    let execute = kill_execute_fn(queue);
    execute(kill_command(SEQUENCE, PID_KILLED, NIL_BOOT_ID)?).map_err(|refused| refused.to_string())?;
    assert_eq!(orders.try_recv()?, order(PID_KILLED));
    Ok(())
}


#[test]
fn a_boot_id_other_than_the_nil_one_is_refused_before_anything_is_queued() -> TestResult {
    let (queue, mut orders) = admin_queue();
    let execute = kill_execute_fn(queue);
    let escaped = format!("\u{1b}[31m{}", "x".repeat(BIG_BOOT_ID_BYTES));
    for boot_id in [LINUX_BOOT_ID, escaped.as_str(), ""] {
        assert_eq!(execute(kill_command(SEQUENCE, PID_KILLED, boot_id)?), Err(ExecuteRefusal::Invalid));
    }
    assert_eq!(execute(ping_command(SEQUENCE)?), Err(ExecuteRefusal::Invalid));
    assert!(orders.try_recv().is_err());
    Ok(())
}


#[test]
fn a_full_queue_is_busy_for_a_kill_and_a_freed_slot_takes_the_next() -> TestResult {
    let (queue, mut orders) = admin_queue();
    let execute = kill_execute_fn(queue);
    for sequence in 0..ADMIN_QUEUE as u64 {
        execute(kill_command(sequence, PID_KILLED, NIL_BOOT_ID)?).map_err(|refused| refused.to_string())?;
    }
    assert_eq!(execute(kill_command(SEQUENCE, PID_KILLED, NIL_BOOT_ID)?), Err(ExecuteRefusal::Busy));
    orders.try_recv()?;
    assert_eq!(execute(kill_command(SEQUENCE, PID_KILLED, NIL_BOOT_ID)?), Ok(()));
    Ok(())
}


#[test]
fn every_outcome_maps_to_its_fixed_word_and_only_killed_is_ok() -> TestResult {
    let table = [
        (KillOutcome::InvalidPid, "invalid_pid"),
        (KillOutcome::ProtectedPid, "protected_pid"),
        (KillOutcome::AgentProcess, "agent_process"),
        (KillOutcome::WrongPlatformIdentity, "wrong_platform_identity"),
        (KillOutcome::NoSuchProcess, "no_such_process"),
        (KillOutcome::AccessDenied, "access_denied"),
        (KillOutcome::OpenFailed(SYSTEM_CODE), "open_failed"),
        (KillOutcome::GoneBefore, "gone_before"),
        (KillOutcome::WaitFailed(SYSTEM_CODE), "wait_failed"),
        (KillOutcome::QueryFailed(SYSTEM_CODE), "query_failed"),
        (KillOutcome::ProcessChanged, "process_changed"),
        (KillOutcome::CriticalProcess, "critical_process"),
        (KillOutcome::CriticalUnknown(SYSTEM_CODE), "critical_unknown"),
        (KillOutcome::ImageUnknown, "image_unknown"),
        (KillOutcome::CriticalImage, "critical_image"),
        (KillOutcome::ExitedBeforeKill, "exited_before_kill"),
        (KillOutcome::TerminateFailed(SYSTEM_CODE), "terminate_failed"),
        (KillOutcome::SignalledNotExited, "signalled_not_exited"),
    ];
    for (outcome, word) in &table {
        assert_eq!(outcome_word(outcome), *word);
        assert_eq!(kill_settled(PID_KILLED, outcome), (Err(*word), None));
    }
    assert_eq!(kill_settled(PID_KILLED, &KillOutcome::Killed), (Ok(PID_KILLED.to_string()), None));
    assert_eq!(table.len() + 1, OUTCOME_VARIANTS);
    Ok(())
}


#[tokio::test]
async fn a_killed_process_is_one_terminate_call_one_ok_record_and_one_success_line() -> TestResult {
    let made = site()?;
    settle_order(&made.env, order(PID_KILLED)).await;
    assert_eq!(calls_of(PID_KILLED), vec![expected_call()]);
    let record = only_record(&made)?;
    assert_eq!(text_at(&record, "/action")?, "command.kill", "{record}");
    assert_eq!(text_at(&record, "/justification")?, PID_KILLED.to_string(), "{record}");
    assert_eq!(text_at(&record, "/parameters/result")?, "ok", "{record}");
    let line = spool_line(&made)?;
    assert_eq!(text_at(&line, "/event/outcome")?, "success", "{line}");
    assert_eq!(text_at(&line, "/agent/command/kind")?, "kill", "{line}");
    assert_eq!(text_at(&line, "/agent/command/reason")?, "ok", "{line}");
    Ok(())
}


#[tokio::test]
async fn a_refused_kill_is_a_failed_record_with_the_word_and_the_pid_and_a_failure_line() -> TestResult {
    for (process_id, word) in [(PID_CHANGED, "process_changed"), (PID_FAILED, "terminate_failed")] {
        let made = site()?;
        settle_order(&made.env, order(process_id)).await;
        assert_eq!(calls_of(process_id).len(), 1);
        let record = only_record(&made)?;
        assert_eq!(text_at(&record, "/parameters/result")?, "failed", "{record}");
        assert_eq!(text_at(&record, "/parameters/reason")?, word, "{record}");
        assert_eq!(text_at(&record, "/justification")?, process_id.to_string(), "{record}");
        let line = spool_line(&made)?;
        assert_eq!(text_at(&line, "/event/outcome")?, "failure", "{line}");
        assert_eq!(text_at(&line, "/agent/command/reason")?, word, "{line}");
    }
    Ok(())
}


async fn settled_with(spawn: SpawnFn) -> Result<Site, Box<dyn std::error::Error>> {
    let mut made = site()?;
    made.env.isolation.spawn = spawn;
    settle_order(&made.env, order(PID_UNSTARTED)).await;
    Ok(made)
}


#[tokio::test]
async fn a_thread_that_cannot_start_or_is_lost_is_a_failed_record_never_ok_and_never_retried() -> TestResult {
    let refused = settled_with(refusing_spawn).await?;
    let first = only_record(&refused)?;
    assert_eq!(text_at(&first, "/parameters/reason")?, REASON_WORKER_UNAVAILABLE, "{first}");
    assert_eq!(text_at(&first, "/parameters/result")?, "failed", "{first}");
    assert_eq!(text_at(&first, "/justification")?, PID_UNSTARTED.to_string(), "{first}");
    let lost = settled_with(dropping_spawn).await?;
    let second = only_record(&lost)?;
    assert_eq!(text_at(&second, "/parameters/reason")?, REASON_WORKER_LOST, "{second}");
    assert_eq!(text_at(&second, "/justification")?, PID_UNSTARTED.to_string(), "{second}");
    assert!(calls_of(PID_UNSTARTED).is_empty());
    assert_eq!(KILL_THREAD, "kill-terminate");
    Ok(())
}


#[test]
fn the_blocked_reasons_are_the_two_fixed_words() -> TestResult {
    assert_eq!(kill_blocked(&agent_channel::error::BlockingError::Lost), REASON_WORKER_LOST);
    let unavailable = agent_channel::error::BlockingError::Unavailable {
        kind: std::io::ErrorKind::WouldBlock,
        code: None,
    };
    assert_eq!(kill_blocked(&unavailable), REASON_WORKER_UNAVAILABLE);
    Ok(())
}


#[tokio::test]
async fn a_failed_record_of_any_other_kind_keeps_no_pid_in_its_justification() -> TestResult {
    let ping = AdminOrder {
        kind: AdminKind::Ping,
        key_class: KeyClass::Routine,
        sequence: SEQUENCE,
        issued_at: ISSUED_AT,
    };
    let entry = command_entry(&context(), ping, &Err("failed"), None);
    assert_eq!(entry.justification, None);
    let kill = command_entry(&context(), order(PID_KILLED), &Err("failed"), None);
    assert_eq!(kill.justification, Some(PID_KILLED.to_string()));
    Ok(())
}


#[test]
fn off_windows_the_production_terminate_is_a_fixed_non_killed_outcome() -> TestResult {
    let expected = ExpectedProcess {
        start_millis: START_MILLIS,
        boot_id: NIL_BOOT_ID.to_owned(),
    };
    assert_eq!(process_missing_terminate(PID_KILLED, &expected), KillOutcome::OpenFailed(0));
    assert_eq!(TERMINATE_FN(PID_KILLED, &expected), KillOutcome::OpenFailed(0));
    assert_eq!(outcome_word(&TERMINATE_FN(PID_KILLED, &expected)), "open_failed");
    Ok(())
}


#[test]
fn the_stop_budget_wait_is_the_wait_of_the_terminate_call() -> TestResult {
    assert_eq!(KILL_WAIT_SECONDS * MILLIS_PER_SECOND, u64::from(KILL_WAIT_MILLIS));
    Ok(())
}


fn blocking(process_id: u32, expected: &ExpectedProcess) -> KillOutcome {
    note_call(process_id, expected);
    File::create(marker(process_id, ".entered"))
        .and_then(|_entered| fs::read_to_string(marker(process_id, ".fifo")))
        .inspect_err(|failure| tracing::error!(%failure, "the held terminate could not wait"))
        .map_or(KillOutcome::WaitFailed(0), |_released| KillOutcome::Killed)
}


fn release(process_id: u32) -> std::io::Result<()> {
    let opened = (0..RELEASE_TRIES).find_map(|_| {
        let attempt = OpenOptions::new().write(true).custom_flags(O_NONBLOCK).open(marker(process_id, ".fifo"));
        if attempt.is_err() {
            std::thread::sleep(ENTERED_POLL);
        }
        attempt.ok()
    });
    opened.ok_or_else(|| std::io::Error::other("no reader opened the fifo"))?.write_all(b"go")
}


fn guard_thread(process_id: u32, finished: Arc<AtomicBool>, expired: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let ended = (0..GUARD_SLICES).any(|_| {
            std::thread::sleep(GUARD_SLICE);
            finished.load(Ordering::SeqCst)
        });
        if !ended {
            expired.store(true, Ordering::SeqCst);
            if let Err(failure) = release(process_id) {
                tracing::error!(%failure, "the hang guard could not release the terminate");
            }
        }
    })
}


async fn entered(process_id: u32) -> bool {
    let mut polls = 0;
    while !Path::new(&marker(process_id, ".entered")).exists() && polls < ENTERED_POLLS {
        tokio::time::sleep(ENTERED_POLL).await;
        polls += 1;
    }
    Path::new(&marker(process_id, ".entered")).exists()
}


#[tokio::test]
async fn a_stop_that_arrives_while_a_terminate_is_held_waits_for_it_and_audits_it() -> TestResult {
    let mut made = site()?;
    made.env.terminate = blocking;
    let fifo = Process::new("mkfifo").arg(marker(PID_HELD, ".fifo")).status()?;
    assert!(fifo.success());
    let finished = Arc::new(AtomicBool::new(false));
    let expired = Arc::new(AtomicBool::new(false));
    let guard = guard_thread(PID_HELD, Arc::clone(&finished), Arc::clone(&expired));
    let (queue, orders) = admin_queue();
    queue.try_send(order(PID_HELD))?;
    let stopping = AtomicBool::new(false);
    let worker = run_admin_worker(orders, &made.env, &stopping, MAX_ORDER_POLLS);
    let driver = async {
        let reached = entered(PID_HELD).await;
        stopping.store(true, Ordering::SeqCst);
        drop(queue);
        release(PID_HELD).map(|()| reached)
    };
    let (settled, reached) = tokio::join!(worker, driver);
    finished.store(true, Ordering::SeqCst);
    guard.join().map_err(|_| "the guard thread panicked")?;
    assert!(reached?, "the terminate never started");
    assert!(!expired.load(Ordering::SeqCst), "the hang guard had to release the terminate");
    assert_eq!(settled, 1);
    let record = only_record(&made)?;
    assert_eq!(text_at(&record, "/parameters/result")?, "ok", "{record}");
    assert_eq!(calls_of(PID_HELD).len(), 1);
    Ok(())
}
