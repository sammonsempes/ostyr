#![cfg(unix)]


use crate::agent;
use crate::session_common as session;
use crate::session_support;
use crate::types;
use agent::install_agent_file;
use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::spawn_named;
use agent_channel::error::BlockingError;
use agent_channel::model::{ExecuteRefusal, Executors};
use agent_channel::spool_dirs::{accept_any_entries, SpoolDirs};
use agent_channel::types::{ExecuteFn, PauseFuture, SpawnFn};
use agent_windows::deploy::deploy_body;
use agent_windows::deploy_slot::{unsupported_body, DeployEnd, DeployEnv, DeployOrder, DeployTrail};
use agent_windows::error::RunError;
use agent_windows::install::hex_text;
use agent_windows::metrics::MetricsHooks;
use agent_windows::metrics_system::{no_metrics, production_metrics};
use agent_windows::model::{RunEnd, RunRequest};
use agent_windows::serve::{exit_number, keep_stage, start, start_site, start_with_isolation, ServeError, Stop, NO_HOOKS};
use agent_windows::service::PRODUCTION;
use agent_windows::session::{
    boxed_cycles, cycle_runs, note_failure, race, run_cycles, settle_run, sleep_pause, then_stop, Ended, SessionConfig, FAILURE_CUT_MARKER,
    MAX_FAILURE_CHARS,
};
use agent_windows::types::{DeployBodyFn, InterruptWait, IsolateWithFn, ListingFn, MetricsSource, RangeReadFn, StageHook};
use serde_json::json;
use session::{idle_session, never_pause, MANY_CYCLES};
use session_support::Boxed;
use std::fs;
use std::future::{pending, ready};
use std::io;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::ptr::fn_addr_eq;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, LazyLock, Mutex};
use std::thread;
use std::time::Duration;
use sys_windows::isolation_types::{IsolationError, IsolationPlan, IsolationStatus, ListedStatus, PortRange, PortRanges, RangeCheck, Verdict};
use sys_windows::process_judge::NIL_BOOT_ID;
use sys_windows::service_plan::executable_digest;
use sys_windows::types::RangeWorkers;
use tempfile::tempdir;
use types::TestResult;


const PAIR: usize = 2;


const OWNER_ONLY: u32 = 0o700;


const FAKE_LOW: u16 = 40_000;


const FAKE_HIGH: u16 = 45_000;


const GOOD: &str = "audit_file: audit-log\n";


const THREE_CYCLES: u64 = 3;


const MANY_ROUNDS: u64 = 1_000_000;


const HANG_GUARD_SECONDS: u64 = 120;


const PARKED_SECONDS: u64 = 3_600;


const FIRST_EXTRA: usize = 50;


const SECOND_EXTRA: usize = 80;


const FIVE: u8 = 5;


const NONCE_BYTES: usize = 16;


const ISSUED_AT: u64 = 1;


const EXPIRES_AT: u64 = 2;


const ZERO_BYTE: u8 = 0;


const THIRD_ORDER: u64 = 3;


const SECOND_ORDER: u64 = 2;


const SESSION_CYCLES: u64 = 5;


struct Site {
    state: PathBuf,
    spool: PathBuf,
}


fn site(root: &Path) -> Result<Site, Box<dyn std::error::Error>> {
    let state = root.join("state");
    let spool_dir = root.join("spool");
    [&state, &spool_dir].iter().try_for_each(|directory| {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(OWNER_ONLY))
    })?;
    fs::write(state.join("settings.yaml"), GOOD)?;
    install_agent_file(&state, &spool_dir.join("spool"))?;
    Ok(Site {
        state,
        spool: spool_dir.join("spool"),
    })
}


/// An empty answer to every query, and no verdict on a channel's configuration.
fn empty_output(request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    let config = request.args.first().is_some_and(|name| name == "gl");
    Ok(if config { RunEnd::Failed(None) } else { RunEnd::Done })
}


fn parked(_seconds: u64) -> Duration {
    Duration::from_secs(PARKED_SECONDS)
}


fn instant_pause(_delay: Duration) -> PauseFuture {
    Box::pin(async {})
}


fn envelope(sequence: u64) -> serde_json::Value {
    json!({
        "key_id": "k", "key_class": "routine", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": sequence, "nonce": vec![ZERO_BYTE; NONCE_BYTES], "action": "Ping",
    })
}


fn sent(execute: &ExecuteFn<'_>, sequence: u64) -> Result<(), Box<dyn std::error::Error>> {
    execute(serde_json::from_value(envelope(sequence))?).map_err(|refused: ExecuteRefusal| refused.to_string().into())
}


fn queue_orders(executors: &Executors<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let others = [
        executors.shell.is_some(),
        executors.reboot.is_some(),
        executors.stop.is_some(),
        executors.quarantine.is_some(),
    ];
    if others.iter().any(|present| *present) {
        Err("an executor other than ping, collect_status, isolate, kill and restart is wired")?;
    }
    executors.isolate.ok_or("no isolate executor")?;
    executors.kill.ok_or("no kill executor")?;
    executors.update.ok_or("no update executor")?;
    executors.restart.ok_or("no restart notify")?;
    sent(executors.ping.ok_or("no ping executor")?, 1)?;
    sent(executors.collect_status.ok_or("no status executor")?, SECOND_ORDER)?;
    sent(executors.ping.ok_or("no ping executor")?, THIRD_ORDER)
}


fn queueing_session<'a>(_agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        match queue_orders(executors) {
            Ok(()) => pending::<u64>().await,
            Err(_) => 0,
        }
    })
}


fn ending_session<'a>(_agent: &'a AgentFile, _dirs: &'a SpoolDirs, _executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async { SESSION_CYCLES })
}


fn config_with(cycles: agent_windows::types::CyclesFn) -> SessionConfig {
    SessionConfig {
        pause: never_pause,
        max_cycles: MANY_CYCLES,
        cycles,
    }
}


const MAX_AUDIT_POLLS: u32 = 100_000;


/// Resolves once the first order is audited (its outcome line is blocked by the held spool lock), so the others are queued and not started.
fn after_first_audit(audit: PathBuf, release: mpsc::Sender<()>) -> InterruptWait {
    Box::pin(async move {
        let mut polls = 0;
        while polls < MAX_AUDIT_POLLS && !fs::read_to_string(&audit).is_ok_and(|text| text.contains("sequence 1")) {
            polls += 1;
            tokio::task::yield_now().await;
        }
        release.send(()).map_err(std::io::Error::other)
    })
}


struct SpoolHold {
    release: mpsc::Sender<()>,
    holder: thread::JoinHandle<Result<(), mpsc::RecvTimeoutError>>,
}


/// Holds the spool lock until told to release it (or the hang guard ends the wait), so no outcome line completes before the stop is raised.
fn hold_spool(spool: &Path) -> Result<SpoolHold, Box<dyn std::error::Error>> {
    let held = fs::OpenOptions::new().create(true).append(true).open(spool)?;
    held.lock()?;
    let (release, released) = mpsc::channel();
    let holder = thread::spawn(move || {
        let waited = released.recv_timeout(Duration::from_secs(HANG_GUARD_SECONDS));
        drop(held);
        waited
    });
    Ok(SpoolHold { release, holder })
}


fn run_body(
    made: &Site,
    rounds: u64,
    config: SessionConfig,
    pace: fn(u64) -> Duration,
    interrupt: InterruptWait,
) -> Result<Result<(), ServeError>, Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start(
                &made.state,
                &made.spool,
                (rounds, config),
                empty_output,
                pace,
                accept_any_entries,
                interrupt,
            ),
        )
        .await
    };
    Ok(runtime.block_on(guarded).map_err(|_| "hang guard: the service body did not end")?)
}


#[test]
fn a_cause_is_logged_once_and_a_success_forgets_it() -> TestResult {
    let mut last = None;
    assert!(note_failure(&mut last, "refused"));
    assert!(!note_failure(&mut last, "refused"));
    assert!(note_failure(&mut last, "another"));
    assert_eq!(settle_run(Ok(()), &mut last), 1);
    assert_eq!(last, None);
    assert_eq!(settle_run(Err("refused".to_owned()), &mut last), 0);
    assert_eq!(last.as_deref(), Some("refused"));
    Ok(())
}


#[test]
fn a_long_cause_is_cut_and_two_causes_with_the_same_head_are_one() -> TestResult {
    let mut last = None;
    let first = "a".repeat(MAX_FAILURE_CHARS + FIRST_EXTRA);
    let second = "a".repeat(MAX_FAILURE_CHARS + SECOND_EXTRA);
    assert!(note_failure(&mut last, &first));
    assert_eq!(last.as_deref().map(str::len), Some(MAX_FAILURE_CHARS));
    assert!(!note_failure(&mut last, &second));
    Ok(())
}


#[tokio::test]
async fn the_cycles_run_the_agent_each_time_and_a_failed_run_never_ends_them() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    let config = SessionConfig {
        pause: instant_pause,
        max_cycles: THREE_CYCLES,
        cycles: boxed_cycles,
    };
    let executors = Executors::default();
    assert_eq!(run_cycles(&started.agent, &started.spool_dirs, &executors, &config).await, 0);
    let none = SessionConfig { max_cycles: 0, ..config };
    assert_eq!(run_cycles(&started.agent, &started.spool_dirs, &executors, &none).await, 0);
    Ok(())
}


#[tokio::test]
async fn the_production_pause_sleeps_and_the_flag_is_raised_when_the_future_resolves() -> TestResult {
    sleep_pause(Duration::ZERO).await;
    let flag = AtomicBool::new(false);
    assert_eq!(then_stop(ready(FIVE), &flag).await, FIVE);
    assert!(flag.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test]
async fn the_race_names_the_first_that_resolves_in_a_fixed_order() -> TestResult {
    let interrupted = race(ready(Ok(())), ready(Ok(Stop::RoundCap)), ready(1)).await;
    assert!(matches!(interrupted, Ended::Interrupted(Ok(()))));
    let rounds = race(pending(), ready(Ok(Stop::RoundCap)), ready(1)).await;
    assert!(matches!(rounds, Ended::Rounds(Ok(Stop::RoundCap))));
    let session = race(pending(), pending(), ready(1)).await;
    assert!(matches!(session, Ended::SessionEnded(1)));
    Ok(())
}


#[test]
fn a_stop_with_orders_in_flight_settles_them_audits_them_and_logs_the_rest_lost() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let SpoolHold { release, holder } = hold_spool(&made.spool)?;
    let result = run_body(
        &made,
        MANY_ROUNDS,
        config_with(queueing_session),
        parked,
        after_first_audit(made.state.join("audit-log"), release),
    )?;
    holder.join().map_err(|_| "the spool holder thread panicked")??;
    assert!(result.is_ok(), "{result:?}");
    let audit = fs::read_to_string(made.state.join("audit-log"))?;
    assert!(audit.contains("command.ping") && audit.contains("sequence 1"), "{audit}");
    assert!(!audit.contains("command.collect_status") && !audit.contains("sequence 2"), "{audit}");
    assert!(!audit.contains("sequence 3"), "{audit}");
    assert!(audit.contains("\"tenant\":\"lab\""), "{audit}");
    assert!(audit.contains("agent_windows_command"), "{audit}");
    Ok(())
}


#[test]
fn a_session_that_ends_stops_the_rounds_and_is_the_round_cap() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let result = run_body(&made, MANY_ROUNDS, config_with(ending_session), parked, Box::pin(pending()))?;
    assert!(matches!(result, Err(ServeError::RoundCap)), "{result:?}");
    Ok(())
}


#[test]
fn a_rounds_worker_that_ends_first_stops_the_session() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let result = run_body(&made, 1, idle_session(), parked_zero, Box::pin(pending()))?;
    assert!(matches!(result, Err(ServeError::RoundCap)), "{result:?}");
    Ok(())
}


fn parked_zero(_seconds: u64) -> Duration {
    Duration::ZERO
}


fn applied_fake(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Ok(())
}


fn active_fake(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Ok(ListedStatus {
        status: IsolationStatus {
            verdict: Verdict::Isolated,
            findings: Vec::new(),
        },
        range: RangeCheck::Checked,
    })
}


fn range_fake(_workers: &RangeWorkers) -> Result<PortRanges, IsolationError> {
    Ok(PortRanges {
        v4: PortRange {
            low: FAKE_LOW,
            high: FAKE_HIGH,
        },
        v6: PortRange {
            low: FAKE_LOW,
            high: FAKE_HIGH,
        },
    })
}


fn isolate_envelope() -> serde_json::Value {
    json!({
        "key_id": "k", "key_class": "routine", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": 1, "nonce": vec![ZERO_BYTE; NONCE_BYTES], "action": "Isolate",
    })
}


fn queue_isolate(executors: &Executors<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let isolate = executors.isolate.ok_or("no isolate executor")?;
    isolate(serde_json::from_value(isolate_envelope())?).map_err(|refused: ExecuteRefusal| refused.to_string())?;
    Ok(())
}


fn isolate_then_wait_for_restart<'a>(
    _agent: &'a AgentFile,
    _dirs: &'a SpoolDirs,
    executors: &'a Executors<'a>,
    _config: &'a SessionConfig,
) -> Boxed<'a> {
    Box::pin(async move {
        match (queue_isolate(executors), executors.restart) {
            (Ok(()), Some(restart)) => {
                restart.notified().await;
                SESSION_CYCLES
            }
            _ => 0,
        }
    })
}


const KILL_LINE_POLLS: u32 = 2_000;


const KILL_LINE_POLL: Duration = Duration::from_millis(5);


const KILL_PROCESS_ID: u32 = 4_242;


const KILL_START_MILLIS: u64 = 1_765_000_123_456;


fn kill_envelope() -> serde_json::Value {
    json!({
        "key_id": "k", "key_class": "sensitive", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": 1, "nonce": vec![ZERO_BYTE; NONCE_BYTES],
        "action": { "Kill": { "process_id": KILL_PROCESS_ID, "start_ticks": KILL_START_MILLIS, "boot_id": NIL_BOOT_ID } },
    })
}


fn queue_kill(executors: &Executors<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let kill = executors.kill.ok_or("no kill executor")?;
    kill(serde_json::from_value(kill_envelope())?).map_err(|refused: ExecuteRefusal| refused.to_string())?;
    Ok(())
}


fn kill_line_written(spool: &Path) -> bool {
    fs::read_to_string(spool).is_ok_and(|text| text.contains("\"kind\":\"kill\""))
}


fn kill_then_wait_for_line<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        let queued = queue_kill(executors);
        let mut polls = 0;
        while queued.is_ok() && !kill_line_written(&agent.spool_file) && polls < KILL_LINE_POLLS {
            tokio::time::sleep(KILL_LINE_POLL).await;
            polls += 1;
        }
        SESSION_CYCLES
    })
}


const UPDATE_DIGEST_CHARS: usize = 64;


const POLICY_TEXT: &str = "poll_interval_seconds: 7\n";


const POLICY_VERSION: u64 = 4;


fn queue_policy(executors: &Executors<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let change = executors.change_policy.ok_or("no change_policy executor")?;
    let envelope = json!({
        "key_id": "k", "key_class": "sensitive", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": 1, "nonce": vec![ZERO_BYTE; NONCE_BYTES],
        "action": { "ChangePolicy": { "version": POLICY_VERSION, "policy": POLICY_TEXT } },
    });
    change(serde_json::from_value(envelope)?).map_err(|refused: ExecuteRefusal| refused.to_string())?;
    Ok(())
}


fn policy_line_written(spool: &Path) -> bool {
    fs::read_to_string(spool).is_ok_and(|text| text.contains("policy_applied"))
}


fn change_policy_then_wait_for_line<'a>(
    agent: &'a AgentFile,
    _dirs: &'a SpoolDirs,
    executors: &'a Executors<'a>,
    _config: &'a SessionConfig,
) -> Boxed<'a> {
    Box::pin(async move {
        let queued = queue_policy(executors);
        let mut polls = 0;
        while queued.is_ok() && !policy_line_written(&agent.spool_file) && polls < KILL_LINE_POLLS {
            tokio::time::sleep(KILL_LINE_POLL).await;
            polls += 1;
        }
        SESSION_CYCLES
    })
}


fn queue_update(executors: &Executors<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let update = executors.update.ok_or("no update executor")?;
    let action = agent_command::model::Action::Update {
        version: "0.2.0".to_owned(),
        sha256: "0".repeat(UPDATE_DIGEST_CHARS),
        size: 1,
        release_signature: [0; agent_command::model::RELEASE_SIGNATURE_BYTES],
    };
    let envelope = json!({
        "key_id": "k", "key_class": "sensitive", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": 1, "nonce": vec![ZERO_BYTE; NONCE_BYTES],
        "action": serde_json::to_value(action)?,
    });
    update(serde_json::from_value(envelope)?).map_err(|refused: ExecuteRefusal| refused.to_string())?;
    Ok(())
}


fn update_line_written(spool: &Path) -> bool {
    fs::read_to_string(spool).is_ok_and(|text| text.contains("\"kind\":\"update\""))
}


fn update_then_wait_for_line<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        let queued = queue_update(executors);
        let mut polls = 0;
        while queued.is_ok() && !update_line_written(&agent.spool_file) && polls < KILL_LINE_POLLS {
            tokio::time::sleep(KILL_LINE_POLL).await;
            polls += 1;
        }
        SESSION_CYCLES
    })
}


fn run_isolation(
    made: &Site,
    config: SessionConfig,
    calls: (IsolateWithFn, ListingFn, RangeReadFn, SpawnFn, StageHook, MetricsSource, DeployBodyFn),
) -> TestResult {
    run_isolation_with(made, config, calls, empty_output)
}


fn run_isolation_with(
    made: &Site,
    config: SessionConfig,
    calls: (IsolateWithFn, ListingFn, RangeReadFn, SpawnFn, StageHook, MetricsSource, DeployBodyFn),
    runner: agent_windows::types::RunFn,
) -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    fs::write(made.state.join("command.state"), "")?;
    let agent_path = made.state.join("agent.yaml");
    fs::write(&agent_path, fs::read_to_string(&agent_path)?.replace("127.0.0.1:8443", "192.0.2.1:8443"))?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (runner, parked, accept_any_entries),
                (Box::pin(pending()), &NO_HOOKS, None, config, None),
                calls,
            ),
        )
        .await
    };
    let result = runtime.block_on(guarded).map_err(|_| "hang guard: the redial was never asked")?;
    assert!(matches!(result, Err(ServeError::RoundCap)), "{result:?}");
    Ok(())
}


#[test]
fn start_with_wires_the_given_isolate_calls_and_the_restart_notify_to_the_session() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    run_isolation(
        &made,
        config_with(isolate_then_wait_for_restart),
        (
            applied_fake,
            active_fake,
            range_fake,
            spawn_named,
            keep_stage,
            no_metrics,
            unsupported_body,
        ),
    )?;
    let spooled = fs::read_to_string(&made.spool)?;
    let commands: Vec<&str> = spooled.lines().filter(|text| text.contains("ostyr.agent.command")).collect();
    assert_eq!(commands.len(), 1, "{spooled}");
    let line: serde_json::Value = serde_json::from_str(commands.first().ok_or("no command line")?)?;
    assert_eq!(line.pointer("/agent/command/kind"), Some(&json!("isolate")), "{spooled}");
    assert_eq!(line.pointer("/event/outcome"), Some(&json!("success")), "{spooled}");
    assert_eq!(line.pointer("/agent/command/sequence"), Some(&json!(1)), "{spooled}");
    Ok(())
}


#[test]
fn start_with_gives_the_session_a_kill_executor_that_runs_the_production_terminate() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    run_isolation(
        &made,
        config_with(kill_then_wait_for_line),
        (
            applied_fake,
            active_fake,
            range_fake,
            spawn_named,
            keep_stage,
            no_metrics,
            unsupported_body,
        ),
    )?;
    let spooled = fs::read_to_string(&made.spool)?;
    let commands: Vec<&str> = spooled.lines().filter(|text| text.contains("ostyr.agent.command")).collect();
    assert_eq!(commands.len(), 1, "{spooled}");
    let line: serde_json::Value = serde_json::from_str(commands.first().ok_or("no command line")?)?;
    assert_eq!(line.pointer("/agent/command/kind"), Some(&json!("kill")), "{spooled}");
    assert_eq!(line.pointer("/event/outcome"), Some(&json!("failure")), "{spooled}");
    assert_eq!(line.pointer("/agent/command/reason"), Some(&json!("open_failed")), "{spooled}");
    Ok(())
}


#[test]
fn start_with_gives_the_session_a_change_policy_executor_that_applies_through_the_live_engine() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    run_isolation(
        &made,
        config_with(change_policy_then_wait_for_line),
        (
            applied_fake,
            active_fake,
            range_fake,
            spawn_named,
            keep_stage,
            no_metrics,
            unsupported_body,
        ),
    )?;
    let spooled = fs::read_to_string(&made.spool)?;
    let applied: Vec<serde_json::Value> = spooled
        .lines()
        .filter(|text| text.contains("policy_applied"))
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(applied.len(), 1, "{spooled}");
    assert_eq!(
        applied.first().and_then(|line| line.pointer("/agent/policy/version")),
        Some(&json!(POLICY_VERSION))
    );
    assert_eq!(
        applied.first().and_then(|line| line.pointer("/agent/policy/sha256")),
        Some(&json!(hex_text(&executable_digest(POLICY_TEXT.as_bytes()))))
    );
    assert_eq!(fs::read_to_string(made.state.join("policy.yaml"))?, POLICY_TEXT);
    assert_eq!(
        fs::read_to_string(made.state.join("policy").join("version"))?,
        format!("{POLICY_VERSION}\n")
    );
    let audit = fs::read_to_string(made.state.join("audit-log"))?;
    assert!(
        audit.contains("policy.change_started") && audit.contains("command.change_policy"),
        "{audit}"
    );
    Ok(())
}


const HELD_GUARD_SECONDS: u64 = 20;


const PREVIOUS_OVERLAY: &str = "batch: 100\n";


const PREVIOUS_VERSION: &str = "3\n";


const HELD_SETTINGS: &str = "audit_file: audit-other\n";


fn replaced_overlay_in_place(state: &Path) -> bool {
    fs::read_to_string(state.join("policy.yaml")).is_ok_and(|text| text == POLICY_TEXT)
}


fn held_change_then_stop<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        let state = agent.audit_file.parent().map(Path::to_path_buf);
        let held = state
            .as_ref()
            .is_some_and(|directory| fs::write(directory.join("settings.yaml"), HELD_SETTINGS).is_ok());
        let queued = queue_policy(executors);
        let mut polls = 0;
        while held && queued.is_ok() && !state.as_ref().is_some_and(|directory| replaced_overlay_in_place(directory)) && polls < KILL_LINE_POLLS {
            tokio::time::sleep(KILL_LINE_POLL).await;
            polls += 1;
        }
        SESSION_CYCLES
    })
}


#[test]
fn a_service_stop_ends_a_held_confirmation_as_unconfirmed_through_the_production_wiring() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    fs::write(made.state.join("policy.yaml"), PREVIOUS_OVERLAY)?;
    fs::create_dir(made.state.join("policy"))?;
    fs::write(made.state.join("policy").join("version"), PREVIOUS_VERSION)?;
    fs::write(made.state.join("command.state"), "")?;
    let agent_path = made.state.join("agent.yaml");
    fs::write(&agent_path, fs::read_to_string(&agent_path)?.replace("127.0.0.1:8443", "192.0.2.1:8443"))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HELD_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (empty_output, parked, accept_any_entries),
                (Box::pin(pending()), &NO_HOOKS, None, config_with(held_change_then_stop), None),
                (
                    applied_fake,
                    active_fake,
                    range_fake,
                    spawn_named,
                    keep_stage,
                    no_metrics,
                    unsupported_body,
                ),
            ),
        )
        .await
    };
    let result = runtime
        .block_on(guarded)
        .map_err(|_| "hang guard: the stop did not end the held confirmation before its own deadline")?;
    assert!(matches!(result, Err(ServeError::RoundCap)), "{result:?}");
    let spooled = fs::read_to_string(&made.spool)?;
    assert!(spooled.contains("\"reason\":\"unconfirmed\""), "{spooled}");
    assert!(spooled.contains("policy_refused"), "{spooled}");
    assert_eq!(fs::read_to_string(made.state.join("policy.yaml"))?, PREVIOUS_OVERLAY);
    assert_eq!(fs::read_to_string(made.state.join("policy").join("version"))?, PREVIOUS_VERSION);
    Ok(())
}


fn refusing_spawn(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
}


fn dropping_spawn(_name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    drop(job);
    Ok(())
}


fn start_with_spawn(spawn: SpawnFn) -> Result<Result<(), ServeError>, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let made = site(root.path())?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (empty_output, parked, accept_any_entries),
                (Box::pin(pending()), &NO_HOOKS, None, config_with(ending_session), None),
                (applied_fake, active_fake, range_fake, spawn, keep_stage, no_metrics, unsupported_body),
            ),
        )
        .await
    };
    Ok(runtime.block_on(guarded).map_err(|_| "hang guard: the start never ended")?)
}


#[test]
fn a_rounds_thread_that_cannot_start_ends_the_service_with_a_named_error_never_a_panic() -> TestResult {
    let refused = start_with_spawn(refusing_spawn)?;
    assert!(
        matches!(
            &refused,
            Err(ServeError::Blocking {
                site: "serve_rounds",
                source: BlockingError::Unavailable { .. }
            })
        ),
        "{refused:?}"
    );
    assert_eq!(exit_number(&refused), 1);
    assert_eq!(
        refused.map_err(|error| error.to_string()),
        Err("the blocking site serve_rounds did not run".to_owned())
    );
    Ok(())
}


#[test]
fn a_rounds_thread_that_is_lost_ends_the_service_with_a_named_error() -> TestResult {
    let lost = start_with_spawn(dropping_spawn)?;
    assert!(
        matches!(
            &lost,
            Err(ServeError::Blocking {
                site: "serve_rounds",
                source: BlockingError::Lost
            })
        ),
        "{lost:?}"
    );
    Ok(())
}


#[test]
fn no_blocking_pool_call_is_left_in_the_crate_sources() -> TestResult {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let files: Vec<PathBuf> = [source.clone(), source.join("bin")]
        .iter()
        .map(fs::read_dir)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .map(|entry| entry.map(|found| found.path()))
        .collect::<Result<Vec<_>, _>>()?;
    let rust_files: Vec<&PathBuf> = files
        .iter()
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .collect();
    assert!(rust_files.len() > MIN_SOURCE_FILES, "{rust_files:?}");
    let offenders: Vec<&PathBuf> = rust_files
        .into_iter()
        .filter(|path| fs::read_to_string(path).is_ok_and(|text| text.contains(BLOCKING_POOL_CALL)))
        .collect();
    assert!(offenders.is_empty(), "{offenders:?}");
    Ok(())
}


const MIN_SOURCE_FILES: usize = 10;


const BLOCKING_POOL_CALL: &str = concat!("spawn", "_blocking");


#[tokio::test]
async fn every_cycle_gets_the_one_reset_memory_made_before_the_first_run() -> TestResult {
    let seen: std::sync::Arc<std::sync::Mutex<Vec<std::sync::Arc<agent_channel::agent_app::ResetMemory>>>> = std::sync::Arc::default();
    let shared = std::sync::Arc::clone(&seen);
    let pause = |_: Duration| -> PauseFuture { Box::pin(async {}) };
    let succeeded = cycle_runs(THREE_CYCLES, &pause, move |memory| {
        let cycle_seen = std::sync::Arc::clone(&shared);
        async move {
            cycle_seen.lock().map_err(|error| error.to_string())?.push(memory);
            Ok(())
        }
    })
    .await;
    assert_eq!(succeeded, THREE_CYCLES);
    let memories = seen.lock().map_err(|error| error.to_string())?;
    assert_eq!(memories.len(), usize::try_from(THREE_CYCLES)?);
    assert!(memories
        .windows(PAIR)
        .all(|pair| matches!(pair, [first, second] if std::sync::Arc::ptr_eq(first, second))));
    Ok(())
}


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct CaptureWriter(Arc<Mutex<Vec<u8>>>);


impl Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_poisoned| std::io::Error::other("capture poisoned"))
            .map(|mut held| {
                held.extend_from_slice(bytes);
                bytes.len()
            })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn logged_text(failures: &[String]) -> Result<String, Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || CaptureWriter(Arc::clone(&writer)))
        .finish();
    {
        let _capture = tracing::subscriber::set_default(subscriber);
        let mut last = None;
        failures.iter().for_each(|failure| {
            note_failure(&mut last, failure);
        });
    }
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    Ok(text)
}


const EXACT_CAUSE_CHARS: usize = 200;


const ONE_OVER_CHARS: usize = 201;


const LONG_CAUSE_CHARS: usize = 5_000;


#[test]
fn a_cause_of_exactly_the_limit_is_logged_whole_with_no_marker() -> TestResult {
    let text = logged_text(&["b".repeat(EXACT_CAUSE_CHARS)])?;
    assert!(text.contains(&"b".repeat(EXACT_CAUSE_CHARS)));
    assert!(!text.contains(FAILURE_CUT_MARKER));
    Ok(())
}


#[test]
fn a_cut_cause_carries_the_marker_and_the_omitted_count() -> TestResult {
    let one = logged_text(&[format!("{}!", "c".repeat(EXACT_CAUSE_CHARS))])?;
    assert!(one.contains(&format!("{}...[cut, 1 characters omitted]", "c".repeat(MAX_FAILURE_CHARS))));
    assert!(!one.contains('!'));
    let long = logged_text(&["d".repeat(LONG_CAUSE_CHARS)])?;
    assert!(long.contains(&format!("{}...[cut, 4800 characters omitted]", "d".repeat(MAX_FAILURE_CHARS))));
    assert!(!long.contains(&"d".repeat(ONE_OVER_CHARS)));
    Ok(())
}


#[test]
fn a_multibyte_cause_is_counted_in_characters_and_two_equal_heads_log_once() -> TestResult {
    let first = "é".repeat(LONG_CAUSE_CHARS);
    let second = "é".repeat(ONE_OVER_CHARS);
    let text = logged_text(&[first, second])?;
    assert_eq!(text.matches("agent run failed").count(), 1);
    assert!(text.contains("4800 characters omitted"));
    let marker_only = logged_text(&[FAILURE_CUT_MARKER.to_owned()])?;
    assert!(marker_only.contains(FAILURE_CUT_MARKER));
    assert!(!marker_only.contains("characters omitted"));
    Ok(())
}


#[test]
fn start_with_gives_the_session_an_update_executor_that_stages_through_the_production_environment() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    run_isolation(
        &made,
        config_with(update_then_wait_for_line),
        (
            applied_fake,
            active_fake,
            range_fake,
            spawn_named,
            keep_stage,
            no_metrics,
            unsupported_body,
        ),
    )?;
    let spooled = fs::read_to_string(&made.spool)?;
    let commands: Vec<serde_json::Value> = spooled
        .lines()
        .filter(|text| text.contains("\"kind\":\"update\""))
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(commands.len(), 1, "{spooled}");
    assert_eq!(
        commands.first().and_then(|line| line.pointer("/event/outcome")),
        Some(&json!("failure")),
        "{spooled}"
    );
    assert_eq!(
        commands.first().and_then(|line| line.pointer("/agent/command/reason")),
        Some(&json!("release_keys_invalid")),
        "{spooled}"
    );
    let audit = fs::read_to_string(made.state.join("audit-log"))?;
    assert!(audit.contains("update.stage_started") && audit.contains("command.update"), "{audit}");
    Ok(())
}


fn host_line_written(spool: &Path) -> bool {
    fs::read_to_string(spool).is_ok_and(|text| text.contains("ostyr.host_metrics"))
}


fn wait_for_host_line<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, _executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        let mut polls = 0;
        while !host_line_written(&agent.spool_file) && polls < KILL_LINE_POLLS {
            tokio::time::sleep(KILL_LINE_POLL).await;
            polls += 1;
        }
        SESSION_CYCLES
    })
}


fn unreadable_cpu() -> io::Result<sys_windows::host_metrics::CpuTimes> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}


fn unreadable_memory() -> io::Result<sys_windows::host_metrics::MemoryStatus> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}


fn one_millisecond() -> u64 {
    1
}


fn unreadable_drive_type(_root: &str) -> io::Result<u32> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn unreadable_disk(_root: &str) -> io::Result<sys_windows::host_metrics::DiskSpace> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn a_computer() -> Option<String> {
    Some("PC-02".to_owned())
}


fn fake_hooks() -> Option<MetricsHooks> {
    Some(MetricsHooks {
        cpu: unreadable_cpu,
        memory: unreadable_memory,
        uptime_milliseconds: one_millisecond,
        drive_type: unreadable_drive_type,
        disk_space: unreadable_disk,
        computer_name: a_computer,
    })
}


#[test]
fn start_with_isolation_hands_the_metrics_source_it_is_given_to_the_rounds() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    run_isolation(
        &made,
        config_with(wait_for_host_line),
        (
            applied_fake,
            active_fake,
            range_fake,
            spawn_named,
            keep_stage,
            fake_hooks,
            unsupported_body,
        ),
    )?;
    let spooled = fs::read_to_string(&made.spool)?;
    assert!(spooled.contains("ostyr.host_metrics"), "{spooled}");
    Ok(())
}


#[test]
fn the_production_service_config_wires_production_metrics() -> TestResult {
    assert!(fn_addr_eq(PRODUCTION.metrics, production_metrics as MetricsSource));
    assert!(!fn_addr_eq(PRODUCTION.metrics, fake_hooks as MetricsSource));
    Ok(())
}


fn other_body(_env: &DeployEnv, _deploy: &DeployOrder, _trail: &DeployTrail<'_>) -> DeployEnd {
    DeployEnd::Stopped
}


#[test]
fn the_production_service_config_wires_the_shipped_deploy_body() -> TestResult {
    let shipped = agent_windows::service::PRODUCTION.deploy;
    assert!(std::ptr::fn_addr_eq(shipped, deploy_body as DeployBodyFn));
    assert!(!std::ptr::fn_addr_eq(shipped, other_body as DeployBodyFn));
    Ok(())
}


#[test]
fn no_metrics_gives_no_hooks() -> TestResult {
    assert!(no_metrics().is_none());
    Ok(())
}


const SCAN_SECOND: u64 = 2;


const SCAN_HELD: &str = r"C:\held-session-scan";


fn scan_marker(suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("r02m5-session-{}{suffix}", std::process::id()))
}


fn held_scan_runner(request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    if request.args.last().is_some_and(|path| path == SCAN_HELD) {
        let go = scan_marker(".go");
        fs::File::create(scan_marker(".entered"))
            .ok()
            .and_then(|_entered| {
                (0..KILL_LINE_POLLS).find(|_| {
                    thread::sleep(KILL_LINE_POLL);
                    go.exists()
                })
            })
            .map_or(Ok(RunEnd::Failed(None)), |_released| Ok(RunEnd::Done))
    } else {
        Ok(RunEnd::Done)
    }
}


fn scan_envelope(sequence: u64, action: serde_json::Value) -> serde_json::Value {
    json!({
        "key_id": "k", "key_class": "routine", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": sequence, "nonce": vec![ZERO_BYTE; NONCE_BYTES], "action": action,
    })
}


fn spool_has(spool: &Path, needle: &str) -> bool {
    fs::read_to_string(spool).is_ok_and(|text| text.contains(needle))
}


async fn wait_until(mut done: impl FnMut() -> bool) -> bool {
    let mut polls = 0;
    while !done() && polls < KILL_LINE_POLLS {
        tokio::time::sleep(KILL_LINE_POLL).await;
        polls += 1;
    }
    done()
}


fn scan_held_then_ping<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        let scan = executors.av_scan.ok_or("no av_scan executor");
        let ping = executors.ping.ok_or("no ping executor");
        let queued = scan.and_then(|call| {
            call(serde_json::from_value(scan_envelope(1, json!({ "AvScan": { "path": SCAN_HELD } }))).map_err(|_| "bad")?).map_err(|_| "refused")
        });
        let entered = wait_until(|| scan_marker(".entered").exists()).await;
        let pinged =
            ping.and_then(|call| call(serde_json::from_value(scan_envelope(SCAN_SECOND, json!("Ping"))).map_err(|_| "bad")?).map_err(|_| "refused"));
        let ping_settled = wait_until(|| spool_has(&agent.spool_file, "\"kind\":\"ping\"")).await;
        let scan_pending = !spool_has(&agent.spool_file, "\"kind\":\"av_scan\"");
        if let Err(failure) = fs::File::create(scan_marker(".go")) {
            tracing::error!(%failure, "the scan was not released");
        }
        let scan_settled = wait_until(|| spool_has(&agent.spool_file, "\"kind\":\"av_scan\"")).await;
        let seen = (queued.is_ok(), entered, pinged.is_ok(), ping_settled, scan_pending, scan_settled);
        if let Err(failure) = fs::write(scan_marker(".seen"), format!("{seen:?}")) {
            tracing::error!(%failure, "the seen note was not written");
        }
        SESSION_CYCLES
    })
}


#[test]
fn a_held_scan_does_not_hold_a_ping_or_the_runtime_through_the_production_start() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    run_isolation_with(
        &made,
        config_with(scan_held_then_ping),
        (
            applied_fake,
            active_fake,
            range_fake,
            spawn_named,
            keep_stage,
            no_metrics,
            unsupported_body,
        ),
        held_scan_runner,
    )?;
    assert_eq!(fs::read_to_string(scan_marker(".seen"))?, "(true, true, true, true, true, true)");
    Ok(())
}
