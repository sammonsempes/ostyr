#![cfg(unix)]


use crate::isolation_common as isolation;
use crate::types;
use agent_channel::blocking::spawn_named;
use agent_channel::outcome::kind_word;
use agent_channel::types::SpawnFn;
use agent_command::model::KeyClass;
use agent_windows::dispatch::{command_kind, kind_name, settle_order, AdminEnv, AdminKind, AdminOrder, COMMAND_MODULE, STATUS_FN};
use agent_windows::outcome::OutcomeSink;
use agent_windows::types::IsolateWithFn;
use core_audit::log::genesis_log;
use core_config::reload::ReloadContext;
use isolation::{apply_dropping_spawn, apply_refusing_spawn, dropping_spawn, forbidden_spawn, isolation_env, refusing_spawn};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use sys_windows::isolation_types::{IsolationError, IsolationPlan, MismatchReason, PortRanges};
use tempfile::{tempdir, TempDir};
use types::TestResult;


const GOOD: &str = "audit_file: audit-log\n";


const SEQUENCE: u64 = 7;


const ISSUED_AT: u64 = 99;


const HANG_GUARD: Duration = Duration::from_secs(20);


const ENGINE_CODE: u32 = 5;


const TINY_LIMIT: u64 = 1;


const THREE: usize = 3;


const AUDIT_RECORDS_OF_AN_ISOLATE: usize = 2;


struct Site {
    env: AdminEnv,
    log_path: PathBuf,
    spool: PathBuf,
    root: TempDir,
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


fn site() -> Result<Site, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    fs::write(root.path().join("settings.yaml"), GOOD)?;
    fs::write(root.path().join("command.state"), "")?;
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
            terminate: agent_windows::dispatch::TERMINATE_FN,
            policy: isolation::policy_env(root.path()),
            update: isolation::update_env(root.path())?,
            deploy: isolation::deploy_env(root.path()),
        },
        log_path,
        spool,
        root,
    })
}


fn order(kind: AdminKind) -> AdminOrder {
    AdminOrder {
        kind,
        key_class: KeyClass::Sensitive,
        sequence: SEQUENCE,
        issued_at: ISSUED_AT,
    }
}


fn spool_lines(made: &Site) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let text = if made.spool.exists() {
        fs::read_to_string(&made.spool)?
    } else {
        String::new()
    };
    Ok(text.lines().map(serde_json::from_str).collect::<Result<Vec<Value>, _>>()?)
}


fn field<'a>(line: &'a Value, path: &str) -> Result<&'a Value, Box<dyn std::error::Error>> {
    Ok(line.pointer(path).ok_or_else(|| format!("no {path} in {line}"))?)
}


fn only_line(made: &Site) -> Result<Value, Box<dyn std::error::Error>> {
    let mut lines = spool_lines(made)?;
    assert_eq!(lines.len(), 1, "{lines:?}");
    Ok(lines.remove(0))
}


fn sink_with(made: &Site, limit: u64, pause: Arc<dyn Fn() + Send + Sync>) -> Arc<OutcomeSink> {
    Arc::new(OutcomeSink {
        spool: made.spool.clone(),
        limit: Arc::new(move || limit),
        lock_attempts: isolation::SINK_ATTEMPTS,
        pause,
        now: isolation::fixed_now,
        failed: AtomicU64::new(0),
    })
}


async fn restart_ready(made: &Site) -> bool {
    tokio::time::timeout(Duration::ZERO, made.env.restart.notified()).await.is_ok()
}


fn unavailable(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Err(IsolationError::EngineUnavailable { code: ENGINE_CODE })
}


fn mismatching(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Err(IsolationError::Mismatch(MismatchReason::Differs { missing: 1, extra: 1 }))
}


fn panicking(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    std::panic::resume_unwind(Box::new(ENGINE_CODE))
}


#[test]
fn the_admin_kinds_use_the_words_of_the_outcome_module() -> TestResult {
    [AdminKind::Ping, AdminKind::CollectStatus, AdminKind::Isolate, AdminKind::ChangePolicy]
        .iter()
        .for_each(|kind| assert_eq!(kind_name(*kind), kind_word(command_kind(*kind))));
    Ok(())
}


#[tokio::test]
async fn a_ping_a_status_and_an_isolate_each_write_one_success_line() -> TestResult {
    for kind in [AdminKind::Ping, AdminKind::CollectStatus, AdminKind::Isolate] {
        let made = site()?;
        settle_order(&made.env, order(kind)).await;
        let line = only_line(&made)?;
        assert_eq!(field(&line, "/agent/command/kind")?, kind_name(kind), "{line}");
        assert_eq!(field(&line, "/event/outcome")?, "success", "{line}");
        assert_eq!(field(&line, "/agent/command/reason")?, "ok", "{line}");
        assert_eq!(field(&line, "/agent/command/sequence")?, SEQUENCE, "{line}");
        assert_eq!(field(&line, "/agent/command/issued_at")?, ISSUED_AT, "{line}");
        assert_eq!(field(&line, "/agent/command/key_class")?, "sensitive", "{line}");
        assert_eq!(field(&line, "/@timestamp")?, "1970-01-01T00:00:00Z", "{line}");
    }
    Ok(())
}


#[tokio::test]
async fn the_line_never_holds_the_status_text() -> TestResult {
    let made = site()?;
    settle_order(&made.env, order(AdminKind::CollectStatus)).await;
    let text = fs::read_to_string(&made.spool)?;
    assert!(
        !text.contains("settings_sha256") && !text.contains("version=") && !text.contains("isolation="),
        "{text}"
    );
    Ok(())
}


struct Case {
    name: &'static str,
    kind: AdminKind,
    reason: &'static str,
    state: bool,
    settings: bool,
    spawn: SpawnFn,
    isolate: IsolateWithFn,
}


async fn run_case(case: &Case) -> TestResult {
    let mut made = site()?;
    made.env.isolation.spawn = case.spawn;
    made.env.isolation.isolate = case.isolate;
    if !case.state {
        fs::remove_file(made.root.path().join("command.state"))?;
    }
    if !case.settings {
        fs::remove_file(made.root.path().join("settings.yaml"))?;
    }
    settle_order(&made.env, order(case.kind)).await;
    let line = only_line(&made)?;
    assert_eq!(field(&line, "/event/outcome")?, "failure", "{}: {line}", case.name);
    assert_eq!(field(&line, "/agent/command/reason")?, case.reason, "{}: {line}", case.name);
    let audit = fs::read_to_string(&made.log_path)?;
    assert!(audit.contains(&format!("\"reason\":\"{}\"", case.reason)), "{}: {audit}", case.name);
    Ok(())
}


fn case(name: &'static str, reason: &'static str, spawn: SpawnFn, isolate: IsolateWithFn) -> Case {
    Case {
        name,
        kind: AdminKind::Isolate,
        reason,
        state: true,
        settings: true,
        spawn,
        isolate,
    }
}


#[tokio::test]
async fn every_failure_path_writes_a_failure_line_with_the_reason_of_its_audit_record() -> TestResult {
    let good: IsolateWithFn = isolation::applied;
    let cases = [
        case("unavailable", "wfp_unavailable", spawn_named, unavailable),
        case("mismatch", "mismatch", spawn_named, mismatching),
        case("lost", "worker_lost", spawn_named, panicking),
        case("unstarted", "worker_unavailable", apply_refusing_spawn, good),
        case("dropped", "worker_lost", apply_dropping_spawn, good),
        Case {
            state: false,
            ..case("no state", "verifier_state_absent", spawn_named, good)
        },
        Case {
            kind: AdminKind::CollectStatus,
            settings: false,
            ..case("no settings", "settings_refused", spawn_named, good)
        },
    ];
    for each in &cases {
        run_case(each).await?;
    }
    Ok(())
}


#[tokio::test]
async fn an_audit_that_cannot_write_started_runs_nothing_and_still_writes_the_failure_line() -> TestResult {
    let mut made = site()?;
    made.env.isolation.spawn = forbidden_spawn;
    made.env.audit = Arc::new(genesis_log(File::open("/dev/null")?));
    settle_order(&made.env, order(AdminKind::Isolate)).await;
    let line = only_line(&made)?;
    assert_eq!(field(&line, "/event/outcome")?, "failure", "{line}");
    assert_eq!(field(&line, "/agent/command/reason")?, "audit_unavailable", "{line}");
    Ok(())
}


#[tokio::test]
async fn a_failing_local_audit_after_the_apply_still_writes_the_line() -> TestResult {
    let mut made = site()?;
    made.env.audit = Arc::new(genesis_log(File::open("/dev/null")?));
    settle_order(&made.env, order(AdminKind::Ping)).await;
    let line = only_line(&made)?;
    assert_eq!(field(&line, "/event/outcome")?, "success", "{line}");
    Ok(())
}


#[tokio::test]
async fn the_line_comes_after_the_audit_and_the_redial_notice() -> TestResult {
    let mut made = site()?;
    let audit_lines = Arc::new(AtomicU64::new(0));
    let redial_asked = Arc::new(AtomicBool::new(false));
    let (log_path, restart) = (made.log_path.clone(), Arc::clone(&made.env.restart));
    let (seen_lines, seen_redial) = (Arc::clone(&audit_lines), Arc::clone(&redial_asked));
    made.env.outcomes = Arc::new(OutcomeSink {
        spool: made.spool.clone(),
        limit: Arc::new(move || {
            let count = fs::read_to_string(&log_path).map_or(0, |text| text.lines().count());
            seen_lines.store(u64::try_from(count).unwrap_or(0), Ordering::SeqCst);
            let mut waiting = std::pin::pin!(restart.notified());
            let ready = matches!(waiting.as_mut().poll(&mut Context::from_waker(Waker::noop())), Poll::Ready(()));
            seen_redial.store(ready, Ordering::SeqCst);
            isolation::SINK_LIMIT
        }),
        lock_attempts: isolation::SINK_ATTEMPTS,
        pause: Arc::new(isolation::no_pause),
        now: isolation::fixed_now,
        failed: AtomicU64::new(0),
    });
    settle_order(&made.env, order(AdminKind::Isolate)).await;
    assert_eq!(audit_lines.load(Ordering::SeqCst), u64::try_from(AUDIT_RECORDS_OF_AN_ISOLATE)?);
    assert!(redial_asked.load(Ordering::SeqCst));
    assert!(made.env.last_isolate.lock().await.is_some());
    Ok(())
}


async fn loss_changes_nothing(made: &Site) -> TestResult {
    let audit = fs::read_to_string(&made.log_path)?;
    assert_eq!(audit.lines().count(), AUDIT_RECORDS_OF_AN_ISOLATE, "{audit}");
    assert_eq!(*made.env.last_isolate.lock().await, Some((SEQUENCE, Ok(()))));
    assert!(restart_ready(made).await);
    assert_eq!(made.env.outcomes.failed.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn a_line_that_does_not_fit_is_dropped_and_changes_nothing_else() -> TestResult {
    let mut made = site()?;
    fs::write(&made.spool, "x\n")?;
    made.env.outcomes = sink_with(&made, TINY_LIMIT, Arc::new(isolation::no_pause));
    settle_order(&made.env, order(AdminKind::Isolate)).await;
    assert_eq!(fs::read_to_string(&made.spool)?, "x\n");
    loss_changes_nothing(&made).await
}


#[tokio::test]
async fn a_spool_size_that_cannot_be_read_drops_the_line_and_changes_nothing_else() -> TestResult {
    let made = site()?;
    fs::create_dir(&made.spool)?;
    settle_order(&made.env, order(AdminKind::Isolate)).await;
    loss_changes_nothing(&made).await
}


#[tokio::test]
async fn an_append_error_drops_the_line_and_changes_nothing_else() -> TestResult {
    let mut made = site()?;
    made.spool = made.root.path().join("missing").join("spool");
    made.env.outcomes = sink_with(&made, isolation::SINK_LIMIT, Arc::new(isolation::no_pause));
    settle_order(&made.env, order(AdminKind::Isolate)).await;
    loss_changes_nothing(&made).await
}


#[tokio::test]
async fn a_lock_held_for_every_attempt_drops_the_line_and_changes_nothing_else() -> TestResult {
    let mut made = site()?;
    fs::write(&made.spool, "")?;
    let holder = File::options().read(true).write(true).open(&made.spool)?;
    holder.lock()?;
    let pauses = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&pauses);
    made.env.outcomes = sink_with(
        &made,
        isolation::SINK_LIMIT,
        Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }),
    );
    settle_order(&made.env, order(AdminKind::Isolate)).await;
    assert_eq!(fs::read_to_string(&made.spool)?, "");
    assert!(pauses.load(Ordering::SeqCst) >= u64::from(isolation::SINK_ATTEMPTS));
    drop(holder);
    loss_changes_nothing(&made).await
}


#[tokio::test]
async fn an_outcome_thread_that_cannot_start_or_is_lost_is_one_more_loss() -> TestResult {
    for spawn in [refusing_spawn as SpawnFn, dropping_spawn] {
        let mut made = site()?;
        made.env.isolation.spawn = spawn;
        settle_order(&made.env, order(AdminKind::Ping)).await;
        assert!(!made.spool.exists());
        assert_eq!(made.env.outcomes.failed.load(Ordering::SeqCst), 1);
        assert_eq!(fs::read_to_string(&made.log_path)?.lines().count(), 1);
    }
    Ok(())
}


#[tokio::test]
async fn the_losses_are_counted_each_time() -> TestResult {
    let mut made = site()?;
    made.env.isolation.spawn = refusing_spawn;
    for _ in 0..THREE {
        settle_order(&made.env, order(AdminKind::Ping)).await;
    }
    assert_eq!(made.env.outcomes.failed.load(Ordering::SeqCst), u64::try_from(THREE)?);
    Ok(())
}


fn waiting_pause(
    signal: Mutex<Receiver<()>>,
    released: Arc<AtomicBool>,
    entered: tokio::sync::mpsc::UnboundedSender<()>,
) -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(move || {
        let announced = entered.send(()).is_ok();
        let got = signal.lock().is_ok_and(|receiver| receiver.recv_timeout(HANG_GUARD).is_ok());
        released.fetch_or(got && announced, Ordering::SeqCst);
    })
}


#[tokio::test]
async fn the_append_does_not_block_the_runtime_while_it_waits_for_the_lock() -> TestResult {
    let mut made = site()?;
    fs::write(&made.spool, "")?;
    let holder = File::options().read(true).write(true).open(&made.spool)?;
    holder.lock()?;
    let (sender, receiver) = channel();
    let released = Arc::new(AtomicBool::new(false));
    let (entered, mut inside) = tokio::sync::mpsc::unbounded_channel();
    made.env.outcomes = sink_with(
        &made,
        isolation::SINK_LIMIT,
        waiting_pause(Mutex::new(receiver), Arc::clone(&released), entered),
    );
    let freeing = async {
        inside.recv().await;
        drop(holder);
        sender.send(()).is_ok()
    };
    let (_settled, sent) = tokio::join!(settle_order(&made.env, order(AdminKind::Ping)), freeing);
    assert!(sent);
    assert!(released.load(Ordering::SeqCst), "the runtime was blocked by the append");
    assert_eq!(spool_lines(&made)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_smaller_cap_read_at_the_next_append_refuses_the_next_line() -> TestResult {
    let mut made = site()?;
    let cap = Arc::new(AtomicU64::new(isolation::SINK_LIMIT));
    let live = Arc::clone(&cap);
    made.env.outcomes = Arc::new(OutcomeSink {
        spool: made.spool.clone(),
        limit: Arc::new(move || live.load(Ordering::SeqCst)),
        lock_attempts: isolation::SINK_ATTEMPTS,
        pause: Arc::new(isolation::no_pause),
        now: isolation::fixed_now,
        failed: AtomicU64::new(0),
    });
    settle_order(&made.env, order(AdminKind::Ping)).await;
    assert_eq!(spool_lines(&made)?.len(), 1);
    cap.store(TINY_LIMIT, Ordering::SeqCst);
    settle_order(&made.env, order(AdminKind::Ping)).await;
    assert_eq!(spool_lines(&made)?.len(), 1);
    assert_eq!(made.env.outcomes.failed.load(Ordering::SeqCst), 1);
    Ok(())
}
