use crate::isolation_common as isolation;
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_channel::model::ExecuteRefusal;
use agent_channel::types::SpawnFn;
use agent_command::deploy::{DEPLOY_FAILURE_WORDS, DEPLOY_MAX_RUN_SECONDS, DEPLOY_SUCCESS_WORDS};
use agent_command::model::{Action, Command, KeyClass, PackageManager};
use agent_windows::deploy_run::{DEPLOY_INSTALL_SECONDS, DRAIN_GRACE_SECONDS};
use agent_windows::deploy_slot::{
    deploy_execute_fn, install_end, keep_deploy, lock_winget, try_winget, DeployEnd, DeployEnv, DeployOrder, DeployTrail, DEPLOY_THREAD,
    LOCK_WAIT_SECONDS, MAX_LOCK_LOOKS,
};
use agent_windows::deploy_words::{
    DEPLOY_WORDS, NOTE_CAUSE, NOTE_FOUND, NOTE_LEFT_IN_PLACE, NOTE_MARKER_KEPT, NOTE_PENDING, NOTE_PENDING_BEFORE, NOTE_ROLLBACK_UNSUPPORTED,
    WORD_ALREADY_INSTALLED, WORD_APPLY_FAILED, WORD_BUSY, WORD_FORCED, WORD_INSTALL_DEADLINE, WORD_LOCK_BUSY, WORD_OK, WORD_STATE_CORRUPT,
    WORD_STATE_MISMATCH, WORD_STILL_BROKEN, WORD_UNCHANGED, WORD_UNREADABLE, WORD_UNSUPPORTED,
};
use agent_windows::dispatch::{
    admin_queue, command_kind, kind_name, run_admin_worker, run_order, AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE, COMMAND_MODULE, MAX_ORDER_POLLS,
    REASON_USAGE,
};
use agent_windows::error::DeployRunError;
use agent_windows::types::DeployBodyFn;
use core_audit::log::genesis_log;
use core_config::reload::ReloadContext;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sys_windows::types::ConsoleError;
use tempfile::{tempdir, TempDir};


pub const FIRST: u64 = 11;


pub const SECOND: u64 = 12;


pub const THIRD: u64 = 13;


const ISSUED_AT: u64 = 21;


pub const POLLS: u32 = 6_000;


pub const POLL: Duration = Duration::from_millis(5);


const NONCE_BYTES: usize = 16;


const SETTLE: u32 = 9;


const EXPECTED_LOCK_WAIT: u64 = 60;


const EXPECTED_LOCK_WAIT_MILLIS: u64 = 60_000;


const LOCK_LOOKS: u64 = 601;


const POLL_MILLIS: u64 = 100;


const HELD: &str = "held";


const RELEASE: &str = "release";


const RAN: &str = "ran";


pub struct Site {
    pub env: AdminEnv,
    pub root: TempDir,
    pub spool: PathBuf,
    pub log_path: PathBuf,
}


fn site(body: DeployBodyFn, spawn: SpawnFn, audit: Option<File>) -> Result<Site, Box<dyn std::error::Error>> {
    site_over(|base| DeployEnv { body, ..base }, spawn, audit)
}


pub fn site_over(change: impl FnOnce(DeployEnv) -> DeployEnv, spawn: SpawnFn, audit: Option<File>) -> Result<Site, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    fs::write(root.path().join("command.state"), "")?;
    let spool = root.path().join("spool");
    let log_path = root.path().join("channel.log");
    let writer = OpenOptions::new().create(true).append(true).open(&log_path)?;
    let mut environment = isolation::isolation_env(root.path())?;
    environment.spawn = spawn;
    Ok(Site {
        env: AdminEnv {
            state_dir: root.path().to_path_buf(),
            status: agent_windows::dispatch::STATUS_FN,
            audit: Arc::new(genesis_log(audit.unwrap_or(writer))),
            context: ReloadContext {
                actor_id: COMMAND_MODULE.to_owned(),
                tenant: "lab".to_owned(),
                module: COMMAND_MODULE.to_owned(),
                target: "settings.yaml".to_owned(),
                origin: "reload".to_owned(),
            },
            isolation: environment,
            restart: Arc::new(tokio::sync::Notify::new()),
            last_isolate: tokio::sync::Mutex::new(None),
            outcomes: isolation::sink_at(&spool),
            terminate: agent_windows::dispatch::TERMINATE_FN,
            policy: isolation::policy_env(root.path()),
            update: isolation::update_env(root.path())?,
            deploy: Arc::new(change(isolation::deploy_base(root.path()))),
        },
        root,
        spool,
        log_path,
    })
}


pub fn command(sequence: u64, action: Action) -> Command {
    Command {
        key_id: "k".to_owned(),
        key_class: KeyClass::Sensitive,
        agent_id: "pc01".to_owned(),
        tenant: "lab".to_owned(),
        issued_at: ISSUED_AT,
        expires_at: u64::MAX,
        sequence,
        nonce: [0; NONCE_BYTES],
        action,
    }
}


pub fn deploy_action() -> Action {
    Action::DeployPackage {
        manager: PackageManager::Winget,
        package: "Git.Git".to_owned(),
        version: "2.56.1".to_owned(),
        service: Some("sshd".to_owned()),
        settle_seconds: SETTLE,
    }
}


pub fn order(kind: AdminKind, sequence: u64) -> AdminOrder {
    AdminOrder {
        kind,
        key_class: KeyClass::Sensitive,
        sequence,
        issued_at: ISSUED_AT,
    }
}


/// Hands each word to the worker the way a session does: a deploy through its executor, an isolate as its order.
pub async fn drain(site: &Site, orders: &[(AdminKind, u64)]) -> TestResult {
    let (queue, receiver) = admin_queue();
    let deploy = deploy_execute_fn(queue.clone(), Arc::clone(&site.env.deploy));
    orders.iter().try_for_each(|(kind, sequence)| -> TestResult {
        if *kind == AdminKind::DeployPackage {
            deploy(command(*sequence, deploy_action())).map_err(|refused| refused.to_string())?;
        } else {
            queue.try_send(order(*kind, *sequence))?;
        }
        Ok(())
    })?;
    drop(deploy);
    drop(queue);
    let settled = run_admin_worker(receiver, &site.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    assert_eq!(settled, u64::try_from(orders.len())?);
    Ok(())
}


pub fn text_of(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| {
        tracing::debug!(%error, "file not there yet");
        String::new()
    })
}


pub fn line_for(site: &Site, kind: &str, sequence: u64) -> Option<Value> {
    text_of(&site.spool)
        .lines()
        .filter_map(|text| serde_json::from_str::<Value>(text).ok())
        .find(|line| line.pointer("/agent/command/kind") == Some(&json!(kind)) && line.pointer("/agent/command/sequence") == Some(&json!(sequence)))
}


pub async fn until(what: &str, met: impl Fn() -> bool) -> TestResult {
    let mut polls = 0;
    while !met() && polls < POLLS {
        tokio::time::sleep(POLL).await;
        polls += 1;
    }
    assert!(met(), "hang guard: {what}");
    Ok(())
}


/// The reason of the outcome line, checked against the words the platform reads.
pub async fn reason_of(site: &Site, kind: &str, sequence: u64) -> Result<String, Box<dyn std::error::Error>> {
    until("the outcome line never appeared", || line_for(site, kind, sequence).is_some()).await?;
    let line = line_for(site, kind, sequence).ok_or("no line")?;
    let reason = line
        .pointer("/agent/command/reason")
        .and_then(Value::as_str)
        .ok_or("no reason")?
        .to_owned();
    assert!(reason == "ok" || DEPLOY_FAILURE_WORDS.contains(&reason.as_str()), "{reason}");
    Ok(reason)
}


pub fn slot_taken(site: &Site) -> bool {
    site.env.deploy.slot.load(Ordering::SeqCst)
}


pub async fn slot_freed(site: &Site) -> TestResult {
    until("the slot was never freed", || !slot_taken(site)).await
}


pub fn mark(env: &DeployEnv, name: &str) -> bool {
    fs::write(env.state_dir.join(name), "").is_ok()
}


pub fn wait_for(env: &DeployEnv, name: &str) -> bool {
    (0..POLLS).any(|_| {
        std::thread::sleep(POLL);
        env.state_dir.join(name).exists()
    })
}


fn held_body(env: &DeployEnv, _deploy: &DeployOrder, _trail: &DeployTrail<'_>) -> DeployEnd {
    let released = mark(env, HELD) && wait_for(env, RELEASE);
    DeployEnd::Settled(released.then_some(()).ok_or(WORD_LOCK_BUSY))
}


fn first_unwinds(_env: &DeployEnv, deploy: &DeployOrder, _trail: &DeployTrail<'_>) -> DeployEnd {
    if deploy.order.sequence == FIRST {
        std::panic::resume_unwind(Box::new(0u8))
    } else {
        DeployEnd::Settled(Ok(()))
    }
}


fn stopped_body(env: &DeployEnv, _deploy: &DeployOrder, _trail: &DeployTrail<'_>) -> DeployEnd {
    mark(env, RAN);
    DeployEnd::Stopped
}


fn target_body(_env: &DeployEnv, deploy: &DeployOrder, _trail: &DeployTrail<'_>) -> DeployEnd {
    let expected = DeployOrder {
        order: order(AdminKind::DeployPackage, FIRST),
        manager: PackageManager::Winget,
        package: "Git.Git".to_owned(),
        version: "2.56.1".to_owned(),
        service: Some("sshd".to_owned()),
        settle_seconds: SETTLE,
    };
    DeployEnd::Settled((*deploy == expected).then_some(()).ok_or(WORD_APPLY_FAILED))
}


fn deploy_refusing_spawn(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == DEPLOY_THREAD {
        isolation::refusing_spawn(name, job)
    } else {
        spawn_named(name, job)
    }
}


#[test]
fn every_word_of_the_agent_is_in_the_shared_failure_list() -> TestResult {
    assert_eq!(
        DEPLOY_WORDS,
        [
            "unsupported",
            "busy",
            "apply_failed",
            "lock_busy",
            "install_deadline",
            "wrong_manager",
            "protected_package",
            "service_name_refused",
            "unknown_package",
            "unknown_version",
            "show_unreadable",
            "previous_unreadable",
            "state_unwritable",
            "install_failed",
            "no_applicable_installer",
            "download_failed",
            "newer_installed",
            "health_version",
            "health_service",
            "interrupted",
            "rolled_back",
            "rollback_failed",
            "rollback_unavailable",
            "repair_after_restart",
            "installer_aborted",
        ]
    );
    assert_eq!([WORD_OK], DEPLOY_SUCCESS_WORDS);
    [
        (WORD_ALREADY_INSTALLED, "already_installed"),
        (WORD_STATE_CORRUPT, "state_corrupt"),
        (WORD_STATE_MISMATCH, "state_mismatch"),
        (WORD_UNCHANGED, "unchanged"),
        (NOTE_LEFT_IN_PLACE, "left_in_place"),
        (NOTE_FOUND, "found"),
        (NOTE_CAUSE, "cause"),
        (NOTE_PENDING, "pending"),
        (NOTE_PENDING_BEFORE, "pending_before"),
        (NOTE_MARKER_KEPT, "marker=kept"),
        (WORD_UNREADABLE, "unreadable"),
        (WORD_STILL_BROKEN, "still_broken"),
        (WORD_FORCED, "forced"),
    ]
    .iter()
    .for_each(|(word, text)| {
        assert_eq!(word, text);
        assert!(!DEPLOY_FAILURE_WORDS.contains(word));
    });
    DEPLOY_WORDS
        .iter()
        .for_each(|word| assert!(DEPLOY_FAILURE_WORDS.contains(word), "{word}"));
    assert_eq!(NOTE_ROLLBACK_UNSUPPORTED, "rollback_unsupported");
    assert!(!DEPLOY_WORDS.contains(&NOTE_ROLLBACK_UNSUPPORTED));
    assert_eq!(kind_name(AdminKind::DeployPackage), "deploy_package");
    assert_eq!(command_kind(AdminKind::DeployPackage), agent_channel::model::CommandKind::DeployPackage);
    const { assert!(LOCK_WAIT_SECONDS + DEPLOY_INSTALL_SECONDS + DRAIN_GRACE_SECONDS < DEPLOY_MAX_RUN_SECONDS) };
    Ok(())
}


#[tokio::test]
async fn the_shipped_body_ends_unsupported_in_two_records_and_one_line_and_frees_the_slot() -> TestResult {
    let made = site(agent_windows::deploy_slot::unsupported_body, spawn_named, None)?;
    drain(&made, &[(AdminKind::DeployPackage, FIRST)]).await?;
    assert_eq!(reason_of(&made, "deploy_package", FIRST).await?, WORD_UNSUPPORTED);
    slot_freed(&made).await?;
    let line = line_for(&made, "deploy_package", FIRST).ok_or("no line")?;
    assert_eq!(line.pointer("/event/outcome"), Some(&json!("failure")));
    assert_eq!(line.pointer("/agent/command/issued_at"), Some(&json!(ISSUED_AT)));
    assert_eq!(line.pointer("/agent/command/key_class"), Some(&json!("sensitive")));
    assert_eq!(text_of(&made.spool).lines().count(), 1);
    let records: Vec<Value> = text_of(&made.log_path).lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let said: Vec<_> = records
        .iter()
        .map(|record| ["action", "outcome", "target"].map(|key| record.get(key).and_then(Value::as_str).unwrap_or("none")))
        .collect();
    assert_eq!(
        said,
        [
            ["command.deploy_package.accepted", "success", "sequence 11"],
            ["command.deploy_package", "failure", "sequence 11"]
        ]
    );
    let accepted = records.first().ok_or("no record")?;
    assert_eq!(accepted.get("justification"), Some(&json!("package=Git.Git version=2.56.1")));
    assert_eq!(accepted.get("parameters"), Some(&json!({"result": "accepted"})));
    assert_eq!(accepted.get("request_id"), Some(&json!("command-deploy_package-11")));
    Ok(())
}


#[tokio::test]
async fn the_body_gets_the_whole_signed_target_and_its_success_is_ok() -> TestResult {
    let made = site(target_body, spawn_named, None)?;
    drain(&made, &[(AdminKind::DeployPackage, FIRST)]).await?;
    assert_eq!(reason_of(&made, "deploy_package", FIRST).await?, "ok");
    Ok(())
}


#[tokio::test]
async fn an_isolate_settles_and_a_second_deploy_is_busy_while_a_deploy_is_held() -> TestResult {
    let made = site(held_body, spawn_named, None)?;
    drain(
        &made,
        &[
            (AdminKind::DeployPackage, FIRST),
            (AdminKind::Isolate, SECOND),
            (AdminKind::DeployPackage, THIRD),
        ],
    )
    .await?;
    until("the body never ran", || made.root.path().join(HELD).exists()).await?;
    assert_eq!(reason_of(&made, "isolate", SECOND).await?, "ok");
    assert_eq!(reason_of(&made, "deploy_package", THIRD).await?, WORD_BUSY);
    assert!(line_for(&made, "deploy_package", FIRST).is_none() && slot_taken(&made));
    fs::write(made.root.path().join(RELEASE), "")?;
    assert_eq!(reason_of(&made, "deploy_package", FIRST).await?, "ok");
    slot_freed(&made).await?;
    Ok(())
}


#[tokio::test]
async fn a_body_that_unwinds_frees_the_slot_for_the_next_order() -> TestResult {
    let made = site(first_unwinds, spawn_named, None)?;
    drain(&made, &[(AdminKind::DeployPackage, FIRST)]).await?;
    slot_freed(&made).await?;
    drain(&made, &[(AdminKind::DeployPackage, SECOND)]).await?;
    assert_eq!(reason_of(&made, "deploy_package", SECOND).await?, "ok");
    Ok(())
}


#[tokio::test]
async fn a_stopped_body_writes_no_line_and_no_settled_record_and_frees_the_slot() -> TestResult {
    let made = site(stopped_body, spawn_named, None)?;
    drain(&made, &[(AdminKind::DeployPackage, FIRST)]).await?;
    until("the body never ran", || made.root.path().join(RAN).exists()).await?;
    slot_freed(&made).await?;
    assert_eq!(text_of(&made.spool), "");
    let audit = text_of(&made.log_path);
    assert!(
        audit.contains("command.deploy_package.accepted") && !audit.contains("\"command.deploy_package\""),
        "{audit}"
    );
    Ok(())
}


#[tokio::test]
async fn a_refused_thread_start_and_an_unwritten_intent_are_apply_failed_and_free_the_slot() -> TestResult {
    let refusing = site(stopped_body, deploy_refusing_spawn, None)?;
    let unwritten = site(stopped_body, spawn_named, Some(File::open("/dev/null")?))?;
    drain(&refusing, &[(AdminKind::DeployPackage, FIRST), (AdminKind::DeployPackage, SECOND)]).await?;
    drain(&unwritten, &[(AdminKind::DeployPackage, FIRST), (AdminKind::DeployPackage, SECOND)]).await?;
    assert_eq!(reason_of(&refusing, "deploy_package", FIRST).await?, WORD_APPLY_FAILED);
    assert_eq!(reason_of(&refusing, "deploy_package", SECOND).await?, WORD_APPLY_FAILED);
    assert_eq!(reason_of(&unwritten, "deploy_package", FIRST).await?, WORD_APPLY_FAILED);
    assert_eq!(reason_of(&unwritten, "deploy_package", SECOND).await?, WORD_APPLY_FAILED);
    [&refusing, &unwritten]
        .iter()
        .for_each(|made| assert!(!slot_taken(made) && !made.root.path().join(RAN).exists()));
    Ok(())
}


#[tokio::test]
async fn an_order_whose_target_is_gone_is_apply_failed_and_run_order_never_runs_a_deploy() -> TestResult {
    let made = site(stopped_body, spawn_named, None)?;
    let (queue, receiver) = admin_queue();
    queue.try_send(order(AdminKind::DeployPackage, FIRST))?;
    drop(queue);
    run_admin_worker(receiver, &made.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    assert_eq!(reason_of(&made, "deploy_package", FIRST).await?, WORD_APPLY_FAILED);
    assert!(!slot_taken(&made));
    assert_eq!(run_order(&made.env, order(AdminKind::DeployPackage, SECOND)).await, Err(REASON_USAGE));
    Ok(())
}


#[test]
fn the_executor_refuses_another_action_a_closed_queue_and_too_many_waiting() -> TestResult {
    let root = tempdir()?;
    isolation::force_logging()?;
    let env = isolation::deploy_env(root.path());
    let waiting = || env.pending.lock().map(|pending| pending.len()).map_err(|_poisoned| "poisoned");
    let (queue, receiver) = admin_queue();
    let deploy = deploy_execute_fn(queue, Arc::clone(&env));
    assert_eq!(deploy(command(FIRST, Action::Ping)), Err(ExecuteRefusal::Invalid));
    drop(receiver);
    assert_eq!(deploy(command(FIRST, deploy_action())), Err(ExecuteRefusal::Busy));
    assert_eq!(waiting()?, 0);
    let target = agent_windows::deploy_slot::deploy_order(command(FIRST, deploy_action())).map_err(|refused| refused.to_string())?;
    (0..ADMIN_QUEUE).try_for_each(|_| keep_deploy(&env, target.clone()).map_err(|refused| refused.to_string()))?;
    assert_eq!(keep_deploy(&env, target), Err(ExecuteRefusal::Busy));
    assert_eq!(waiting()?, ADMIN_QUEUE);
    Ok(())
}


/// A lock environment whose clock only its pauses move, by `step` milliseconds each.
fn ticking(step: u64) -> (DeployEnv, Arc<AtomicU64>, Arc<AtomicU64>) {
    let (now, pauses) = (Arc::new(AtomicU64::new(isolation::CLOCK_START)), Arc::new(AtomicU64::new(0)));
    let (clock_now, paused_now, counted) = (Arc::clone(&now), Arc::clone(&now), Arc::clone(&pauses));
    let env = DeployEnv {
        clock: Arc::new(move || clock_now.load(Ordering::SeqCst)),
        pause: Arc::new(move || {
            paused_now.fetch_add(step, Ordering::SeqCst);
            counted.fetch_add(1, Ordering::SeqCst);
        }),
        ..isolation::deploy_base(Path::new("unused"))
    };
    (env, now, pauses)
}


#[test]
fn the_deploy_waits_for_the_winget_lock_up_to_its_deadline_then_is_lock_busy() -> TestResult {
    assert_eq!((LOCK_WAIT_SECONDS, MAX_LOCK_LOOKS), (EXPECTED_LOCK_WAIT, LOCK_LOOKS));
    let (env, now, pauses) = ticking(POLL_MILLIS);
    let round = Arc::clone(&env.winget);
    let held = try_winget(&round).ok_or("the lock was taken")?;
    assert!(try_winget(&env.winget).is_none());
    assert_eq!(lock_winget(&env).err(), Some(DeployEnd::Settled(Err(WORD_LOCK_BUSY))));
    assert_eq!(now.load(Ordering::SeqCst) - isolation::CLOCK_START, EXPECTED_LOCK_WAIT_MILLIS);
    assert_eq!(pauses.load(Ordering::SeqCst), LOCK_LOOKS - 1);
    let (frozen, _now, looks) = ticking(0);
    let other = Arc::clone(&frozen.winget);
    let kept = try_winget(&other).ok_or("the lock was taken")?;
    assert_eq!(lock_winget(&frozen).err(), Some(DeployEnd::Settled(Err(WORD_LOCK_BUSY))));
    assert_eq!(looks.load(Ordering::SeqCst), LOCK_LOOKS);
    drop(kept);
    drop(held);
    assert!(lock_winget(&env).is_ok() && lock_winget(&frozen).is_ok());
    Ok(())
}


#[test]
fn a_stop_wins_over_a_free_and_over_a_held_winget_lock() -> TestResult {
    let (env, _now, pauses) = ticking(POLL_MILLIS);
    env.stop.store(true, Ordering::SeqCst);
    assert_eq!(lock_winget(&env).err(), Some(DeployEnd::Stopped));
    let round = Arc::clone(&env.winget);
    let held = try_winget(&round).ok_or("the lock was taken")?;
    assert_eq!(lock_winget(&env).err(), Some(DeployEnd::Stopped));
    assert_eq!(pauses.load(Ordering::SeqCst), 0);
    drop(held);
    Ok(())
}


#[test]
fn a_winget_lock_whose_holder_unwound_is_free() -> TestResult {
    let (env, _now, _pauses) = ticking(POLL_MILLIS);
    let lock = Arc::clone(&env.winget);
    let ended = std::thread::spawn(move || {
        let _held = lock.lock();
        std::panic::resume_unwind(Box::new(0u8))
    })
    .join();
    assert!(ended.is_err() && env.winget.is_poisoned());
    assert!(lock_winget(&env).is_ok());
    Ok(())
}


#[test]
fn a_deadline_has_its_word_a_stop_writes_nothing_and_other_failures_are_the_callers() -> TestResult {
    let job = ConsoleError::Windows { operation: "x", code: 1 };
    assert_eq!(
        install_end(&DeployRunError::Deadline(0)),
        Some(DeployEnd::Settled(Err(WORD_INSTALL_DEADLINE)))
    );
    assert_eq!(install_end(&DeployRunError::Stopped), Some(DeployEnd::Stopped));
    assert_eq!(install_end(&DeployRunError::Job(job)), None);
    assert_eq!(install_end(&DeployRunError::TooLarge(1)), None);
    Ok(())
}


#[test]
fn a_refused_order_gives_back_its_own_target_only() -> TestResult {
    let root = tempdir()?;
    isolation::force_logging()?;
    let env = isolation::deploy_env(root.path());
    let (queue, _receiver) = admin_queue();
    let deploy = deploy_execute_fn(queue.clone(), Arc::clone(&env));
    assert_eq!(deploy(command(FIRST, deploy_action())), Ok(()));
    (1..ADMIN_QUEUE).try_for_each(|_| queue.try_send(order(AdminKind::Ping, THIRD)))?;
    assert_eq!(deploy(command(SECOND, deploy_action())), Err(ExecuteRefusal::Busy));
    let kept: Vec<u64> = env
        .pending
        .lock()
        .map_err(|_poisoned| "poisoned")?
        .iter()
        .map(|waiting| waiting.order.sequence)
        .collect();
    assert_eq!(kept, [FIRST]);
    Ok(())
}
