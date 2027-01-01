use crate::isolation_common as isolation;
use crate::rig::{digest_of, order_for, pe_with, put, staged_of, DIGEST_CHARS, FAR, NEWER, SEED, SEQUENCE};
use crate::types::{Behaviour, Prepare, TestResult};
use agent_channel::blocking::spawn_named;
use agent_channel::error::FetchError;
use agent_channel::model::ExecuteRefusal;
use agent_command::model::{Action, Command, KeyClass};
use agent_windows::dispatch::{
    admin_queue, command_kind, kind_name, run_admin_worker, run_order, AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE, COMMAND_MODULE, MAX_ORDER_POLLS,
};
use agent_windows::isolation::{REASON_AUDIT_UNAVAILABLE, REASON_WORKER_UNAVAILABLE};
use agent_windows::outcome::OutcomeSink;
use agent_windows::policy::WORD_STATE_UNREADABLE;
use agent_windows::policy_change::WORD_BUSY;
use agent_windows::update_install::{rename_in, UPDATE_TEMP_FILE, WORD_IMAGE_UNREADABLE, WORD_STATE_UNWRITABLE, WORD_UNEXPECTED_LOCATION};
use agent_windows::update_stage::{
    keep_order, take_order, update_execute_fn, StageEnv, UpdateOrder, STAGE_DIR, UPDATE_DIR, UPDATE_THREAD, WORD_DIGEST_MISMATCH, WORD_NOT_NEWER,
    WORD_NO_SPACE,
};
use agent_windows::update_swap::{WORD_INSTALL_FAILED, WORD_PROGRAM_REFUSED, WORD_SPOOL_UNAVAILABLE};
use core_audit::log::genesis_log;
use core_config::reload::ReloadContext;
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sys_windows::types::{ProtectedDir, UpdateFileError};
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;


const POLLS: u32 = 4_000;


const POLL: Duration = Duration::from_millis(5);


const HOLD: Duration = Duration::from_secs(60);


const HANG_GUARD_SECONDS: u64 = 20;


const NOT_WAITED_SECONDS: u64 = 0;


const BOTH_LOSSES: u64 = 2;


const OTHER_SEQUENCE: u64 = 8;


const SINK_SECOND: i64 = 1_766_448_123;


const SINK_TIME: &str = "2025-12-23T00:02:03Z";


const THIRD_SEQUENCE: u64 = 9;


const ISSUED_AT: u64 = 3;


const EXPIRES_AT: u64 = 4;


const NONCE_BYTES: usize = 16;


const NEWER_PARTS: [u16; 4] = [0, 2, 0, 0];


const TICK: Duration = Duration::from_millis(1);


struct Site {
    root: TempDir,
    env: AdminEnv,
    log_path: PathBuf,
    spool: PathBuf,
    calls: Arc<AtomicUsize>,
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


fn site_with(behaviour: Behaviour, spawn: Option<agent_channel::types::SpawnFn>, audit: Option<File>) -> Result<Site, Box<dyn std::error::Error>> {
    site_fetching(|calls| crate::rig::counting(calls, behaviour), spawn, audit)
}


fn site_fetching(
    fetch: impl FnOnce(&Arc<AtomicUsize>) -> agent_windows::types::StageFetchFn,
    spawn: Option<agent_channel::types::SpawnFn>,
    audit: Option<File>,
) -> Result<Site, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    fs::write(root.path().join("release-keys.yaml"), crate::rig::keys_text(false, FAR))?;
    let log_path = root.path().join("channel.log");
    let writer = OpenOptions::new().create(true).append(true).open(&log_path)?;
    let spool = root.path().join("spool");
    let calls = Arc::new(AtomicUsize::new(0));
    let update = StageEnv {
        now: crate::rig::now_fixed,
        fetch: fetch(&calls),
        ..isolation::stage_base(root.path())?
    };
    let mut environment = isolation::isolation_env(root.path())?;
    environment.spawn = spawn.unwrap_or(spawn_named);
    Ok(Site {
        env: AdminEnv {
            state_dir: root.path().to_path_buf(),
            status: agent_windows::dispatch::STATUS_FN,
            audit: Arc::new(genesis_log(audit.unwrap_or(writer))),
            context: context(),
            isolation: environment,
            restart: Arc::new(tokio::sync::Notify::new()),
            last_isolate: tokio::sync::Mutex::new(None),
            outcomes: isolation::sink_at(&spool),
            terminate: agent_windows::dispatch::TERMINATE_FN,
            policy: isolation::policy_env(root.path()),
            update: Arc::new(update),
            deploy: isolation::deploy_env(root.path()),
        },
        root,
        log_path,
        spool,
        calls,
    })
}


fn good_behaviour(content: Vec<u8>) -> Behaviour {
    Box::new(move |sha256, size, directory| {
        put(directory, sha256, &content).map_err(|_error| FetchError::Connect)?;
        Ok(staged_of(sha256, size, directory))
    })
}


fn update_order(sequence: u64) -> AdminOrder {
    AdminOrder {
        kind: AdminKind::Update,
        key_class: KeyClass::Sensitive,
        sequence,
        issued_at: ISSUED_AT,
    }
}


fn ping_order(sequence: u64) -> AdminOrder {
    AdminOrder {
        kind: AdminKind::Ping,
        key_class: KeyClass::Routine,
        sequence,
        issued_at: ISSUED_AT,
    }
}


fn hold(site: &Site, order: &UpdateOrder, sequence: u64) -> TestResult {
    keep_order(&site.env.update, UpdateOrder { sequence, ..order.clone() }).map_err(|refused| refused.to_string())?;
    Ok(())
}


async fn drain(site: &Site, orders: Vec<AdminOrder>) -> Result<u64, Box<dyn std::error::Error>> {
    let (queue, receiver) = admin_queue();
    orders.into_iter().try_for_each(|order| queue.try_send(order))?;
    drop(queue);
    Ok(run_admin_worker(receiver, &site.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await)
}


fn read_or_empty(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            tracing::debug!(%error, "file not there yet");
            String::new()
        }
    }
}


fn lines_of(site: &Site) -> Vec<serde_json::Value> {
    read_or_empty(&site.spool)
        .lines()
        .filter_map(|text| serde_json::from_str(text).ok())
        .collect()
}


fn line_for(site: &Site, kind: &str, sequence: u64) -> Option<serde_json::Value> {
    lines_of(site)
        .into_iter()
        .find(|line| line.pointer("/agent/command/kind") == Some(&json!(kind)) && line.pointer("/agent/command/sequence") == Some(&json!(sequence)))
}


async fn reason_of(site: &Site, kind: &str, sequence: u64) -> Result<String, Box<dyn std::error::Error>> {
    let mut found = None;
    let mut polls = 0;
    while found.is_none() && polls < POLLS {
        found = line_for(site, kind, sequence);
        if found.is_none() {
            tokio::time::sleep(POLL).await;
        }
        polls += 1;
    }
    let line = found.ok_or("hang guard: the outcome line never appeared")?;
    Ok(line
        .pointer("/agent/command/reason")
        .and_then(|value| value.as_str())
        .map_or_else(String::new, str::to_owned))
}


async fn slot_freed(site: &Site) -> TestResult {
    let mut polls = 0;
    while site.env.update.slot.load(Ordering::SeqCst) && polls < POLLS {
        tokio::time::sleep(POLL).await;
        polls += 1;
    }
    assert!(
        !site.env.update.slot.load(Ordering::SeqCst),
        "hang guard: the update thread never freed the slot"
    );
    Ok(())
}


async fn ended(site: &Site, guard_seconds: u64) -> bool {
    tokio::time::timeout(Duration::from_secs(guard_seconds), site.env.update.end.notified())
        .await
        .is_ok()
}


fn audit_text(site: &Site) -> String {
    read_or_empty(&site.log_path)
}


fn good_order() -> Result<(Vec<u8>, UpdateOrder), Box<dyn std::error::Error>> {
    let content = pe_with(NEWER_PARTS)?;
    let order = order_for(&content, NEWER, SEED)?;
    Ok((content, order))
}


#[tokio::test]
async fn an_update_order_stages_on_its_own_thread_audits_twice_and_spools_one_ok_line() -> TestResult {
    let (content, order) = good_order()?;
    let site = site_with(good_behaviour(content.clone()), None, None)?;
    hold(&site, &order, SEQUENCE)?;
    assert_eq!(drain(&site, vec![update_order(SEQUENCE)]).await?, 1);
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, "ok");
    assert!(
        ended(&site, HANG_GUARD_SECONDS).await,
        "hang guard: the update thread never asked for the end of the service"
    );
    let staged = site.root.path().join(UPDATE_DIR).join(STAGE_DIR).join(format!("{}.exe", order.sha256));
    assert!(!staged.exists());
    assert_eq!(fs::read(site.root.path().join("program").join(isolation::PROGRAM_FILE_NAME))?, content);
    let audit = audit_text(&site);
    assert!(
        audit.contains("update.stage_started") && audit.contains("update.installing") && audit.contains("command.update"),
        "{audit}"
    );
    assert!(audit.contains(&order.sha256) && audit.contains(NEWER));
    assert_eq!(site.calls.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn the_fetch_runs_on_the_runtime_handle_the_worker_captured_while_the_worker_keeps_serving() -> TestResult {
    let (content, order) = good_order()?;
    let (release, gate) = channel::<()>();
    let held = Mutex::new(gate);
    let site = site_fetching(
        |calls| {
            let counter = Arc::clone(calls);
            let bytes = content.clone();
            Box::new(move |runtime, sha256, size, directory| {
                counter.fetch_add(1, Ordering::SeqCst);
                held.lock()
                    .map_err(|_poisoned| FetchError::Connect)?
                    .recv_timeout(HOLD)
                    .map_err(|_timeout| FetchError::Deadline)?;
                runtime.block_on(async { tokio::time::sleep(TICK).await });
                put(directory, sha256, &bytes).map_err(|_error| FetchError::Connect)?;
                Ok(staged_of(sha256, size, directory))
            })
        },
        None,
        None,
    )?;
    hold(&site, &order, SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE), ping_order(OTHER_SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "ping", OTHER_SEQUENCE).await?, "ok");
    release.send(())?;
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, "ok");
    assert_eq!(site.calls.load(Ordering::SeqCst), 1);
    Ok(())
}


fn gated(content: Vec<u8>, gate: Receiver<()>) -> Behaviour {
    let held = Mutex::new(gate);
    Box::new(move |sha256, size, directory| {
        held.lock()
            .map_err(|_poisoned| FetchError::Connect)?
            .recv_timeout(HOLD)
            .map_err(|_timeout| FetchError::Deadline)?;
        put(directory, sha256, &content).map_err(|_error| FetchError::Connect)?;
        Ok(staged_of(sha256, size, directory))
    })
}


#[tokio::test]
async fn a_second_order_is_busy_and_an_isolate_style_order_is_served_while_the_fetch_is_held() -> TestResult {
    let (content, order) = good_order()?;
    let (release, gate) = channel();
    let site = site_with(gated(content, gate), None, None)?;
    hold(&site, &order, SEQUENCE)?;
    hold(&site, &order, OTHER_SEQUENCE)?;
    drain(
        &site,
        vec![update_order(SEQUENCE), ping_order(THIRD_SEQUENCE), update_order(OTHER_SEQUENCE)],
    )
    .await?;
    assert_eq!(reason_of(&site, "ping", THIRD_SEQUENCE).await?, "ok");
    assert_eq!(reason_of(&site, "update", OTHER_SEQUENCE).await?, WORD_BUSY);
    assert!(line_for(&site, "update", SEQUENCE).is_none());
    release.send(())?;
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, "ok");
    slot_freed(&site).await?;
    hold(&site, &order, THIRD_SEQUENCE)?;
    drain(&site, vec![update_order(THIRD_SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", THIRD_SEQUENCE).await?, WORD_NOT_NEWER);
    Ok(())
}


fn refusing_spawn(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == UPDATE_THREAD {
        Err(io::Error::other("no threads"))
    } else {
        spawn_named(name, job)
    }
}


#[tokio::test]
async fn a_thread_that_cannot_start_is_worker_unavailable_and_frees_the_slot() -> TestResult {
    let (content, order) = good_order()?;
    let site = site_with(good_behaviour(content), Some(refusing_spawn), None)?;
    hold(&site, &order, SEQUENCE)?;
    hold(&site, &order, OTHER_SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE), update_order(OTHER_SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, REASON_WORKER_UNAVAILABLE);
    assert_eq!(reason_of(&site, "update", OTHER_SEQUENCE).await?, REASON_WORKER_UNAVAILABLE);
    assert_eq!(site.calls.load(Ordering::SeqCst), 0);
    assert!(!site.env.update.slot.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test]
async fn an_intent_record_that_cannot_be_written_runs_nothing_and_frees_the_slot() -> TestResult {
    let (content, order) = good_order()?;
    let site = site_with(good_behaviour(content), None, Some(File::open("/dev/null")?))?;
    hold(&site, &order, SEQUENCE)?;
    hold(&site, &order, OTHER_SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE), update_order(OTHER_SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, REASON_AUDIT_UNAVAILABLE);
    assert_eq!(reason_of(&site, "update", OTHER_SEQUENCE).await?, REASON_AUDIT_UNAVAILABLE);
    assert_eq!(site.calls.load(Ordering::SeqCst), 0);
    assert!(!site.env.update.slot.load(Ordering::SeqCst));
    assert!(!site.root.path().join(UPDATE_DIR).exists());
    Ok(())
}


#[tokio::test]
async fn an_order_whose_tuple_is_gone_is_state_unreadable_and_a_refusal_after_the_checks_is_spooled_by_the_thread() -> TestResult {
    let (content, order) = good_order()?;
    let site = site_with(good_behaviour(content), None, None)?;
    drain(&site, vec![update_order(SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, WORD_STATE_UNREADABLE);
    let other = UpdateOrder {
        signature: [0; agent_command::model::RELEASE_SIGNATURE_BYTES],
        ..order
    };
    hold(&site, &other, OTHER_SEQUENCE)?;
    drain(&site, vec![update_order(OTHER_SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", OTHER_SEQUENCE).await?, "bad_signature");
    assert!(audit_text(&site).contains("bad_signature"));
    Ok(())
}


#[tokio::test]
async fn run_order_never_runs_an_update_itself() -> TestResult {
    let (content, _order) = good_order()?;
    let site = site_with(good_behaviour(content), None, None)?;
    assert_eq!(run_order(&site.env, update_order(SEQUENCE)).await, Err("usage"));
    assert_eq!(kind_name(AdminKind::Update), "update");
    assert_eq!(agent_channel::outcome::kind_word(command_kind(AdminKind::Update)), "update");
    Ok(())
}


fn command_of(sequence: u64, action: &Action) -> Result<Command, serde_json::Error> {
    serde_json::from_value(json!({
        "key_id": "k", "key_class": "sensitive", "agent_id": "pc01", "tenant": "lab",
        "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "sequence": sequence, "nonce": vec![isolation::ZERO_BYTE; NONCE_BYTES],
        "action": serde_json::to_value(action)?,
    }))
}


fn update_action(order: &UpdateOrder) -> Action {
    Action::Update {
        version: order.version.clone(),
        sha256: order.sha256.clone(),
        size: order.size,
        release_signature: order.signature,
    }
}


#[test]
fn the_executor_keeps_the_tuple_and_queues_kind_and_sequence_only() -> TestResult {
    let (_content, order) = good_order()?;
    let env = isolation::update_env(Path::new("/nonexistent"))?;
    let (queue, mut orders) = admin_queue();
    let execute = update_execute_fn(queue, Arc::clone(&env));
    execute(command_of(SEQUENCE, &update_action(&order))?).map_err(|refused| refused.to_string())?;
    assert_eq!(orders.try_recv()?, update_order(SEQUENCE));
    assert_eq!(take_order(&env, SEQUENCE), Some(order));
    assert_eq!(take_order(&env, SEQUENCE), None);
    Ok(())
}


#[test]
fn the_executor_refuses_another_action_a_closed_queue_and_too_many_waiting() -> TestResult {
    let (_content, order) = good_order()?;
    let env = isolation::update_env(Path::new("/nonexistent"))?;
    let (queue, orders) = admin_queue();
    let execute = update_execute_fn(queue, Arc::clone(&env));
    assert_eq!(execute(command_of(SEQUENCE, &Action::Ping)?).err(), Some(ExecuteRefusal::Invalid));
    drop(orders);
    assert_eq!(execute(command_of(SEQUENCE, &update_action(&order))?).err(), Some(ExecuteRefusal::Busy));
    assert_eq!(take_order(&env, SEQUENCE), None);
    (0..ADMIN_QUEUE).try_for_each(|index| -> TestResult {
        let sequence = u64::try_from(index)?;
        keep_order(&env, UpdateOrder { sequence, ..order.clone() }).map_err(|refused| refused.to_string())?;
        Ok(())
    })?;
    assert_eq!(execute(command_of(SEQUENCE, &update_action(&order))?).err(), Some(ExecuteRefusal::Busy));
    assert_eq!(env.pending.lock().map_err(|_| "poisoned")?.len(), ADMIN_QUEUE);
    assert_eq!(digest_of(b"").len(), DIGEST_CHARS);
    Ok(())
}


#[test]
fn the_shared_spawn_doubles_refuse_drop_or_forbid_as_named() -> TestResult {
    let job = || -> Box<dyn FnOnce() + Send + 'static> { Box::new(|| ()) };
    assert!(isolation::refusing_spawn("x", job()).is_err());
    assert!(isolation::dropping_spawn("x", job()).is_ok());
    assert!(isolation::forbidden_spawn(agent_windows::outcome::OUTCOME_THREAD, job()).is_ok());
    assert!(std::panic::catch_unwind(|| isolation::forbidden_spawn("x", Box::new(|| ()))).is_err());
    assert!(isolation::apply_refusing_spawn(agent_windows::isolation::APPLY_THREAD, job()).is_err());
    assert!(isolation::apply_refusing_spawn("x", job()).is_ok());
    assert!(isolation::apply_dropping_spawn(agent_windows::isolation::APPLY_THREAD, job()).is_ok());
    assert!(isolation::apply_dropping_spawn("x", job()).is_ok());
    Ok(())
}


#[tokio::test]
async fn a_thread_start_that_drops_the_job_frees_the_slot_and_settles_nothing_more() -> TestResult {
    let (content, order) = good_order()?;
    let site = site_with(good_behaviour(content), Some(isolation::dropping_spawn), None)?;
    hold(&site, &order, SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE)]).await?;
    assert!(!site.env.update.slot.load(Ordering::SeqCst));
    assert_eq!(site.calls.load(Ordering::SeqCst), 0);
    assert!(audit_text(&site).contains("update.stage_started") && !audit_text(&site).contains("command.update"));
    Ok(())
}


#[tokio::test]
async fn a_spool_that_cannot_take_the_intent_line_refuses_the_install_and_counts_both_losses() -> TestResult {
    let (content, order) = good_order()?;
    let made = site_with(good_behaviour(content), None, None)?;
    let broken = AdminEnv {
        outcomes: isolation::sink_at(&made.root.path().join("missing").join("spool")),
        ..made.env
    };
    let site = Site { env: broken, ..made };
    hold(&site, &order, SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE)]).await?;
    let mut polls = 0;
    while site.env.outcomes.failed.load(Ordering::SeqCst) < BOTH_LOSSES && polls < POLLS {
        tokio::time::sleep(POLL).await;
        polls += 1;
    }
    assert_eq!(site.env.outcomes.failed.load(Ordering::SeqCst), BOTH_LOSSES);
    assert!(!ended(&site, NOT_WAITED_SECONDS).await, "a refused install must not end the service");
    assert!(!site.root.path().join(UPDATE_DIR).join("pending").exists());
    assert_eq!(
        fs::read(site.root.path().join("program").join(isolation::PROGRAM_FILE_NAME))?,
        isolation::OLD_IMAGE
    );
    Ok(())
}


fn read_only_audit(root: &Path) -> Result<core_audit::log::AuditLog<File>, Box<dyn std::error::Error>> {
    let path = root.join("read-only.log");
    fs::write(&path, "")?;
    Ok(genesis_log(OpenOptions::new().read(true).open(path)?))
}


#[test]
fn an_intent_whose_audit_cannot_be_written_is_audit_unavailable_and_spools_no_state_line() -> TestResult {
    let root = tempdir()?;
    let audit = read_only_audit(root.path())?;
    let spool = root.path().join("spool");
    let sink = isolation::sink_at(&spool);
    let (_content, order) = good_order()?;
    let verdict = agent_windows::update_stage::record_intent((&audit, &context(), &sink), update_order(SEQUENCE), &order);
    assert_eq!(verdict, Err(REASON_AUDIT_UNAVAILABLE));
    assert_eq!(read_or_empty(&spool), "");
    Ok(())
}


fn sink_clock() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(SINK_SECOND).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}


fn dated_sink(spool: &Path) -> OutcomeSink {
    OutcomeSink {
        spool: spool.to_path_buf(),
        limit: Arc::new(|| isolation::SINK_LIMIT),
        lock_attempts: isolation::SINK_ATTEMPTS,
        pause: Arc::new(isolation::no_pause),
        now: sink_clock,
        failed: AtomicU64::new(0),
    }
}


#[test]
fn an_intent_whose_line_cannot_be_spooled_is_spool_unavailable_with_its_audit_record_and_one_loss() -> TestResult {
    let root = tempdir()?;
    let (_content, order) = good_order()?;
    let path = root.path().join("audit.log");
    let audit = genesis_log(OpenOptions::new().create(true).append(true).open(&path)?);
    let lost = dated_sink(&root.path().join("missing").join("spool"));
    let verdict = agent_windows::update_stage::record_intent((&audit, &context(), &lost), update_order(SEQUENCE), &order);
    assert_eq!(verdict, Err(WORD_SPOOL_UNAVAILABLE));
    assert!(fs::read_to_string(&path)?.contains("update.installing"));
    assert_eq!(lost.failed.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn an_intent_and_a_broken_report_are_one_state_line_each_and_a_lost_one_is_counted() -> TestResult {
    let root = tempdir()?;
    let spool = root.path().join("spool");
    let sink = dated_sink(&spool);
    let (_content, order) = good_order()?;
    let audit = genesis_log(OpenOptions::new().create(true).append(true).open(root.path().join("audit.log"))?);
    assert_eq!(
        agent_windows::update_stage::record_intent((&audit, &context(), &sink), update_order(SEQUENCE), &order),
        Ok(())
    );
    agent_windows::update_stage::report_broken(&sink, update_order(SEQUENCE));
    let expected = |word: &str| {
        json!({
            "@timestamp": SINK_TIME,
            "ecs": {"version": "8.11"},
            "event": {"kind": "state", "dataset": "ostyr.agent.update"},
            "agent": {"update": {"state": word}},
        })
    };
    let lines: Vec<serde_json::Value> = read_or_empty(&spool).lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    assert_eq!(lines, vec![expected("update_installing"), expected("install_broken")]);
    let lost = isolation::sink_at(&root.path().join("missing").join("spool"));
    agent_windows::update_stage::report_broken(&lost, update_order(SEQUENCE));
    assert_eq!(lost.failed.load(Ordering::SeqCst), 1);
    Ok(())
}


fn fail_second_and_restore(held: &sys_windows::types::ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if from == agent_windows::update_install::UPDATE_TEMP_FILE || from == agent_windows::update_install::PREVIOUS_FILE {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        agent_windows::update_install::rename_in(held, from, to)
    }
}


#[tokio::test]
async fn a_broken_install_is_one_state_line_and_an_outcome_and_never_ends_the_service() -> TestResult {
    let (content, order) = good_order()?;
    let mut site = site_with(good_behaviour(content), None, None)?;
    Arc::get_mut(&mut site.env.update).ok_or("the update environment is shared")?.swap.rename = fail_second_and_restore;
    hold(&site, &order, SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, "install_broken");
    assert!(read_or_empty(&site.spool).contains("\"state\":\"install_broken\""));
    assert!(!ended(&site, NOT_WAITED_SECONDS).await, "a broken install must not end the service");
    assert!(site.root.path().join(UPDATE_DIR).join("pending").is_file());
    slot_freed(&site).await?;
    assert_eq!(stage_count(&site)?, 0);
    hold(&site, &order, OTHER_SEQUENCE)?;
    drain(&site, vec![update_order(OTHER_SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", OTHER_SEQUENCE).await?, WORD_NOT_NEWER);
    assert_eq!(site.calls.load(Ordering::SeqCst), 1);
    Ok(())
}


const REFUSED_INSTALLS: usize = 12;


const TWO_FETCHES: usize = 2;


fn denied() -> io::Error {
    io::Error::from(io::ErrorKind::PermissionDenied)
}


fn rename_unless(blocked: &str, held: &ProtectedDir, names: (&str, &str)) -> io::Result<()> {
    let (from, to) = names;
    if from == blocked {
        Err(denied())
    } else {
        rename_in(held, from, to)
    }
}


fn refused_create(_directory: &ProtectedDir, _name: &str) -> Result<File, UpdateFileError> {
    Err(UpdateFileError::DirectoryRefused { reason: "a test" })
}


fn length_as_identity(file: &File) -> io::Result<(u64, u64)> {
    Ok((file.metadata()?.len(), 0))
}


fn null_file(_path: &Path) -> io::Result<File> {
    File::open("/dev/null")
}


fn directory_file(_path: &Path) -> io::Result<File> {
    File::open("/")
}


/// Each refusal after the stage that a fault of the program directory or of the state directory gives, with its word.
const INSTALL_REFUSALS: [(Prepare, &str); REFUSED_INSTALLS] = [
    (|env| env.swap.free_bytes = |_path| Ok(0), WORD_NO_SPACE),
    (|env| env.swap.free_bytes = |_path| Err(denied()), WORD_INSTALL_FAILED),
    (
        |env| env.swap.judge = |_path| Err(UpdateFileError::DirectoryRefused { reason: "a test" }),
        WORD_PROGRAM_REFUSED,
    ),
    (
        |env| {
            env.swap.identity = length_as_identity;
            env.swap.reopen_program = null_file;
        },
        WORD_UNEXPECTED_LOCATION,
    ),
    (|env| env.swap.create = refused_create, WORD_INSTALL_FAILED),
    (|env| env.swap.reopen_temp = |_path| Err(denied()), WORD_INSTALL_FAILED),
    (|env| env.swap.reopen_temp = null_file, WORD_DIGEST_MISMATCH),
    (|env| env.swap.reopen_temp = directory_file, WORD_IMAGE_UNREADABLE),
    (
        |env| env.swap.rename = |held, from, to| rename_unless("pending.update", held, (from, to)),
        WORD_STATE_UNWRITABLE,
    ),
    (
        |env| env.swap.rename = |held, from, to| rename_unless("highest.update", held, (from, to)),
        WORD_STATE_UNWRITABLE,
    ),
    (
        |env| env.swap.rename = |held, from, to| rename_unless(isolation::PROGRAM_FILE_NAME, held, (from, to)),
        WORD_INSTALL_FAILED,
    ),
    (
        |env| env.swap.rename = |held, from, to| rename_unless(UPDATE_TEMP_FILE, held, (from, to)),
        WORD_INSTALL_FAILED,
    ),
];


fn stage_count(site: &Site) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(fs::read_dir(site.root.path().join(UPDATE_DIR).join(STAGE_DIR))?.count())
}


async fn refused_twice(prepare: Prepare, word: &str) -> TestResult {
    let (content, order) = good_order()?;
    let mut site = site_with(good_behaviour(content), None, None)?;
    prepare(Arc::get_mut(&mut site.env.update).ok_or("the update environment is shared")?);
    hold(&site, &order, SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, word);
    slot_freed(&site).await?;
    assert_eq!(stage_count(&site)?, 0, "{word}");
    hold(&site, &order, OTHER_SEQUENCE)?;
    drain(&site, vec![update_order(OTHER_SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", OTHER_SEQUENCE).await?, word);
    assert_eq!(site.calls.load(Ordering::SeqCst), TWO_FETCHES, "{word}");
    Ok(())
}


#[tokio::test]
async fn each_refusal_after_the_stage_removes_the_staged_file_and_the_next_order_is_not_busy() -> TestResult {
    for (prepare, word) in INSTALL_REFUSALS {
        refused_twice(prepare, word).await?;
    }
    Ok(())
}


#[tokio::test]
async fn an_intent_that_is_not_spooled_removes_the_staged_file() -> TestResult {
    let (content, order) = good_order()?;
    let made = site_with(good_behaviour(content), None, None)?;
    let broken = AdminEnv {
        outcomes: isolation::sink_at(&made.root.path().join("missing").join("spool")),
        ..made.env
    };
    let site = Site { env: broken, ..made };
    hold(&site, &order, SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE)]).await?;
    slot_freed(&site).await?;
    assert_eq!(site.calls.load(Ordering::SeqCst), 1);
    assert_eq!(stage_count(&site)?, 0);
    Ok(())
}


#[tokio::test]
async fn an_order_after_a_failed_install_is_installed_once_its_cause_is_gone_without_a_restart() -> TestResult {
    let (content, order) = good_order()?;
    let site = site_with(good_behaviour(content.clone()), None, None)?;
    let program = site.root.path().join("program");
    let cause = program.join(UPDATE_TEMP_FILE);
    fs::write(&cause, "left by an administrator")?;
    hold(&site, &order, SEQUENCE)?;
    drain(&site, vec![update_order(SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", SEQUENCE).await?, WORD_INSTALL_FAILED);
    slot_freed(&site).await?;
    fs::remove_file(&cause)?;
    hold(&site, &order, OTHER_SEQUENCE)?;
    drain(&site, vec![update_order(OTHER_SEQUENCE)]).await?;
    assert_eq!(reason_of(&site, "update", OTHER_SEQUENCE).await?, "ok");
    assert_eq!(fs::read(program.join(isolation::PROGRAM_FILE_NAME))?, content);
    Ok(())
}
