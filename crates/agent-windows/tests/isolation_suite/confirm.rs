#![cfg(unix)]


use crate::deploy::{command, deploy_action, text_of, until, FIRST, POLL, POLLS};
use crate::isolation_common as isolation;
use crate::release::{applied_fake, empty_output, never_pause, parked, site, Site, HANG_GUARD_SECONDS, MANY_CYCLES, MANY_ROUNDS};
use crate::session_support::Boxed;
use crate::types::TestResult;
use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::spawn_named;
use agent_channel::model::Executors;
use agent_channel::spool_dirs::{accept_any_entries, SpoolDirs};
use agent_windows::dispatch::AGENT_WINDOWS_VERSION;
use agent_windows::envelope::OwnLine;
use agent_windows::install::hex_text;
use agent_windows::metrics_system::no_metrics;
use agent_windows::serve::{forward_healthy, spawn_relay, start_watch, start_with_isolation, ServeError, NO_HOOKS};
use agent_windows::session::SessionConfig;
use agent_windows::types::{InterruptWait, StageHook};
use agent_windows::update_confirm::{
    run_watch, settle_verdict, watch_verdict, watched_marker, Gate, RollbackReason, Verdict, REASON_VERSION_MISMATCH, REASON_WATCHDOG,
    STATE_CONFIRMED, WATCH_THREAD,
};
use agent_windows::update_install::{render_pending, HeldImage, PendingMarker, PREVIOUS_FILE};
use agent_windows::update_stage::StageEnv;
use serde_json::{json, Map, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use sys_windows::service_plan::executable_digest;
use tempfile::{tempdir, TempDir};


const PREVIOUS_IMAGE: &[u8] = b"the previous image";


const QUICK_DEADLINE_MILLIS: u64 = 20;


const POLL_MILLIS: u64 = 10;


const MAX_POLLS: u32 = 3_000;


const BLOCK_MILLIS: u64 = 25;


const MAX_BLOCKS: u32 = 400;


const CREATED: u64 = 1_700_000_000;


const WATCH_SECOND: u64 = 1_766_448_123;


const WATCH_TIME: &str = "2025-12-23T00:02:03Z";


const OTHER_VERSION: &str = "999.9.9";


const OWNER_ONLY: u32 = 0o700;


const OPEN_TO_ALL: u32 = 0o777;


/// The program image, the failed image, whether the marker stays, and the rolled back list.
#[derive(Debug, PartialEq)]
struct RollbackFiles {
    program: Vec<u8>,
    failed: Vec<u8>,
    pending: bool,
    rolled_back: String,
}


fn digest(bytes: &[u8]) -> String {
    hex_text(&executable_digest(bytes))
}


fn marker_for(version: &str, new_bytes: &[u8]) -> PendingMarker {
    PendingMarker {
        version: version.to_owned(),
        previous_sha256: digest(PREVIOUS_IMAGE),
        new_sha256: digest(new_bytes),
        starts: 1,
        created: CREATED,
        prior_highest: None,
    }
}


fn plant(state: &Path, marker: &PendingMarker) -> TestResult {
    fs::create_dir_all(state.join("update"))?;
    fs::create_dir_all(state.join("program"))?;
    fs::write(state.join("program").join(PREVIOUS_FILE), PREVIOUS_IMAGE)?;
    fs::write(state.join("update").join("pending"), render_pending(marker))?;
    Ok(())
}


fn watch_clock() -> u64 {
    WATCH_SECOND
}


/// The only `ostyr.agent.update` line of the spool, whole.
fn update_line_of(spool: &Path) -> Result<Value, Box<dyn std::error::Error>> {
    let lines: Vec<Value> = fs::read_to_string(spool)?.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let mut found = lines
        .into_iter()
        .filter(|line| line.pointer("/event/dataset") == Some(&json!("ostyr.agent.update")));
    let line = found.next().ok_or("no update line")?;
    assert!(found.next().is_none(), "more than one update line");
    Ok(line)
}


fn dated_update(update: Value) -> Value {
    json!({
        "@timestamp": WATCH_TIME,
        "ecs": {"version": "8.11"},
        "event": {"kind": "state", "dataset": "ostyr.agent.update"},
        "agent": {"update": update},
    })
}


fn plain_stage(stage: &mut StageEnv) {
    stage.protect = isolation::protect_plain;
    stage.now = watch_clock;
    match isolation::fake_swap(&stage.state_dir) {
        Ok(swap) => stage.swap = swap,
        Err(error) => tracing::error!(%error, "the fixture program directory was not made"),
    }
}


fn quick_stage(stage: &mut StageEnv) {
    plain_stage(stage);
    stage.health_deadline = Duration::from_millis(QUICK_DEADLINE_MILLIS);
}


/// The line is the last thing the watch writes: the marker is gone before it.
fn until_confirmed(spool: PathBuf) -> InterruptWait {
    Box::pin(async move {
        for _ in 0..MAX_POLLS {
            if !fs::read_to_string(&spool).is_ok_and(|text| text.ends_with('\n') && text.contains(STATE_CONFIRMED)) {
                tokio::time::sleep(Duration::from_millis(POLL_MILLIS)).await;
            }
        }
        Ok(())
    })
}


fn idle_cycles<'a>(_agent: &'a AgentFile, _dirs: &'a SpoolDirs, _executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(std::future::pending::<u64>())
}


fn healthy_cycles<'a>(_agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    executors.healthy.iter().for_each(|healthy| healthy.notify_one());
    Box::pin(std::future::pending::<u64>())
}


fn blocking_cycles<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, _executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    let pending = agent.state_file.parent().map(|state| state.join("update").join("pending"));
    pending.iter().for_each(|path| {
        (0..MAX_BLOCKS).find(|_| {
            let gone = !path.exists();
            if !gone {
                std::thread::sleep(Duration::from_millis(BLOCK_MILLIS));
            }
            gone
        });
    });
    let settled = pending.is_some_and(|path| !path.exists());
    Box::pin(async move {
        if settled {
            std::future::pending::<u64>().await
        } else {
            1
        }
    })
}


fn run_with(
    made: &Site,
    stage: StageHook,
    cycles: agent_windows::types::CyclesFn,
    interrupt: InterruptWait,
) -> Result<Result<(), ServeError>, Box<dyn std::error::Error>> {
    isolation::force_logging()?;
    let config = SessionConfig {
        pause: never_pause,
        max_cycles: MANY_CYCLES,
        cycles,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (empty_output, parked, accept_any_entries),
                (interrupt, &NO_HOOKS, None, config, None),
                (
                    applied_fake,
                    isolation::listed_isolated,
                    isolation::ranged,
                    spawn_named,
                    stage,
                    no_metrics,
                    agent_windows::deploy_slot::unsupported_body,
                ),
            ),
        )
        .await
    };
    Ok(runtime.block_on(guarded).map_err(|_| "hang guard: the watch never settled")?)
}


#[test]
fn the_first_answered_heartbeat_confirms_the_install_through_the_production_wiring() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    plant(&made.state, &marker_for(AGENT_WINDOWS_VERSION, isolation::OLD_IMAGE))?;
    let result = run_with(&made, plain_stage, healthy_cycles, until_confirmed(made.spool.clone()))?;
    assert!(result.is_ok(), "{result:?}");
    assert!(!made.state.join("update").join("pending").exists());
    assert_eq!(
        fs::read(made.state.join("program").join(isolation::PROGRAM_FILE_NAME))?,
        isolation::OLD_IMAGE
    );
    assert!(made.state.join("program").join(PREVIOUS_FILE).is_file());
    assert_eq!(
        update_line_of(&made.spool)?,
        dated_update(json!({"state": STATE_CONFIRMED, "version": AGENT_WINDOWS_VERSION}))
    );
    Ok(())
}


#[test]
fn a_silent_channel_rolls_back_from_the_watchdog_thread_while_the_runtime_is_hung() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    plant(&made.state, &marker_for(AGENT_WINDOWS_VERSION, isolation::OLD_IMAGE))?;
    let result = run_with(&made, quick_stage, blocking_cycles, Box::pin(std::future::pending()))?;
    assert!(matches!(result, Err(ServeError::UpdateRestart)), "{result:?}");
    let program = made.state.join("program");
    assert_eq!(fs::read(program.join(isolation::PROGRAM_FILE_NAME))?, PREVIOUS_IMAGE);
    assert_eq!(fs::read(program.join(".ostyr-agent-windows.failed"))?, isolation::OLD_IMAGE);
    assert!(!made.state.join("update").join("pending").exists());
    assert!(
        !made.state.join("update").join("rolled_back").exists(),
        "a silent channel is not the image's fault"
    );
    assert_eq!(
        update_line_of(&made.spool)?,
        dated_update(json!({"state": "update_rolled_back", "reason": REASON_WATCHDOG, "version": AGENT_WINDOWS_VERSION}))
    );
    Ok(())
}


#[test]
fn a_running_version_that_is_not_the_markers_is_rolled_back_at_once() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    plant(&made.state, &marker_for(OTHER_VERSION, isolation::OLD_IMAGE))?;
    let result = run_with(&made, plain_stage, idle_cycles, Box::pin(std::future::pending()))?;
    assert!(matches!(result, Err(ServeError::UpdateRestart)), "{result:?}");
    assert_eq!(fs::read(made.state.join("program").join(isolation::PROGRAM_FILE_NAME))?, PREVIOUS_IMAGE);
    assert_eq!(
        fs::read_to_string(made.state.join("update").join("rolled_back"))?,
        format!("{OTHER_VERSION}\n")
    );
    let spooled = fs::read_to_string(&made.spool)?;
    assert!(spooled.contains(REASON_VERSION_MISMATCH), "{spooled}");
    Ok(())
}


struct RolledBack {
    gate: Option<Gate>,
    files: RollbackFiles,
    spool: PathBuf,
    _root: TempDir,
}


/// The gate of a watch that rolls back, and the files it leaves, with its state line sent to a spool in a directory of the given mode.
fn rolled_back_into(mode: u32) -> Result<RolledBack, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let mut stage = stage_with(root.path(), Some(&marker_for(OTHER_VERSION, isolation::OLD_IMAGE)))?;
    plain_stage(&mut stage);
    let directory = root.path().join("channel");
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(mode))?;
    let spool = directory.join("spool");
    let (held, marker) = watched_marker(&stage).ok_or("no watch")?;
    let (_sender, receiver) = channel::<()>();
    let gate = run_watch(&stage, &spool, held, marker, receiver);
    let program = root.path().join("program");
    let files = RollbackFiles {
        program: fs::read(program.join(isolation::PROGRAM_FILE_NAME))?,
        failed: fs::read(program.join(".ostyr-agent-windows.failed"))?,
        pending: root.path().join("update").join("pending").exists(),
        rolled_back: fs::read_to_string(root.path().join("update").join("rolled_back"))?,
    };
    Ok(RolledBack {
        gate,
        files,
        spool,
        _root: root,
    })
}


#[test]
fn a_spool_directory_the_judge_refuses_gets_no_line_and_the_rollback_is_the_same() -> TestResult {
    let accepted = rolled_back_into(OWNER_ONLY)?;
    assert_eq!(accepted.gate, Some(Gate::Restart));
    assert_eq!(
        update_line_of(&accepted.spool)?.pointer("/agent/update/state"),
        Some(&json!("update_rolled_back"))
    );
    let refused = rolled_back_into(OPEN_TO_ALL)?;
    assert!(!refused.spool.exists());
    assert_eq!(refused.gate, accepted.gate);
    assert_eq!(refused.files, accepted.files);
    Ok(())
}


#[test]
fn an_image_with_no_pending_marker_runs_no_watch() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    fs::create_dir_all(made.state.join("update"))?;
    let result = run_with(&made, quick_stage, blocking_cycles, Box::pin(async { Ok(()) }))?;
    assert!(result.is_ok(), "{result:?}");
    match fs::read_to_string(&made.spool) {
        Ok(text) => assert!(!text.contains("update_")),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound),
    }
    Ok(())
}


fn failing_protect(_path: &Path) -> Result<sys_windows::types::ProtectedDir, sys_windows::types::ServiceError> {
    Err(sys_windows::types::ServiceError::NotElevated)
}


fn stage_with(root: &Path, marker: Option<&PendingMarker>) -> Result<StageEnv, Box<dyn std::error::Error>> {
    let mut stage = isolation::stage_base(root)?;
    stage.protect = isolation::protect_plain;
    marker.iter().try_for_each(|planted| plant(root, planted))?;
    Ok(stage)
}


#[test]
fn the_watch_starts_only_for_the_installed_image_with_a_readable_marker() -> TestResult {
    let root = tempdir()?;
    let good = marker_for("0.1.0", isolation::OLD_IMAGE);
    let stage = stage_with(root.path(), Some(&good))?;
    assert!(watched_marker(&stage).is_some_and(|(_held, marker)| marker == good));
    let moved = StageEnv {
        swap: agent_windows::update_swap::SwapEnv {
            program_path: root.path().join("elsewhere.exe"),
            ..isolation::fake_swap(root.path())?
        },
        ..stage_with(root.path(), None)?
    };
    assert!(watched_marker(&moved).is_none());
    let refused = StageEnv {
        protect: failing_protect,
        ..stage_with(root.path(), None)?
    };
    assert!(watched_marker(&refused).is_none());
    let other = marker_for("0.1.0", b"another image");
    fs::write(root.path().join("update").join("pending"), render_pending(&other))?;
    assert!(watched_marker(&stage_with(root.path(), None)?).is_none());
    fs::write(root.path().join("update").join("pending"), "garbage")?;
    assert!(watched_marker(&stage_with(root.path(), None)?).is_none());
    fs::remove_file(root.path().join("update").join("pending"))?;
    assert!(watched_marker(&stage_with(root.path(), None)?).is_none());
    Ok(())
}


#[test]
fn an_image_that_cannot_be_read_gives_no_watch() -> TestResult {
    let root = tempdir()?;
    let mut stage = stage_with(root.path(), Some(&marker_for("0.1.0", isolation::OLD_IMAGE)))?;
    let path = stage.swap.program_path.clone();
    stage.swap.image = Arc::new(HeldImage {
        file: fs::OpenOptions::new().write(true).open(&path)?,
        path,
    });
    assert!(watched_marker(&stage).is_none());
    Ok(())
}


#[test]
fn the_verdict_is_the_early_reason_then_the_heartbeat_then_the_deadline_and_nothing_when_the_service_ends() -> TestResult {
    let (sender, receiver) = channel::<()>();
    assert_eq!(
        watch_verdict(&receiver, Some(RollbackReason::VersionMismatch), Duration::ZERO),
        Some(Verdict::Rollback(RollbackReason::VersionMismatch))
    );
    assert_eq!(
        watch_verdict(&receiver, None, Duration::ZERO),
        Some(Verdict::Rollback(RollbackReason::Watchdog))
    );
    sender.send(())?;
    assert_eq!(watch_verdict(&receiver, None, Duration::ZERO), Some(Verdict::Confirm));
    drop(sender);
    assert_eq!(watch_verdict(&receiver, None, Duration::ZERO), None);
    Ok(())
}


#[test]
fn a_service_that_ends_first_settles_nothing() -> TestResult {
    let root = tempdir()?;
    let stage = stage_with(root.path(), Some(&marker_for("0.1.0", isolation::OLD_IMAGE)))?;
    let (held, marker) = watched_marker(&stage).ok_or("no watch")?;
    let (sender, receiver) = channel::<()>();
    drop(sender);
    assert_eq!(run_watch(&stage, &root.path().join("spool"), held, marker, receiver), None);
    assert!(root.path().join("update").join("pending").is_file());
    Ok(())
}


#[test]
fn a_confirm_that_cannot_clear_the_marker_says_nothing_and_keeps_running() -> TestResult {
    let root = tempdir()?;
    let stage = stage_with(root.path(), Some(&marker_for("0.1.0", isolation::OLD_IMAGE)))?;
    let (held, marker) = watched_marker(&stage).ok_or("no watch")?;
    fs::remove_file(root.path().join("update").join("pending"))?;
    fs::create_dir(root.path().join("update").join("pending"))?;
    let mut lines = Vec::new();
    let mut spool_line = |kind: OwnLine, _fields: Map<String, Value>| {
        lines.push(kind);
        Ok(true)
    };
    assert_eq!(settle_verdict(&stage, &held, &marker, Verdict::Confirm, &mut spool_line), Gate::Go);
    assert!(lines.is_empty());
    Ok(())
}


fn refusing_spawn(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    Err(std::io::Error::other("no thread"))
}


#[test]
fn a_watch_thread_that_cannot_start_is_a_named_error_and_no_marker_means_no_thread() -> TestResult {
    let root = tempdir()?;
    let stage = Arc::new(stage_with(root.path(), Some(&marker_for("0.1.0", isolation::OLD_IMAGE)))?);
    let (_sender, receiver) = channel::<()>();
    let refused = start_watch(&stage, &root.path().join("spool"), refusing_spawn, receiver);
    assert!(matches!(refused, Err(ServeError::Blocking { .. })), "{refused:?}");
    fs::remove_file(root.path().join("update").join("pending"))?;
    let (_other_sender, other_receiver) = channel::<()>();
    assert!(start_watch(&stage, &root.path().join("spool"), refusing_spawn, other_receiver).is_ok());
    Ok(())
}


#[tokio::test]
async fn the_relay_forwards_the_first_heartbeat_once_and_names_a_watch_that_is_gone() -> TestResult {
    isolation::force_logging()?;
    let healthy = Arc::new(tokio::sync::Notify::new());
    let (sender, receiver) = channel::<()>();
    let relay = spawn_relay(Arc::clone(&healthy), sender);
    assert!(receiver.try_recv().is_err());
    healthy.notify_one();
    relay.await?;
    assert!(receiver.try_recv().is_ok());
    let (gone_sender, gone_receiver) = channel::<()>();
    drop(gone_receiver);
    forward_healthy(&gone_sender);
    Ok(())
}


/// Never runs the job and never drops it: the thread that has started and has not reached its first line.
fn parking_spawn(_name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    std::mem::forget(job);
    Ok(())
}


fn inline_spawn(_name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    job();
    Ok(())
}


/// Whether the update slot is held once `start_watch` returned; `answered` is a heartbeat already there, else the service has ended.
fn held_after(
    spawn: agent_channel::types::SpawnFn,
    version: &str,
    answered: bool,
    change: fn(&Path) -> TestResult,
) -> Result<bool, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let stage = Arc::new(stage_with(root.path(), Some(&marker_for(version, isolation::OLD_IMAGE)))?);
    change(root.path())?;
    let (sender, receiver) = channel::<()>();
    if answered {
        sender.send(())?;
    }
    drop(sender);
    match start_watch(&stage, &root.path().join("spool"), spawn, receiver) {
        Ok(()) | Err(ServeError::Blocking { .. }) => Ok(stage.slot.load(Ordering::SeqCst)),
        Err(other) => Err(other.into()),
    }
}


#[test]
fn the_update_slot_is_held_before_the_watch_thread_runs_and_kept_only_after_a_finished_rollback() -> TestResult {
    let as_is = |_root: &Path| -> TestResult { Ok(()) };
    assert!(held_after(parking_spawn, "0.1.0", false, as_is)?);
    assert!(!held_after(refusing_spawn, "0.1.0", false, as_is)?, "no thread");
    assert!(!held_after(inline_spawn, "0.1.0", true, as_is)?, "confirmed");
    assert!(!held_after(inline_spawn, "0.1.0", false, as_is)?, "the service ended first");
    assert!(held_after(inline_spawn, OTHER_VERSION, false, as_is)?, "rolled back");
    let without_previous = |root: &Path| -> TestResult { Ok(fs::remove_file(root.join("program").join(PREVIOUS_FILE))?) };
    assert!(!held_after(inline_spawn, OTHER_VERSION, false, without_previous)?, "nothing to restore");
    assert!(
        !held_after(parking_spawn, "0.1.0", false, |root| Ok(fs::remove_file(
            root.join("update").join("pending")
        )?))?,
        "no watch"
    );
    Ok(())
}


/// Set once the deployment ordered during the rollback is settled; the clock of the rollback's last line waits for it.
static DEPLOY_SETTLED: OnceLock<()> = OnceLock::new();


fn clock_after_the_deploy() -> u64 {
    let settled = (0..POLLS).any(|_| {
        std::thread::sleep(POLL);
        DEPLOY_SETTLED.get().is_some()
    });
    tracing::debug!(settled, "the rollback goes on");
    WATCH_SECOND
}


fn stage_held_after_the_marker(stage: &mut StageEnv) {
    plain_stage(stage);
    stage.now = clock_after_the_deploy;
}


fn deploy_once_the_marker_is_gone<'a>(
    agent: &'a AgentFile,
    _dirs: &'a SpoolDirs,
    executors: &'a Executors<'a>,
    _config: &'a SessionConfig,
) -> Boxed<'a> {
    Box::pin(async move {
        let marker = agent.state_file.with_file_name("update").join("pending");
        let gone = until("the marker stayed", || !marker.exists()).await.is_ok();
        let sent = executors.deploy.map(|deploy| deploy(command(FIRST, deploy_action())));
        let settled = until("the deploy never settled", || text_of(&agent.spool_file).contains("deploy_package"))
            .await
            .is_ok();
        tracing::debug!(gone, ?sent, settled, "the deploy during the rollback");
        DEPLOY_SETTLED.get_or_init(|| ());
        std::future::pending::<u64>().await
    })
}


#[test]
fn a_deployment_ordered_between_the_end_of_the_marker_and_the_end_of_the_service_is_busy() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    plant(&made.state, &marker_for(OTHER_VERSION, isolation::OLD_IMAGE))?;
    let result = run_with(
        &made,
        stage_held_after_the_marker,
        deploy_once_the_marker_is_gone,
        Box::pin(std::future::pending()),
    )?;
    assert!(matches!(result, Err(ServeError::UpdateRestart)), "{result:?}");
    let spool = text_of(&made.spool);
    let deploy = spool.find("deploy_package").ok_or("the deploy has no line")?;
    let rollback = spool.find("update_rolled_back").ok_or("no rollback")?;
    assert!(deploy < rollback, "{spool}");
    let line: Value = serde_json::from_str(spool.lines().find(|text| text.contains("deploy_package")).ok_or("no line")?)?;
    assert_eq!(line.pointer("/agent/command/reason"), Some(&json!("busy")));
    Ok(())
}


fn refusing_the_watch(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == WATCH_THREAD {
        Err(std::io::Error::other("no thread"))
    } else {
        spawn_named(name, job)
    }
}


#[test]
fn a_service_whose_watch_thread_cannot_start_ends_with_a_named_error_before_running() -> TestResult {
    isolation::force_logging()?;
    let root = tempdir()?;
    let made = site(root.path())?;
    plant(&made.state, &marker_for(AGENT_WINDOWS_VERSION, isolation::OLD_IMAGE))?;
    let config = SessionConfig {
        pause: never_pause,
        max_cycles: MANY_CYCLES,
        cycles: idle_cycles,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (empty_output, parked, accept_any_entries),
                (Box::pin(std::future::pending()), &NO_HOOKS, None, config, None),
                (
                    applied_fake,
                    isolation::listed_isolated,
                    isolation::ranged,
                    refusing_the_watch,
                    plain_stage,
                    no_metrics,
                    agent_windows::deploy_slot::unsupported_body,
                ),
            ),
        )
        .await
    };
    let result = runtime.block_on(guarded).map_err(|_| "hang guard: the start did not end")?;
    assert!(matches!(result, Err(ServeError::Blocking { site: WATCH_THREAD, .. })), "{result:?}");
    assert!(made.state.join("update").join("pending").is_file());
    Ok(())
}
