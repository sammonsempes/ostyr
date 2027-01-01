use crate::deploy::{command, deploy_action, mark, text_of, until, wait_for, FIRST, POLL, POLLS};
use crate::isolation_common as isolation;
use crate::release;
use crate::session_support::Boxed;
use crate::types::TestResult;
use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::spawn_named;
use agent_channel::model::Executors;
use agent_channel::spool_dirs::{accept_any_entries, SpoolDirs};
use agent_windows::deploy::deploy_body;
use agent_windows::deploy_run::{CaptureMode, DeployStep};
use agent_windows::deploy_slot::{lock_winget, DeployEnd, DeployEnv, DeployOrder, DeployTrail};
use agent_windows::deploy_words::WORD_INSTALL_DEADLINE;
use agent_windows::desktop_unit::SERVICE_READ_FN;
use agent_windows::error::RunError;
use agent_windows::metrics_system::no_metrics;
use agent_windows::model::{RunEnd, RunRequest};
use agent_windows::serve::{keep_stage, start_with_isolation, ServeError, NO_HOOKS};
use agent_windows::session::SessionConfig;
use agent_windows::types::{CyclesFn, DeployBodyFn, InterruptWait, Pace, RunFn};
use agent_windows::types::{LocateFn, ProtectFn, ServiceReadFn};
use agent_windows::update_stage::PROTECT_FN;
use agent_windows::winget_find::locate_winget;
use serde_json::{json, Value};
use std::fs;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::time::Duration;
use tempfile::tempdir;


const HELD: &str = "held";


const RELEASE: &str = "release";


const STOP_SEEN: &str = "stop-seen";


const ENDED: &str = "ended";


/// Raised by `locking_body` once it holds the winget lock; the polls of the first round wait for it.
static LOCK_TAKEN: OnceLock<()> = OnceLock::new();


fn hand_over(executors: &Executors<'_>) {
    let sent = executors.deploy.map(|deploy| deploy(command(FIRST, deploy_action())));
    assert_eq!(sent, Some(Ok(())));
}


fn deploy_until_resumed<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        hand_over(executors);
        let resumed = until("the winget step never ran again", || text_of(&agent.spool_file).contains("\"resumed\"")).await;
        u64::from(resumed.is_ok())
    })
}


fn deploy_and_stay<'a>(_agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        hand_over(executors);
        std::future::pending::<u64>().await
    })
}


fn seen(met: impl Fn() -> bool) -> bool {
    (0..POLLS).any(|_| {
        std::thread::sleep(POLL);
        met()
    })
}


/// Holds the lock the rounds take until one of them says it was skipped.
fn locking_body(env: &DeployEnv, _deploy: &DeployOrder, _trail: &DeployTrail<'_>) -> DeployEnd {
    match lock_winget(env) {
        Err(end) => end,
        Ok(_held) => {
            LOCK_TAKEN.get_or_init(|| ());
            let spool = env.state_dir.with_file_name("spool").join("spool");
            let deferred = seen(|| text_of(&spool).contains("\"deferred\""));
            DeployEnd::Settled(deferred.then_some(()).ok_or(WORD_INSTALL_DEADLINE))
        }
    }
}


/// Sees the stop and stays until the test releases it: a start that waited for the deploy thread would never return.
fn stubborn_body(env: &DeployEnv, _deploy: &DeployOrder, _trail: &DeployTrail<'_>) -> DeployEnd {
    let stopped = mark(env, HELD) && seen(|| env.stop.load(Ordering::SeqCst));
    let released = stopped && mark(env, STOP_SEEN) && wait_for(env, RELEASE);
    mark(env, if released { ENDED } else { "gave-up" });
    DeployEnd::Stopped
}


fn after_the_lock(_request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    let taken = seen(|| LOCK_TAKEN.get().is_some());
    Ok(if taken { RunEnd::Done } else { RunEnd::Deadline })
}


fn a_short_pace(_seconds: u64) -> Duration {
    POLL
}


fn run_agent(
    made: &release::Site,
    rounds: (RunFn, Pace),
    session: CyclesFn,
    interrupt: InterruptWait,
    body: DeployBodyFn,
) -> Result<Result<(), ServeError>, Box<dyn std::error::Error>> {
    isolation::force_logging()?;
    let config = SessionConfig {
        pause: release::never_pause,
        max_cycles: release::MANY_CYCLES,
        cycles: session,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(release::HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                release::MANY_ROUNDS,
                (rounds.0, rounds.1, accept_any_entries),
                (interrupt, &NO_HOOKS, None, config, None),
                (
                    release::applied_fake,
                    isolation::listed_isolated,
                    isolation::ranged,
                    spawn_named,
                    keep_stage,
                    no_metrics,
                    body,
                ),
            ),
        )
        .await
    };
    Ok(runtime.block_on(guarded).map_err(|_| "hang guard: the start did not end")?)
}


#[test]
fn a_round_skips_its_winget_step_while_a_deploy_holds_the_lock_and_says_so_twice() -> TestResult {
    let root = tempdir()?;
    let made = release::site(root.path())?;
    let never: InterruptWait = Box::pin(std::future::pending());
    let result = run_agent(&made, (after_the_lock, a_short_pace), deploy_until_resumed, never, locking_body)?;
    assert!(matches!(result, Err(ServeError::RoundCap)), "{result:?}");
    let lines: Vec<Value> = text_of(&made.spool).lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let values = |dataset: &str, field: &str| -> Vec<Option<Value>> {
        lines
            .iter()
            .filter(|line| line.pointer("/event/dataset") == Some(&json!(dataset)))
            .map(|line| line.pointer(field).cloned())
            .collect()
    };
    assert_eq!(
        values("ostyr.agent.winget", "/agent/sensor/state"),
        [Some(json!("deferred")), Some(json!("resumed"))]
    );
    assert_eq!(values("ostyr.agent.command", "/agent/command/reason"), [Some(json!("ok"))]);
    Ok(())
}


#[test]
fn a_stop_reaches_the_deploy_thread_and_never_waits_for_it() -> TestResult {
    let root = tempdir()?;
    let made = release::site(root.path())?;
    let held = made.state.join(HELD);
    let interrupt: InterruptWait = Box::pin(async move {
        until("the body never ran", || held.exists())
            .await
            .map_err(|failure| std::io::Error::other(failure.to_string()))
    });
    let result = run_agent(&made, (release::empty_output, release::parked), deploy_and_stay, interrupt, stubborn_body)?;
    assert!(result.is_ok(), "{result:?}");
    assert!(!made.state.join(ENDED).exists());
    assert!(
        seen(|| made.state.join(STOP_SEEN).exists()),
        "hang guard: the deploy thread never saw the stop"
    );
    fs::write(made.state.join(RELEASE), "")?;
    assert!(seen(|| made.state.join(ENDED).exists()), "hang guard: the deploy thread never ended");
    assert!(!text_of(&made.spool).contains("ostyr.agent.command"));
    Ok(())
}


#[test]
fn the_production_environment_finds_and_runs_the_real_winget_and_asks_the_real_service_manager() -> TestResult {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let env = agent_windows::serve::deploy_env(std::path::Path::new("unused"), &stop);
    assert!(std::ptr::fn_addr_eq(env.locate, locate_winget as LocateFn));
    assert!(std::ptr::fn_addr_eq(env.service, SERVICE_READ_FN as ServiceReadFn));
    assert!(std::ptr::fn_addr_eq(env.protect, PROTECT_FN as ProtectFn));
    let step = DeployStep {
        program: "x",
        arguments: &[],
        vclibs_dir: "x",
        deadline_seconds: 0,
    };
    let refused = (env.run)(&step, CaptureMode::Probe(0), &stop).err().ok_or("no winget here")?;
    assert!(format!("{refused:?}").contains("start winget"), "{refused:?}");
    Ok(())
}


fn deploy_until_settled<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async move {
        hand_over(executors);
        let settled = until("the order never settled", || text_of(&agent.spool_file).contains("deploy_package")).await;
        u64::from(settled.is_ok())
    })
}


/// Orders a deploy only if the start has already told what it found in the state file.
fn deploy_if_the_cut_run_is_told<'a>(
    agent: &'a AgentFile,
    _dirs: &'a SpoolDirs,
    executors: &'a Executors<'a>,
    _config: &'a SessionConfig,
) -> Boxed<'a> {
    let told = text_of(&agent.state_file.with_file_name("audit-log")).contains("command.deploy.interrupted");
    Box::pin(async move {
        if told {
            hand_over(executors);
            let settled = until("the order never settled", || text_of(&agent.spool_file).contains("deploy_package")).await;
            tracing::debug!(settled = settled.is_ok(), "the order after the start");
        }
        1
    })
}


#[test]
fn the_start_tells_a_cut_run_before_any_order_can_reach_the_executor() -> TestResult {
    let root = tempdir()?;
    let made = release::site(root.path())?;
    fs::write(made.state.join("deploy-state"), "7 sensitive 21 Git.Git 2.56.1 inno -\n")?;
    let ended = run_agent(
        &made,
        (|_request, _sink| Ok(RunEnd::Done), a_short_pace),
        deploy_if_the_cut_run_is_told,
        Box::pin(std::future::pending()),
        deploy_body,
    )?;
    assert!(matches!(ended, Err(ServeError::RoundCap)), "{ended:?}");
    assert!(
        text_of(&made.spool).contains("deploy_package"),
        "the start had told nothing before the session"
    );
    Ok(())
}


#[test]
fn the_shipped_body_runs_through_the_service_start_and_runs_nothing_without_a_restart_key() -> TestResult {
    let root = tempdir()?;
    let made = release::site(root.path())?;
    let ended = run_agent(
        &made,
        (|_request, _sink| Ok(RunEnd::Done), a_short_pace),
        deploy_until_settled,
        Box::pin(std::future::pending()),
        deploy_body,
    )?;
    assert!(matches!(ended, Err(ServeError::RoundCap)), "{ended:?}");
    let spool = text_of(&made.spool);
    let line = spool.lines().find(|line| line.contains("deploy_package")).ok_or("no line")?;
    assert!(line.contains("\"state_unwritable\""), "{line}");
    Ok(())
}


#[test]
fn the_production_environment_reads_through_the_registry_reader() -> TestResult {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let env = agent_windows::serve::deploy_env(std::path::Path::new("unused"), &stop);
    let refused = (env.registry)("x", Duration::from_secs(1)).err().ok_or("no registry here")?;
    assert_eq!(refused.to_string(), "registry key does not exist");
    Ok(())
}


#[test]
fn off_windows_the_production_environment_has_no_restart_key_and_installs_nothing() -> TestResult {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let keys = agent_windows::serve::deploy_env(std::path::Path::new("unused"), &stop).restart;
    let wait = Duration::from_secs(1);
    let said = [(keys.exists)("x", wait).map(drop), (keys.make)("x", wait), (keys.forget)("x", wait)]
        .map(|refused| refused.err().map(|error| error.to_string()));
    let missing = Some("restart key does not exist".to_owned());
    assert_eq!(said, [missing.clone(), missing.clone(), missing]);
    Ok(())
}
