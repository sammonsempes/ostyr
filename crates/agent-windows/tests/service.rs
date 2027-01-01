#![cfg(unix)]


#[path = "common/agent.rs"]
mod agent;
#[path = "common/session.rs"]
mod session;
#[path = "common/types.rs"]
mod types;


use agent::install_agent_file;
use agent_channel::spool::{SPOOL_LOCK_PAUSE, SPOOL_REOPEN_ROUNDS};
use agent_channel::spool_dirs::accept_any_entries;
use agent_channel::types::EntriesJudge;
use agent_windows::agent_log::LogGauge;
use agent_windows::error::{PollError, RunError};
use agent_windows::metrics::MetricsHooks;
use agent_windows::model::{ChannelState, PollEnv, RunEnd, RunRequest, LOCK_ATTEMPTS, MAX_EVENTS_PER_POLL, SECURITY, WEVTUTIL_PATH};
use agent_windows::poll::poll_channel;
use agent_windows::serve::{
    begin_stop, exit_code, exit_number, judged_path, judged_state_directory, parse_mode, report_log_loss, run, stoppable_run, Hooks, JudgedDirectory,
    Mode, ServeError, StartError, EXIT_LOG_REFUSED, EXIT_ROUND_CAP,
};
use agent_windows::service::{
    bridge_step, computed_stop_budget, join_bridge, new_runtime, prepare, run_bridge, run_service_mode, service_exit_code, service_run,
    spawn_bridge_thread, stop_budget, stop_wait, BridgeEnd, BridgeJob, ServiceConfig, ADMIN_ORDER_SECONDS, FILE_WRITE_SECONDS, ISOLATE_WFP_SECONDS,
    KILL_AND_REAP_SECONDS, KILL_ORDER_SECONDS, MAX_STOP_PENDING_MILLIS, OUTCOME_APPENDS, PRODUCTION, RANGE_READ_SECONDS, STOP_APPENDS,
};
use agent_windows::types::{Runner, SharedGauge};
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use serde_json::{json, Value};
use session::idle_session;
use siem_ingest::parse::check_message;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, LazyLock, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;
use sys_windows::types::StopReason;
use tempfile::tempdir;
use time::OffsetDateTime;
use tokio::sync::oneshot;
use types::TestResult;


static LOGGING: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).is_ok());


const BODY_POLLS: u32 = 6_000;


const BODY_POLL: Duration = Duration::from_millis(5);


const OWNER_ONLY: u32 = 0o700;


const OPEN_TO_ALL: u32 = 0o777;


const GOOD: &str = "audit_file: audit-log\n";


const TWO_ROUNDS: u64 = 2;


const TWENTY_ROUNDS: u64 = 20;


const THIRTY: u64 = 30;


const LOST_WRITES: u64 = 3;


const SIXTY: u64 = 60;


const MANY_ROUNDS: u64 = 1_000_000;


const HANG_GUARD: Duration = Duration::from_secs(120);


const WIDE_BOM: [u8; 2] = [0xFF, 0xFE];


const LOCK_TRIES: u32 = 10;


const MAX_SPOOL: u64 = 1_073_741_824;


const OUTPUT_CAP: usize = 8_388_608;


const DEADLINE: u64 = 30;


const LINE_LIMIT: usize = 524_288;


const NEWEST_EVENT: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
    <Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-11-03T10:00:00.1234567Z'/>\
    <EventRecordID>100</EventRecordID><Channel>Security</Channel><Computer>WIN-01</Computer></System><EventData/></Event>";


struct Site {
    state: PathBuf,
    spool: PathBuf,
}


fn site(root: &Path, settings: Option<&str>) -> Result<Site, Box<dyn std::error::Error>> {
    let state = root.join("state");
    let spool_dir = root.join("spool");
    [&state, &spool_dir].iter().try_for_each(|directory| {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(OWNER_ONLY))
    })?;
    settings.map_or(Ok(()), |text| fs::write(state.join("settings.yaml"), text))?;
    install_agent_file(&state, &spool_dir.join("spool"))?;
    Ok(Site {
        state,
        spool: spool_dir.join("spool"),
    })
}


fn arguments(made: &Site) -> Vec<String> {
    ["service", &made.state.to_string_lossy(), &made.spool.to_string_lossy()]
        .iter()
        .map(ToString::to_string)
        .collect()
}


/// An empty answer to every query, and no verdict on a channel's configuration.
fn empty_output(request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    let config = request.args.first().is_some_and(|name| name == "gl");
    Ok(if config { RunEnd::Failed(None) } else { RunEnd::Done })
}


fn instantly(_seconds: u64) -> Duration {
    Duration::ZERO
}


fn thirty_milliseconds(_seconds: u64) -> Duration {
    Duration::from_millis(THIRTY)
}


fn a_minute(_seconds: u64) -> Duration {
    Duration::from_secs(SIXTY)
}


fn a_millisecond(_seconds: u64) -> Duration {
    Duration::from_millis(1)
}


fn a_clean_log(_state: &JudgedDirectory, _judge: EntriesJudge, _cap: u64) -> Result<SharedGauge, ServeError> {
    Ok(SharedGauge::default())
}


fn a_log_that_lost_events(_state: &JudgedDirectory, _judge: EntriesJudge, _cap: u64) -> Result<SharedGauge, ServeError> {
    Ok(Arc::new(LogGauge {
        lost: AtomicU64::new(LOST_WRITES),
        ..LogGauge::default()
    }))
}


fn a_refused_log(_state: &JudgedDirectory, _judge: EntriesJudge, _cap: u64) -> Result<SharedGauge, ServeError> {
    Err(ServeError::LogRefused(Box::new(std::io::Error::from(
        std::io::ErrorKind::PermissionDenied,
    ))))
}


fn config(max_rounds: u64, pace: fn(u64) -> Duration) -> ServiceConfig {
    ServiceConfig {
        max_rounds,
        run_fn: empty_output,
        pace,
        judge: accept_any_entries,
        install_log: a_clean_log,
        build_runtime: new_runtime,
        spawn_bridge: spawn_bridge_thread,
        session: idle_session(),
        location: || Ok(()),
        stage: agent_windows::serve::keep_stage,
        metrics: agent_windows::metrics_system::no_metrics,
        deploy: agent_windows::deploy_slot::unsupported_body,
        confirm: agent_windows::service::PRODUCTION.confirm,
    }
}


fn no_runtime() -> io::Result<tokio::runtime::Runtime> {
    Err(io::Error::from(io::ErrorKind::OutOfMemory))
}


fn no_thread(_job: BridgeJob) -> io::Result<JoinHandle<Option<BridgeEnd>>> {
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


fn guarded<Output: Send + 'static>(work: impl FnOnce() -> Output + Send + 'static) -> Result<Output, Box<dyn std::error::Error>> {
    LazyLock::force(&LOGGING);
    let (sender, receiver) = channel();
    let worker = std::thread::spawn(move || sender.send(work()));
    let value = receiver.recv_timeout(HANG_GUARD)?;
    worker.join().map_err(|_| "the worker panicked")??;
    Ok(value)
}


struct Counted {
    running: AtomicUsize,
    stopping: AtomicUsize,
    stop_on_running: Option<Sender<StopReason>>,
    fail_running: bool,
}


fn counted(stop_on_running: Option<Sender<StopReason>>, fail_running: bool) -> Arc<Counted> {
    Arc::new(Counted {
        running: AtomicUsize::new(0),
        stopping: AtomicUsize::new(0),
        stop_on_running,
        fail_running,
    })
}


fn run_hooked(made: &Site, config: ServiceConfig, hooked: &Arc<Counted>, stops: Receiver<StopReason>) -> Result<u32, Box<dyn std::error::Error>> {
    let (arguments, seen, config_owned) = (arguments(made), Arc::clone(hooked), config);
    guarded(move || {
        let running = || {
            seen.running.fetch_add(1, Ordering::SeqCst);
            if let Some(stop) = &seen.stop_on_running {
                stop.send(StopReason::Stop).map_err(|_| ServeError::Usage)?;
            }
            if seen.fail_running {
                Err(ServeError::Usage)
            } else {
                Ok(())
            }
        };
        let stopping = || {
            seen.stopping.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        service_run(
            &arguments,
            stops,
            &Hooks {
                running: &running,
                stopping: &stopping,
            },
            &config_owned,
        )
    })
}


#[test]
fn the_modes_are_parsed_before_anything_is_opened() -> TestResult {
    let words = |items: &[&str]| items.iter().map(ToString::to_string).collect::<Vec<String>>();
    assert_eq!(
        parse_mode(&words(&["service", "state", "spool"]))?,
        Mode::Service {
            state_dir: "state".into(),
            spool: "spool".into()
        }
    );
    assert_eq!(
        parse_mode(&words(&["state", "spool"]))?,
        Mode::Console {
            state_dir: "state".into(),
            spool: "spool".into()
        }
    );
    assert_eq!(parse_mode(&words(&["install"]))?, Mode::Install { release_keys: None });
    assert_eq!(
        parse_mode(&words(&["install", "--release-keys", "keys.yaml"]))?,
        Mode::Install {
            release_keys: Some("keys.yaml".into())
        }
    );
    [
        words(&[]),
        words(&["service"]),
        words(&["service", "state"]),
        words(&["service", "state", "spool", "more"]),
        words(&["isolation", "status"]),
        words(&["install", "spool"]),
        words(&["install", "--keys", "keys.yaml"]),
        words(&["install", "--release-keys"]),
        words(&["state", "--release-keys", "keys.yaml"]),
        words(&["Install"]),
        words(&["install", "state", "spool"]),
        words(&["service", "spool"]),
        words(&["isolation", "spool"]),
        words(&["state", "spool", "more"]),
        words(&["other", "state", "spool"]),
    ]
    .iter()
    .for_each(|refused| assert!(matches!(parse_mode(refused), Err(ServeError::Usage)), "{refused:?}"));
    Ok(())
}


#[test]
fn the_service_exit_codes_are_the_process_exit_codes() -> TestResult {
    let cases: Vec<Result<(), ServeError>> = vec![
        Ok(()),
        Err(ServeError::RoundCap),
        Err(ServeError::LogRefused(Box::new(std::io::Error::from(std::io::ErrorKind::NotFound)))),
        Err(ServeError::Usage),
        Err(ServeError::ServiceUnavailable),
    ];
    cases.iter().try_for_each(|result| -> TestResult {
        assert_eq!(format!("{:?}", exit_code(result)), format!("{:?}", ExitCode::from(exit_number(result))));
        assert_eq!(service_exit_code(result), u32::from(exit_number(result)));
        Ok(())
    })?;
    assert_eq!(service_exit_code(&Ok(())), 0);
    assert_eq!(service_exit_code(&Err(ServeError::RoundCap)), u32::from(EXIT_ROUND_CAP));
    assert_eq!(service_exit_code(&Err(ServeError::Usage)), 1);
    Ok(())
}


#[test]
fn the_stop_budget_is_recomputed_from_the_limits_it_covers() -> TestResult {
    let lock_budget = SPOOL_LOCK_PAUSE * (SPOOL_REOPEN_ROUNDS * LOCK_ATTEMPTS);
    let expected = Duration::from_secs(KILL_AND_REAP_SECONDS) * CHILDREN
        + (lock_budget + Duration::from_secs(FILE_WRITE_SECONDS)) * (STOP_APPENDS + OUTCOME_APPENDS * CHILDREN_APPENDS)
        + Duration::from_secs(ADMIN_ORDER_SECONDS)
        + Duration::from_secs(ISOLATE_WFP_SECONDS)
        + Duration::from_secs(RANGE_READ_SECONDS)
        + Duration::from_secs(KILL_ORDER_SECONDS);
    assert_eq!(RANGE_READ_SECONDS, sys_windows::range_workers::PORT_RANGE_DEADLINE.as_secs());
    assert_eq!(computed_stop_budget(), expected);
    assert_eq!(stop_budget(), expected);
    assert_eq!(Duration::from_millis(MAX_STOP_PENDING_MILLIS), expected);
    assert!(stop_budget() > lock_budget * (STOP_APPENDS + OUTCOME_APPENDS));
    assert_eq!(MAX_STOP_PENDING_MILLIS, PINNED_STOP_MILLIS);
    Ok(())
}


#[test]
fn the_service_mode_is_unavailable_off_windows() -> TestResult {
    assert!(matches!(run_service_mode(), Err(ServeError::ServiceUnavailable)));
    Ok(())
}


#[test]
fn the_bridge_step_names_a_stop_and_the_end_of_the_body_and_never_a_lost_log_write() -> TestResult {
    let (sender, receiver) = channel::<StopReason>();
    let done = AtomicBool::new(false);
    assert_eq!(bridge_step(&receiver, &done), None);
    sender.send(StopReason::Shutdown)?;
    assert_eq!(bridge_step(&receiver, &done), Some(BridgeEnd::Stop));
    assert_eq!(bridge_step(&receiver, &done), None);
    done.store(true, Ordering::SeqCst);
    assert_eq!(bridge_step(&receiver, &done), Some(BridgeEnd::Done));
    drop(sender);
    assert_eq!(bridge_step(&receiver, &done), Some(BridgeEnd::Stop));
    Ok(())
}


#[test]
fn the_bridge_forwards_a_stop_once_and_ends_quietly_with_the_body() -> TestResult {
    let (sender, receiver) = channel::<StopReason>();
    let done = AtomicBool::new(false);
    let (notify, mut notified) = oneshot::channel::<()>();
    sender.send(StopReason::Stop)?;
    assert_eq!(run_bridge(&receiver, &done, notify), Some(BridgeEnd::Stop));
    assert!(notified.try_recv().is_ok());
    LazyLock::force(&LOGGING);
    let (late, gone) = oneshot::channel::<()>();
    drop(gone);
    sender.send(StopReason::Stop)?;
    assert_eq!(run_bridge(&receiver, &done, late), Some(BridgeEnd::Stop));
    let (quiet, mut unheard) = oneshot::channel::<()>();
    done.store(true, Ordering::SeqCst);
    assert_eq!(run_bridge(&receiver, &done, quiet), Some(BridgeEnd::Done));
    assert!(unheard.try_recv().is_err());
    Ok(())
}


#[test]
fn the_stop_wait_resolves_on_the_forwarded_stop_and_fails_when_the_bridge_is_gone() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let (notify, notified) = oneshot::channel::<()>();
    assert!(notify.send(()).is_ok());
    assert!(runtime.block_on(stop_wait(notified)).is_ok());
    let (lost, orphan) = oneshot::channel::<()>();
    drop(lost);
    assert!(runtime.block_on(stop_wait(orphan)).is_err());
    Ok(())
}


#[test]
fn the_start_is_refused_in_order_before_the_log_is_opened() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let console = ["a".to_string(), "b".to_string()];
    assert!(matches!(prepare(&console, &config(1, instantly)), Err(ServeError::Usage)));
    let missing = [
        "service".to_string(),
        root.path().join("missing").to_string_lossy().to_string(),
        "spool".to_string(),
    ];
    let refused = prepare(&missing, &config(1, instantly)).err().ok_or("accepted")?;
    assert!(matches!(refused, ServeError::Start(StartError::StateDir(_))));
    let mut misplaced = config(1, instantly);
    misplaced.location = || Err(ServeError::UnexpectedLocation);
    assert!(matches!(prepare(&missing, &misplaced), Err(ServeError::UnexpectedLocation)));
    let mut broken = config(1, instantly);
    broken.install_log = a_refused_log;
    assert!(matches!(prepare(&arguments(&made), &broken), Err(ServeError::LogRefused(_))));
    let prepared = prepare(&arguments(&made), &config(1, instantly))?;
    assert_eq!(prepared.state_dir, made.state);
    assert_eq!(prepared.spool, made.spool);
    assert_eq!(prepared.gauge.lost.load(Ordering::SeqCst), 0);
    assert_eq!(judged_path(&judged_state_directory(&made.state)?), judged_path(&prepared.judged));
    Ok(())
}


#[test]
fn a_state_directory_open_to_all_is_refused_before_the_log_is_reached() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::set_permissions(&made.state, fs::Permissions::from_mode(OPEN_TO_ALL))?;
    let mut broken = config(1, instantly);
    broken.install_log = a_refused_log;
    let refused = prepare(&arguments(&made), &broken).err().ok_or("accepted")?;
    assert!(matches!(refused, ServeError::Start(StartError::StateDir(_))), "{refused}");
    assert!(!made.state.join("agent.log").exists());
    Ok(())
}


#[test]
fn the_round_cap_under_the_service_body_returns_three_and_does_not_hang() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::create_dir(&made.spool)?;
    let hooked = counted(None, false);
    let (_keep, stops) = channel::<StopReason>();
    let code = run_hooked(&made, config(TWO_ROUNDS, instantly), &hooked, stops)?;
    assert_eq!(code, u32::from(EXIT_ROUND_CAP));
    assert_eq!(hooked.running.load(Ordering::SeqCst), 1);
    assert_eq!(hooked.stopping.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_service_with_no_settings_file_never_reports_running() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), None)?;
    let hooked = counted(None, false);
    let (_keep, stops) = channel::<StopReason>();
    assert_eq!(run_hooked(&made, config(TWO_ROUNDS, instantly), &hooked, stops)?, 1);
    assert_eq!(hooked.running.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_service_with_wrong_arguments_or_a_refused_log_stops_with_one() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let hooked = counted(None, false);
    let (_keep, stops) = channel::<StopReason>();
    let mut refused = config(TWO_ROUNDS, instantly);
    refused.install_log = a_refused_log;
    assert_eq!(run_hooked(&made, refused, &hooked, stops)?, u32::from(EXIT_LOG_REFUSED));
    assert_eq!(hooked.running.load(Ordering::SeqCst), 0);
    let (sender, receiver) = channel::<StopReason>();
    drop(sender);
    let code = guarded(move || {
        let ignore = || Ok(());
        service_run(
            &[],
            receiver,
            &Hooks {
                running: &ignore,
                stopping: &ignore,
            },
            &config(1, instantly),
        )
    })?;
    assert_eq!(code, 1);
    Ok(())
}


#[test]
fn a_failed_running_report_stops_the_service_before_any_round() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::create_dir(&made.spool)?;
    let hooked = counted(None, true);
    let (_keep, stops) = channel::<StopReason>();
    assert_eq!(run_hooked(&made, config(MANY_ROUNDS, a_millisecond), &hooked, stops)?, 1);
    assert_eq!(hooked.running.load(Ordering::SeqCst), 1);
    assert_eq!(hooked.stopping.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_stop_request_ends_the_rounds_cleanly_and_reports_stopping_once() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::create_dir(&made.spool)?;
    let (sender, stops) = channel::<StopReason>();
    let hooked = counted(Some(sender), false);
    assert_eq!(run_hooked(&made, config(MANY_ROUNDS, a_millisecond), &hooked, stops)?, 0);
    assert_eq!(hooked.running.load(Ordering::SeqCst), 1);
    assert_eq!(hooked.stopping.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn a_log_that_lost_writes_never_stops_the_service_and_the_spool_names_the_count_once() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let hooked = counted(None, false);
    let (_keep, stops) = channel::<StopReason>();
    let mut lossy = config(TWENTY_ROUNDS, thirty_milliseconds);
    lossy.install_log = a_log_that_lost_events;
    assert_eq!(run_hooked(&made, lossy, &hooked, stops)?, u32::from(EXIT_ROUND_CAP));
    assert_eq!(hooked.running.load(Ordering::SeqCst), 1);
    assert_eq!(hooked.stopping.load(Ordering::SeqCst), 0);
    let spooled = fs::read_to_string(&made.spool)?;
    let reports: Vec<&str> = spooled.lines().filter(|line| line.contains("ostyr.agent.log")).collect();
    assert_eq!(reports.len(), 1);
    assert!(reports.iter().all(|line| line.contains(&format!("\"log_lost\":{LOST_WRITES}"))));
    Ok(())
}


#[test]
fn a_stop_seen_during_the_round_wait_spools_no_log_loss_line() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let (sender, stops) = channel::<StopReason>();
    let hooked = counted(Some(sender), false);
    let mut lossy = config(MANY_ROUNDS, a_minute);
    lossy.install_log = a_log_that_lost_events;
    assert_eq!(run_hooked(&made, lossy, &hooked, stops)?, 0);
    assert_eq!(hooked.stopping.load(Ordering::SeqCst), 1);
    let spooled = fs::read_to_string(&made.spool).or_else(|error| match error.kind() {
        io::ErrorKind::NotFound => Ok(String::new()),
        _ => Err(error),
    })?;
    assert!(!spooled.contains("ostyr.agent.log"));
    Ok(())
}


fn an_environment<'a>(run: Runner<'a>, state_dir: &'a Path, spool: &'a Path, seen: &'a mut SeenIds) -> PollEnv<'a> {
    PollEnv {
        run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir,
        spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_TRIES,
        max_output_bytes: OUTPUT_CAP,
        deadline_seconds: DEADLINE,
        max_spool_bytes: MAX_SPOOL,
        max_batch: MAX_EVENTS_PER_POLL,
        seen,
        now: || OffsetDateTime::UNIX_EPOCH,
    }
}


#[test]
fn the_lost_log_writes_are_reported_once_and_a_failed_append_gives_them_back() -> TestResult {
    LazyLock::force(&LOGGING);
    let root = tempdir()?;
    let reachable = root.path().join("spool");
    let unreachable = root.path().join("missing").join("spool");
    let gauge = SharedGauge::default();
    gauge.lost.store(LOST_WRITES, Ordering::SeqCst);
    let mut run = empty_output;
    let mut seen = SeenIds::new();
    let mut broken = an_environment(&mut run, root.path(), &unreachable, &mut seen);
    broken.now = OffsetDateTime::now_utc;
    report_log_loss(&broken, Some(&gauge));
    assert_eq!(gauge.spooled.load(Ordering::SeqCst), 0);
    broken.spool = &reachable;
    let second_try = OffsetDateTime::now_utc();
    report_log_loss(&broken, Some(&gauge));
    assert_eq!(gauge.spooled.load(Ordering::SeqCst), LOST_WRITES);
    report_log_loss(&broken, Some(&gauge));
    report_log_loss(&broken, None);
    let text = fs::read_to_string(&reachable)?;
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains(&format!("\"log_lost\":{LOST_WRITES}")));
    let taken = check_message(text.trim_end().as_bytes(), LINE_LIMIT)?;
    assert!(second_try <= taken, "the time of the second try: {second_try} {taken}");
    Ok(())
}


fn never_run(_request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    Err(RunError::Reader)
}


fn marks_a_stoppable_request(request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    Ok(if request.stop.is_some_and(|flag| !flag.load(Ordering::SeqCst)) {
        RunEnd::Capped
    } else {
        RunEnd::Deadline
    })
}


fn a_request() -> RunRequest<'static> {
    RunRequest {
        program: WEVTUTIL_PATH,
        args: &[],
        max_bytes: 1,
        deadline_seconds: 1,
        environment: None,
        stop: None,
    }
}


#[test]
fn a_stop_flag_refuses_the_next_child_and_hands_the_flag_to_the_one_that_runs() -> TestResult {
    let flag = AtomicBool::new(false);
    assert_eq!(
        stoppable_run(marks_a_stoppable_request, &flag, &a_request(), &mut |_| ())?,
        RunEnd::Capped
    );
    flag.store(true, Ordering::SeqCst);
    assert_eq!(stoppable_run(never_run, &flag, &a_request(), &mut |_| ())?, RunEnd::Failed(None));
    Ok(())
}


#[test]
fn a_poll_held_in_a_query_while_the_stop_fires_never_starts_the_next_query_and_keeps_the_cursor() -> TestResult {
    let root = tempdir()?;
    let state_dir = root.path().join("state");
    fs::create_dir(&state_dir)?;
    let spool = root.path().join("spool");
    let flag = AtomicBool::new(false);
    let started = AtomicUsize::new(0);
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        if started.fetch_add(1, Ordering::SeqCst) == 0 {
            flag.store(true, Ordering::SeqCst);
            let wide: Vec<u8> = WIDE_BOM
                .into_iter()
                .chain(NEWEST_EVENT.encode_utf16().flat_map(u16::to_le_bytes))
                .collect();
            sink(&wide);
            Ok(RunEnd::Done)
        } else {
            stoppable_run(never_run, &flag, request, sink)
        }
    };
    let mut seen = SeenIds::new();
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &state_dir,
        spool: &spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_TRIES,
        max_output_bytes: OUTPUT_CAP,
        deadline_seconds: DEADLINE,
        max_spool_bytes: MAX_SPOOL,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: || OffsetDateTime::UNIX_EPOCH,
    };
    let totals = poll_channel(&mut env, &SECURITY, &mut ChannelState::default()).map_err(|error: PollError| error.to_string())?;
    assert_eq!(totals.query_failed, 1);
    assert!(!spool.exists());
    assert!(fs::read_dir(&state_dir)?.next().is_none());
    Ok(())
}


#[test]
fn the_stop_raises_the_flag_drops_the_round_sender_and_reports_stopping_even_when_the_report_fails() -> TestResult {
    LazyLock::force(&LOGGING);
    let (sender, receiver) = channel::<()>();
    let flag = AtomicBool::new(false);
    let reported = AtomicUsize::new(0);
    let failing = || {
        reported.fetch_add(1, Ordering::SeqCst);
        Err(ServeError::Usage)
    };
    let quiet = || Ok(());
    begin_stop(
        &flag,
        sender,
        &Hooks {
            running: &quiet,
            stopping: &failing,
        },
    );
    assert!(flag.load(Ordering::SeqCst));
    assert!(receiver.recv().is_err());
    assert_eq!(reported.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn a_runtime_or_a_bridge_thread_that_cannot_start_stops_the_service_before_running() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    fs::create_dir(&made.spool)?;
    let hooked = counted(None, false);
    let (_keep, stops) = channel::<StopReason>();
    let mut no_loop = config(TWO_ROUNDS, instantly);
    no_loop.build_runtime = no_runtime;
    assert_eq!(run_hooked(&made, no_loop, &hooked, stops)?, 1);
    let (_other_keep, other_stops) = channel::<StopReason>();
    let mut no_bridge = config(TWO_ROUNDS, instantly);
    no_bridge.spawn_bridge = no_thread;
    assert_eq!(run_hooked(&made, no_bridge, &hooked, other_stops)?, 1);
    assert_eq!(hooked.running.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_bridge_that_panicked_is_a_warning_and_no_end() -> TestResult {
    LazyLock::force(&LOGGING);
    let panicked = std::thread::spawn(|| -> Option<BridgeEnd> { std::panic::resume_unwind(Box::new("the bridge broke")) });
    assert_eq!(join_bridge(panicked), None);
    let finished = std::thread::spawn(|| Some(BridgeEnd::Done));
    assert_eq!(join_bridge(finished), Some(BridgeEnd::Done));
    Ok(())
}


#[test]
fn the_production_bridge_thread_carries_a_stop_to_its_receiver() -> TestResult {
    let (sender, stops) = channel::<StopReason>();
    let (notify, mut notified) = oneshot::channel::<()>();
    sender.send(StopReason::Shutdown)?;
    let job = BridgeJob {
        stops,
        done: Arc::new(AtomicBool::new(false)),
        notify,
    };
    assert_eq!(join_bridge(spawn_bridge_thread(job)?), Some(BridgeEnd::Stop));
    assert!(notified.try_recv().is_ok());
    Ok(())
}


#[test]
fn the_console_run_refuses_any_other_mode_before_opening_anything() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let words = |items: &[&str]| items.iter().map(ToString::to_string).collect::<Vec<String>>();
    let refused = [words(&[]), words(&["service", "state", "spool"]), words(&["install", "spool"])];
    refused.iter().try_for_each(|arguments| -> TestResult {
        let result = runtime.block_on(run(arguments, Box::pin(std::future::pending())));
        assert!(matches!(result, Err(ServeError::Usage)), "{arguments:?}");
        Ok(())
    })
}


const CHILDREN: u32 = 2;


const CHILDREN_APPENDS: u32 = 2;


const PINNED_STOP_MILLIS: u64 = 565_000;


static GATED: LazyLock<Result<(tempfile::TempDir, PathBuf), String>> = LazyLock::new(|| {
    let directory = tempdir().map_err(|failure| failure.to_string())?;
    let path = directory.path().join(agent_windows::update_swap::PROGRAM_FILE);
    fs::write(&path, GATED_NEW).map_err(|failure| failure.to_string())?;
    fs::write(directory.path().join(agent_windows::update_install::PREVIOUS_FILE), GATED_OLD).map_err(|failure| failure.to_string())?;
    Ok((directory, path))
});


const GATED_NEW: &[u8] = b"the new image under the gate";


const GATED_OLD: &[u8] = b"the previous image under the gate";


const GATED_CREATED: u64 = 1_700_000_000;


/// `GATED_CREATED` plus `THIRTY`, the gate's clock.
const GATED_TIME: &str = "2023-11-14T22:13:50Z";


const GATED_STARTS: u32 = 2;


/// One second past the 300 of the window and the 120 of the margin.
const PAST_THE_WINDOW: u64 = 421;


fn gated_image() -> io::Result<agent_windows::update_install::HeldImage> {
    GATED
        .as_ref()
        .map(|(_directory, path)| path.clone())
        .map_err(|text| io::Error::other(text.clone()))
        .and_then(|path| agent_windows::update_install::open_held(&path).map(|file| agent_windows::update_install::HeldImage { path, file }))
}


fn gated_swap(image: Arc<agent_windows::update_install::HeldImage>) -> agent_windows::update_swap::SwapEnv {
    let path = image.path.clone();
    let directory = path.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    agent_windows::update_swap::SwapEnv {
        program_dir: directory,
        program_path: path,
        image,
        judge: gated_judge,
        create: agent_windows::update_swap::create_temp,
        rename: agent_windows::update_install::rename_in,
        free_bytes: agent_windows::update_swap::free_bytes,
        reopen_temp: agent_windows::update_install::open_held,
        identity: agent_windows::update_install::held_identity,
        reopen_program: agent_windows::update_install::open_held,
    }
}


fn gated_judge(path: &Path) -> Result<sys_windows::types::ProtectedDir, sys_windows::types::UpdateFileError> {
    fs::File::open(path)
        .map(|handle| sys_windows::types::ProtectedDir {
            path: path.to_path_buf(),
            handle,
        })
        .map_err(|_failure| sys_windows::types::UpdateFileError::DirectoryRefused { reason: "test" })
}


fn gated_protect(path: &Path) -> Result<sys_windows::types::ProtectedDir, sys_windows::types::ServiceError> {
    fs::File::open(path)
        .map(|handle| sys_windows::types::ProtectedDir {
            path: path.to_path_buf(),
            handle,
        })
        .map_err(|_failure| sys_windows::types::ServiceError::NotElevated)
}


fn gated_clock() -> u64 {
    GATED_CREATED + THIRTY
}


fn gated_config(path: &Path) -> ServiceConfig {
    let mut gated = config(1, instantly);
    gated.confirm = agent_windows::update_confirm::ConfirmOps {
        image: gated_image,
        open: agent_windows::agent_file::open_plain,
        protect: gated_protect,
        swap: gated_swap,
        now: gated_clock,
        program: Box::leak(path.to_string_lossy().into_owned().into_boxed_str()),
        ..agent_windows::update_confirm::PRODUCTION_CONFIRM
    };
    gated
}


#[test]
fn the_service_start_counts_and_rolls_back_before_its_log_and_holds_the_lock_it_hands_on() -> TestResult {
    use agent_windows::update_install::{render_pending, PendingMarker};
    let (_directory, program) = GATED.as_ref().map_err(|text| io::Error::other(text.clone()))?;
    let digest = |bytes: &[u8]| agent_windows::install::hex_text(&sys_windows::service_plan::executable_digest(bytes));
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let update = made.state.join("update");
    fs::create_dir_all(&update)?;
    let pending = PendingMarker {
        version: "0.2.0".to_owned(),
        previous_sha256: digest(GATED_OLD),
        new_sha256: digest(GATED_NEW),
        starts: GATED_STARTS,
        created: GATED_CREATED,
        prior_highest: Some("0.1.5".to_owned()),
    };
    fs::write(update.join("pending"), render_pending(&pending))?;
    fs::write(update.join("highest"), "0.2.0\n")?;
    let mut refusing_log = gated_config(program);
    refusing_log.install_log = a_refused_log;
    let restarted = prepare(&arguments(&made), &refusing_log).err().ok_or("accepted")?;
    assert!(matches!(restarted, ServeError::UpdateRestart), "{restarted}");
    assert_eq!(exit_number(&Err(restarted)), agent_windows::serve::EXIT_UPDATE_RESTART);
    assert_eq!(fs::read(program)?, GATED_OLD);
    assert!(!update.join("pending").exists() && !made.state.join("agent.log").exists());
    assert_eq!(fs::read_to_string(update.join("rolled_back"))?, "0.2.0\n");
    let spooled: Value = serde_json::from_str(&fs::read_to_string(&made.spool)?)?;
    assert_eq!(
        spooled,
        json!({
            "@timestamp": GATED_TIME,
            "ecs": {"version": "8.11"},
            "event": {"kind": "state", "dataset": "ostyr.agent.update"},
            "agent": {"update": {"state": "update_rolled_back", "reason": "starts", "version": "0.2.0"}},
        })
    );
    let prepared = prepare(&arguments(&made), &gated_config(program))?;
    let second = agent_windows::lock::take_lock(&made.state).err().ok_or("the lock was not held")?;
    assert!(matches!(second, agent_windows::lock::LockError::AgentRunning));
    drop(prepared);
    agent_windows::lock::take_lock(&made.state)?;
    Ok(())
}


/// The program directory of the rollback cases, apart from `GATED`: the tests run at once.
static CASES: LazyLock<Result<(tempfile::TempDir, PathBuf), String>> = LazyLock::new(|| {
    let directory = tempdir().map_err(|failure| failure.to_string())?;
    let path = directory.path().join(agent_windows::update_swap::PROGRAM_FILE);
    fs::write(&path, GATED_NEW).map_err(|failure| failure.to_string())?;
    Ok((directory, path))
});


fn case_image() -> io::Result<agent_windows::update_install::HeldImage> {
    let path = CASES
        .as_ref()
        .map(|(_directory, path)| path.clone())
        .map_err(|text| io::Error::other(text.clone()))?;
    agent_windows::update_install::open_held(&path).map(|file| agent_windows::update_install::HeldImage { path, file })
}


fn clock_past_the_window() -> u64 {
    GATED_CREATED + PAST_THE_WINDOW
}


fn up_all_along() -> u64 {
    GATED_CREATED
}


fn no_state(held: &sys_windows::types::ProtectedDir, from: &str, to: &str) -> io::Result<()> {
    if to == "pending" {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    } else {
        agent_windows::update_install::rename_in(held, from, to)
    }
}


fn swap_without_state(image: Arc<agent_windows::update_install::HeldImage>) -> agent_windows::update_swap::SwapEnv {
    agent_windows::update_swap::SwapEnv {
        rename: no_state,
        ..gated_swap(image)
    }
}


/// One start through `prepare`: the reason of its line and whether the version is listed; the previous image is back.
fn started_case(
    change: impl FnOnce(&mut agent_windows::update_confirm::ConfirmOps),
    starts: u32,
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    let (directory, program) = CASES.as_ref().map_err(|text| io::Error::other(text.clone()))?;
    let digest = |bytes: &[u8]| agent_windows::install::hex_text(&sys_windows::service_plan::executable_digest(bytes));
    fs::write(program, GATED_NEW)?;
    fs::write(directory.path().join(agent_windows::update_install::PREVIOUS_FILE), GATED_OLD)?;
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let update = made.state.join("update");
    fs::create_dir_all(&update)?;
    let pending = agent_windows::update_install::PendingMarker {
        version: "0.2.0".to_owned(),
        previous_sha256: digest(GATED_OLD),
        new_sha256: digest(GATED_NEW),
        starts,
        created: GATED_CREATED,
        prior_highest: None,
    };
    fs::write(update.join("pending"), agent_windows::update_install::render_pending(&pending))?;
    let mut configured = gated_config(program);
    configured.confirm.image = case_image;
    configured.confirm.uptime = up_all_along;
    change(&mut configured.confirm);
    let ended = prepare(&arguments(&made), &configured).err().ok_or("no rollback")?;
    assert!(matches!(ended, ServeError::UpdateRestart), "{ended}");
    assert_eq!(fs::read(program)?, GATED_OLD);
    let line: Value = serde_json::from_str(&fs::read_to_string(&made.spool)?)?;
    let reason = line.pointer("/agent/update/reason").and_then(Value::as_str).ok_or("no reason")?;
    Ok((reason.to_owned(), update.join("rolled_back").exists()))
}


#[test]
fn a_start_after_a_boot_or_past_the_window_brings_the_old_image_back_and_does_not_forbid_the_version() -> TestResult {
    let answer = |reason: &str, listed: bool| (reason.to_owned(), listed);
    assert_eq!(started_case(|_ops| (), GATED_STARTS)?, answer("starts", true));
    assert_eq!(started_case(|ops| ops.uptime = one_millisecond, GATED_STARTS)?, answer("starts", false));
    assert_eq!(started_case(|ops| ops.now = clock_past_the_window, 0)?, answer("age", false));
    assert_eq!(started_case(|ops| ops.swap = swap_without_state, 0)?, answer("state_unwritable", true));
    Ok(())
}


#[test]
fn a_second_start_while_the_lock_is_held_is_refused_before_anything_else() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let held = agent_windows::lock::take_lock(&made.state)?;
    let refused = prepare(&arguments(&made), &config(1, instantly)).err().ok_or("accepted")?;
    assert!(matches!(refused, ServeError::Start(StartError::Lock(_))), "{refused}");
    drop(held);
    Ok(())
}


#[test]
fn the_production_service_config_carries_the_production_gate() -> TestResult {
    assert_eq!(PRODUCTION.confirm.program, agent_windows::install::PROGRAM_PATH);
    assert!(std::ptr::fn_addr_eq(
        PRODUCTION.confirm.swap,
        agent_windows::update_swap::production_swap as fn(_) -> _
    ));
    Ok(())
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
fn service_run_hands_its_config_metrics_source_down_to_the_rounds() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let hooked = counted(None, false);
    let (_keep, stops) = channel::<StopReason>();
    let mut sampling = config(TWO_ROUNDS, instantly);
    sampling.metrics = fake_hooks;
    assert_eq!(run_hooked(&made, sampling, &hooked, stops)?, u32::from(EXIT_ROUND_CAP));
    let spooled = fs::read_to_string(&made.spool)?;
    assert!(spooled.contains("ostyr.host_metrics"), "{spooled}");
    Ok(())
}


#[test]
fn service_run_with_no_metrics_source_spools_no_host_metrics_line() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let hooked = counted(None, false);
    let (_keep, stops) = channel::<StopReason>();
    assert_eq!(
        run_hooked(&made, config(TWO_ROUNDS, instantly), &hooked, stops)?,
        u32::from(EXIT_ROUND_CAP)
    );
    let spooled = fs::read_to_string(&made.spool).or_else(|error| match error.kind() {
        io::ErrorKind::NotFound => Ok(String::new()),
        _ => Err(error),
    })?;
    assert!(!spooled.contains("ostyr.host_metrics"), "{spooled}");
    Ok(())
}


fn deploy_command() -> agent_command::model::Command {
    agent_command::model::Command {
        key_id: "k".to_owned(),
        key_class: agent_command::model::KeyClass::Sensitive,
        agent_id: "pc01".to_owned(),
        tenant: "lab".to_owned(),
        issued_at: 1,
        expires_at: u64::MAX,
        sequence: 1,
        nonce: Default::default(),
        action: agent_command::model::Action::DeployPackage {
            manager: agent_command::model::PackageManager::Winget,
            package: "Git.Git".to_owned(),
            version: "2.56.1".to_owned(),
            service: None,
            settle_seconds: 1,
        },
    }
}


/// Hands one deploy to the production executor and ends once the body of the config left its file.
fn one_deploy<'a>(
    agent: &'a agent_channel::agent_app::AgentFile,
    dirs: &'a agent_channel::spool_dirs::SpoolDirs,
    executors: &'a agent_channel::model::Executors<'a>,
    config: &'a agent_windows::session::SessionConfig,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = u64> + 'a>> {
    let handed = executors.deploy.map(|deploy| deploy(deploy_command()));
    assert_eq!(handed, Some(Ok(())));
    (idle_session().cycles)(agent, dirs, executors, config)
}


static BODY_RAN: OnceLock<()> = OnceLock::new();


fn marking_body(
    _env: &agent_windows::deploy_slot::DeployEnv,
    _deploy: &agent_windows::deploy_slot::DeployOrder,
    _trail: &agent_windows::deploy_slot::DeployTrail<'_>,
) -> agent_windows::deploy_slot::DeployEnd {
    BODY_RAN.get_or_init(|| ());
    agent_windows::deploy_slot::DeployEnd::Settled(Ok(()))
}


fn wait_for_the_body(_seconds: u64) -> Duration {
    (0..BODY_POLLS).any(|_| {
        std::thread::sleep(BODY_POLL);
        BODY_RAN.get().is_some()
    });
    Duration::ZERO
}


#[test]
fn service_run_hands_its_config_deploy_body_down_to_the_deploy_thread() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path(), Some(GOOD))?;
    let hooked = counted(None, false);
    let (_keep, stops) = channel::<StopReason>();
    let mut deploying = config(TWO_ROUNDS, wait_for_the_body);
    deploying.session.cycles = one_deploy;
    deploying.deploy = marking_body;
    assert_eq!(run_hooked(&made, deploying, &hooked, stops)?, u32::from(EXIT_ROUND_CAP));
    assert!(BODY_RAN.get().is_some(), "hang guard: the body of the config never ran");
    Ok(())
}
