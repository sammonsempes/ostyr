#![cfg(unix)]

#[path = "support/logging.rs"]
mod logging;
#[path = "serve_support/types.rs"]
mod types;


use core_audit::log::{append, open_file_log};
use core_config::heartbeat::{HeartbeatError, MAX_HEARTBEAT_PATH_BYTES};
use core_config::types::SharedAuditFn;
use site_collector::error::{DropsUnavailable, ForwardError, ListenError, ServeError, SpoolError};
use site_collector::flow_model::FlowLimits;
use site_collector::forward::write_cursor;
use site_collector::forward_model::{ForwardReport, MAX_AGENT_SPOOL_BYTES};
use site_collector::heartbeat::{classify, health_class, heartbeat_due, heartbeat_tick, prepare_heartbeat, HEARTBEAT_PERIOD_MS};
use site_collector::listen::open_runtime;
use site_collector::listen_model::{
    Bound, ListenerKind, ListenerSettings, Runtime, ServicePaths, DEFAULT_BURST, DEFAULT_FORWARD_BATCH_RECORDS, DEFAULT_MAX_SOURCES,
    DEFAULT_RATE_PER_SECOND, DEFAULT_SOURCE_SHARE_PERCENT,
};
use site_collector::listen_settings::{service_paths, start_only_change};
use site_collector::model::DEFAULT_UNKNOWN_SHARE_PERCENT;
use site_collector::serve::{forward_tick, forward_tick_with, run_service};
use site_collector::serve_model::{Health, HeartbeatTrack, Hooks, ServiceEvent, SocketDrops, TickMarks, MAX_TABLE_READS};
use site_collector::spool::{append as spool_append, open_spool, sync_range};
use site_collector::spool_model::{Priority, Spool, SpoolConfig, MAX_FRAME_BYTES};
use site_collector::types::DirHandle;
use std::fs;
use std::io;
use std::net::UdpSocket;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime};
use tempfile::{tempdir, TempDir};
use tracing::Dispatch;
use types::{Locked, TestResult};


const LINE: &str = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - hello";


const SEGMENTS_IN_TOTAL: u64 = 3;


const RECORDS: usize = 4;


const SMALL_BATCH: usize = 2;


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3000;


const SIGNAL_DEADLINE: Duration = Duration::from_secs(300);


const PRIVATE_MODE: u32 = 0o600;


const SKIPPED: u64 = 9;


const ONE_LINE: usize = 1;


const SECOND_TICK: usize = 2;


fn settings() -> ListenerSettings {
    ListenerSettings {
        listen: "127.0.0.1:0".to_owned(),
        kind: ListenerKind::Syslog,
        flow: FlowLimits::default(),
        tenant: "acme".to_owned(),
        rate_per_second: DEFAULT_RATE_PER_SECOND,
        burst: DEFAULT_BURST,
        source_share_percent: DEFAULT_SOURCE_SHARE_PERCENT,
        unknown_share_percent: DEFAULT_UNKNOWN_SHARE_PERCENT,
        max_sources: DEFAULT_MAX_SOURCES,
        forward_batch_records: DEFAULT_FORWARD_BATCH_RECORDS,
        drop_unknown: false,
        sources: Vec::new(),
        audit_file: None,
        spool_dir: None,
        agent_spool_file: None,
        heartbeat_file: None,
        bind_failed: Arc::default(),
    }
}


fn runtime_in(dir: &Path) -> Result<Runtime, Box<dyn std::error::Error>> {
    let spool_dir = dir.join("spool");
    fs::create_dir_all(&spool_dir)?;
    let spool = open_spool(
        &spool_dir,
        SpoolConfig {
            segment_max_bytes: MAX_FRAME_BYTES,
            total_max_bytes: MAX_FRAME_BYTES * SEGMENTS_IN_TOTAL,
        },
    )?;
    Ok(open_runtime(Arc::new(settings()), spool)?)
}


fn absent(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
}


fn failing_sync(_spool: &Spool, _from: u64, _to: u64) -> Result<(), SpoolError> {
    Err(SpoolError::Corrupt(0))
}


fn failing_cursor(_dir: &DirHandle, _next: u64) -> io::Result<()> {
    Err(io::Error::other("cursor"))
}


fn socket() -> io::Result<Arc<Bound>> {
    Ok(Arc::new(Bound {
        listen: "127.0.0.1:0".to_owned(),
        socket: UdpSocket::bind("127.0.0.1:0")?,
        named: AtomicU64::new(0),
    }))
}


fn tick_health(runtime: &mut Runtime, agent: &Path, marks: &mut TickMarks) -> TestResult {
    let bound = socket()?;
    forward_tick(runtime, Some(agent), SMALL_BATCH, marks, (&bound, absent));
    Ok(())
}


fn sparse_agent_spool(path: &Path, length: u64) -> TestResult {
    fs::File::create(path)?.set_len(length)?;
    Ok(())
}


#[test]
fn classify_names_each_class() -> TestResult {
    let report = |refused_full| {
        Ok(ForwardReport {
            refused_full,
            ..ForwardReport::default()
        })
    };
    assert_eq!(classify(&report(0), 0, 0), Health::Healthy);
    assert_eq!(classify(&report(1), 0, 0), Health::AgentSpoolFull);
    assert_eq!(classify(&report(0), 1, 0), Health::ReceiveFailed);
    assert_eq!(classify(&report(0), 1, 1), Health::Healthy);
    assert_eq!(classify(&report(1), 1, 0), Health::AgentSpoolFull);
    let skipped = Ok(ForwardReport {
        skipped_unparsable: SKIPPED,
        skipped_unknown_version: SKIPPED,
        ..ForwardReport::default()
    });
    assert_eq!(classify(&skipped, 0, 0), Health::Healthy);
    let failed = Err(ForwardError::Io(io::Error::other("x")));
    assert_eq!(classify(&failed, 0, 0), Health::ForwardFailed);
    assert_eq!(health_class(Health::ForwardFailed), "forward_failed");
    assert_eq!(health_class(Health::AgentSpoolFull), "agent_spool_full");
    assert_eq!(health_class(Health::ReceiveFailed), "receive_failed");
    assert_eq!(health_class(Health::Healthy), "healthy");
    Ok(())
}


#[test]
fn a_touch_is_due_once_per_period_of_the_loop_clock() -> TestResult {
    assert!(heartbeat_due(None, 0));
    assert!(!heartbeat_due(Some(0), HEARTBEAT_PERIOD_MS - 1));
    assert!(heartbeat_due(Some(0), HEARTBEAT_PERIOD_MS));
    assert!(!heartbeat_due(Some(HEARTBEAT_PERIOD_MS), 0));
    Ok(())
}


#[test]
fn a_healthy_tick_touches_once_per_period_and_never_before_the_first_tick() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("heartbeat");
    let mut track = HeartbeatTrack::default();
    assert!(!path.exists());
    heartbeat_tick(&mut track, &path, Health::Healthy, (0, SystemTime::now()));
    assert!(path.exists());
    assert_eq!(track.last_touch, Some(0));
    fs::remove_file(&path)?;
    heartbeat_tick(&mut track, &path, Health::Healthy, (HEARTBEAT_PERIOD_MS - 1, SystemTime::now()));
    assert!(!path.exists());
    heartbeat_tick(&mut track, &path, Health::Healthy, (HEARTBEAT_PERIOD_MS, SystemTime::now()));
    assert!(path.exists());
    assert_eq!(track.last_touch, Some(HEARTBEAT_PERIOD_MS));
    Ok(())
}


#[test]
fn an_unhealthy_first_tick_touches_nothing_and_a_recovery_touches_at_once() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("heartbeat");
    let mut track = HeartbeatTrack::default();
    heartbeat_tick(&mut track, &path, Health::ForwardFailed, (0, SystemTime::now()));
    assert!(!path.exists());
    assert_eq!(track.last_touch, None);
    heartbeat_tick(&mut track, &path, Health::Healthy, (1, SystemTime::now()));
    assert!(path.exists());
    Ok(())
}


#[test]
fn a_change_of_health_logs_one_line_in_fixed_words() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("heartbeat");
    let mut track = HeartbeatTrack::default();
    let sequence = [
        Health::Healthy,
        Health::Healthy,
        Health::AgentSpoolFull,
        Health::AgentSpoolFull,
        Health::AgentSpoolFull,
        Health::Healthy,
        Health::Healthy,
    ];
    let ((), logged) = logging::captured(|| {
        sequence
            .iter()
            .enumerate()
            .for_each(|(tick, health)| heartbeat_tick(&mut track, &path, *health, (tick as u64, SystemTime::now())));
    });
    let lines = logged.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), SECOND_TICK, "{logged}");
    assert!(
        lines
            .first()
            .is_some_and(|line| line.contains("heartbeat paused") && line.contains("agent_spool_full")),
        "{logged}"
    );
    assert!(lines.get(ONE_LINE).is_some_and(|line| line.contains("heartbeat resumed")), "{logged}");
    assert!(!logged.contains(&path.display().to_string()), "{logged}");
    Ok(())
}


#[test]
fn a_tick_that_forwards_is_healthy_and_a_pass_of_skipped_records_too() -> TestResult {
    let dir = tempdir()?;
    let mut runtime = runtime_in(dir.path())?;
    let agent = dir.path().join("agent.spool");
    let mut marks = TickMarks::default();
    spool_append(&mut runtime.spool, Priority::High, LINE.as_bytes())?;
    tick_health(&mut runtime, &agent, &mut marks)?;
    assert_eq!(marks.health, Health::Healthy);
    assert!(fs::read_to_string(&agent)?.contains("hello"));
    spool_append(&mut runtime.spool, Priority::High, b"not a syslog line")?;
    tick_health(&mut runtime, &agent, &mut marks)?;
    assert_eq!(marks.health, Health::Healthy);
    Ok(())
}


#[test]
fn a_full_agent_spool_is_unhealthy_even_when_an_earlier_batch_was_appended() -> TestResult {
    let dir = tempdir()?;
    let mut runtime = runtime_in(dir.path())?;
    let agent = dir.path().join("agent.spool");
    sparse_agent_spool(&agent, MAX_AGENT_SPOOL_BYTES)?;
    spool_append(&mut runtime.spool, Priority::High, LINE.as_bytes())?;
    let mut marks = TickMarks::default();
    tick_health(&mut runtime, &agent, &mut marks)?;
    assert_eq!(marks.health, Health::AgentSpoolFull);
    let multi = tempdir()?;
    let mut crowded = runtime_in(multi.path())?;
    let nearly = multi.path().join("agent.spool");
    sparse_agent_spool(&multi.path().join("agent.spool.sending"), MAX_AGENT_SPOOL_BYTES - 1)?;
    (0..RECORDS).try_for_each(|_| spool_append(&mut crowded.spool, Priority::High, LINE.as_bytes()).map(|_| ()))?;
    let mut crowded_marks = TickMarks::default();
    tick_health(&mut crowded, &nearly, &mut crowded_marks)?;
    assert_eq!(crowded_marks.health, Health::AgentSpoolFull);
    assert!(fs::read_to_string(&nearly)?.contains("hello"));
    Ok(())
}


#[test]
fn a_corrupt_cursor_a_failing_sync_and_a_failing_cursor_write_are_unhealthy() -> TestResult {
    let dir = tempdir()?;
    let mut runtime = runtime_in(dir.path())?;
    let agent = dir.path().join("agent.spool");
    let bound = socket()?;
    spool_append(&mut runtime.spool, Priority::High, LINE.as_bytes())?;
    let mut marks = TickMarks::default();
    forward_tick_with(
        &mut runtime,
        Some(&agent),
        SMALL_BATCH,
        &mut marks,
        (&bound, absent),
        (write_cursor, failing_sync),
    );
    assert_eq!(marks.health, Health::ForwardFailed);
    marks.health = Health::Healthy;
    forward_tick_with(
        &mut runtime,
        Some(&agent),
        SMALL_BATCH,
        &mut marks,
        (&bound, absent),
        (failing_cursor, sync_range),
    );
    assert_eq!(marks.health, Health::ForwardFailed);
    marks.health = Health::Healthy;
    fs::write(dir.path().join("spool/forward.cursor"), "garbage")?;
    forward_tick_with(
        &mut runtime,
        Some(&agent),
        SMALL_BATCH,
        &mut marks,
        (&bound, absent),
        (write_cursor, sync_range),
    );
    assert_eq!(marks.health, Health::ForwardFailed);
    Ok(())
}


#[test]
fn a_rise_of_receive_errors_is_unhealthy_for_that_tick_only() -> TestResult {
    let dir = tempdir()?;
    let mut runtime = runtime_in(dir.path())?;
    let agent = dir.path().join("agent.spool");
    let mut marks = TickMarks::default();
    runtime.stats.receive_errors = 1;
    tick_health(&mut runtime, &agent, &mut marks)?;
    assert_eq!(marks.health, Health::ReceiveFailed);
    tick_health(&mut runtime, &agent, &mut marks)?;
    assert_eq!(marks.health, Health::Healthy);
    Ok(())
}


fn paths_in(dir: &Path, heartbeat: &str) -> ServicePaths {
    ServicePaths {
        audit_file: dir.join("audit.log"),
        spool_dir: dir.join("spool"),
        agent_spool_file: Some(dir.join("agent/agent.spool")),
        heartbeat_file: Some(PathBuf::from(heartbeat)),
    }
}


fn refused(outcome: Result<Option<PathBuf>, ServeError>) -> Option<&'static str> {
    match outcome {
        Err(ServeError::Listen(ListenError::BadHeartbeat(reason))) => Some(reason),
        _ => None,
    }
}


#[test]
fn every_path_refusal_is_named_at_start() -> TestResult {
    let dir = tempdir()?;
    let base = dir.path();
    let settings_file = base.join("settings.yaml");
    let check = |heartbeat: &str| prepare_heartbeat(&settings_file, &paths_in(base, heartbeat));
    assert!(refused(check("relative-heartbeat")).is_none());
    assert_eq!(
        refused(check(&format!("{}/../hb", base.display()))),
        Some("must not contain a .. component")
    );
    assert!(refused(check(&settings_file.display().to_string())).is_some());
    assert!(refused(check(&base.join("audit.log").display().to_string())).is_some());
    assert!(refused(check(&base.join("agent/agent.spool").display().to_string())).is_some());
    assert!(refused(check(&base.join("agent/agent.spool.sending").display().to_string())).is_some());
    assert!(refused(check(&base.join("spool").display().to_string())).is_some());
    assert!(refused(check(&base.join("spool/forward.cursor").display().to_string())).is_some());
    assert!(refused(check(&base.join("agent/other").display().to_string())).is_some());
    assert!(refused(check(&base.join("agent").display().to_string())).is_some());
    assert_eq!(refused(check(&format!("/{}", "x".repeat(MAX_HEARTBEAT_PATH_BYTES)))), Some("is too long"));
    Ok(())
}


#[test]
fn a_relative_heartbeat_under_a_relative_spool_directory_is_refused() -> TestResult {
    let dir = tempdir()?;
    let mut paths = paths_in(dir.path(), "relative-spool/heartbeat");
    paths.spool_dir = PathBuf::from("relative-spool");
    let outcome = prepare_heartbeat(&dir.path().join("settings.yaml"), &paths);
    assert_eq!(refused(outcome), Some("must not be inside the spool or agent spool directory"));
    Ok(())
}


#[test]
fn an_empty_path_and_a_heartbeat_without_an_agent_spool_are_refused() -> TestResult {
    let dir = tempdir()?;
    let settings_file = dir.path().join("settings.yaml");
    assert!(matches!(
        prepare_heartbeat(&settings_file, &paths_in(dir.path(), "")),
        Err(ServeError::Heartbeat(HeartbeatError::Io { .. }))
    ));
    let mut paths = paths_in(dir.path(), "/somewhere");
    paths.agent_spool_file = None;
    assert!(matches!(
        prepare_heartbeat(&settings_file, &paths),
        Err(ServeError::Listen(ListenError::HeartbeatWithoutAgentSpool))
    ));
    paths.heartbeat_file = None;
    assert!(matches!(prepare_heartbeat(&settings_file, &paths), Ok(None)));
    let settings_missing = ListenerSettings {
        heartbeat_file: Some("/x".to_owned()),
        audit_file: Some("/a".to_owned()),
        spool_dir: Some("/s".to_owned()),
        ..settings()
    };
    assert!(matches!(service_paths(&settings_missing), Err(ListenError::HeartbeatWithoutAgentSpool)));
    let named = ListenerSettings {
        agent_spool_file: Some("/g".to_owned()),
        ..settings_missing.clone()
    };
    assert_eq!(service_paths(&named)?.heartbeat_file, Some(PathBuf::from("/x")));
    assert_eq!(start_only_change(&named, &settings_missing), Some("agent_spool_file"));
    let moved = ListenerSettings {
        heartbeat_file: Some("/y".to_owned()),
        ..named.clone()
    };
    assert_eq!(start_only_change(&named, &moved), Some("heartbeat_file"));
    Ok(())
}


#[test]
fn a_stale_heartbeat_is_removed_and_a_link_to_a_protected_file_never_takes_it_along() -> TestResult {
    let dir = tempdir()?;
    let base = dir.path();
    fs::create_dir(base.join("agent"))?;
    let agent = base.join("agent/agent.spool");
    fs::write(&agent, "events\n")?;
    let beat_path = base.join("heartbeat");
    let paths = paths_in(base, &beat_path.display().to_string());
    let settings_file = base.join("settings.yaml");
    private_file(&beat_path)?;
    assert_eq!(prepare_heartbeat(&settings_file, &paths)?, Some(beat_path.clone()));
    assert!(!beat_path.exists());
    symlink(&agent, &beat_path)?;
    assert_eq!(prepare_heartbeat(&settings_file, &paths)?, Some(beat_path.clone()));
    assert!(beat_path.symlink_metadata().is_err());
    assert_eq!(fs::read_to_string(&agent)?, "events\n");
    fs::hard_link(&agent, &beat_path)?;
    assert!(matches!(
        prepare_heartbeat(&settings_file, &paths),
        Err(ServeError::Heartbeat(HeartbeatError::Shared))
    ));
    assert_eq!(fs::read_to_string(&agent)?, "events\n");
    Ok(())
}


struct Fixture {
    dir: TempDir,
    port: u16,
}


struct StopOnDrop(Arc<Mutex<Sender<ServiceEvent>>>, Arc<AtomicBool>);


impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.1.store(true, Ordering::SeqCst);
        if let Err(error) = self.0.lock().unwrap_or_else(PoisonError::into_inner).send(ServiceEvent::Stop) {
            tracing::debug!(%error, "the service already ended");
        }
    }
}


fn fixture(extra: &str) -> Result<Fixture, Box<dyn std::error::Error>> {
    let port = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
    let made = Fixture { dir: tempdir()?, port };
    let base = made.dir.path().display();
    fs::create_dir(made.dir.path().join("spool"))?;
    fs::create_dir(made.dir.path().join("agent"))?;
    let text = format!(
        "listen: \"127.0.0.1:{port}\"\ntenant: acme\naudit_file: {base}/audit.log\nspool_dir: {base}/spool\nagent_spool_file: {base}/agent/agent.spool\n{extra}"
    );
    fs::write(made.dir.path().join("settings.yaml"), text)?;
    Ok(made)
}


fn args(fixture: &Fixture) -> Vec<String> {
    vec![fixture.dir.path().join("settings.yaml").display().to_string()]
}


fn open_audit(path: &Path) -> Result<Box<SharedAuditFn>, ServeError> {
    let log = open_file_log(path)?;
    Ok(Box::new(move |entry| append(&log, entry)))
}


fn private_file(path: &Path) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_MODE)
        .open(path)
        .map(|_| ())
}


fn stop_once() -> impl Fn(Duration) -> ServiceEvent {
    let stopped = AtomicBool::new(false);
    move |_interval| {
        if stopped.swap(true, Ordering::SeqCst) {
            thread::sleep(POLL);
            ServiceEvent::Idle
        } else {
            ServiceEvent::Stop
        }
    }
}


fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    (0..MAX_POLLS).any(|_| {
        let done = condition();
        if !done {
            thread::sleep(POLL);
        }
        done
    })
}


fn locked_pair<Item>() -> Locked<Item> {
    let (sender, receiver) = channel();
    (Arc::new(Mutex::new(sender)), Arc::new(Mutex::new(receiver)))
}


fn channel_event(receiver: &Mutex<Receiver<ServiceEvent>>, interval: Duration) -> ServiceEvent {
    receiver
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .recv_timeout(interval)
        .unwrap_or(ServiceEvent::Idle)
}


fn hold_first_forward(first: &AtomicBool, ready: &Mutex<Sender<()>>, release: &Mutex<Receiver<()>>) {
    if first.swap(false, Ordering::SeqCst) {
        if let Err(error) = ready.lock().unwrap_or_else(PoisonError::into_inner).send(()) {
            tracing::debug!(%error, "nobody waits for the signal");
        }
        let released = release.lock().unwrap_or_else(PoisonError::into_inner).recv_timeout(SIGNAL_DEADLINE);
        tracing::debug!(released = released.is_ok(), "first forward released");
    }
}


#[test]
fn the_service_touches_only_after_the_first_healthy_tick_even_under_a_flood() -> TestResult {
    let service = fixture("heartbeat_file: HEARTBEAT\n")?;
    let beat_path = service.dir.path().join("heartbeat");
    let text = fs::read_to_string(service.dir.path().join("settings.yaml"))?.replace("HEARTBEAT", &beat_path.display().to_string());
    fs::write(service.dir.path().join("settings.yaml"), text)?;
    private_file(&beat_path)?;
    let (events_in, events_out) = locked_pair();
    let (ready_in, ready_out) = locked_pair::<()>();
    let (release_in, release_out) = locked_pair::<()>();
    let first = AtomicBool::new(true);
    let before = || hold_first_forward(&first, &ready_in, &release_out);
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &before,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let flooding = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| -> TestResult {
        let served = scope.spawn(|| run_service(&args(&service), &|interval| channel_event(&events_out, interval), &hooks));
        let _stop = StopOnDrop(Arc::clone(&events_in), Arc::clone(&flooding));
        assert!(ready_out
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(SIGNAL_DEADLINE)
            .is_ok());
        assert!(!beat_path.exists(), "no touch before the first tick, the stale file is removed at start");
        let target = format!("127.0.0.1:{}", service.port);
        let sender = UdpSocket::bind("127.0.0.1:0")?;
        let stop_flag = Arc::clone(&flooding);
        let junk = scope.spawn(move || {
            (0..u64::MAX).take_while(|_| !stop_flag.load(Ordering::SeqCst)).for_each(|_| {
                if let Err(error) = sender.send_to(b"junk", &target) {
                    tracing::debug!(%error, "send failed");
                }
            });
        });
        release_in.lock().unwrap_or_else(PoisonError::into_inner).send(())?;
        assert!(wait_until(|| beat_path.exists()));
        flooding.store(true, Ordering::SeqCst);
        junk.join().map_err(|_| "the flood panicked")?;
        events_in.lock().unwrap_or_else(PoisonError::into_inner).send(ServiceEvent::Stop)?;
        served.join().map_err(|_| "the service panicked")??;
        Ok(())
    })?;
    Ok(())
}


#[test]
fn a_full_agent_spool_leaves_the_service_without_a_heartbeat_and_says_why() -> TestResult {
    let service = fixture("heartbeat_file: HEARTBEAT\n")?;
    let beat_path = service.dir.path().join("heartbeat");
    let text = fs::read_to_string(service.dir.path().join("settings.yaml"))?.replace("HEARTBEAT", &beat_path.display().to_string());
    fs::write(service.dir.path().join("settings.yaml"), text)?;
    sparse_agent_spool(&service.dir.path().join("agent/agent.spool"), MAX_AGENT_SPOOL_BYTES)?;
    let calls = AtomicU64::new(0);
    let capture: OnceLock<Dispatch> = OnceLock::new();
    let counting = || {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            capture
                .get()
                .into_iter()
                .for_each(|dispatch| std::mem::forget(tracing::dispatcher::set_default(dispatch)));
        }
    };
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &counting,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let stopped = AtomicBool::new(false);
    let events = |_interval: Duration| {
        if calls.load(Ordering::SeqCst) >= SECOND_TICK as u64 && !stopped.swap(true, Ordering::SeqCst) {
            ServiceEvent::Stop
        } else {
            thread::sleep(POLL);
            ServiceEvent::Idle
        }
    };
    let (outcome, logged) = logging::captured(|| {
        capture.get_or_init(|| tracing::dispatcher::get_default(Dispatch::clone));
        run_service(&args(&service), &events, &hooks)
    });
    outcome?;
    assert!(!beat_path.exists());
    assert!(logged.contains("heartbeat paused") && logged.contains("agent_spool_full"), "{logged}");
    assert_eq!(logged.matches("heartbeat paused").count(), 1, "{logged}");
    Ok(())
}


#[test]
fn a_heartbeat_without_an_agent_spool_or_inside_the_spool_is_a_start_error() -> TestResult {
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &nothing,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let inside = fixture("")?;
    let base = inside.dir.path().display();
    let settings = fs::read_to_string(inside.dir.path().join("settings.yaml"))?;
    fs::write(
        inside.dir.path().join("settings.yaml"),
        format!("{settings}heartbeat_file: {base}/spool/beat\n"),
    )?;
    assert!(matches!(
        run_service(&args(&inside), &stop_once(), &hooks),
        Err(ServeError::Listen(ListenError::BadHeartbeat(_)))
    ));
    let without = fixture("")?;
    let plain = fs::read_to_string(without.dir.path().join("settings.yaml"))?
        .replace(&format!("agent_spool_file: {}/agent/agent.spool\n", without.dir.path().display()), "");
    fs::write(
        without.dir.path().join("settings.yaml"),
        format!("{plain}heartbeat_file: {}/beat\n", without.dir.path().display()),
    )?;
    assert!(matches!(
        run_service(&args(&without), &stop_once(), &hooks),
        Err(ServeError::Listen(ListenError::HeartbeatWithoutAgentSpool))
    ));
    Ok(())
}


#[test]
fn a_reload_that_moves_the_heartbeat_is_refused_and_audited() -> TestResult {
    let service = fixture("")?;
    let base = service.dir.path().display().to_string();
    let settings_path = service.dir.path().join("settings.yaml");
    let original = fs::read_to_string(&settings_path)?;
    fs::write(&settings_path, format!("{original}heartbeat_file: {base}/beat\n"))?;
    let (events_in, events_out) = locked_pair();
    let (ready_in, ready_out) = locked_pair::<()>();
    let (release_in, release_out) = locked_pair::<()>();
    let first = AtomicBool::new(true);
    let before = || hold_first_forward(&first, &ready_in, &release_out);
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &before,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    thread::scope(|scope| -> TestResult {
        let served = scope.spawn(|| run_service(&args(&service), &|interval| channel_event(&events_out, interval), &hooks));
        let _stop = StopOnDrop(Arc::clone(&events_in), Arc::new(AtomicBool::new(false)));
        assert!(ready_out
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(SIGNAL_DEADLINE)
            .is_ok());
        fs::write(&settings_path, format!("{original}heartbeat_file: {base}/moved\n"))?;
        events_in.lock().unwrap_or_else(PoisonError::into_inner).send(ServiceEvent::Reload)?;
        let audit_path = service.dir.path().join("audit.log");
        assert!(wait_until(
            || fs::read_to_string(&audit_path).is_ok_and(|text| text.contains("heartbeat_file cannot change on reload"))
        ));
        release_in.lock().unwrap_or_else(PoisonError::into_inner).send(())?;
        events_in.lock().unwrap_or_else(PoisonError::into_inner).send(ServiceEvent::Stop)?;
        served.join().map_err(|_| "the service panicked")??;
        Ok(())
    })?;
    Ok(())
}
