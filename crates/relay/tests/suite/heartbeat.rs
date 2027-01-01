use crate::support::{
    accepted, black_hole_connect, failing_connect, idle_sampling, link, recording_connect, rig, scripted_accept, settle, Rig, TestResult, BASE_YAML,
    HUGE_SOFT,
};
use core_config::heartbeat::{HeartbeatError, HeartbeatState};
use core_config::reload::current_config;
use futures_util::FutureExt;
use relay::admission::{admit, new_admission};
use relay::app::{open_runtime, prepare_heartbeat, run_runtime};
use relay::error::RelayError;
use relay::model::{Beating, Counters, Options, Paths, Server};
use relay::server::{accept_loop, bump, heartbeat_tick, log_verdict, serve_connection, window_reached};
use relay::types::{ConnectFn, SharedStop, ShutdownSignal};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::time::{advance, timeout};


const OWNER_ONLY: u32 = 0o600;


const HANG_GUARD: Duration = Duration::from_secs(30);


const POLL_ATTEMPTS: usize = 400;


const POLL_STEP: Duration = Duration::from_millis(25);


const OLD_SECONDS: u64 = 1000;


const BEAT: Duration = Duration::from_secs(60);


const PAUSE: Duration = Duration::from_millis(100);


fn server_with(rig: &Rig, connect: ConnectFn, heartbeat: Option<PathBuf>) -> Arc<Server> {
    let (cut, _receiver) = watch::channel(false);
    Arc::new(Server {
        sampling: idle_sampling(),
        engine: Arc::clone(&rig.engine),
        admission: new_admission(),
        counters: Counters::default(),
        connect,
        cut,
        heartbeat,
    })
}


fn load(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::SeqCst)
}


fn old() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(OLD_SECONDS)
}


fn make_old(path: &Path) -> TestResult {
    let file: File = OpenOptions::new().write(true).open(path)?;
    file.set_modified(old())?;
    Ok(())
}


fn is_old(path: &Path) -> Result<bool, std::io::Error> {
    Ok(std::fs::metadata(path)?.modified()? == old())
}


fn shared_stop() -> (oneshot::Sender<()>, SharedStop) {
    let (sender, receiver) = oneshot::channel();
    let stop: ShutdownSignal = Box::pin(async move {
        let outcome = receiver.await;
        drop(outcome);
    });
    (sender, stop.shared())
}


#[test]
fn the_window_verdict_follows_the_connects() -> TestResult {
    assert!(window_reached(1, 0, false));
    assert!(window_reached(1, 1, false));
    assert!(window_reached(1, 0, true));
    assert!(!window_reached(0, 1, true));
    assert!(!window_reached(0, 1, false));
    assert!(window_reached(0, 0, true));
    assert!(!window_reached(0, 0, false));
    log_verdict(true, false);
    log_verdict(false, true);
    log_verdict(true, true);
    log_verdict(false, false);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_tick_touches_only_while_the_upstream_is_reached() -> TestResult {
    let rig = rig(BASE_YAML)?;
    let path = rig.dir.path().join("heartbeat");
    let server = server_with(&rig, failing_connect(), Some(path.clone()));
    let now = SystemTime::now();
    let first = heartbeat_tick(&server, Beating::default(), now);
    assert!(first.reached);
    assert!(path.exists());
    make_old(&path)?;
    bump(&server.counters.window_upstream_failed);
    let down = heartbeat_tick(&server, first, now);
    assert!(!down.reached);
    assert!(is_old(&path)?);
    let still_down = heartbeat_tick(&server, down, now);
    assert!(!still_down.reached);
    assert!(is_old(&path)?);
    bump(&server.counters.window_upstream_failed);
    bump(&server.counters.window_upstream_ok);
    let back = heartbeat_tick(&server, still_down, now);
    assert!(back.reached);
    assert!(!is_old(&path)?);
    make_old(&path)?;
    let quiet = heartbeat_tick(&server, back, now);
    assert!(quiet.reached);
    assert!(!is_old(&path)?);
    assert_eq!(load(&server.counters.window_upstream_ok), 0);
    assert_eq!(load(&server.counters.window_upstream_failed), 0);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn without_a_heartbeat_file_nothing_is_written_and_a_failed_touch_is_counted() -> TestResult {
    let rig = rig(BASE_YAML)?;
    let none = server_with(&rig, failing_connect(), None);
    let kept = heartbeat_tick(&none, Beating::default(), SystemTime::now());
    assert_eq!(kept.state, HeartbeatState::default());
    let missing = rig.dir.path().join("absent-dir").join("heartbeat");
    let failing = server_with(&rig, failing_connect(), Some(missing));
    let counted = heartbeat_tick(&failing, Beating::default(), SystemTime::now());
    assert!(counted.reached);
    assert!(counted.state.failing);
    assert_eq!(counted.state.failures, 1);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_accept_loop_ticks_at_start_and_every_period_whatever_the_clients_do() -> TestResult {
    let rig = rig(BASE_YAML)?;
    let path = rig.dir.path().join("heartbeat");
    let server = server_with(&rig, failing_connect(), Some(path.clone()));
    let accept = scripted_accept(Vec::new(), Arc::new(AtomicUsize::new(0)));
    let (stop, stopped) = shared_stop();
    let running = tokio::spawn(accept_loop(Arc::clone(&server), accept, stopped, PAUSE, BEAT));
    settle().await;
    assert!(path.exists());
    make_old(&path)?;
    advance(BEAT).await;
    settle().await;
    assert!(!is_old(&path)?);
    make_old(&path)?;
    bump(&server.counters.window_upstream_failed);
    advance(BEAT).await;
    settle().await;
    assert!(is_old(&path)?);
    bump(&server.counters.window_upstream_ok);
    advance(BEAT).await;
    settle().await;
    assert!(!is_old(&path)?);
    stop.send(()).map_err(|()| "stop dropped")?;
    running.await?;
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn clients_that_connect_and_close_at_once_keep_the_heartbeat_fresh() -> TestResult {
    let rig = rig(BASE_YAML)?;
    let path = rig.dir.path().join("heartbeat");
    let (connect, _upstreams) = recording_connect();
    let server = server_with(&rig, connect, Some(path.clone()));
    let (first, first_end) = accepted("192.0.2.1:40000")?;
    let (second, second_end) = accepted("192.0.2.2:40000")?;
    let accept = scripted_accept(vec![Ok(first), Ok(second)], Arc::new(AtomicUsize::new(0)));
    let (stop, stopped) = shared_stop();
    let running = tokio::spawn(accept_loop(Arc::clone(&server), accept, stopped, PAUSE, BEAT));
    settle().await;
    drop((first_end, second_end));
    settle().await;
    make_old(&path)?;
    advance(BEAT).await;
    settle().await;
    assert!(!is_old(&path)?);
    stop.send(()).map_err(|()| "stop dropped")?;
    running.await?;
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_upstream_counts_as_reached_only_once_the_header_is_written() -> TestResult {
    let rig = rig(BASE_YAML)?;
    let settings = current_config(&rig.engine);
    let closed: ConnectFn = Box::new(|_address| {
        let (relay_side, test_side) = link();
        drop(test_side);
        Box::pin(async move { Ok(relay_side) })
    });
    let header_fails = server_with(&rig, closed, None);
    let permit = admit(&header_fails.admission, "192.0.2.1".parse()?, 1, 1)?;
    let (client, _client_end) = link();
    serve_connection(Arc::clone(&header_fails), client, vec![0; 1], permit, Arc::clone(&settings)).await;
    assert_eq!(load(&header_fails.counters.window_upstream_ok), 0);
    assert_eq!(load(&header_fails.counters.window_upstream_failed), 1);
    let refused = server_with(&rig, failing_connect(), None);
    let permit_refused = admit(&refused.admission, "192.0.2.1".parse()?, 1, 1)?;
    let (client_refused, _refused_end) = link();
    serve_connection(Arc::clone(&refused), client_refused, vec![0; 1], permit_refused, Arc::clone(&settings)).await;
    assert_eq!(load(&refused.counters.window_upstream_ok), 0);
    assert_eq!(load(&refused.counters.window_upstream_failed), 1);
    let hole = server_with(&rig, black_hole_connect(), None);
    let permit_hole = admit(&hole.admission, "192.0.2.1".parse()?, 1, 1)?;
    let (client_hole, _hole_end) = link();
    let serving = tokio::spawn(serve_connection(
        Arc::clone(&hole),
        client_hole,
        vec![0; 1],
        permit_hole,
        Arc::clone(&settings),
    ));
    settle().await;
    advance(Duration::from_secs(relay::model::DEFAULT_CONNECT_TIMEOUT_SECONDS)).await;
    serving.await?;
    assert_eq!(load(&hole.counters.window_upstream_ok), 0);
    assert_eq!(load(&hole.counters.window_upstream_failed), 1);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_written_header_counts_the_upstream_as_reached_while_the_copy_runs() -> TestResult {
    let rig = rig(BASE_YAML)?;
    let (connect, _upstreams) = recording_connect();
    let server = server_with(&rig, connect, None);
    let permit = admit(&server.admission, "192.0.2.1".parse()?, 1, 1)?;
    let (client, _client_end) = link();
    let serving = tokio::spawn(serve_connection(
        Arc::clone(&server),
        client,
        vec![0; 1],
        permit,
        current_config(&rig.engine),
    ));
    settle().await;
    assert_eq!(load(&server.counters.window_upstream_ok), 1);
    assert_eq!(load(&server.counters.window_upstream_failed), 0);
    serving.abort();
    Ok(())
}


fn paths_with(dir: &Path, heartbeat: &Path) -> Result<Paths, std::io::Error> {
    let settings = dir.join("relay.yaml");
    std::fs::write(&settings, "listen: 127.0.0.1:443\nupstream: 127.0.0.1:8443\n")?;
    Ok(Paths {
        settings,
        audit: dir.join("audit.log"),
        heartbeat: Some(heartbeat.to_path_buf()),
    })
}


#[test]
fn a_heartbeat_path_naming_the_settings_or_the_audit_file_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let paths = paths_with(dir.path(), &dir.path().join("relay.yaml"))?;
    assert!(matches!(prepare_heartbeat(&paths), Err(RelayError::HeartbeatPath(_))));
    let audit_paths = Paths {
        heartbeat: Some(dir.path().join("audit.log")),
        ..paths
    };
    assert!(matches!(prepare_heartbeat(&audit_paths), Err(RelayError::HeartbeatPath(_))));
    let relative = Paths {
        heartbeat: Some(PathBuf::from("heartbeat")),
        ..audit_paths
    };
    assert!(matches!(prepare_heartbeat(&relative), Err(RelayError::HeartbeatPath(_))));
    Ok(())
}


#[test]
fn a_stale_link_is_removed_and_a_non_empty_file_refuses_the_start() -> TestResult {
    let dir = tempfile::tempdir()?;
    let heartbeat = dir.path().join("heartbeat");
    let paths = paths_with(dir.path(), &heartbeat)?;
    std::os::unix::fs::symlink(&paths.settings, &heartbeat)?;
    let runtime = open_runtime(&paths, HUGE_SOFT)?;
    assert!(std::fs::symlink_metadata(&heartbeat).is_err());
    assert!(paths.settings.exists());
    drop(runtime);
    std::fs::write(&heartbeat, "data")?;
    let other = Paths {
        audit: dir.path().join("second-audit.log"),
        ..paths
    };
    assert!(matches!(open_runtime(&other, HUGE_SOFT), Err(RelayError::Heartbeat(_))));
    assert_eq!(std::fs::read_to_string(&heartbeat)?, "data");
    Ok(())
}


#[test]
fn a_heartbeat_aliasing_the_settings_file_is_refused_and_never_removed() -> TestResult {
    let dir = tempfile::tempdir()?;
    std::fs::create_dir(dir.path().join("sub"))?;
    let settings = dir.path().join("relay.yaml");
    std::fs::write(&settings, "")?;
    std::fs::set_permissions(&settings, std::os::unix::fs::PermissionsExt::from_mode(OWNER_ONLY))?;
    let paths = Paths {
        settings: dir.path().join("sub").join("..").join("relay.yaml"),
        audit: dir.path().join("audit.log"),
        heartbeat: Some(settings.clone()),
    };
    assert!(matches!(
        open_runtime(&paths, HUGE_SOFT),
        Err(RelayError::Heartbeat(HeartbeatError::Shared))
    ));
    assert!(settings.exists());
    Ok(())
}


#[test]
fn a_heartbeat_aliasing_the_audit_file_is_refused_and_never_removed() -> TestResult {
    let dir = tempfile::tempdir()?;
    std::fs::create_dir(dir.path().join("sub"))?;
    let paths = paths_with(dir.path(), &dir.path().join("audit.log"))?;
    let aliased = Paths {
        audit: dir.path().join("sub").join("..").join("audit.log"),
        ..paths
    };
    assert!(matches!(
        open_runtime(&aliased, HUGE_SOFT),
        Err(RelayError::Heartbeat(HeartbeatError::Shared))
    ));
    assert!(dir.path().join("audit.log").exists());
    Ok(())
}


#[tokio::test]
async fn a_running_relay_audits_the_heartbeat_file_and_touches_it() -> TestResult {
    let dir = tempfile::tempdir()?;
    let heartbeat = dir.path().join("heartbeat");
    let paths = paths_with(dir.path(), &heartbeat)?;
    let runtime = open_runtime(&paths, HUGE_SOFT)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (stop, receiver) = oneshot::channel::<()>();
    let signal: ShutdownSignal = Box::pin(async move {
        let outcome = receiver.await;
        drop(outcome);
    });
    let running = tokio::spawn(run_runtime(runtime, listener, signal, Options::default()));
    let attempts = 0..POLL_ATTEMPTS;
    for _attempt in attempts {
        if !heartbeat.exists() {
            tokio::time::sleep(POLL_STEP).await;
        }
    }
    assert!(heartbeat.exists());
    stop.send(()).map_err(|()| "stop dropped")?;
    timeout(HANG_GUARD, running).await???;
    let text = std::fs::read_to_string(&paths.audit)?;
    assert!(text.contains("heartbeat_file"));
    assert!(text.contains(&heartbeat.display().to_string()));
    Ok(())
}
