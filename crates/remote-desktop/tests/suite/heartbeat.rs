use crate::common::gate::{client, rig, rig_with, wait_until, Rig, DEVICE_IP, HANG_GUARD_SECONDS, RELAY_KEY, UPSTREAM_ADDRESS, VIEWER_IP};
use crate::common::types::{Serving, TestResult};
use crate::common::{agent_keys_text, bind_held, claims, held_listener, host_socket, relay_keys_text, replace_file, AGENT_SEED, RELAY_SEED, TENANT};
use core_config::error::ConfigError;
use core_config::heartbeat::{HeartbeatError, HeartbeatState};
use core_config::reload::{current_config, reload};
use remote_desktop::admission::take_permit;
use remote_desktop::app::{
    bind_nonblocking, check_reloadable, open_runtime, parse_args, read_settings, run_from_args_with, run_runtime, settings_loader, GateSettings,
    Paths, RelayKeyInForce, Runtime,
};
use remote_desktop::error::AppError;
use remote_desktop::gate::{refuse, relay_pair, unix_now, upstream_outcome};
use remote_desktop::gate_model::{Beating, Halves, Limits, Pair, Snapshot, UpstreamWindow, HEARTBEAT_KEY_REFUSAL};
use remote_desktop::heartbeat::{
    any_key_valid, bump, gate_ready, heartbeat_tick, key_valid_at, log_verdicts, note_upstream, take, verifier_clock, window_reached,
};
use remote_desktop::model::{RelayKey, RelayKeys};
use remote_desktop::sign::os_random;
use remote_desktop::types::{BindFn, ConnectFn, ShutdownSignal};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::io::{empty, sink};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::{sleep, timeout};


const RELAY_KEY_TEXT: &str = "o40NYb9457qcHRoOv8DvAH9Em3IcvpSVhmh0UQcVncM=\n";


const UPSTREAM_PORT: u16 = 21127;


const DAY: u64 = 86_400;


const OLD_SECONDS: u64 = 1000;


const USER: u32 = 1000;


const SMALL_PERIOD: Duration = Duration::from_millis(20);


const IDLE_PERIODS: u32 = 10;


const FLOOD_HOLDERS: usize = 3;


const OWNER_ONLY: u32 = 0o600;


const TWO_FAILURES: u64 = 2;


const WINDOW_START: u64 = 100;


const WINDOW_END: u64 = 200;


const SIXTY: u64 = 60;


const TWO_ARGUMENTS: usize = 2;


const THREE_ARGUMENTS: usize = 3;


const FOUR_ARGUMENTS: usize = 4;


fn old() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(OLD_SECONDS)
}


fn make_old(path: &Path) -> TestResult {
    let file: File = OpenOptions::new().write(true).open(path)?;
    file.set_modified(old())?;
    Ok(())
}


fn make_old_file(path: &Path) -> TestResult {
    let file = OpenOptions::new().write(true).create(true).truncate(false).open(path)?;
    file.set_permissions(fs::Permissions::from_mode(OWNER_ONLY))?;
    file.set_modified(old())?;
    Ok(())
}


fn is_old(path: &Path) -> Result<bool, io::Error> {
    Ok(fs::metadata(path)?.modified()? == old())
}


fn is_fresh(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|modified| modified != old())
}


fn small_period() -> Limits {
    Limits {
        heartbeat_period: SMALL_PERIOD,
        ..Limits::default()
    }
}


struct Env {
    dir: TempDir,
    paths: Paths,
    keys: PathBuf,
}


fn named(dir: &Path, name: &str, aliased: Option<&str>) -> PathBuf {
    if aliased == Some(name) {
        dir.join("sub/..").join(name)
    } else {
        dir.join(name)
    }
}


fn env_aliased(listen: &str, heartbeat: Option<&str>, extra: &str, aliased: Option<&str>) -> Result<Env, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("sub"))?;
    let keys = dir.path().join("keys.yaml");
    let relay_key = dir.path().join("relay.pub");
    let now = unix_now();
    fs::write(&keys, relay_keys_text(now - DAY, now + DAY, false))?;
    fs::write(&relay_key, RELAY_KEY_TEXT)?;
    fs::write(dir.path().join("agent.yaml"), agent_keys_text("agent-1", AGENT_SEED))?;
    let agent_line = extra.replace("AGENT", &named(dir.path(), "agent.yaml", aliased).display().to_string());
    let settings = dir.path().join("gate.yaml");
    fs::write(
        &settings,
        format!(
            "listen: {listen}\nupstream: {}\ntenant: {TENANT}\nkeys_file: {}\nrelay_public_key_file: {}\n{agent_line}",
            host_socket(UPSTREAM_PORT)?,
            named(dir.path(), "keys.yaml", aliased).display(),
            named(dir.path(), "relay.pub", aliased).display()
        ),
    )?;
    let paths = Paths {
        settings: named(dir.path(), "gate.yaml", aliased),
        audit: named(dir.path(), "audit.log", aliased),
        heartbeat: heartbeat.map(|name| dir.path().join(name)),
    };
    Ok(Env { dir, paths, keys })
}


fn env_for(listen: &str, heartbeat: Option<&str>, extra: &str) -> Result<Env, Box<dyn std::error::Error>> {
    env_aliased(listen, heartbeat, extra, None)
}


fn env_with_heartbeat() -> Result<Env, Box<dyn std::error::Error>> {
    env_for("127.0.0.1:21117", Some("heartbeat"), "")
}


fn runtime_of(env: &Env, limits: Limits) -> Result<Runtime, Box<dyn std::error::Error>> {
    let (runtime, _settings) = open_runtime(&env.paths, limits, bind_nonblocking)?;
    Ok(runtime)
}


fn heartbeat_of(env: &Env) -> Result<&Path, Box<dyn std::error::Error>> {
    Ok(env.paths.heartbeat.as_deref().ok_or("no heartbeat path")?)
}


fn refusal_of(env: &Env) -> Result<AppError, Box<dyn std::error::Error>> {
    open_runtime(&env.paths, Limits::default(), bind_nonblocking)
        .err()
        .ok_or_else(|| "accepted".into())
}


fn stop_signal() -> (oneshot::Sender<()>, ShutdownSignal) {
    let (stop, stopped) = oneshot::channel::<()>();
    (
        stop,
        Box::pin(async move {
            drop(stopped.await);
        }),
    )
}


fn clock() -> SystemTime {
    SystemTime::now()
}


#[test]
fn the_window_verdict_follows_the_legs() -> TestResult {
    assert!(window_reached(1, 0, false));
    assert!(window_reached(1, 1, false));
    assert!(window_reached(1, 0, true));
    assert!(!window_reached(0, 1, true));
    assert!(!window_reached(0, 1, false));
    assert!(window_reached(0, 0, true));
    assert!(!window_reached(0, 0, false));
    Ok(())
}


#[test]
fn each_verdict_change_is_logged_and_nothing_else() -> TestResult {
    let both = Beating::default();
    log_verdicts(both, false, true);
    log_verdicts(both, true, false);
    log_verdicts(Beating { reached: false, ..both }, true, true);
    log_verdicts(Beating { ready: false, ..both }, true, true);
    log_verdicts(both, true, true);
    log_verdicts(
        Beating {
            reached: false,
            ready: false,
            ..both
        },
        false,
        false,
    );
    assert!(Beating::default().reached && Beating::default().ready);
    Ok(())
}


#[test]
fn an_outcome_is_counted_in_its_own_counter_and_a_cancel_in_neither() -> TestResult {
    let window = UpstreamWindow::default();
    note_upstream(&window, Some(true));
    note_upstream(&window, Some(false));
    note_upstream(&window, Some(false));
    note_upstream(&window, None);
    assert_eq!(
        (window.ok.load(Ordering::SeqCst), window.failed.load(Ordering::SeqCst)),
        (1, TWO_FAILURES)
    );
    let counter = AtomicU64::new(0);
    bump(&counter);
    assert_eq!(take(&counter), 1);
    assert_eq!(take(&counter), 0);
    Ok(())
}


fn key(not_before: u64, not_after: u64, revoked: bool) -> Result<RelayKey, Box<dyn std::error::Error>> {
    let public_key = crate::common::signing_key(RELAY_SEED).verifying_key();
    Ok(RelayKey {
        public_key,
        not_before,
        not_after,
        revoked,
    })
}


#[test]
fn a_key_counts_only_inside_its_window_and_unrevoked() -> TestResult {
    let (from, until) = (WINDOW_START, WINDOW_END);
    assert!(key_valid_at(&key(from, until, false)?, from));
    assert!(key_valid_at(&key(from, until, false)?, until - 1));
    assert!(!key_valid_at(&key(from, until, false)?, until));
    assert!(!key_valid_at(&key(from, until, false)?, from - 1));
    assert!(!key_valid_at(&key(from, until, true)?, from));
    let mixed = RelayKeys {
        keys: BTreeMap::from([("a".to_owned(), key(from, until, true)?), ("b".to_owned(), key(from, until, false)?)]),
    };
    assert!(any_key_valid(&mixed, from));
    assert!(!any_key_valid(&mixed, until));
    assert!(!any_key_valid(&RelayKeys { keys: BTreeMap::new() }, from));
    Ok(())
}


#[test]
fn the_default_period_is_sixty_seconds() -> TestResult {
    assert_eq!(
        Limits::default().heartbeat_period,
        Duration::from_secs(core_config::heartbeat::HEARTBEAT_PERIOD_SECONDS)
    );
    assert_eq!(Limits::default().heartbeat_period, Duration::from_secs(SIXTY));
    Ok(())
}


#[test]
fn the_third_argument_is_the_heartbeat_path_and_a_fourth_is_a_usage_error() -> TestResult {
    let args = |count: usize| ["s", "a", "h", "x"].iter().take(count).map(|text| (*text).to_owned()).collect::<Vec<_>>();
    assert_eq!(parse_args(&args(TWO_ARGUMENTS))?.heartbeat, None);
    assert_eq!(parse_args(&args(THREE_ARGUMENTS))?.heartbeat, Some(PathBuf::from("h")));
    assert!(matches!(parse_args(&args(FOUR_ARGUMENTS)), Err(AppError::Usage)));
    assert!(matches!(parse_args(&args(1)), Err(AppError::Usage)));
    Ok(())
}


#[test]
fn a_bad_heartbeat_path_is_refused_at_start_in_fixed_words() -> TestResult {
    let relative = env_for("127.0.0.1:21117", None, "")?;
    let mut paths = relative.paths.clone();
    paths.heartbeat = Some(PathBuf::from("heartbeat"));
    assert!(matches!(
        open_runtime(&paths, Limits::default(), bind_nonblocking).err(),
        Some(AppError::HeartbeatPath(_))
    ));
    paths.heartbeat = Some(relative.dir.path().join("sub/../heartbeat"));
    assert!(matches!(
        open_runtime(&paths, Limits::default(), bind_nonblocking).err(),
        Some(AppError::HeartbeatPath(_))
    ));
    paths.heartbeat = Some(PathBuf::from(format!(
        "/{}",
        "a".repeat(core_config::heartbeat::MAX_HEARTBEAT_PATH_BYTES)
    )));
    assert!(matches!(
        open_runtime(&paths, Limits::default(), bind_nonblocking).err(),
        Some(AppError::HeartbeatPath(_))
    ));
    Ok(())
}


#[test]
fn a_path_equal_to_any_file_the_gate_reads_or_appends_to_is_refused_and_the_file_kept() -> TestResult {
    let agent = "agent_keys_file: AGENT\n";
    for name in ["gate.yaml", "audit.log", "keys.yaml", "relay.pub", "agent.yaml"] {
        let env = env_for("127.0.0.1:21117", Some(name), agent)?;
        assert!(matches!(refusal_of(&env)?, AppError::HeartbeatPath(_)), "{name}");
        assert!(env.dir.path().join(name).exists(), "{name}");
    }
    Ok(())
}


#[test]
fn a_path_that_reaches_one_of_those_files_through_an_alias_is_refused_as_shared_and_the_file_kept() -> TestResult {
    let agent = "agent_keys_file: AGENT\n";
    for name in ["gate.yaml", "audit.log", "keys.yaml", "relay.pub", "agent.yaml"] {
        let env = env_aliased("127.0.0.1:21117", Some(name), agent, Some(name))?;
        let before = fs::read(env.dir.path().join(name)).ok();
        assert!(matches!(refusal_of(&env)?, AppError::Heartbeat(HeartbeatError::Shared)), "{name}");
        assert!(env.dir.path().join(name).exists(), "{name}");
        assert!(before.is_none() || fs::read(env.dir.path().join(name)).ok() == before, "{name}");
    }
    Ok(())
}


#[test]
fn start_removes_a_stale_leaf_without_following_it_and_touches_nothing_before_serving() -> TestResult {
    let env = env_with_heartbeat()?;
    let path = heartbeat_of(&env)?.to_path_buf();
    make_old_file(&path)?;
    let runtime = runtime_of(&env, Limits::default())?;
    assert!(!path.exists());
    drop(runtime);
    let outside = env.dir.path().join("outside");
    fs::write(&outside, "keep")?;
    symlink(&outside, &path)?;
    let again = runtime_of(&env, Limits::default())?;
    assert!(path.symlink_metadata().is_err());
    assert_eq!(fs::read_to_string(&outside)?, "keep");
    drop(again);
    Ok(())
}


#[test]
fn a_tick_touches_only_while_hbbr_is_reached_and_the_gate_is_ready() -> TestResult {
    let env = env_with_heartbeat()?;
    let runtime = runtime_of(&env, Limits::default())?;
    let (gate, path) = (&runtime.gate, heartbeat_of(&env)?);
    assert!(gate_ready(gate));
    make_old_file(path)?;
    let first = heartbeat_tick(gate, Beating::default(), clock());
    assert!(first.reached && first.ready && is_fresh(path));
    make_old(path)?;
    bump(&gate.window.failed);
    let down = heartbeat_tick(gate, first, clock());
    assert!(!down.reached && is_old(path)?);
    let still_down = heartbeat_tick(gate, down, clock());
    assert!(!still_down.reached && is_old(path)?);
    bump(&gate.window.ok);
    bump(&gate.window.failed);
    let back = heartbeat_tick(gate, still_down, clock());
    assert!(back.reached && is_fresh(path));
    Ok(())
}


fn rewrite_keys(env: &Env, runtime: &Runtime, not_before: u64, not_after: u64, revoked: bool) -> TestResult {
    replace_file(&env.keys, &relay_keys_text(not_before, not_after, revoked))?;
    reload(&runtime.context.keys_engine);
    Ok(())
}


#[test]
fn a_gate_without_a_usable_key_leaves_the_file_stale_and_a_usable_one_resumes_it() -> TestResult {
    let env = env_with_heartbeat()?;
    let runtime = runtime_of(&env, Limits::default())?;
    let (gate, path) = (&runtime.gate, heartbeat_of(&env)?);
    let current = unix_now();
    let mut beating = Beating::default();
    make_old_file(path)?;
    rewrite_keys(&env, &runtime, current - DAY, current + DAY, true)?;
    beating = heartbeat_tick(gate, beating, clock());
    assert!(!beating.ready && beating.reached && is_old(path)?);
    rewrite_keys(&env, &runtime, current - DAY - DAY, current - DAY, false)?;
    beating = heartbeat_tick(gate, beating, clock());
    assert!(!beating.ready && is_old(path)?);
    rewrite_keys(&env, &runtime, current + DAY, current + DAY + DAY, false)?;
    beating = heartbeat_tick(gate, beating, clock());
    assert!(!beating.ready && is_old(path)?);
    rewrite_keys(&env, &runtime, current - DAY, current + DAY, false)?;
    beating = heartbeat_tick(gate, beating, clock());
    assert!(beating.ready && is_fresh(path));
    make_old(path)?;
    gate.verifier.replay.lock().unwrap_or_else(PoisonError::into_inner).high_water = current + DAY + DAY;
    assert_eq!(verifier_clock(gate), current + DAY + DAY);
    beating = heartbeat_tick(gate, beating, clock());
    assert!(!beating.ready && is_old(path)?);
    Ok(())
}


fn with_heartbeat(rig: Rig, path: PathBuf) -> Result<Rig, Box<dyn std::error::Error>> {
    let Rig {
        gate,
        audit,
        keys_path,
        connects,
        upstreams,
        settings,
        _dir,
    } = rig;
    let mut owned = Arc::try_unwrap(gate).map_err(|_shared| "the gate is shared")?;
    owned.heartbeat = Some(path);
    Ok(Rig {
        gate: Arc::new(owned),
        audit,
        keys_path,
        connects,
        upstreams,
        settings,
        _dir,
    })
}


#[test]
fn an_upstream_that_is_not_an_address_of_this_host_leaves_the_file_stale() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("heartbeat");
    let loopback = with_heartbeat(rig(Limits::default())?, path.clone())?;
    assert_eq!(UPSTREAM_ADDRESS.ip().to_string(), "127.0.0.1");
    assert!(!gate_ready(&loopback.gate));
    let beating = heartbeat_tick(&loopback.gate, Beating::default(), clock());
    assert!(beating.reached && !beating.ready);
    assert!(!path.exists());
    Ok(())
}


#[test]
fn a_gate_without_a_heartbeat_path_touches_nothing_and_a_failing_touch_never_stops_it() -> TestResult {
    let none = env_for("127.0.0.1:21117", None, "")?;
    let runtime = runtime_of(&none, Limits::default())?;
    let idle = heartbeat_tick(&runtime.gate, Beating::default(), clock());
    assert!(idle.reached && idle.ready && idle.state == HeartbeatState::default());
    let lost = env_for("127.0.0.1:21117", Some("missing/heartbeat"), "")?;
    let failing = runtime_of(&lost, Limits::default())?;
    let first = heartbeat_tick(&failing.gate, Beating::default(), clock());
    assert!(first.state.failing && first.state.failures == 1);
    let second = heartbeat_tick(&failing.gate, first, clock());
    assert!(second.state.failing && second.state.failures == TWO_FAILURES);
    Ok(())
}


fn pair_of(rig: &Rig) -> Result<Pair, Box<dyn std::error::Error>> {
    let (viewer, _viewer_far) = client();
    let (device, _device_far) = client();
    Ok(Pair {
        deadline: crate::common::gate::far_deadline(),
        tokenless: false,
        viewer,
        device,
        viewer_source: VIEWER_IP,
        device_source: DEVICE_IP,
        claims: claims(1),
        snapshot: Snapshot {
            upstream: UPSTREAM_ADDRESS,
            relay_key: RELAY_KEY.to_owned(),
        },
        permits: [take_permit(&rig.gate.sessions, VIEWER_IP)?, take_permit(&rig.gate.sessions, DEVICE_IP)?],
    })
}


fn window_of(rig: &Rig) -> (u64, u64) {
    (rig.gate.window.ok.load(Ordering::SeqCst), rig.gate.window.failed.load(Ordering::SeqCst))
}


fn refusing_connect() -> ConnectFn {
    Box::new(|_address| Box::pin(async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) }))
}


fn closing_connect() -> ConnectFn {
    Box::new(|_address| {
        Box::pin(async {
            Ok(Halves {
                read: Box::new(empty()),
                write: Box::new(sink()),
            })
        })
    })
}


fn rig_connecting(connect: ConnectFn) -> Result<Rig, Box<dyn std::error::Error>> {
    rig_with(Limits::default(), Some(connect), os_random, RELAY_KEY, None)
}


#[tokio::test(start_paused = true)]
async fn established_legs_count_ok_only_once_they_settle() -> TestResult {
    let rig = Arc::new(rig(Limits::default())?);
    let (_keep, cancel) = watch::channel(false);
    let pair = pair_of(&rig)?;
    let running = Arc::clone(&rig);
    let serving = tokio::spawn(async move { relay_pair(&running.gate, pair, cancel).await.map_err(|refusal| refusal.reason) });
    wait_until(|| window_of(&rig) == (1, 0)).await;
    assert_eq!(window_of(&rig), (1, 0));
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), serving).await???;
    assert_eq!(window_of(&rig), (1, 0));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_refused_connect_counts_failed() -> TestResult {
    let rig = rig_connecting(refusing_connect())?;
    let (_keep, cancel) = watch::channel(false);
    let outcome = relay_pair(&rig.gate, pair_of(&rig)?, cancel).await;
    assert_eq!(outcome.err().map(|refusal| refusal.reason), Some("upstream_failed".to_owned()));
    assert_eq!(window_of(&rig), (0, 1));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_registration_lost_on_every_attempt_counts_one_failure() -> TestResult {
    let rig = rig_connecting(closing_connect())?;
    let (_keep, cancel) = watch::channel(false);
    let outcome = relay_pair(&rig.gate, pair_of(&rig)?, cancel).await;
    assert_eq!(outcome.err().map(|refusal| refusal.reason), Some("upstream_registration_lost".to_owned()));
    assert_eq!(window_of(&rig), (0, 1));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_cancelled_session_counts_as_neither() -> TestResult {
    let rig = rig(Limits::default())?;
    let (_keep, cancel) = watch::channel(true);
    let outcome = relay_pair(&rig.gate, pair_of(&rig)?, cancel).await;
    assert_eq!(outcome.err().map(|refusal| refusal.reason), Some("session_cancelled".to_owned()));
    assert_eq!(window_of(&rig), (0, 0));
    Ok(())
}


#[test]
fn an_upstream_outcome_names_established_lost_and_failed_and_ignores_the_rest() -> TestResult {
    let (viewer, _first) = client();
    let (device, _second) = client();
    assert_eq!(upstream_outcome(&Ok(Some((viewer, device)))), Some(true));
    assert_eq!(upstream_outcome(&Ok(None)), Some(false));
    assert_eq!(upstream_outcome(&Err(refuse("upstream_failed"))), Some(false));
    assert_eq!(upstream_outcome(&Err(refuse("session_cancelled"))), None);
    Ok(())
}


fn reloadable(env: &Env) -> Result<(GateSettings, RelayKeyInForce), Box<dyn std::error::Error>> {
    let settings = read_settings(&env.paths.settings)?;
    let relay = RelayKeyInForce {
        path: settings.relay_public_key_file.clone(),
        text: RELAY_KEY_TEXT.trim_end().to_owned(),
    };
    Ok((settings, relay))
}


fn refusal_text(result: Result<(), ConfigError>) -> String {
    result.err().map_or_else(|| "accepted".to_owned(), |error| error.to_string())
}


#[test]
fn a_reload_that_points_a_key_file_at_the_heartbeat_file_is_refused() -> TestResult {
    let env = env_with_heartbeat()?;
    let hb = heartbeat_of(&env)?.to_path_buf();
    let (settings, relay) = reloadable(&env)?;
    check_reloadable(&env.paths.settings, &settings, &relay, None)?;
    check_reloadable(&env.paths.settings, &settings, &relay, Some(&hb))?;
    let mut keys = settings.clone();
    keys.keys_file = hb.clone();
    let mut agent = settings.clone();
    agent.agent_keys_file = Some(hb.clone());
    let mut relay_file = settings.clone();
    relay_file.relay_public_key_file = hb.clone();
    for changed in [&keys, &agent, &relay_file] {
        let text = refusal_text(check_reloadable(&env.paths.settings, changed, &relay, Some(&hb)));
        assert!(text.contains(HEARTBEAT_KEY_REFUSAL), "{text}");
        let loader = settings_loader(env.paths.settings.clone(), changed.clone(), relay.clone(), Some(hb.clone()));
        assert!(refusal_text(loader().map(|_loaded| ())).contains(HEARTBEAT_KEY_REFUSAL));
    }
    assert!(!refusal_text(check_reloadable(&env.paths.settings, &keys, &relay, None)).contains(HEARTBEAT_KEY_REFUSAL));
    Ok(())
}


#[test]
fn a_live_settings_reload_naming_the_heartbeat_file_as_a_key_file_is_refused_and_the_old_settings_stay() -> TestResult {
    let env = env_with_heartbeat()?;
    let hb = heartbeat_of(&env)?.to_path_buf();
    let runtime = runtime_of(&env, Limits::default())?;
    let before = current_config(&runtime.settings_engine).keys_file.clone();
    let text = fs::read_to_string(&env.paths.settings)?.replace(&env.keys.display().to_string(), &hb.display().to_string());
    replace_file(&env.paths.settings, &text)?;
    reload(&runtime.settings_engine);
    assert_eq!(current_config(&runtime.settings_engine).keys_file, before);
    Ok(())
}


static HELD: LazyLock<io::Result<std::net::TcpListener>> = LazyLock::new(held_listener);


pub fn bind_held_heartbeat(configured: SocketAddr) -> io::Result<std::net::TcpListener> {
    bind_held(&HELD, configured)
}


pub fn failing_bind(_configured: SocketAddr) -> io::Result<std::net::TcpListener> {
    Err(io::Error::from(io::ErrorKind::AddrInUse))
}


fn arguments(env: &Env, with_heartbeat: bool) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut list = vec![env.paths.settings.display().to_string(), env.paths.audit.display().to_string()];
    if with_heartbeat {
        list.push(heartbeat_of(env)?.display().to_string());
    }
    Ok(list)
}


fn run_with(args: Vec<String>, bind: BindFn, limits: Limits) -> (oneshot::Sender<()>, Serving) {
    let (stop, signal) = stop_signal();
    (
        stop,
        tokio::spawn(async move { run_from_args_with(&args, USER, signal, bind, limits).await }),
    )
}


#[tokio::test]
async fn the_production_entry_point_touches_while_serving_and_the_file_goes_stale_when_it_stops() -> TestResult {
    let held = HELD.as_ref().map_err(|error| error.to_string())?.local_addr()?;
    let env = env_for(&held.to_string(), Some("heartbeat"), "")?;
    let path = heartbeat_of(&env)?.to_path_buf();
    let (stop, serving) = run_with(arguments(&env, true)?, bind_held_heartbeat, small_period());
    wait_until(|| path.exists()).await;
    assert!(path.exists());
    make_old(&path)?;
    wait_until(|| is_fresh(&path)).await;
    assert!(is_fresh(&path));
    drop(stop);
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), serving).await???;
    make_old(&path)?;
    sleep(SMALL_PERIOD * IDLE_PERIODS).await;
    assert!(is_old(&path)?);
    Ok(())
}


#[tokio::test]
async fn a_bad_path_is_refused_before_the_bind_and_nothing_is_touched_before_a_listener_exists() -> TestResult {
    let env = env_for("127.0.0.1:21117", Some("heartbeat"), "")?;
    let path = heartbeat_of(&env)?.to_path_buf();
    let relative = vec![
        env.paths.settings.display().to_string(),
        env.paths.audit.display().to_string(),
        "relative".to_owned(),
    ];
    let (_stop, refused) = run_with(relative, failing_bind, small_period());
    assert!(matches!(
        timeout(Duration::from_secs(HANG_GUARD_SECONDS), refused).await??,
        Err(AppError::HeartbeatPath(_))
    ));
    let (_keep, failed) = run_with(arguments(&env, true)?, failing_bind, small_period());
    assert!(matches!(
        timeout(Duration::from_secs(HANG_GUARD_SECONDS), failed).await??,
        Err(AppError::Io(_))
    ));
    assert!(!path.exists());
    Ok(())
}


async fn serve_runtime(runtime: Runtime) -> Result<(SocketAddr, oneshot::Sender<()>, Serving), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (stop, signal) = stop_signal();
    Ok((address, stop, tokio::spawn(run_runtime(runtime, listener, signal))))
}


#[tokio::test]
async fn a_gate_with_no_usable_key_stays_stale_while_serving_and_resumes_with_a_key() -> TestResult {
    let env = env_with_heartbeat()?;
    let path = heartbeat_of(&env)?.to_path_buf();
    let current = unix_now();
    fs::write(&env.keys, relay_keys_text(current - DAY, current + DAY, true))?;
    let runtime = runtime_of(&env, small_period())?;
    let keys_engine = Arc::clone(&runtime.context.keys_engine);
    let (_address, stop, serving) = serve_runtime(runtime).await?;
    sleep(SMALL_PERIOD * IDLE_PERIODS).await;
    assert!(!path.exists());
    replace_file(&env.keys, &relay_keys_text(current - DAY, current + DAY, false))?;
    reload(&keys_engine);
    wait_until(|| path.exists()).await;
    assert!(path.exists());
    drop(stop);
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), serving).await???;
    Ok(())
}


const FLOOD_CAP: usize = 200_000;


#[tokio::test]
async fn a_flood_from_one_source_with_the_pools_full_never_keeps_the_tick_from_running() -> TestResult {
    let env = env_with_heartbeat()?;
    let path = heartbeat_of(&env)?.to_path_buf();
    let limits = Limits {
        max_handshakes: 1,
        max_handshakes_per_source: 1,
        max_pending: 1,
        max_pending_per_source: 1,
        max_sessions: 1,
        max_sessions_per_source: 1,
        ..small_period()
    };
    let runtime = runtime_of(&env, limits)?;
    let (address, stop, serving) = serve_runtime(runtime).await?;
    wait_until(|| path.exists()).await;
    let mut holders = Vec::new();
    for _round in 0..FLOOD_HOLDERS {
        holders.push(TcpStream::connect(address).await?);
    }
    make_old(&path)?;
    let done = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&done);
    let flooding = tokio::spawn(async move {
        let mut attempts = 0;
        while !flag.load(Ordering::SeqCst) && attempts < FLOOD_CAP {
            drop(TcpStream::connect(address).await);
            attempts += 1;
        }
    });
    wait_until(|| is_fresh(&path)).await;
    let fresh = is_fresh(&path);
    done.store(true, Ordering::SeqCst);
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), flooding).await??;
    assert!(fresh);
    drop(holders);
    drop(stop);
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), serving).await???;
    Ok(())
}
