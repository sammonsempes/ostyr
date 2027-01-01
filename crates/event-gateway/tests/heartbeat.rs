#![cfg(unix)]
mod common;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::model::Identity;
use agent_channel::proto::EventBatch;
use agent_channel::server_app::ServerFile;
use common::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::heartbeat::{HeartbeatError, HeartbeatState, HEARTBEAT_PERIOD_SECONDS};
use core_config::reload::{reload, ReloadContext, ReloadEngine, ReloadOutcome};
use event_gateway::error::GatewayError;
use event_gateway::heartbeat::{
    check_nats, gateway_tick, log_health, on_tick, prepare_heartbeat, protected_files, spawn_check, tick_state, touch_if, window_verdict,
};
use event_gateway::model::{Gateway, GatewayFile, GatewaySettings, TickState};
use event_gateway::publish::publish_batch;
use event_gateway::session::new_gateway;
use event_gateway::settings::{check_heartbeat_clash, open_settings_guarding};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Stub};
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::TcpListener;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::{tempdir, TempDir};
use tokio::time::sleep;
use tracing::dispatcher::DefaultGuard;
use tracing::subscriber::set_default;
use tracing::Dispatch;


const POLLS: usize = 2000;


const POLL_MS: u64 = 5;


const STILL_POLLS: usize = 60;


const OTHER_USER: u32 = 65534;


const PRIVATE_MODE: u32 = 0o600;


const RELOADS_AUDITED: usize = 4;


const SECOND_BATCH: u64 = 2;


const THIRD_BATCH: u64 = 3;


const FOURTH_BATCH: u64 = 4;


const FIFTH_BATCH: u64 = 5;


const TWO_ATTEMPTS: u64 = 2;


const KEY_TEXT: &str = "KEY-BYTES-MARKER";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn capture() -> (Capture, DefaultGuard) {
    LazyLock::force(&ANCHOR);
    let kept = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = kept.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (kept, set_default(subscriber))
}


fn taken(kept: &Capture) -> Result<String, Box<dyn Error + Send + Sync>> {
    let bytes = std::mem::take(&mut *kept.0.lock().map_err(|error| error.to_string())?);
    Ok(String::from_utf8(bytes)?)
}


struct Setup {
    dir: TempDir,
    server_path: PathBuf,
    gateway_path: PathBuf,
    server: ServerFile,
    gateway: GatewayFile,
}


fn private(path: &Path, text: &str) -> io::Result<()> {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_MODE))
}


fn setup(settings: &str, heartbeat: &str) -> Result<Setup, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let base = dir.path();
    let server_path = base.join("server.yaml");
    let gateway_path = base.join("gateway.yaml");
    private(&server_path, "")?;
    private(&gateway_path, settings)?;
    private(&base.join("server.key"), KEY_TEXT)?;
    private(&base.join("revoked.yaml"), "")?;
    private(&base.join("server-audit.log"), "")?;
    private(&base.join("channel.yaml"), "")?;
    let server = ServerFile {
        listen: "127.0.0.1:0".to_owned(),
        relay_listen: None,
        device_ca: None,
        agent_ca: base.join("ca.pem"),
        certificate: base.join("server.crt"),
        key: base.join("server.key"),
        revocation_file: base.join("revoked.yaml"),
        settings_file: base.join("channel.yaml"),
        audit_file: base.join("server-audit.log"),
        events_file: base.join("events.log"),
        commands_dir: base.join("commands"),
    };
    let gateway = GatewayFile {
        settings_file: gateway_path.clone(),
        audit_file: base.join("gateway-audit.log"),
        heartbeat_file: Some(base.join(heartbeat)),
    };
    Ok(Setup {
        dir,
        server_path,
        gateway_path,
        server,
        gateway,
    })
}


fn prepare(setup: &Setup) -> Result<(), GatewayError> {
    prepare_heartbeat(&setup.server_path, &setup.gateway_path, &setup.server, &setup.gateway)
}


fn heartbeat_of(setup: &Setup) -> Result<PathBuf, Box<dyn Error + Send + Sync>> {
    Ok(setup.gateway.heartbeat_file.clone().ok_or("no heartbeat file")?)
}


#[test]
fn without_a_heartbeat_file_nothing_is_checked() -> TestResult {
    let mut fixture = setup("{}\n", "hb")?;
    fixture.gateway.heartbeat_file = None;
    assert!(prepare(&fixture).is_ok());
    assert!(!fixture.dir.path().join("hb").exists());
    Ok(())
}


#[test]
fn a_clean_start_removes_nothing_and_creates_nothing() -> TestResult {
    let fixture = setup("{}\n", "hb")?;
    assert!(prepare(&fixture).is_ok());
    assert!(!heartbeat_of(&fixture)?.exists());
    Ok(())
}


#[test]
fn a_stale_empty_heartbeat_and_a_symlink_are_removed_and_the_target_is_untouched() -> TestResult {
    let fixture = setup("{}\n", "hb")?;
    let path = heartbeat_of(&fixture)?;
    private(&path, "")?;
    assert!(prepare(&fixture).is_ok());
    assert!(!path.exists());
    symlink(fixture.dir.path().join("server.key"), &path)?;
    assert!(prepare(&fixture).is_ok());
    assert!(path.symlink_metadata().is_err());
    assert_eq!(fs::read_to_string(fixture.dir.path().join("server.key"))?, KEY_TEXT);
    Ok(())
}


#[test]
fn a_stale_fifo_is_removed_without_blocking() -> TestResult {
    let fixture = setup("{}\n", "hb")?;
    let path = heartbeat_of(&fixture)?;
    assert!(Command::new("mkfifo").arg(&path).status()?.success());
    assert!(prepare(&fixture).is_ok());
    assert!(path.symlink_metadata().is_err());
    Ok(())
}


fn linked_to(name: &str) -> TestResult {
    let fixture = setup("{}\n", "hb")?;
    let path = heartbeat_of(&fixture)?;
    let original = fixture.dir.path().join(name);
    let before = fs::read(&original)?;
    fs::hard_link(&original, &path)?;
    assert!(matches!(prepare(&fixture), Err(GatewayError::Heartbeat(HeartbeatError::Shared))));
    assert_eq!(fs::read(&original)?, before);
    assert!(path.exists());
    assert!(original.exists());
    Ok(())
}


#[test]
fn a_hard_link_to_the_key_the_revocation_file_or_the_audit_file_is_refused_and_the_file_untouched() -> TestResult {
    linked_to("server.key")?;
    linked_to("revoked.yaml")?;
    linked_to("server-audit.log")?;
    linked_to("channel.yaml")?;
    linked_to("server.yaml")
}


#[test]
fn a_non_empty_file_and_a_foreign_owner_are_refused_and_kept() -> TestResult {
    let fixture = setup("{}\n", "hb")?;
    let path = heartbeat_of(&fixture)?;
    private(&path, "data")?;
    assert!(matches!(prepare(&fixture), Err(GatewayError::Heartbeat(HeartbeatError::NotEmpty))));
    assert_eq!(fs::read_to_string(&path)?, "data");
    fs::remove_file(&path)?;
    private(&path, "")?;
    chown(&path, Some(OTHER_USER), None)?;
    assert!(matches!(prepare(&fixture), Err(GatewayError::Heartbeat(HeartbeatError::Owner))));
    assert!(path.exists());
    Ok(())
}


#[test]
fn an_aliased_parent_directory_is_refused_and_nothing_behind_it_is_removed() -> TestResult {
    let fixture = setup("{}\n", "alias/hb")?;
    let real = fixture.dir.path().join("real");
    fs::create_dir(&real)?;
    private(&real.join("hb"), "")?;
    symlink(&real, fixture.dir.path().join("alias"))?;
    assert!(matches!(prepare(&fixture), Err(GatewayError::Heartbeat(_))));
    assert!(real.join("hb").exists());
    Ok(())
}


#[test]
fn a_heartbeat_path_that_names_a_file_of_the_service_or_sits_below_commands_dir_is_refused() -> TestResult {
    let fixture = setup("{}\n", "hb")?;
    let names = [
        "gateway.yaml",
        "server.yaml",
        "server.key",
        "revoked.yaml",
        "server-audit.log",
        "channel.yaml",
        "gateway-audit.log",
        "events.log",
    ];
    names.iter().try_for_each(|name| {
        let changed = GatewayFile {
            heartbeat_file: Some(fixture.dir.path().join(name)),
            ..fixture.gateway.clone()
        };
        let outcome = prepare_heartbeat(&fixture.server_path, &fixture.gateway_path, &fixture.server, &changed);
        if matches!(outcome, Err(GatewayError::HeartbeatSetting(_))) {
            Ok(())
        } else {
            Err(format!("{name} was not refused"))
        }
    })?;
    let below = GatewayFile {
        heartbeat_file: Some(fixture.server.commands_dir.join("agent").join("hb")),
        ..fixture.gateway.clone()
    };
    let outcome = prepare_heartbeat(&fixture.server_path, &fixture.gateway_path, &fixture.server, &below);
    assert!(matches!(outcome, Err(GatewayError::HeartbeatSetting(reason)) if reason.contains("commands_dir")));
    let relative = GatewayFile {
        heartbeat_file: Some(PathBuf::from("hb")),
        ..fixture.gateway.clone()
    };
    assert!(matches!(
        prepare_heartbeat(&fixture.server_path, &fixture.gateway_path, &fixture.server, &relative),
        Err(GatewayError::HeartbeatSetting(_))
    ));
    Ok(())
}


#[test]
fn the_nats_files_and_the_device_ca_are_protected_too() -> TestResult {
    let mut fixture = setup(
        "nats_ca_file: /srv/nats-ca.pem\nnats_credentials_file: /srv/nats.creds\nnats_user: gateway\nnats_password_file: /srv/nats.pw\n",
        "hb",
    )?;
    fixture.server.device_ca = Some(PathBuf::from("/srv/device-ca.pem"));
    let settings = GatewaySettings {
        nats_ca_file: Some(PathBuf::from("/srv/nats-ca.pem")),
        nats_credentials_file: Some(PathBuf::from("/srv/nats.creds")),
        nats_password_file: Some(PathBuf::from("/srv/nats.pw")),
        ..GatewaySettings::default()
    };
    let protected = protected_files(&fixture.server_path, &fixture.server, &fixture.gateway, &settings);
    for name in ["/srv/nats-ca.pem", "/srv/nats.creds", "/srv/nats.pw", "/srv/device-ca.pem"] {
        assert!(protected.contains(&Path::new(name)), "{name} is not protected");
        let changed = GatewayFile {
            heartbeat_file: Some(PathBuf::from(name)),
            ..fixture.gateway.clone()
        };
        let outcome = prepare_heartbeat(&fixture.server_path, &fixture.gateway_path, &fixture.server, &changed);
        assert!(matches!(outcome, Err(GatewayError::HeartbeatSetting(_))), "{name} was not refused");
    }
    Ok(())
}


#[test]
fn an_unreadable_gateway_settings_file_stops_the_check() -> TestResult {
    let fixture = setup("{}\n", "hb")?;
    fs::remove_file(&fixture.gateway_path)?;
    assert!(matches!(prepare(&fixture), Err(GatewayError::Config(_))));
    Ok(())
}


#[test]
fn a_reload_naming_the_heartbeat_file_as_a_nats_file_is_refused_and_audited() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    let heartbeat = dir.path().join("hb");
    private(&path, "{}\n")?;
    let entries = Arc::new(std::sync::Mutex::new(Vec::<NewEntry>::new()));
    let kept = Arc::clone(&entries);
    let log = genesis_log(io::sink());
    let engine = open_settings_guarding(
        path.clone(),
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> {
            kept.lock().map_err(|_| AuditError::LogPoisoned)?.push(entry.clone());
            append(&log, entry)
        }),
        ReloadContext {
            actor_id: "test".to_owned(),
            tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
            module: "event-gateway".to_owned(),
            target: path.display().to_string(),
            origin: "test".to_owned(),
        },
        Some(heartbeat.clone()),
    )?;
    for field in ["nats_ca_file", "nats_credentials_file", "nats_password_file"] {
        let user = if field == "nats_password_file" { "nats_user: gateway\n" } else { "" };
        fs::write(&path, format!("{field}: {}\n{user}", heartbeat.display()))?;
        assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }), "{field} was accepted");
    }
    fs::write(&path, "nats_ca_file: /srv/other.pem\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(entries.lock().map_err(|error| error.to_string())?.len(), RELOADS_AUDITED);
    Ok(())
}


#[test]
fn the_clash_check_names_the_field() -> TestResult {
    let same = PathBuf::from("/run/hb");
    let settings = GatewaySettings {
        nats_ca_file: Some(same.clone()),
        ..GatewaySettings::default()
    };
    assert!(check_heartbeat_clash(&settings, Some(&same)).is_err());
    assert!(check_heartbeat_clash(&settings, Some(Path::new("/run/other"))).is_ok());
    assert!(check_heartbeat_clash(&settings, None).is_ok());
    assert!(check_heartbeat_clash(&GatewaySettings::default(), None).is_ok());
    Ok(())
}


#[test]
fn the_window_verdict_follows_the_confirmations_and_keeps_the_previous_verdict_without_attempts() -> TestResult {
    assert!(window_verdict(1, 1, false));
    assert!(window_verdict(0, 1, false));
    assert!(!window_verdict(1, 0, true));
    assert!(window_verdict(0, 0, true));
    assert!(!window_verdict(0, 0, false));
    Ok(())
}


#[test]
fn health_changes_are_logged_once_and_never_panic() -> TestResult {
    let (kept, _guard) = capture();
    log_health(false, true, true, true);
    log_health(true, false, false, true);
    log_health(true, true, true, true);
    log_health(false, false, false, false);
    let logs = taken(&kept)?;
    let lines = logs.lines().collect::<Vec<_>>();
    let [resumed, paused] = lines.as_slice() else {
        Err(format!("expected one line per change: {logs}"))?
    };
    assert!(resumed.contains(" INFO ") && resumed.contains("heartbeat resumed"), "{resumed}");
    assert!(paused.contains(" WARN ") && paused.contains("heartbeat paused"), "{paused}");
    assert!(paused.contains("nats_ok=false") && paused.contains("window_reached=true"), "{paused}");
    Ok(())
}


#[test]
fn the_touch_happens_only_when_healthy() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("hb");
    assert_eq!(touch_if(&path, false, HeartbeatState::default()), HeartbeatState::default());
    assert!(!path.exists());
    assert!(!touch_if(&path, true, HeartbeatState::default()).failing);
    assert!(path.exists());
    Ok(())
}


fn identity() -> Identity {
    Identity {
        tenant: "tenant-a".to_owned(),
        agent_id: "agent-1".to_owned(),
    }
}


fn batch(sequence: u64, lines: &[&str]) -> EventBatch {
    EventBatch {
        sequence,
        ecs_json: lines.join("\n").into_bytes(),
        tenant: String::new(),
        agent_id: String::new(),
    }
}


struct Rig {
    _dir: TempDir,
    path: PathBuf,
    engine: Arc<ReloadEngine<GatewaySettings>>,
    gateway: Arc<Gateway>,
}


fn rig(url_port: u16, extra: &str) -> Result<Rig, Box<dyn Error + Send + Sync>> {
    let dir = tempdir()?;
    let path = dir.path().join("gateway.yaml");
    fs::write(
        &path,
        format!("nats_url: \"nats://127.0.0.1:{url_port}\"\npublish_timeout_ms: 20000\n{extra}"),
    )?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings_guarding(
        path.clone(),
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) }),
        ReloadContext {
            actor_id: "test".to_owned(),
            tenant: core_audit::tenant::PLATFORM_TENANT.to_owned(),
            module: "event-gateway".to_owned(),
            target: path.display().to_string(),
            origin: "test".to_owned(),
        },
        None,
    )?);
    let gateway = Arc::new(new_gateway(Arc::clone(&engine)));
    Ok(Rig {
        _dir: dir,
        path,
        engine,
        gateway,
    })
}


fn started(extra: &str) -> Result<(Stub, Rig), Box<dyn Error + Send + Sync>> {
    let stub = start_stub(None, |_| ())?;
    let rig = rig(stub.port, extra)?;
    Ok((stub, rig))
}


fn dead_port() -> Result<(TcpListener, u16), Box<dyn Error + Send + Sync>> {
    let socket = TcpListener::bind("127.0.0.1:0")?;
    let port = socket.local_addr()?.port();
    Ok((socket, port))
}


async fn settled(state: &TickState) -> TestResult {
    for _ in 0..POLLS {
        if state.check_running.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(POLL_MS)).await;
        }
    }
    if state.check_running.load(Ordering::SeqCst) {
        Err("the check did not finish".into())
    } else {
        Ok(())
    }
}


fn modified(path: &Path) -> Result<SystemTime, Box<dyn Error + Send + Sync>> {
    Ok(fs::metadata(path)?.modified()?)
}


fn age_to_epoch(path: &Path) -> TestResult {
    Ok(File::options().write(true).open(path)?.set_modified(UNIX_EPOCH)?)
}


#[tokio::test]
async fn the_file_is_touched_from_the_second_tick_only_while_nats_answers_and_the_window_was_confirmed() -> TestResult {
    let (_stub, rig) = started("")?;
    let dir = tempdir()?;
    let path = dir.path().join("hb");
    let mut state = tick_state(Arc::clone(&rig.gateway), path.clone());
    on_tick(&mut state);
    assert!(!path.exists());
    settled(&state).await?;
    on_tick(&mut state);
    assert!(path.exists());
    assert!(state.healthy);
    settled(&state).await?;
    age_to_epoch(&path)?;
    rig.gateway.window_attempted.store(1, Ordering::SeqCst);
    on_tick(&mut state);
    assert_eq!(modified(&path)?, UNIX_EPOCH);
    assert!(!state.reached);
    settled(&state).await?;
    on_tick(&mut state);
    assert_eq!(modified(&path)?, UNIX_EPOCH);
    settled(&state).await?;
    rig.gateway.window_attempted.store(1, Ordering::SeqCst);
    rig.gateway.window_confirmed.store(1, Ordering::SeqCst);
    on_tick(&mut state);
    assert_ne!(modified(&path)?, UNIX_EPOCH);
    assert!(state.reached);
    settled(&state).await?;
    assert_eq!(rig.gateway.window_attempted.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn a_down_nats_server_never_touches_and_a_recovered_one_does() -> TestResult {
    let stub = start_stub(None, |_| ())?;
    let (_held, port) = dead_port()?;
    let rig = rig(port, "backoff_initial_ms: 1\nbackoff_max_ms: 1\nconnect_timeout_ms: 500\n")?;
    let dir = tempdir()?;
    let path = dir.path().join("hb");
    let mut state = tick_state(Arc::clone(&rig.gateway), path.clone());
    on_tick(&mut state);
    settled(&state).await?;
    on_tick(&mut state);
    settled(&state).await?;
    on_tick(&mut state);
    assert!(!path.exists());
    assert!(!state.healthy);
    fs::write(
        &rig.path,
        format!("nats_url: \"nats://127.0.0.1:{}\"\nbackoff_initial_ms: 1\nbackoff_max_ms: 1\n", stub.port),
    )?;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    settled(&state).await?;
    for _ in 0..POLLS {
        on_tick(&mut state);
        settled(&state).await?;
        if !path.exists() {
            sleep(Duration::from_millis(POLL_MS)).await;
        }
    }
    assert!(path.exists());
    Ok(())
}


#[tokio::test]
async fn the_last_check_is_read_once_and_a_check_in_flight_leaves_no_touch() -> TestResult {
    let (_stub, rig) = started("")?;
    let dir = tempdir()?;
    let path = dir.path().join("hb");
    let mut state = tick_state(Arc::clone(&rig.gateway), path.clone());
    state.check_running.store(true, Ordering::SeqCst);
    on_tick(&mut state);
    assert!(!path.exists());
    state.check_result.store(true, Ordering::SeqCst);
    on_tick(&mut state);
    assert!(path.exists());
    assert!(!state.check_result.load(Ordering::SeqCst));
    fs::remove_file(&path)?;
    on_tick(&mut state);
    assert!(!path.exists());
    for _ in 0..STILL_POLLS {
        assert!(state.check_running.load(Ordering::SeqCst));
        sleep(Duration::from_millis(POLL_MS)).await;
    }
    Ok(())
}


#[tokio::test]
async fn a_finished_check_releases_its_place_and_a_second_one_can_start() -> TestResult {
    let (_stub, rig) = started("")?;
    let state = tick_state(Arc::clone(&rig.gateway), PathBuf::from("/nonexistent/hb"));
    spawn_check(&state);
    assert!(state.check_running.load(Ordering::SeqCst));
    settled(&state).await?;
    assert!(state.check_result.load(Ordering::SeqCst));
    spawn_check(&state);
    settled(&state).await?;
    Ok(())
}


#[tokio::test]
async fn a_touch_that_fails_is_counted_and_never_stops_the_tick() -> TestResult {
    let (_stub, rig) = started("")?;
    let mut state = tick_state(Arc::clone(&rig.gateway), PathBuf::from("/nonexistent-dir/hb"));
    state.check_running.store(true, Ordering::SeqCst);
    state.check_result.store(true, Ordering::SeqCst);
    on_tick(&mut state);
    assert!(state.beat.failing);
    assert_eq!(state.beat.failures, 1);
    Ok(())
}


#[tokio::test]
async fn the_gateway_tick_runs_every_heartbeat_period_and_its_callback_returns() -> TestResult {
    let (_stub, rig) = started("")?;
    let mut tick = gateway_tick(Arc::clone(&rig.gateway), PathBuf::from("/nonexistent-dir/hb"));
    assert_eq!(tick.period, Duration::from_secs(HEARTBEAT_PERIOD_SECONDS));
    (tick.on_tick)();
    Ok(())
}


#[tokio::test]
async fn the_connection_check_is_true_only_for_a_connected_client() -> TestResult {
    let (_stub, rig) = started("")?;
    assert!(check_nats(&rig.gateway).await);
    let (_held, port) = dead_port()?;
    let down = self::rig(port, "backoff_initial_ms: 600000\nbackoff_max_ms: 600000\nconnect_timeout_ms: 500\n")?;
    assert!(!check_nats(&down.gateway).await);
    assert!(!check_nats(&down.gateway).await);
    Ok(())
}


#[tokio::test]
async fn confirmed_batches_and_failed_ones_are_counted_and_refusals_before_the_publish_are_not() -> TestResult {
    let (stub, rig) = started("max_events_per_batch: 2\n")?;
    let gateway = &rig.gateway;
    publish_batch(gateway, &identity(), &batch(1, &["{\"a\":1}"])).await?;
    assert_eq!(
        (
            gateway.window_attempted.load(Ordering::SeqCst),
            gateway.window_confirmed.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    publish_batch(gateway, &identity(), &batch(SECOND_BATCH, &["not json", "[1]"])).await?;
    assert_eq!(
        (
            gateway.window_attempted.load(Ordering::SeqCst),
            gateway.window_confirmed.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    assert!(publish_batch(gateway, &identity(), &batch(THIRD_BATCH, &["{}", "{}", "{}"]))
        .await
        .is_err());
    assert!(publish_batch(
        gateway,
        &Identity {
            tenant: "-x".to_owned(),
            agent_id: "a".to_owned()
        },
        &batch(FOURTH_BATCH, &["{}"])
    )
    .await
    .is_err());
    assert_eq!(
        (
            gateway.window_attempted.load(Ordering::SeqCst),
            gateway.window_confirmed.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    lock(&stub.hub).fail_publish = true;
    assert!(publish_batch(gateway, &identity(), &batch(FIFTH_BATCH, &["{\"a\":1}"])).await.is_err());
    assert_eq!(
        (
            gateway.window_attempted.load(Ordering::SeqCst),
            gateway.window_confirmed.load(Ordering::SeqCst)
        ),
        (TWO_ATTEMPTS, 1)
    );
    Ok(())
}


#[tokio::test]
async fn a_published_event_reaches_the_stub_with_its_subject_header_and_payload() -> TestResult {
    let (stub, rig) = started("")?;
    publish_batch(&rig.gateway, &identity(), &batch(1, &["{\"a\":1}"])).await?;
    let seen = lock(&stub.hub)
        .published
        .iter()
        .all(|message| message.subject == "events.tenant-a" && message.headers.contains("Nats-Msg-Id") && !message.payload.is_empty());
    assert!(seen);
    Ok(())
}


#[tokio::test]
async fn a_connection_the_server_closed_is_replaced_by_the_next_check() -> TestResult {
    let (stub, rig) = started("")?;
    assert!(check_nats(&rig.gateway).await);
    wait_until(&stub, |state| state.connections > 0)?;
    kill_connections(&stub);
    let mut recovered = false;
    for _ in 0..POLLS {
        recovered = recovered || check_nats(&rig.gateway).await;
        if !recovered {
            sleep(Duration::from_millis(POLL_MS)).await;
        }
    }
    assert!(recovered);
    Ok(())
}
