use crate::common::gate::{frame_of, wait_until, HANG_GUARD_SECONDS};
use crate::common::types::TestResult;
use crate::common::{bind_held, claims, held_listener, host_ip, host_socket, relay_keys_text, signing_key, PEER, RELAY_SEED, TENANT};
use remote_desktop::app::{
    bind_nonblocking, check_allowlist, exit_code, invalid_settings, is_local_address, lock_audit, open_locked_log, open_runtime, parse_args,
    read_relay_key, read_settings, refuse_root, reload_context, run_from_args, run_from_args_with, run_runtime, serve_with, shared_audit,
    stop_signals, validate_settings, GateSettings, Paths,
};
use remote_desktop::error::AppError;
use remote_desktop::frame::{decode_request_relay, read_frame_async};
use remote_desktop::gate::settings_state;
use remote_desktop::gate::unix_now;
use remote_desktop::gate_model::Limits;
use remote_desktop::model::{RelayClaims, RequestRelay, Role};
use remote_desktop::sign::memory_signer;
use remote_desktop::token::issue_token;
use rustix::process::{getpid, kill_process, Signal};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::LazyLock;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;


const RELAY_KEY_TEXT: &str = "o40NYb9457qcHRoOv8DvAH9Em3IcvpSVhmh0UQcVncM=\n";


const UPSTREAM_PORT: u16 = 21127;


const DAY: u64 = 86_400;


const LIFETIME_SECONDS: u64 = 60;


const OVERSIZED_LINES: usize = 2_000;


const OVERSIZED_KEY: usize = 1_000;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const SECOND_NONCE: u8 = 2;


const PING_LENGTH: usize = 4;


const ROOT: u32 = 0;


const USER: u32 = 1000;


const UUID: &str = "tcp-uuid-0001";


fn settings_text(upstream: &str, tenant: &str, extra: &str) -> String {
    format!("listen: 127.0.0.1:21117\nupstream: {upstream}\ntenant: {tenant}\nkeys_file: KEYS\nrelay_public_key_file: KEYFILE\n{extra}")
}


struct Env {
    dir: TempDir,
    paths: Paths,
}


fn env_with(settings: &str) -> Result<Env, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let keys = dir.path().join("keys.yaml");
    let key_file = dir.path().join("relay.pub");
    let now = unix_now();
    fs::write(&keys, relay_keys_text(now - DAY, now + DAY, false))?;
    fs::write(&key_file, RELAY_KEY_TEXT)?;
    let text = settings
        .replace("KEYS", &keys.display().to_string())
        .replace("KEYFILE", &key_file.display().to_string());
    let settings_path = dir.path().join("gate.yaml");
    fs::write(&settings_path, text)?;
    let paths = Paths {
        settings: settings_path,
        audit: dir.path().join("audit.log"),
        heartbeat: None,
    };
    Ok(Env { dir, paths })
}


fn env() -> Result<Env, Box<dyn std::error::Error>> {
    env_with(&settings_text(&host_socket(UPSTREAM_PORT)?, TENANT, ""))
}


fn first_error(result: Result<(), AppError>) -> Result<AppError, Box<dyn std::error::Error>> {
    result.err().ok_or_else(|| "accepted".into())
}


fn token_at(now: u64, role: Role, session: u8, nonce: u8) -> Result<String, Box<dyn std::error::Error>> {
    let base = claims(session);
    let value = RelayClaims {
        role,
        viewer_subject: if role == Role::Viewer { "alice".to_owned() } else { String::new() },
        nonce: [nonce; remote_desktop::model::NONCE_LENGTH],
        not_before: now,
        expires_at: now + LIFETIME_SECONDS,
        session_until: now + LIFETIME_SECONDS,
        ..base
    };
    Ok(issue_token(&memory_signer(signing_key(RELAY_SEED)), &value)?)
}


fn frame_for(now: u64, role: Role, session: u8, nonce: u8) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(frame_of(RequestRelay {
        id: PEER.to_owned(),
        uuid: UUID.to_owned(),
        token: token_at(now, role, session, nonce)?,
        licence_key: "client-key".to_owned(),
        ..RequestRelay::default()
    }))
}


#[test]
fn arguments_root_and_exit_codes() -> TestResult {
    assert!(parse_args(&["a".to_owned(), "b".to_owned()]).is_ok());
    assert!(matches!(parse_args(&[]), Err(AppError::Usage)));
    assert!(matches!(refuse_root(ROOT), Err(AppError::Root)));
    assert!(refuse_root(USER).is_ok());
    assert_eq!(format!("{:?}", exit_code(Ok(()))), format!("{:?}", ExitCode::SUCCESS));
    assert_eq!(format!("{:?}", exit_code(Err(AppError::Usage))), format!("{:?}", ExitCode::FAILURE));
    Ok(())
}


#[test]
fn settings_are_read_once_through_the_ascii_allowlist_and_validated() -> TestResult {
    let good = env()?;
    let settings = read_settings(&good.paths.settings)?;
    validate_settings(&settings)?;
    assert_eq!(settings.tenant, TENANT);
    assert!(read_settings(&good.dir.path().join("missing.yaml")).is_err());
    let quoted = env_with(&settings_text(&host_socket(UPSTREAM_PORT)?, TENANT, "agent_keys_file: \"x\"\n"))?;
    assert!(read_settings(&quoted.paths.settings).is_err());
    let unknown = env_with(&settings_text(&host_socket(UPSTREAM_PORT)?, TENANT, "extra: 1\n"))?;
    assert!(read_settings(&unknown.paths.settings).is_err());
    let bad_address = env_with(&settings_text("not-an-address", TENANT, ""))?;
    assert!(read_settings(&bad_address.paths.settings).is_err());
    let oversized = env_with(&settings_text(&host_socket(UPSTREAM_PORT)?, TENANT, &"a: b\n".repeat(OVERSIZED_LINES)))?;
    assert!(read_settings(&oversized.paths.settings).is_err());
    assert!(check_allowlist(b"listen: x\n", "f").is_ok());
    assert!(check_allowlist(b"a\tb", "f").is_err());
    assert!(check_allowlist(b"&anchor", "f").is_err());
    Ok(())
}


#[test]
fn the_tokenless_setting_is_a_strict_boolean_that_defaults_to_off() -> TestResult {
    let upstream = host_socket(UPSTREAM_PORT)?;
    let absent = env()?;
    assert!(!read_settings(&absent.paths.settings)?.allow_tokenless_viewer);
    let allowed = env_with(&settings_text(&upstream, TENANT, "allow_tokenless_viewer: true\n"))?;
    let settings = read_settings(&allowed.paths.settings)?;
    assert!(settings.allow_tokenless_viewer);
    assert_eq!(settings_state(&settings).get("allow_tokenless_viewer").map(String::as_str), Some("true"));
    let refused = env_with(&settings_text(&upstream, TENANT, "allow_tokenless_viewer: yes please\n"))?;
    assert!(read_settings(&refused.paths.settings).is_err());
    let numeric = env_with(&settings_text(&upstream, TENANT, "allow_tokenless_viewer: 1\n"))?;
    assert!(read_settings(&numeric.paths.settings).is_err());
    Ok(())
}


#[test]
fn every_invalid_setting_is_named() -> TestResult {
    let good = env()?;
    let base: GateSettings = read_settings(&good.paths.settings)?;
    assert!(invalid_settings(&base).is_empty());
    let mut zero_listen = base.clone();
    zero_listen.listen.set_port(0);
    let mut multicast = base.clone();
    multicast.listen.set_ip("224.0.0.1".parse()?);
    let mut zero_upstream = base.clone();
    zero_upstream.upstream.set_port(0);
    let mut remote = base.clone();
    remote.upstream.set_ip("192.0.2.1".parse()?);
    let mut itself = base.clone();
    itself.listen.set_ip(itself.upstream.ip());
    itself.upstream.set_port(itself.listen.port());
    let mut wildcard = base.clone();
    wildcard.listen.set_ip("0.0.0.0".parse()?);
    wildcard.upstream.set_port(wildcard.listen.port());
    let mut tenant = base;
    tenant.tenant = "-x".to_owned();
    assert_eq!(invalid_settings(&zero_listen), vec!["listen"]);
    assert_eq!(invalid_settings(&multicast), vec!["listen"]);
    assert_eq!(invalid_settings(&zero_upstream), vec!["upstream"]);
    assert_eq!(invalid_settings(&remote), vec!["upstream"]);
    let mut loopback = remote.clone();
    loopback.upstream.set_ip("127.0.0.1".parse()?);
    assert_eq!(invalid_settings(&loopback), vec!["upstream"]);
    assert_eq!(invalid_settings(&itself), vec!["upstream is the gate itself"]);
    assert_eq!(invalid_settings(&wildcard), vec!["upstream is the gate itself"]);
    assert!(!is_local_address("127.0.0.1".parse()?));
    assert!(!is_local_address("::1".parse()?));
    assert!(!is_local_address("::ffff:127.0.0.1".parse()?));
    assert!(is_local_address(host_ip()?));
    assert!(!is_local_address("0.0.0.0".parse()?));
    assert!(!is_local_address("224.0.0.1".parse()?));
    assert!(!is_local_address("192.0.2.1".parse()?));
    assert_eq!(invalid_settings(&tenant), vec!["tenant"]);
    assert!(matches!(validate_settings(&tenant), Err(AppError::Invalid(_))));
    Ok(())
}


#[test]
fn the_relay_key_is_one_line_of_base64_characters() -> TestResult {
    let good = env()?;
    let path = good.dir.path().join("relay.pub");
    assert_eq!(read_relay_key(&path)?, RELAY_KEY_TEXT.trim_end());
    fs::write(&path, "\n")?;
    assert!(matches!(read_relay_key(&path), Err(AppError::RelayKey)));
    fs::write(&path, "two words")?;
    assert!(matches!(read_relay_key(&path), Err(AppError::RelayKey)));
    fs::write(&path, NOT_UTF8)?;
    assert!(matches!(read_relay_key(&path), Err(AppError::RelayKey)));
    fs::write(&path, "a".repeat(OVERSIZED_KEY))?;
    assert!(matches!(read_relay_key(&path), Err(AppError::Config(_))));
    assert!(matches!(read_relay_key(&good.dir.path().join("absent")), Err(AppError::Config(_))));
    Ok(())
}


#[test]
fn the_audit_log_has_one_writer_and_shared_audit_appends_declared_keys() -> TestResult {
    let good = env()?;
    let (log, held) = open_locked_log(&good.paths.audit, lock_audit)?;
    assert!(matches!(open_locked_log(&good.paths.audit, lock_audit), Err(AppError::AuditLocked(_))));
    assert!(lock_audit(&held).is_ok());
    assert!(matches!(open_locked_log(good.dir.path(), lock_audit), Err(AppError::Audit(_))));
    let shared = shared_audit(&std::sync::Arc::new(log));
    let context = reload_context(Path::new("keys.yaml"));
    let entry = core_audit::model::NewEntry {
        timestamp: time::OffsetDateTime::now_utc(),
        actor: core_audit::model::Actor {
            kind: core_audit::model::ActorKind::System,
            id: context.actor_id.clone(),
        },
        tenant: context.tenant.clone(),
        module: context.module.clone(),
        action: "remote_desktop.relay.test".to_owned(),
        target: context.target.clone(),
        outcome: core_audit::model::Outcome::Success,
        request_id: context.origin.clone(),
        justification: None,
        parameters: [("count".to_owned(), "1".to_owned()), ("secret".to_owned(), "hidden-value".to_owned())]
            .into_iter()
            .collect(),
    };
    shared(entry)?;
    let text = fs::read_to_string(&good.paths.audit)?;
    assert!(text.contains("remote_desktop.relay.test") && !text.contains("hidden-value"));
    Ok(())
}


#[test]
fn open_runtime_refuses_each_bad_input() -> TestResult {
    let invalid = env_with(&settings_text(&host_socket(UPSTREAM_PORT)?, "-x", ""))?;
    assert!(matches!(
        first_error(open_runtime(&invalid.paths, Limits::default(), bind_nonblocking).map(|_| ())),
        Ok(AppError::Invalid(_))
    ));
    let no_key = env()?;
    fs::remove_file(no_key.dir.path().join("relay.pub"))?;
    assert!(matches!(
        first_error(open_runtime(&no_key.paths, Limits::default(), bind_nonblocking).map(|_| ())),
        Ok(AppError::Config(_))
    ));
    let bad_keys = env()?;
    fs::write(bad_keys.dir.path().join("keys.yaml"), "keys: nope\n")?;
    assert!(matches!(
        first_error(open_runtime(&bad_keys.paths, Limits::default(), bind_nonblocking).map(|_| ())),
        Ok(AppError::Config(_))
    ));
    let good = env()?;
    let (_runtime, settings) = open_runtime(&good.paths, Limits::default(), bind_nonblocking)?;
    assert_eq!(settings.tenant, TENANT);
    assert!(matches!(
        first_error(open_runtime(&good.paths, Limits::default(), bind_nonblocking).map(|_| ())),
        Ok(AppError::AuditLocked(_))
    ));
    let no_settings = env()?;
    fs::remove_file(&no_settings.paths.settings)?;
    assert!(matches!(
        first_error(open_runtime(&no_settings.paths, Limits::default(), bind_nonblocking).map(|_| ())),
        Ok(AppError::Config(_))
    ));
    Ok(())
}


#[tokio::test]
async fn a_viewer_and_a_device_over_real_sockets_reach_a_fake_hbbr_through_the_gate() -> TestResult {
    let hbbr = TcpListener::bind((host_ip()?, 0)).await?;
    let good = env_with(&settings_text(&hbbr.local_addr()?.to_string(), TENANT, ""))?;
    let (runtime, _settings) = open_runtime(&good.paths, Limits::default(), bind_nonblocking)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let gate_address = listener.local_addr()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(run_runtime(
        runtime,
        listener,
        Box::pin(async move {
            drop(stopped.await);
        }),
    ));
    let issued_at = unix_now();
    let mut viewer = TcpStream::connect(gate_address).await?;
    viewer.write_all(&frame_for(issued_at, Role::Viewer, 1, 1)?).await?;
    let mut device = TcpStream::connect(gate_address).await?;
    device.write_all(&frame_for(issued_at, Role::Device, 1, SECOND_NONCE)?).await?;
    let (mut first, _) = timeout(Duration::from_secs(HANG_GUARD_SECONDS), hbbr.accept()).await??;
    let (_second, _) = timeout(Duration::from_secs(HANG_GUARD_SECONDS), hbbr.accept()).await??;
    viewer.write_all(b"ping").await?;
    let forwarded = decode_request_relay(&read_frame_async(&mut first).await?)?;
    assert_eq!(forwarded.licence_key, RELAY_KEY_TEXT.trim_end());
    let mut received = [u8::MIN; PING_LENGTH];
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), first.read_exact(&mut received)).await??;
    assert_eq!(&received, b"ping");
    drop(viewer);
    drop(stop);
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), serving).await???;
    Ok(())
}


static RUNNING_HELD: LazyLock<std::io::Result<std::net::TcpListener>> = LazyLock::new(held_listener);


pub fn bind_running_held(configured: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    bind_held(&RUNNING_HELD, configured)
}


#[tokio::test]
async fn run_from_args_refuses_root_usage_and_a_busy_port_then_runs_until_stopped() -> TestResult {
    let (_keep, never) = oneshot::channel::<()>();
    let pending = || -> remote_desktop::types::ShutdownSignal { Box::pin(std::future::pending()) };
    assert!(matches!(run_from_args(&[], ROOT, pending()).await, Err(AppError::Root)));
    assert!(matches!(run_from_args(&[], USER, pending()).await, Err(AppError::Usage)));
    drop(never);
    let held = TcpListener::bind("127.0.0.1:0").await?;
    let busy_port = held.local_addr()?.port();
    let busy = env_with(&settings_text(&host_socket(UPSTREAM_PORT)?, TENANT, "").replace("21117", &busy_port.to_string()))?;
    let args = [busy.paths.settings.display().to_string(), busy.paths.audit.display().to_string()];
    assert!(matches!(
        timeout(Duration::from_secs(HANG_GUARD_SECONDS), run_from_args(&args, USER, pending())).await?,
        Err(AppError::Io(_))
    ));
    let held_address = RUNNING_HELD.as_ref().map_err(|error| error.to_string())?.local_addr()?;
    let running = env_with(&settings_text(&host_socket(UPSTREAM_PORT)?, TENANT, "").replace("127.0.0.1:21117", &held_address.to_string()))?;
    let run_args = [running.paths.settings.display().to_string(), running.paths.audit.display().to_string()];
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(async move {
        run_from_args_with(
            &run_args,
            USER,
            Box::pin(async move {
                drop(stopped.await);
            }),
            bind_running_held,
            Limits::default(),
        )
        .await
    });
    drop(stop);
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), serving).await???;
    Ok(())
}


#[cfg(target_os = "linux")]
#[tokio::test]
async fn run_from_args_binds_exactly_the_configured_address_not_the_wildcard() -> TestResult {
    let held = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = held.local_addr()?.port();
    let configured: SocketAddr = format!("127.0.0.2:{port}").parse()?;
    let env = env_with(&settings_text(&host_socket(UPSTREAM_PORT)?, TENANT, "").replace("127.0.0.1:21117", &configured.to_string()))?;
    let args = [env.paths.settings.display().to_string(), env.paths.audit.display().to_string()];
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(async move {
        run_from_args(
            &args,
            USER,
            Box::pin(async move {
                drop(stopped.await);
            }),
        )
        .await
    });
    wait_until(|| serving.is_finished() || std::net::TcpStream::connect(configured).is_ok()).await;
    assert!(!serving.is_finished());
    assert!(std::net::TcpStream::connect(configured).is_ok());
    drop(stop);
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), serving).await???;
    drop(held);
    Ok(())
}


#[tokio::test]
async fn stop_signals_complete_on_term_and_on_int() -> TestResult {
    let on_term = stop_signals()?;
    kill_process(getpid(), Signal::TERM)?;
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), on_term).await?;
    let on_int = stop_signals()?;
    kill_process(getpid(), Signal::INT)?;
    timeout(Duration::from_secs(HANG_GUARD_SECONDS), on_int).await?;
    Ok(())
}


#[test]
fn the_binary_refuses_a_missing_argument_list() -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_ostyr-rd-gate")).output()?;
    assert!(!output.status.success());
    Ok(())
}


#[test]
fn bind_nonblocking_binds_exactly_the_address_and_refuses_a_held_one() -> TestResult {
    let address = SocketAddr::new(host_ip()?, 0);
    let listener = bind_nonblocking(address)?;
    assert_eq!(listener.local_addr()?.ip(), address.ip());
    assert_ne!(listener.local_addr()?.port(), 0);
    let held = listener.local_addr()?;
    assert_eq!(
        bind_nonblocking(held).err().map(|error| error.kind()),
        Some(std::io::ErrorKind::AddrInUse)
    );
    Ok(())
}


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


const REFUSAL: &str = "worker thread refused";


fn refusing(workers: usize) -> std::io::Result<tokio::runtime::Runtime> {
    Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, format!("{REFUSAL} {workers}")))
}


struct FailingWriter;


impl std::io::Write for FailingWriter {
    fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("stderr closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[test]
fn a_refused_worker_is_a_named_line_and_a_failure_exit() -> TestResult {
    let mut out = Vec::new();
    let code = serve_with(Vec::new(), refusing, &mut out);
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    let text = String::from_utf8(out)?;
    assert!(text.contains("the runtime could not start its workers"));
    assert!(text.contains(REFUSAL));
    let error = AppError::Runtime(std::io::Error::other("cause"));
    assert_eq!(std::error::Error::source(&error).map(ToString::to_string).as_deref(), Some("cause"));
    Ok(())
}


#[test]
fn an_unwritable_report_still_exits_with_failure() -> TestResult {
    LazyLock::force(&ANCHOR);
    let listening = tracing_subscriber::fmt().with_writer(std::io::sink).finish();
    let code = tracing::subscriber::with_default(listening, || serve_with(Vec::new(), refusing, &mut FailingWriter));
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    Ok(())
}


#[test]
fn a_built_runtime_runs_the_gate_and_writes_nothing() -> TestResult {
    let mut out = Vec::new();
    let code = serve_with(Vec::new(), core_config::main_helpers::checked_multi_thread_runtime, &mut out);
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    assert!(out.is_empty());
    Ok(())
}
