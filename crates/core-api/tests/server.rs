#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/types.rs"]
mod types;


use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{from_fn, Next};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use core_api::config::MAX_WINDOW_SECONDS;
use core_api::error::StartupError;
use core_api::example::example_document;
use core_api::middleware::rate_key;
use core_api::model::{ApiConfig, Requirement, Rule, TlsFiles};
use core_api::reload::build_settings;
use core_api::routes::build_router;
use core_api::server::{
    admit_connection, bind_socket, check_transport, listening_address, new_listener, run_loaded, run_module, serve, serve_socket, stop_listener,
    tls_server_config,
};
use core_api::state::{build_state_from_files, MAX_DETACHED_READS};
use core_api::types::{ConnectionTable, ServerHandle, SharedState, StartupReloadFn};
use core_config::load::load_module;
use core_config::reload::ReloadOutcome;
use fixture::{config_in, extra_access, extra_router, fixture, private_file, seed_reader, set_mode, Fixture, PASSWORD, READER};
use hyper_util::rt::TokioIo;
use rcgen::generate_simple_self_signed;
use rustls::crypto::ring::default_provider;
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
use rustls_pki_types::ServerName;
use std::fs;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{copy, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use types::{TestError, TestResult};


const WORLD_READABLE: u32 = 0o644;


const LOCALHOST_NAME: &str = "localhost";


const HEALTH_REQUEST: &str = "GET /openapi.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";


struct Pki {
    certificate: String,
    key: String,
    der: rustls_pki_types::CertificateDer<'static>,
}


fn pki() -> Result<Pki, TestError> {
    let generated = generate_simple_self_signed(vec![LOCALHOST_NAME.to_owned()])?;
    Ok(Pki {
        certificate: generated.cert.pem(),
        key: generated.signing_key.serialize_pem(),
        der: generated.cert.der().clone(),
    })
}


fn tls_files_in(dir: &Path, pki: &Pki) -> Result<TlsFiles, TestError> {
    let files = TlsFiles {
        certificate: dir.join("server.pem"),
        key: dir.join("server.key"),
    };
    fs::write(&files.certificate, &pki.certificate)?;
    private_file(&files.key, pki.key.as_bytes())?;
    Ok(files)
}


fn client_config(pki: &Pki, version: &'static rustls::SupportedProtocolVersion) -> Result<ClientConfig, TestError> {
    let mut roots = RootCertStore::empty();
    roots.add(pki.der.clone())?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}


async fn read_response<Stream: AsyncReadExt + AsyncWriteExt + Unpin>(mut stream: Stream) -> Result<String, TestError> {
    stream.write_all(HEALTH_REQUEST.as_bytes()).await?;
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}


fn start(config: &ApiConfig, router: axum::Router) -> (ServerHandle, JoinHandle<Result<(), StartupError>>) {
    let handle = ServerHandle::new();
    let owned = config.clone();
    let running = handle.clone();
    (handle, tokio::spawn(async move { serve(&owned, router, running).await }))
}


async fn listening(handle: &ServerHandle) -> Result<SocketAddr, TestError> {
    Ok(handle.listening().await.ok_or("server did not start")?)
}


#[test]
fn plain_http_is_refused_off_loopback() -> TestResult {
    let tls = TlsFiles {
        certificate: "c".into(),
        key: "k".into(),
    };
    assert!(check_transport("127.0.0.1:1".parse()?, None).is_ok());
    assert!(check_transport("[::1]:1".parse()?, None).is_ok());
    assert!(check_transport("0.0.0.0:1".parse()?, Some(&tls)).is_ok());
    let refused = check_transport("0.0.0.0:1".parse()?, None);
    assert!(matches!(refused, Err(StartupError::PlainHttpRefused(_))));
    assert!(refused.is_err_and(|error| error.to_string().contains("0.0.0.0:1")));
    Ok(())
}


#[tokio::test]
async fn serve_refuses_plain_http_off_loopback() -> TestResult {
    let fx = fixture()?;
    let config = ApiConfig {
        address: "0.0.0.0:0".parse()?,
        ..fx.config.clone()
    };
    let result = serve(&config, fx.router.clone(), ServerHandle::new()).await;
    assert!(matches!(result, Err(StartupError::PlainHttpRefused(_))));
    Ok(())
}


#[tokio::test]
async fn serve_refuses_unreadable_tls_files() -> TestResult {
    let fx = fixture()?;
    let config = ApiConfig {
        tls: Some(TlsFiles {
            certificate: fx.dir.path().join("none.pem"),
            key: fx.dir.path().join("none.key"),
        }),
        ..fx.config.clone()
    };
    let result = serve(&config, fx.router.clone(), ServerHandle::new()).await;
    assert!(matches!(result, Err(StartupError::Io(_))));
    Ok(())
}


#[tokio::test]
async fn plain_http_serves_on_loopback() -> TestResult {
    let fx = fixture()?;
    let (handle, running) = start(&fx.config, fx.router.clone());
    let address = listening(&handle).await?;
    let reply = read_response(TcpStream::connect(address).await?).await?;
    assert!(reply.starts_with("HTTP/1.1 401"));
    assert!(reply.contains("\"error\""));
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.sessions.is_empty());
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn tls_serves_versions_one_two_and_one_three() -> TestResult {
    let fx = fixture()?;
    let pki = pki()?;
    let config = ApiConfig {
        tls: Some(tls_files_in(fx.dir.path(), &pki)?),
        ..fx.config.clone()
    };
    let (handle, running) = start(&config, fx.router.clone());
    let address = listening(&handle).await?;
    let name = ServerName::try_from(LOCALHOST_NAME)?;
    let versions = vec![(&TLS12, ProtocolVersion::TLSv1_2), (&TLS13, ProtocolVersion::TLSv1_3)];
    for (allowed, expected) in versions {
        let connector = TlsConnector::from(Arc::new(client_config(&pki, allowed)?));
        let stream = connector.connect(name.clone(), TcpStream::connect(address).await?).await?;
        assert_eq!(stream.get_ref().1.protocol_version(), Some(expected));
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
        assert!(read_response(stream).await?.starts_with("HTTP/1.1 401"));
    }
    let refused = TcpStream::connect(address).await?;
    assert!(read_response(refused).await.map_or(true, |reply| !reply.starts_with("HTTP/1.1 401")));
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


#[test]
fn tls_material_is_validated() -> TestResult {
    let dir = tempdir()?;
    let pki = pki()?;
    let files = tls_files_in(dir.path(), &pki)?;
    assert!(tls_server_config(&files).is_ok());

    set_mode(&files.key, WORLD_READABLE)?;
    assert_eq!(matches!(tls_server_config(&files), Err(StartupError::InsecureFile { .. })), cfg!(unix));
    set_mode(&files.key, fixture::OWNER_ONLY)?;

    #[cfg(unix)]
    {
        let link = dir.path().join("key.link");
        std::os::unix::fs::symlink(&files.key, &link)?;
        let linked = TlsFiles { key: link, ..files.clone() };
        assert!(matches!(tls_server_config(&linked), Err(StartupError::InsecureFile(_))));
    }

    let missing_key = TlsFiles {
        key: dir.path().join("absent.key"),
        ..files.clone()
    };
    assert!(matches!(tls_server_config(&missing_key), Err(StartupError::Io(_))));

    let missing_certificate = TlsFiles {
        certificate: dir.path().join("absent.pem"),
        ..files.clone()
    };
    assert!(matches!(tls_server_config(&missing_certificate), Err(StartupError::Io(_))));

    let other = pki_pair()?;
    let other_key = dir.path().join("other.key");
    private_file(&other_key, other.as_bytes())?;
    let mismatched = TlsFiles {
        key: other_key,
        ..files.clone()
    };
    assert!(matches!(tls_server_config(&mismatched), Err(StartupError::Tls(_))));

    let garbage_key = dir.path().join("garbage.key");
    private_file(&garbage_key, b"not a key")?;
    let unreadable = TlsFiles { key: garbage_key, ..files };
    assert!(matches!(tls_server_config(&unreadable), Err(StartupError::Pem(_))));
    Ok(())
}


fn pki_pair() -> Result<String, TestError> {
    Ok(generate_simple_self_signed(vec![LOCALHOST_NAME.to_owned()])?.signing_key.serialize_pem())
}


fn module_yaml(dir: &Path, listen: &str) -> Result<String, TestError> {
    let key_file = dir.join("store.key");
    private_file(&key_file, &[fixture::KEY_FILL; fixture::KEY_BYTES])?;
    let compromised = dir.join("compromised.txt");
    fs::write(&compromised, "passwordpassword\n")?;
    let yaml = format!(
        "name: example\nversion: 1.0.0\nlisten: \"{listen}\"\nsettings:\n  accounts_store: {}\n  audit_log: {}\n  key_file: {}\n  compromised_list: {}\n",
        dir.join("accounts.json").display(),
        dir.join("audit.log").display(),
        key_file.display(),
        compromised.display(),
    );
    let path = dir.join("module.yaml");
    fs::write(&path, yaml)?;
    Ok(path.display().to_string())
}


#[tokio::test]
async fn a_module_runs_from_its_configuration_file() -> TestResult {
    let dir = tempdir()?;
    let path = module_yaml(dir.path(), "127.0.0.1:0")?;
    let listener = new_listener();
    let running = listener.clone();
    let task = tokio::spawn(async move { run_module(&[path], extra_router(), extra_access(), vec![], &[], running, None).await });
    let address = listening_address(&listener).await.ok_or("server did not start")?;
    assert!(read_response(TcpStream::connect(address).await?).await?.starts_with("HTTP/1.1 401"));
    stop_listener(&listener, None);
    assert!(task.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_module_starts_with_the_anonymous_limit_of_its_file() -> TestResult {
    let dir = tempdir()?;
    let path = module_yaml(dir.path(), "127.0.0.1:0")?;
    let settings = fs::read_to_string(&path)?;
    fs::write(
        &path,
        format!("{settings}  rate_max_anonymous_requests: 1\n  rate_window_seconds: {MAX_WINDOW_SECONDS}\n"),
    )?;
    let listener = new_listener();
    let running = listener.clone();
    let task = tokio::spawn(async move { run_module(&[path], extra_router(), extra_access(), vec![], &[], running, None).await });
    let address = listening_address(&listener).await.ok_or("server did not start")?;
    assert!(read_response(TcpStream::connect(address).await?).await?.starts_with("HTTP/1.1 401"));
    assert!(read_response(TcpStream::connect(address).await?).await?.starts_with("HTTP/1.1 429"));
    stop_listener(&listener, None);
    assert!(task.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn an_extra_startup_reload_runs_once_before_the_socket_is_bound() -> TestResult {
    let dir = tempdir()?;
    let path = module_yaml(dir.path(), "127.0.0.1:0")?;
    let loaded = load_module(Path::new(&path))?;
    let listener = new_listener();
    let (running, probe) = (listener.clone(), listener.clone());
    let (sender, runs) = channel();
    let startup: Vec<StartupReloadFn> = vec![Box::new(move || {
        let bound = probe.current.lock().unwrap_or_else(PoisonError::into_inner).bound.is_some();
        match sender.send(bound) {
            Ok(()) => ReloadOutcome::Unchanged,
            Err(_closed) => ReloadOutcome::Stopping,
        }
    })];
    let parts = (extra_router(), extra_access(), vec![]);
    let task = tokio::spawn(async move { run_loaded(Path::new(&path), loaded, parts, &[], running, None, startup).await });
    listening_address(&listener).await.ok_or("server did not start")?;
    stop_listener(&listener, None);
    assert!(task.await?.is_ok());
    assert_eq!(runs.try_iter().collect::<Vec<bool>>(), [false]);
    Ok(())
}


#[tokio::test]
async fn run_module_reports_startup_problems() -> TestResult {
    let dir = tempdir()?;
    let usage = run_module(&[], extra_router(), extra_access(), vec![], &[], new_listener(), None).await;
    assert!(matches!(usage, Err(StartupError::Usage(_))));
    let absent = run_module(
        &[dir.path().join("none.yaml").display().to_string()],
        extra_router(),
        extra_access(),
        vec![],
        &[],
        new_listener(),
        None,
    )
    .await;
    assert!(matches!(absent, Err(StartupError::Config(_))));
    let exposed = module_yaml(dir.path(), "0.0.0.0:8443")?;
    let plain = run_module(&[exposed], extra_router(), extra_access(), vec![], &[], new_listener(), None).await;
    assert!(matches!(plain, Err(StartupError::PlainHttpRefused(_))));
    let local = module_yaml(dir.path(), "127.0.0.1:0")?;
    fs::remove_file(dir.path().join("compromised.txt"))?;
    let broken = run_module(&[local], extra_router(), extra_access(), vec![], &[], new_listener(), None).await;
    assert!(matches!(broken, Err(StartupError::Io(_))));
    Ok(())
}


const PARTIAL_HEADERS: &str = "GET /health HTTP/1.1\r\nHost: localhost\r\n";


const HANG_GUARD: Duration = Duration::from_secs(120);


const TABLE_LIMIT: usize = 2;


const LONG_HEADER_TIMEOUT: Duration = Duration::from_secs(30);


async fn read_until_closed(stream: &mut TcpStream) -> Result<String, TestError> {
    let mut bytes = Vec::new();
    tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut bytes)).await??;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}


#[tokio::test]
async fn a_client_sending_headers_slowly_is_disconnected() -> TestResult {
    let fx = fixture()?;
    let (handle, running) = start(&fx.config, fx.router.clone());
    let address = listening(&handle).await?;
    let mut slow = TcpStream::connect(address).await?;
    slow.write_all(PARTIAL_HEADERS.as_bytes()).await?;
    let reply = read_until_closed(&mut slow).await?;
    assert!(!reply.starts_with("HTTP/1.1 401"));
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


/// Pauses the tokio clock and keeps it from advancing by itself until the sender is dropped, or `HANG_GUARD` of real time has passed.
fn frozen_clock() -> Sender<()> {
    tokio::time::pause();
    let (release, held) = channel::<()>();
    tokio::task::spawn_blocking(move || held.recv_timeout(HANG_GUARD));
    release
}


/// The reply to one request, empty when the server refused the connection, whether it then closed or reset it.
async fn reply_or_refusal(mut stream: TcpStream) -> Result<String, TestError> {
    stream.write_all(CLOSING_HEALTH.as_bytes()).await?;
    let mut bytes = Vec::new();
    let outcome = tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut bytes)).await?;
    assert!(outcome.map_or_else(|error| error.kind() == ErrorKind::ConnectionReset, |_| true));
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}


/// The clock never moves, so no timeout can be what refuses the excess connection; accepts follow the connect order.
#[tokio::test]
async fn connections_per_source_are_limited_and_released() -> TestResult {
    let fx = fixture()?;
    let config = ApiConfig {
        header_read_timeout: LONG_HEADER_TIMEOUT,
        ..fx.config.clone()
    };
    let _frozen = frozen_clock();
    let (handle, running) = start(&config, fx.router.clone());
    let address = listening(&handle).await?;
    let mut held = Vec::new();
    for _ in 0..config.limits.max_connections_per_source {
        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(PARTIAL_HEADERS.as_bytes()).await?;
        held.push(stream);
    }
    let reply = reply_or_refusal(TcpStream::connect(address).await?).await?;
    assert!(reply.is_empty(), "{reply}");
    held.clear();
    let mut served = String::new();
    let mut attempts = 0;
    while served.is_empty() && attempts < MAX_POLLS {
        served = reply_or_refusal(TcpStream::connect(address).await?).await?;
        attempts += 1;
    }
    assert!(served.starts_with("HTTP/1.1 200"), "{served}");
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(10);


const BEFORE_THE_DEADLINE: Duration = Duration::from_secs(9);


const PAST_EVERY_DEADLINE: Duration = Duration::from_secs(11);


/// No header setting in the file: the silent peer meets the first-request deadline, the kept-alive one the header deadline.
#[tokio::test]
async fn a_running_module_applies_the_default_header_deadline() -> TestResult {
    let dir = tempdir()?;
    let path = module_yaml(dir.path(), "127.0.0.1:0")?;
    let built = build_settings(load_module(Path::new(&path))?)?;
    assert_eq!(built.config.header_read_timeout, DEFAULT_HEADER_TIMEOUT);
    let frozen = frozen_clock();
    let listener = new_listener();
    let running = listener.clone();
    let task = tokio::spawn(async move { run_module(&[path], extra_router(), extra_access(), vec![], &[], running, None).await });
    let address = listening_address(&listener).await.ok_or("server did not start")?;
    let mut silent = TcpStream::connect(address).await?;
    let mut kept = TcpStream::connect(address).await?;
    for pause in [Duration::ZERO, BEFORE_THE_DEADLINE] {
        tokio::time::advance(pause).await;
        kept.write_all(KEPT_ALIVE_HEALTH.as_bytes()).await?;
        assert!(read_head(&mut kept).await?.starts_with("HTTP/1.1 200"));
        skip_health_body(&mut kept).await?;
    }
    tokio::time::advance(PAST_EVERY_DEADLINE).await;
    drop(frozen);
    assert!(read_to_close(&mut silent).await?.is_empty());
    assert!(read_to_close(&mut kept).await?.is_empty());
    stop_listener(&listener, None);
    assert!(task.await?.is_ok());
    Ok(())
}


const HELD_CONNECTIONS: usize = 2;


const HELD_REQUEST: &[u8] =
    b"POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\nExpect: 100-continue\r\n\r\n";


const HELD_SOURCE: &str = "127.0.0.1:0";


const OTHER_SOURCE: &str = "127.0.0.3:0";


const MOVED_LISTEN: &str = "127.0.0.2:0";


async fn connect_from(source: &str, address: SocketAddr) -> Result<TcpStream, TestError> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(source.parse()?)?;
    Ok(socket.connect(address).await?)
}


/// The held requests wait for their body, which a drain leaves alone while the clock is frozen; only the new generation listens at the new address.
#[tokio::test]
async fn a_new_generation_keeps_counting_the_held_connections_of_a_source() -> TestResult {
    let dir = tempdir()?;
    let path = module_yaml(dir.path(), "127.0.0.1:0")?;
    let capped = format!("{}  max_connections_per_source: {HELD_CONNECTIONS}\n", fs::read_to_string(&path)?);
    fs::write(&path, &capped)?;
    let _frozen = frozen_clock();
    let listener = new_listener();
    let running = listener.clone();
    let module_file = path.clone();
    let task = tokio::spawn(async move { run_module(&[module_file], extra_router(), extra_access(), vec![], &[], running, None).await });
    let address = listening_address(&listener).await.ok_or("server did not start")?;
    let mut held = Vec::new();
    for _ in 0..HELD_CONNECTIONS {
        let mut stream = connect_from(HELD_SOURCE, address).await?;
        stream.write_all(HELD_REQUEST).await?;
        assert!(read_head(&mut stream).await?.starts_with("HTTP/1.1 100"));
        held.push(stream);
    }
    assert!(reply_or_refusal(connect_from(HELD_SOURCE, address).await?).await?.is_empty());
    fs::write(&path, capped.replace("127.0.0.1:0", MOVED_LISTEN))?;
    tokio::time::timeout(HANG_GUARD, listener.switched.notified()).await?;
    let moved = listening_address(&listener).await.ok_or("new server did not start")?;
    assert_ne!(moved.ip(), address.ip());
    let refused = reply_or_refusal(connect_from(HELD_SOURCE, moved).await?).await?;
    assert!(refused.is_empty(), "{refused}");
    let other = reply_or_refusal(connect_from(OTHER_SOURCE, moved).await?).await?;
    assert!(other.starts_with("HTTP/1.1 200"), "{other}");
    held.clear();
    stop_listener(&listener, None);
    assert!(task.await?.is_ok());
    Ok(())
}


#[test]
fn the_connection_table_counts_folds_and_forgets_sources() -> TestResult {
    let table = ConnectionTable::default();
    let first = "2001:db8:1:2::1".parse()?;
    let same_prefix = "2001:db8:1:2:ffff::9".parse()?;
    let one = admit_connection(&table, first, TABLE_LIMIT).ok_or("first refused")?;
    let two = admit_connection(&table, same_prefix, TABLE_LIMIT).ok_or("second refused")?;
    assert!(admit_connection(&table, first, TABLE_LIMIT).is_none());
    assert_eq!(table.lock().map_err(|_| "poisoned")?.get(&rate_key(first)), Some(&TABLE_LIMIT));
    drop(one);
    assert_eq!(table.lock().map_err(|_| "poisoned")?.get(&rate_key(first)), Some(&1));
    drop(two);
    assert!(table.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_dual_stack_listener_keys_an_ipv4_client_by_its_ipv4_address() -> TestResult {
    let fx = fixture()?;
    let pki = pki()?;
    let config = ApiConfig {
        address: "[::]:0".parse()?,
        tls: Some(tls_files_in(fx.dir.path(), &pki)?),
        ..fx.config.clone()
    };
    let (handle, running) = start(&config, fx.router.clone());
    let address = listening(&handle).await?;
    let connector = TlsConnector::from(Arc::new(client_config(&pki, &TLS13)?));
    let stream = connector
        .connect(
            ServerName::try_from(LOCALHOST_NAME)?,
            TcpStream::connect(("127.0.0.1", address.port())).await?,
        )
        .await?;
    assert!(read_response(stream).await?.starts_with("HTTP/1.1 401"));
    let keys: Vec<String> = fx.state.limiter.lock().map_err(|_| "poisoned")?.keys().map(ToString::to_string).collect();
    assert_eq!(keys, ["127.0.0.1".to_owned()]);
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


const SLOW_BODY_REQUEST: &str =
    "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"user";


/// The preface, an empty SETTINGS frame, then `GET /health` in one HEADERS frame that ends the headers and the stream.
const HTTP2_HEALTH_REQUEST: &[u8] =
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x0e\x01\x05\x00\x00\x00\x01\x82\x86\x04\x07/health\x41\x01x";


const KEPT_ALIVE_HEALTH: &str = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";


const CLOSING_HEALTH: &str = "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";


const PARTIAL_PREFACE: &[u8] = b"PRI * HT";


const HEALTH_BODY: &str = "{\"status\":\"ok\"}";


const SECOND_REQUEST_START: &str = "GET /health HTTP/1.1\r\nHost: ";


const MAX_HEAD_BYTES: usize = 16_384;


const ECHO_ROUTE: &str = "/example/echo";


const ECHOED: &[u8] = b"bytes past the upgrade";


const POLL_PAUSE: Duration = Duration::from_millis(10);


const MAX_POLLS: usize = 12_000;


async fn echo(request: Request) -> Result<Response, StatusCode> {
    let pending = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let upgraded = pending.await.map_err(io::Error::other)?;
        let (mut reader, mut writer) = split(TokioIo::new(upgraded));
        copy(&mut reader, &mut writer).await
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "upgrade")
        .header("upgrade", "echo")
        .body(Body::empty())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}


fn echo_fixture() -> Result<Fixture, TestError> {
    let dir = tempdir()?;
    let config = ApiConfig {
        header_read_timeout: LONG_HEADER_TIMEOUT,
        ..config_in(&dir)?
    };
    seed_reader(&config)?;
    let mut access = extra_access();
    access.insert(
        format!("GET {ECHO_ROUTE}"),
        Rule {
            requirement: Requirement::Session,
            sensitive: true,
        },
    );
    let state: SharedState = Arc::new(build_state_from_files(&config, access, vec![example_document()])?);
    let router = build_router(state.clone(), extra_router().route(ECHO_ROUTE, get(echo)));
    Ok(Fixture { dir, state, router, config })
}


async fn connect_tls(address: SocketAddr, pki: &Pki, protocols: &[&[u8]]) -> Result<TlsStream<TcpStream>, TestError> {
    let mut client = client_config(pki, &TLS13)?;
    client.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
    let stream = TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from(LOCALHOST_NAME)?, TcpStream::connect(address).await?)
        .await?;
    Ok(stream)
}


async fn read_head<Stream: AsyncReadExt + Unpin>(stream: &mut Stream) -> Result<String, TestError> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") && head.len() < MAX_HEAD_BYTES {
        head.push(tokio::time::timeout(HANG_GUARD, stream.read_u8()).await??);
    }
    Ok(String::from_utf8(head)?)
}


async fn skip_health_body(stream: &mut TcpStream) -> TestResult {
    let mut body = vec![0; HEALTH_BODY.len()];
    tokio::time::timeout(HANG_GUARD, stream.read_exact(&mut body)).await??;
    assert_eq!(body, HEALTH_BODY.as_bytes());
    Ok(())
}


/// Everything the peer sent until it closed; a TLS peer that leaves without `close_notify` has closed too.
async fn read_to_close<Stream: AsyncReadExt + Unpin>(stream: &mut Stream) -> Result<Vec<u8>, TestError> {
    let mut bytes = Vec::new();
    let outcome = tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut bytes)).await?;
    assert!(outcome.map_or_else(|error| error.kind() == ErrorKind::UnexpectedEof, |_| true));
    Ok(bytes)
}


async fn exchange<Stream: AsyncReadExt + AsyncWriteExt + Unpin>(mut stream: Stream, request: &str) -> Result<String, TestError> {
    stream.write_all(request.as_bytes()).await?;
    Ok(String::from_utf8_lossy(&read_to_close(&mut stream).await?).into_owned())
}


async fn session_token<Stream: AsyncReadExt + AsyncWriteExt + Unpin>(stream: Stream) -> Result<String, TestError> {
    let body = serde_json::json!({ "username": READER, "password": PASSWORD }).to_string();
    let login = format!(
        "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let reply = exchange(stream, &login).await?;
    let (_, json) = reply.split_once("\r\n\r\n").ok_or("no body")?;
    let parsed: serde_json::Value = serde_json::from_str(json)?;
    Ok(parsed.get("token").and_then(serde_json::Value::as_str).ok_or("no token")?.to_owned())
}


async fn ask_upgrade<Stream: AsyncReadExt + AsyncWriteExt + Unpin>(stream: &mut Stream, token: &str) -> Result<String, TestError> {
    let request =
        format!("GET {ECHO_ROUTE} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: echo\r\nAuthorization: Bearer {token}\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    read_head(stream).await
}


async fn echoes<Stream: AsyncReadExt + AsyncWriteExt + Unpin>(stream: &mut Stream) -> TestResult {
    stream.write_all(ECHOED).await?;
    stream.flush().await?;
    let mut back = vec![0; ECHOED.len()];
    tokio::time::timeout(HANG_GUARD, stream.read_exact(&mut back)).await??;
    assert_eq!(back, ECHOED);
    Ok(())
}


async fn upgrades<Stream: AsyncReadExt + AsyncWriteExt + Unpin>(stream: &mut Stream, token: &str) -> TestResult {
    let head = ask_upgrade(stream, token).await?;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    echoes(stream).await
}


#[tokio::test]
async fn an_upgrade_completes_through_the_detached_guard() -> TestResult {
    let fx = echo_fixture()?;
    let (handle, running) = start(&fx.config, fx.router.clone());
    let address = listening(&handle).await?;
    let token = session_token(TcpStream::connect(address).await?).await?;
    upgrades(&mut TcpStream::connect(address).await?, &token).await?;
    let refused = ask_upgrade(&mut TcpStream::connect(address).await?, "not-a-token").await?;
    assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn an_upgrade_completes_over_tls() -> TestResult {
    let fx = echo_fixture()?;
    let pki = pki()?;
    let config = ApiConfig {
        tls: Some(tls_files_in(fx.dir.path(), &pki)?),
        ..fx.config.clone()
    };
    let (handle, running) = start(&config, fx.router.clone());
    let address = listening(&handle).await?;
    let protocols: [&[u8]; 1] = [b"http/1.1"];
    let token = session_token(connect_tls(address, &pki, &protocols).await?).await?;
    upgrades(&mut connect_tls(address, &pki, &protocols).await?, &token).await?;
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


/// True once no read permit, read source slot or connection slot is held.
fn nothing_held(state: &SharedState, connections: &ConnectionTable) -> Result<bool, TestError> {
    let sources = state.detached_read_sources.lock().map_err(|_| "poisoned")?.len();
    let slots = connections.lock().map_err(|_| "poisoned")?.len();
    Ok(state.detached_reads.permits.available_permits() == usize::from(MAX_DETACHED_READS) && sources + slots == 0)
}


#[tokio::test]
async fn an_upgrade_leaves_no_read_permit_and_no_connection_slot() -> TestResult {
    let fx = echo_fixture()?;
    let connections = ConnectionTable::default();
    let handle = ServerHandle::new();
    let running = tokio::spawn(serve_socket(
        bind_socket(fx.config.address)?,
        None,
        fx.router.clone(),
        handle.clone(),
        fx.config.header_read_timeout,
        connections.clone(),
        Arc::new(ArcSwap::from_pointee(fx.config.limits)),
    ));
    let address = listening(&handle).await?;
    let token = session_token(TcpStream::connect(address).await?).await?;
    let mut held = TcpStream::connect(address).await?;
    held.write_all(KEPT_ALIVE_HEALTH.as_bytes()).await?;
    assert!(read_head(&mut held).await?.starts_with("HTTP/1.1 200"));
    skip_health_body(&mut held).await?;
    let source = rate_key(held.local_addr()?.ip());
    assert!(connections.lock().map_err(|_| "poisoned")?.contains_key(&source));
    upgrades(&mut held, &token).await?;
    let mut polls = 0;
    while !nothing_held(&fx.state, &connections)? && polls < MAX_POLLS {
        polls += 1;
        tokio::time::sleep(POLL_PAUSE).await;
    }
    assert!(nothing_held(&fx.state, &connections)?);
    echoes(&mut held).await?;
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_graceful_stop_does_not_wait_for_an_upgraded_socket() -> TestResult {
    let fx = echo_fixture()?;
    let (handle, running) = start(&fx.config, fx.router.clone());
    let address = listening(&handle).await?;
    let token = session_token(TcpStream::connect(address).await?).await?;
    let mut held = TcpStream::connect(address).await?;
    upgrades(&mut held, &token).await?;
    handle.graceful_shutdown(None);
    assert!(tokio::time::timeout(HANG_GUARD, running).await??.is_ok());
    echoes(&mut held).await
}


/// `router` behind a layer that counts every request it is given.
fn counted(router: Router) -> (Router, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let layered = router.layer(from_fn(move |request: Request, next: Next| {
        seen.fetch_add(1, Ordering::SeqCst);
        next.run(request)
    }));
    (layered, hits)
}


async fn sent_then_closed<Stream: AsyncReadExt + AsyncWriteExt + Unpin>(mut stream: Stream, first: &[u8]) -> Result<Vec<u8>, TestError> {
    stream.write_all(first).await?;
    stream.flush().await?;
    read_to_close(&mut stream).await
}


#[tokio::test]
async fn an_http2_request_reaches_no_handler() -> TestResult {
    let fx = fixture()?;
    let pki = pki()?;
    let secured = ApiConfig {
        tls: Some(tls_files_in(fx.dir.path(), &pki)?),
        ..fx.config.clone()
    };
    let (router, hits) = counted(fx.router.clone());
    let (handle, running) = start(&fx.config, router.clone());
    let (tls_handle, tls_running) = start(&secured, router);
    let address = listening(&handle).await?;
    let tls_address = listening(&tls_handle).await?;
    sent_then_closed(TcpStream::connect(address).await?, HTTP2_HEALTH_REQUEST).await?;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    sent_then_closed(connect_tls(tls_address, &pki, &[]).await?, HTTP2_HEALTH_REQUEST).await?;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let served = exchange(TcpStream::connect(address).await?, CLOSING_HEALTH).await?;
    assert!(served.starts_with("HTTP/1.1 200"), "{served}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    handle.shutdown();
    tls_handle.shutdown();
    assert!(running.await?.is_ok() && tls_running.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_silent_peer_and_a_partial_preface_are_closed() -> TestResult {
    let fx = fixture()?;
    let pki = pki()?;
    let secured = ApiConfig {
        tls: Some(tls_files_in(fx.dir.path(), &pki)?),
        ..fx.config.clone()
    };
    let (handle, running) = start(&fx.config, fx.router.clone());
    let (tls_handle, tls_running) = start(&secured, fx.router.clone());
    let address = listening(&handle).await?;
    let tls_address = listening(&tls_handle).await?;
    for first in [b"".as_slice(), PARTIAL_PREFACE] {
        assert!(sent_then_closed(TcpStream::connect(address).await?, first).await?.is_empty());
        let secure = connect_tls(tls_address, &pki, &[]).await?;
        assert!(sent_then_closed(secure, first).await?.is_empty());
    }
    handle.shutdown();
    tls_handle.shutdown();
    assert!(running.await?.is_ok() && tls_running.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_running_module_closes_a_silent_peer_and_a_partial_preface() -> TestResult {
    let dir = tempdir()?;
    let path = module_yaml(dir.path(), "127.0.0.1:0")?;
    let timed = format!("{}  header_read_timeout_seconds: 1\n", fs::read_to_string(&path)?);
    fs::write(&path, timed)?;
    let listener = new_listener();
    let running = listener.clone();
    let task = tokio::spawn(async move { run_module(&[path], extra_router(), extra_access(), vec![], &[], running, None).await });
    let address = listening_address(&listener).await.ok_or("server did not start")?;
    for first in [b"".as_slice(), PARTIAL_PREFACE] {
        assert!(sent_then_closed(TcpStream::connect(address).await?, first).await?.is_empty());
    }
    stop_listener(&listener, None);
    assert!(task.await?.is_ok());
    Ok(())
}


/// The client writes its whole first request before the server accepts, so the first-request timer cannot close the connection first.
#[tokio::test]
async fn a_second_request_header_keeps_its_deadline() -> TestResult {
    let fx = fixture()?;
    let socket = bind_socket(fx.config.address)?;
    let mut late = TcpStream::connect(socket.local_addr()?).await?;
    late.write_all(KEPT_ALIVE_HEALTH.as_bytes()).await?;
    let handle = ServerHandle::new();
    let running = tokio::spawn(serve_socket(
        socket,
        None,
        fx.router.clone(),
        handle.clone(),
        fx.config.header_read_timeout,
        ConnectionTable::default(),
        Arc::new(ArcSwap::from_pointee(fx.config.limits)),
    ));
    assert!(read_head(&mut late).await?.starts_with("HTTP/1.1 200"));
    skip_health_body(&mut late).await?;
    late.write_all(SECOND_REQUEST_START.as_bytes()).await?;
    assert!(!read_to_close(&mut late).await?.starts_with(b"HTTP/1.1 200"));
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_tls_client_offering_only_h2_fails_the_handshake() -> TestResult {
    let fx = fixture()?;
    let pki = pki()?;
    let config = ApiConfig {
        tls: Some(tls_files_in(fx.dir.path(), &pki)?),
        ..fx.config.clone()
    };
    let (handle, running) = start(&config, fx.router.clone());
    let address = listening(&handle).await?;
    let mut client = client_config(&pki, &TLS13)?;
    client.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(client));
    let outcome = connector
        .connect(ServerName::try_from(LOCALHOST_NAME)?, TcpStream::connect(address).await?)
        .await;
    assert!(outcome.is_err());
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_client_sending_its_body_slowly_gets_408() -> TestResult {
    let fx = fixture()?;
    let (handle, running) = start(&fx.config, fx.router.clone());
    let address = listening(&handle).await?;
    let mut slow = TcpStream::connect(address).await?;
    slow.write_all(SLOW_BODY_REQUEST.as_bytes()).await?;
    let reply = read_until_closed(&mut slow).await?;
    assert!(reply.starts_with("HTTP/1.1 408"));
    handle.shutdown();
    assert!(running.await?.is_ok());
    Ok(())
}
