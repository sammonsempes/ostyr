use crate::certs::{loopback, make_pki};
use crate::fake::{always, start, Mode, Reply};
use crate::settings_for;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::{reload, ReloadContext, ReloadOutcome};
use core_pg::connect::{connect, connect_current, connect_via, connect_with_driver, name_join_error, pg_config, run_attempt};
use core_pg::error::PgError;
use core_pg::error::{class_of, handshake_class, rustls_in, TlsClass};
use core_pg::query::execute_script;
use core_pg::settings::open_settings;
use core_pg::tls::client_config;
use core_pg::types::{ConnectAttempt, Connected};
use rcgen::SanType;
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Notify;
use tokio::time::{timeout, Instant};
use tokio_postgres_rustls::MakeRustlsConnect;


const DEADLINE: Duration = Duration::from_secs(30);


const SHORT_CONNECT_SECS: u64 = 5;


const HANG_GUARD: Duration = Duration::from_secs(600);


#[tokio::test]
async fn connects_over_verified_tls_and_sends_the_password_read_from_the_file() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let mut fake = start(Mode::Tls(pki.server), "s3cret", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem, "s3cret\n", DEADLINE.as_secs())?;
    let client = connect(&settings).await?;
    execute_script(&client, "SELECT 1", DEADLINE).await?;
    assert_eq!(fake.passwords.recv().await.ok_or("no password")?, b"s3cret");
    assert!(fake
        .statements
        .recv()
        .await
        .ok_or("no statement")?
        .starts_with("SET statement_timeout = 30000; SELECT 1"));
    Ok(())
}


#[tokio::test]
async fn a_wrong_password_is_reduced_to_its_sqlstate() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = start(Mode::Tls(pki.server), "right", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem, "wrong-password", DEADLINE.as_secs())?;
    let error = connect(&settings).await.err().ok_or("connected")?;
    assert!(matches!(&error, PgError::Server { code, .. } if code == "28P01"), "{error}");
    assert!(!format!("{error} {error:?}").contains("wrong-password"));
    Ok(())
}


#[tokio::test]
async fn an_unknown_ca_is_refused() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let other = make_pki(SanType::IpAddress(loopback()))?;
    let fake = start(Mode::Tls(pki.server), "p", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &other.ca_pem, "p", DEADLINE.as_secs())?;
    assert!(matches!(connect(&settings).await, Err(PgError::Handshake(_))));
    Ok(())
}


#[tokio::test]
async fn a_certificate_for_another_host_is_refused() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::DnsName("other.example".try_into()?))?;
    let fake = start(Mode::Tls(pki.server), "p", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem, "p", DEADLINE.as_secs())?;
    assert!(matches!(connect(&settings).await, Err(PgError::Handshake(_))));
    Ok(())
}


#[tokio::test]
async fn a_server_without_tls_is_refused() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = start(Mode::Plain, "p", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem, "p", DEADLINE.as_secs())?;
    assert!(matches!(connect(&settings).await, Err(PgError::Client(_))));
    Ok(())
}


#[tokio::test]
async fn missing_password_or_ca_file_fails_before_any_connection() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), 1, &pki.ca_pem, "p", DEADLINE.as_secs())?;
    fs::remove_file(dir.path().join("ca.pem"))?;
    assert!(matches!(connect(&settings).await, Err(PgError::Io { .. })));
    fs::remove_file(dir.path().join("pg.pass"))?;
    assert!(matches!(connect(&settings).await, Err(PgError::Io { .. })));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_silent_server_hits_the_connect_deadline() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = start(Mode::Silent, "p", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem, "p", SHORT_CONNECT_SECS)?;
    let started = Instant::now();
    let guarded = timeout(HANG_GUARD, connect(&settings))
        .await
        .map_err(|_elapsed| "connect outlived the hang guard")?;
    let error = guarded.err().ok_or("connected")?;
    assert!(
        matches!(error, PgError::ConnectTimeout { seconds } if seconds == SHORT_CONNECT_SECS),
        "{error}"
    );
    assert_eq!(started.elapsed(), Duration::from_secs(SHORT_CONNECT_SECS));
    Ok(())
}


#[tokio::test]
async fn dropping_the_client_ends_the_driver_quietly() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = start(Mode::Tls(pki.server), "p", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem, "p", DEADLINE.as_secs())?;
    let (client, driver) = connect_with_driver(&settings).await?;
    drop(client);
    driver.await?;
    Ok(())
}


#[tokio::test]
async fn a_dropped_connection_ends_the_driver_and_fails_the_next_call() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_writer(io::sink)
        .try_init()
        .map_err(|error| error.to_string())?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = start(Mode::Tls(pki.server), "p", always(Reply::Drop)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem, "p", DEADLINE.as_secs())?;
    let client = connect(&settings).await?;
    assert!(matches!(execute_script(&client, "SELECT 1", DEADLINE).await, Err(PgError::Client(_))));
    Ok(())
}


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: "core-pg".to_owned(),
        tenant: "example".to_owned(),
        module: "pg".to_owned(),
        target: "pg.yaml".to_owned(),
        origin: "reload".to_owned(),
    }
}


#[tokio::test]
async fn a_reload_changes_new_connections_and_leaves_open_ones() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let mut first = start(Mode::Tls(pki.server.clone()), "one", always(Reply::Done)).await?;
    let mut second = start(Mode::Tls(pki.server), "two", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let path = dir.path().join("pg.yaml");
    let settings = settings_for(dir.path(), first.port, &pki.ca_pem, "one", DEADLINE.as_secs())?;
    let text = format!(
        "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
        settings.port, settings.password_file, settings.ca_file
    );
    fs::write(&path, &text)?;
    let log = genesis_log(io::sink());
    let engine = open_settings(path.clone(), Box::new(move |entry: NewEntry| append(&log, entry)), context())?;
    let held = connect_current(&engine).await?;
    assert_eq!(first.passwords.recv().await.ok_or("no password")?, b"one");
    fs::write(&settings.password_file, "two")?;
    fs::write(&path, text.replace(&format!("port: {}", first.port), &format!("port: {}", second.port)))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let fresh = connect_current(&engine).await?;
    assert_eq!(second.passwords.recv().await.ok_or("no password")?, b"two");
    execute_script(&held, "SELECT 1", DEADLINE).await?;
    execute_script(&fresh, "SELECT 1", DEADLINE).await?;
    assert!(first.statements.recv().await.is_some() && second.statements.recv().await.is_some());
    Ok(())
}


const MARKER: &str = "peer-san-marker";


const ESCAPE: char = '\u{1b}';


fn chain(error: &(dyn Error + 'static)) -> String {
    std::iter::successors(Some(error), |inner| (*inner).source())
        .map(|inner| format!("{inner} {inner:?}"))
        .collect::<Vec<_>>()
        .join(" | ")
}


#[tokio::test]
async fn a_hostile_certificate_name_never_reaches_the_error() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::DnsName(format!("{MARKER}{ESCAPE}.example").try_into()?))?;
    let fake = start(Mode::Tls(pki.server), "p", always(Reply::Done)).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem, "p", DEADLINE.as_secs())?;
    let tls = MakeRustlsConnect::new(client_config(Path::new(&settings.ca_file))?);
    let raw = pg_config(&settings, b"p").connect(tls).await.err().ok_or("connected")?;
    assert!(
        chain(&raw).contains(MARKER),
        "the control: tokio-postgres itself carries the peer text: {}",
        chain(&raw)
    );
    let error = connect(&settings).await.err().ok_or("connected")?;
    assert!(matches!(error, PgError::Handshake(TlsClass::Certificate)), "{error:?}");
    let shown = chain(&error);
    assert!(!shown.contains(MARKER) && !shown.contains(ESCAPE) && !shown.contains("u{1b}"), "{shown}");
    Ok(())
}


#[tokio::test]
async fn every_connection_pins_read_committed_and_the_client_check_at_startup() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), 1, "", "p", DEADLINE.as_secs())?;
    let config = pg_config(&settings, b"p");
    assert_eq!(
        config.get_options(),
        Some("-c default_transaction_isolation=read\\ committed -c client_connection_check_interval=10000")
    );
    Ok(())
}


#[test]
fn rustls_errors_are_classed_without_their_text() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        class_of(&rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)),
        TlsClass::Certificate
    );
    assert_eq!(class_of(&rustls::Error::NoCertificatesPresented), TlsClass::Certificate);
    assert_eq!(
        class_of(&rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)),
        TlsClass::Alert
    );
    assert_eq!(class_of(&rustls::Error::HandshakeNotComplete), TlsClass::Protocol);
    assert!(rustls_in(&rustls::Error::HandshakeNotComplete).is_some());
    let wrapped = io::Error::new(io::ErrorKind::InvalidData, rustls::Error::NoCertificatesPresented);
    assert_eq!(handshake_class(&wrapped), Some(TlsClass::Certificate));
    let plain = io::Error::new(io::ErrorKind::BrokenPipe, "text");
    assert_eq!(handshake_class(&plain), None);
    assert_eq!(handshake_class(&io::Error::from(io::ErrorKind::BrokenPipe)), None);
    assert!(!TlsClass::Alert.to_string().is_empty() && !TlsClass::Protocol.to_string().is_empty());
    Ok(())
}


const PANIC_MARKER: &str = "worker-panic-marker";


fn diverge() -> Result<Connected, tokio_postgres::Error> {
    std::panic::resume_unwind(Box::new(PANIC_MARKER))
}


fn panicking_attempt() -> ConnectAttempt {
    Box::pin(async { diverge() })
}


#[tokio::test]
async fn a_panicking_connect_is_a_named_error_not_a_panic_of_the_caller() -> Result<(), Box<dyn Error>> {
    let error = run_attempt(panicking_attempt(), SHORT_CONNECT_SECS).await.err().ok_or("connected")?;
    assert!(matches!(error, PgError::ConnectTask), "{error}");
    assert!(!format!("{error} {error:?}").contains(PANIC_MARKER));
    Ok(())
}


#[tokio::test]
async fn a_cancelled_connect_task_is_the_same_named_error() -> Result<(), Box<dyn Error>> {
    let task = tokio::spawn(std::future::pending::<()>());
    task.abort();
    let joined = task.await.err().ok_or("finished")?;
    assert!(matches!(name_join_error(joined), PgError::ConnectTask));
    Ok(())
}


fn panicking_maker(_config: tokio_postgres::Config, _tls: MakeRustlsConnect) -> ConnectAttempt {
    panicking_attempt()
}


#[tokio::test]
async fn connect_via_runs_the_attempt_through_the_spawn() -> Result<(), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), 1, &pki.ca_pem, "p", SHORT_CONNECT_SECS)?;
    let error = connect_via(&settings, panicking_maker).await.err().ok_or("connected")?;
    assert!(matches!(error, PgError::ConnectTask), "{error}");
    Ok(())
}


struct DropSignal(Arc<Notify>);


impl Drop for DropSignal {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}


#[tokio::test(start_paused = true)]
async fn a_dropped_caller_aborts_the_connect_task() -> Result<(), Box<dyn Error>> {
    let dropped = Arc::new(Notify::new());
    let signal = DropSignal(Arc::clone(&dropped));
    let attempt: ConnectAttempt = Box::pin(async move {
        let _held = signal;
        std::future::pending::<Result<Connected, tokio_postgres::Error>>().await
    });
    let started = Instant::now();
    let caller = timeout(Duration::from_secs(1), run_attempt(attempt, SHORT_CONNECT_SECS)).await;
    assert!(caller.is_err());
    timeout(DEADLINE, dropped.notified()).await?;
    assert!(started.elapsed() < Duration::from_secs(SHORT_CONNECT_SECS));
    Ok(())
}
