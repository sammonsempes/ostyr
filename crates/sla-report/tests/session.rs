#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply, INT8_OID};
use pg_fake::types::Handler;
use rcgen::SanType;
use sla_report::error::StoreError;
use sla_report::model::{NewReport, StoreOutcome};
use sla_report::session::{migrate_store, open_session, pg_call, pg_rows, pg_rows_fn, session_store, StoreLink};
use sla_report::store::STORE_SQL;
use std::io::{self, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use tracing::Dispatch;


const STATEMENT_SECONDS: u64 = 5;


const LONG_STATEMENT_SECONDS: u64 = 3600;


const LONG_CONNECT_SECONDS: u64 = 60;


const OWNER_ONLY: u32 = 0o600;


const START: i64 = 1_792_368_000;


const END: i64 = 1_792_972_800;


const INT8_BYTES: usize = 8;


const PARAMETERS: usize = 6;


struct Pg {
    fake: Fake,
    runtime: Runtime,
    dir: tempfile::TempDir,
}


fn write_settings(dir: &Path, port: u16, (statement, connect): (u64, u64)) -> TestResult {
    std::fs::write(dir.join("pg.pass"), b"p")?;
    std::fs::set_permissions(dir.join("pg.pass"), std::fs::Permissions::from_mode(OWNER_ONLY))?;
    std::fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\nstatement_timeout_secs: {statement}\nconnect_timeout_secs: {connect}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    Ok(())
}


fn start_fake(handler: Handler, timeouts: (u64, u64)) -> Result<Pg, Box<dyn std::error::Error>> {
    let runtime = Runtime::new()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = runtime.block_on(fake::start(Mode::Tls(pki.server), "p", handler))?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("ca.pem"), &pki.ca_pem)?;
    write_settings(dir.path(), fake.port, timeouts)?;
    Ok(Pg { fake, runtime, dir })
}


fn link(dir: &Path, paused: bool) -> Result<StoreLink, Box<dyn std::error::Error>> {
    Ok(StoreLink {
        runtime: Builder::new_current_thread().enable_all().start_paused(paused).build()?,
        settings: load_settings(&dir.join("pg.yaml"))?,
    })
}


fn handler(reply: fn(&str) -> Reply) -> Handler {
    Arc::new(reply)
}


fn stored(sql: &str) -> Reply {
    if sql.contains("SELECT outcome, evicted FROM sla_report_store") {
        Reply::Rows(vec![vec!["stored".to_owned(), "1".to_owned()]])
    } else {
        Reply::Done
    }
}


fn report() -> NewReport {
    NewReport {
        tenant: "acme".to_owned(),
        report_id: "weekly_20261019T000000Z".to_owned(),
        definition_id: "weekly".to_owned(),
        start: START,
        end: END,
        body: "{}".to_owned(),
    }
}


fn bound(pg: &mut Pg) -> Vec<String> {
    std::iter::from_fn(|| pg.fake.statements.try_recv().ok())
        .filter(|entry| entry.starts_with("PARAMS"))
        .collect()
}


fn closed_port() -> std::io::Result<(socket2::Socket, u16)> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.bind(&std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("not an inet address"))?
        .port();
    Ok((socket, port))
}


#[test]
fn a_report_is_stored_through_the_session_with_the_tenant_first() -> TestResult {
    let mut pg = start_fake(handler(stored), (STATEMENT_SECONDS, STATEMENT_SECONDS))?;
    let link = link(pg.dir.path(), false)?;
    let session = open_session(&link)?;
    let scope = tenant_scope("acme")?;
    let stop = AtomicBool::new(false);
    let store = session_store(&link, &session, &scope, &stop, 1);
    assert_eq!(store(&report())?, StoreOutcome::Stored { evicted: 1 });
    let seen = bound(&mut pg);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        seen.first().map(String::as_str),
        Some(format!("PARAMS acme|weekly_20261019T000000Z|weekly|{START}|{END}|{{}}|1").as_str())
    );
    let other = NewReport {
        tenant: "other".to_owned(),
        ..report()
    };
    assert_eq!(store(&other), Err(StoreError::TenantMismatch));
    assert!(bound(&mut pg).is_empty());
    drop(pg.runtime);
    Ok(())
}


#[test]
fn a_raised_stop_flag_sends_nothing() -> TestResult {
    let mut pg = start_fake(handler(stored), (STATEMENT_SECONDS, STATEMENT_SECONDS))?;
    let link = link(pg.dir.path(), false)?;
    let session = open_session(&link)?;
    let scope = tenant_scope("acme")?;
    let stop = AtomicBool::new(true);
    let result = pg_call((&link, &session), &scope, &stop, STORE_SQL, vec!["a".to_owned()]);
    assert_eq!(result, Err(StoreError::Stopped));
    stop.store(false, Ordering::SeqCst);
    assert!(bound(&mut pg).is_empty());
    Ok(())
}


#[test]
fn a_statement_error_is_a_database_code_and_a_dropped_session_is_unavailable() -> TestResult {
    let pg = start_fake(
        handler(|sql| {
            if sql.contains("SELECT outcome, evicted FROM sla_report_store") {
                Reply::Error("42601")
            } else {
                Reply::Done
            }
        }),
        (STATEMENT_SECONDS, STATEMENT_SECONDS),
    )?;
    let link = link(pg.dir.path(), false)?;
    let session = open_session(&link)?;
    let scope = tenant_scope("acme")?;
    let stop = AtomicBool::new(false);
    let store = session_store(&link, &session, &scope, &stop, 1);
    assert_eq!(store(&report()), Err(StoreError::Database { code: "42601".to_owned() }));
    let dropped = start_fake(
        handler(|sql| {
            if sql.contains("SET statement_timeout") {
                Reply::Drop
            } else {
                Reply::Done
            }
        }),
        (STATEMENT_SECONDS, STATEMENT_SECONDS),
    )?;
    let second = self::link(dropped.dir.path(), false)?;
    let other = open_session(&second)?;
    let again = session_store(&second, &other, &scope, &stop, 1);
    assert_eq!(again(&report()), Err(StoreError::Unavailable));
    Ok(())
}


#[test]
fn a_column_that_is_not_text_is_a_failed_call() -> TestResult {
    let pg = start_fake(
        handler(|sql| {
            if sql.contains("SELECT outcome, evicted FROM sla_report_store") {
                Reply::Typed {
                    parameters: Vec::new(),
                    columns: vec![INT8_OID],
                    rows: vec![vec![Some(vec![0; INT8_BYTES])]],
                }
            } else {
                Reply::Done
            }
        }),
        (STATEMENT_SECONDS, STATEMENT_SECONDS),
    )?;
    let link = link(pg.dir.path(), false)?;
    let session = open_session(&link)?;
    let scope = tenant_scope("acme")?;
    let result = link.runtime.block_on(pg_rows(
        &session.client,
        Duration::from_secs(STATEMENT_SECONDS),
        &scope,
        STORE_SQL,
        vec![String::new(); PARAMETERS],
    ));
    assert!(result.is_err());
    Ok(())
}


#[test]
fn a_statement_that_never_answers_is_given_up_at_the_call_deadline() -> TestResult {
    let pg = start_fake(
        handler(|sql| {
            if sql.contains("SELECT outcome, evicted FROM sla_report_store") {
                Reply::Hang
            } else {
                Reply::Done
            }
        }),
        (LONG_STATEMENT_SECONDS, STATEMENT_SECONDS),
    )?;
    let link = link(pg.dir.path(), false)?;
    let session = open_session(&link)?;
    link.runtime.block_on(async { tokio::time::pause() });
    let scope = tenant_scope("acme")?;
    let stop = AtomicBool::new(false);
    let store = session_store(&link, &session, &scope, &stop, 1);
    assert_eq!(store(&report()), Err(StoreError::Deadline));
    Ok(())
}


#[test]
fn a_connect_that_never_answers_is_given_up_at_the_call_deadline() -> TestResult {
    let silent = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("ca.pem"), make_pki(SanType::IpAddress(loopback()))?.ca_pem)?;
    write_settings(dir.path(), silent.local_addr()?.port(), (STATEMENT_SECONDS, LONG_CONNECT_SECONDS))?;
    let link = link(dir.path(), true)?;
    let failure = open_session(&link).err().ok_or("connected to a silent socket")?;
    assert_eq!(failure, StoreError::Deadline);
    Ok(())
}


#[test]
fn a_refused_connection_is_unavailable() -> TestResult {
    let (_held, port) = closed_port()?;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("ca.pem"), make_pki(SanType::IpAddress(loopback()))?.ca_pem)?;
    write_settings(dir.path(), port, (STATEMENT_SECONDS, STATEMENT_SECONDS))?;
    let link = link(dir.path(), false)?;
    let failure = open_session(&link).err().ok_or("connected to a socket that does not listen")?;
    assert_eq!(failure, StoreError::Unavailable);
    Ok(())
}


#[test]
fn the_migration_is_sent_once_and_a_refusal_is_a_database_code() -> TestResult {
    let mut pg = start_fake(handler(stored), (STATEMENT_SECONDS, STATEMENT_SECONDS))?;
    let link = link(pg.dir.path(), false)?;
    migrate_store(&link)?;
    let text: String = std::iter::from_fn(|| pg.fake.statements.try_recv().ok()).collect();
    assert!(text.contains("CREATE TABLE sla_report"), "{text}");
    assert!(text.contains("sla_report_store"), "{text}");
    let refusing = start_fake(handler(|_| Reply::Error("42501")), (STATEMENT_SECONDS, STATEMENT_SECONDS))?;
    let failing = self::link(refusing.dir.path(), false)?;
    assert!(migrate_store(&failing).is_err());
    Ok(())
}


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn logged(work: impl FnOnce() -> TestResult) -> Result<String, Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Capture(Arc::clone(&shared)))
        .with_ansi(false)
        .finish();
    tracing::dispatcher::with_default(&Dispatch::new(subscriber), work)?;
    let bytes = buffer.lock().map_err(|_| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


fn failing_store(statement_reply: fn(&str) -> Reply) -> TestResult {
    let pg = start_fake(handler(statement_reply), (STATEMENT_SECONDS, STATEMENT_SECONDS))?;
    let link = link(pg.dir.path(), false)?;
    let session = open_session(&link)?;
    let scope = tenant_scope("acme")?;
    let stop = AtomicBool::new(false);
    let store = session_store(&link, &session, &scope, &stop, 1);
    assert!(store(&report()).is_err());
    Ok(())
}


#[test]
fn a_database_failure_is_logged_by_category_and_never_with_the_driver_text() -> TestResult {
    let refused = logged(|| {
        failing_store(|sql| {
            if sql.contains("SELECT outcome, evicted FROM sla_report_store") {
                Reply::Error("42601")
            } else {
                Reply::Done
            }
        })
    })?;
    assert!(refused.contains("category=\"store_database\""), "{refused}");
    let dropped = logged(|| {
        failing_store(|sql| {
            if sql.contains("SET statement_timeout") {
                Reply::Drop
            } else {
                Reply::Done
            }
        })
    })?;
    assert!(dropped.contains("category=\"store_database\""), "{dropped}");
    [refused, dropped].iter().for_each(|text| {
        let lowered: String = text
            .lines()
            .filter(|line| line.contains("sla_report::session"))
            .collect::<String>()
            .to_ascii_lowercase();
        assert!(!lowered.is_empty());
        ["syntax", "closed", "eof", "42601", "connection", "sla_report_store", "weekly"]
            .iter()
            .for_each(|marker| assert!(!lowered.contains(marker), "{marker} in {text}"));
    });
    Ok(())
}


#[test]
fn the_read_runner_binds_the_tenant_first_and_returns_text_rows() -> TestResult {
    let mut pg = start_fake(
        handler(|sql| {
            if sql.contains("FROM sla_report") {
                Reply::Rows(vec![vec!["7".to_owned()]])
            } else {
                Reply::Done
            }
        }),
        (STATEMENT_SECONDS, STATEMENT_SECONDS),
    )?;
    let link = link(pg.dir.path(), false)?;
    let session = open_session(&link)?;
    let client = Arc::new(session.client);
    let rows = pg_rows_fn(Arc::clone(&client), Duration::from_secs(STATEMENT_SECONDS));
    let scope = tenant_scope("acme")?;
    let found = link
        .runtime
        .block_on(rows(scope, sla_report::read::GET_SQL, vec!["weekly_20261001T000000Z".to_owned()]))?;
    assert_eq!(found, vec![vec!["7".to_owned()]]);
    let seen = bound(&mut pg);
    assert_eq!(seen, vec!["PARAMS acme|weekly_20261001T000000Z".to_owned()]);
    Ok(())
}
