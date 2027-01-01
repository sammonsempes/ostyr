#[path = "common/guard.rs"]
mod guard;
#[path = "common/stub.rs"]
mod stub;
#[path = "common/types.rs"]
mod types;


use intel_feeds::config::{validate_clickhouse, ClickhouseConfig, ClickhouseError};
use intel_feeds::limits::{MAX_ROWS_PER_BATCH, MAX_TIMEOUT_MS, MAX_USER_BYTES};
use intel_feeds::load::{
    agent_for, copy_legacy, fresh_token, load_iocs, load_rows, migrate_legacy, post, prepare_statements, schema_statements, summarise, table_exists,
    BatchFailure, LoadError, LoadOutcome, COPY_TIMEOUT_MS,
};
use intel_feeds::model::{Ioc, IocType, Source, Tags, Tlp};
use intel_feeds::store::valid_token;
use intel_feeds::store::{insert_plan, settings_for};
use siem_ingest::clickhouse::MAX_CA_BYTES;
use siem_ingest::error::InsertClass;
use socket2::{Domain, Socket, Type};
use std::cell::Cell;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use stub::{serve, serve_bodies, stall};
use tempfile::{tempdir, TempDir};
use time::macros::datetime;
use time::OffsetDateTime;
use tracing::Dispatch;
use types::TestResult;


const TOKEN: &str = "0123456789abcdef";


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const PASSWORD: &str = "TRACEPW-5b2e8d40";


const OK: &str = "200 OK";


const SERVER_ERROR: &str = "500 Internal Server Error";


const SCHEMA_REQUESTS: usize = 4;


const PREPARE_REQUESTS: usize = 4;


const STALL_TIMEOUT_MS: u64 = 100;


const LONG_TIMEOUT_MS: u64 = 60_000;


const ONE_HOUR: Duration = Duration::from_secs(3600);


const SPILL: usize = 1;


const THREE: usize = 3;


const TWO: usize = 2;


const DICTIONARY_PORT: u16 = 9440;


const DICTIONARY_INDEX: usize = 3;


const CONFIDENCE: u8 = 70;


const PASSWORD_OVERSIZE: usize = 2048;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const LONG_AGO: OffsetDateTime = datetime!(2020-01-01 00:00:00 UTC);


struct Rig {
    dir: TempDir,
    config: ClickhouseConfig,
    listener: TcpListener,
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn rig(timeout_ms: u64) -> Result<Rig, Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    write_secret(dir.path().join("password"), format!("{PASSWORD}\n"))?;
    let config = ClickhouseConfig {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_owned(),
        password_file: dir.path().join("password"),
        ca_file: None,
        database: "ostyr".to_owned(),
        table: "iocs".to_owned(),
        dictionary: "ioc_trie".to_owned(),
        dictionary_user: "ostyr_dict".to_owned(),
        dictionary_port: DICTIONARY_PORT,
        timeout_ms,
        tenant: "tenant-a".to_owned(),
    };
    Ok(Rig { dir, config, listener })
}


fn ioc(value: &str) -> Ioc {
    Ioc {
        ioc_type: IocType::Domain,
        value: value.to_owned(),
        sources: vec![Source {
            feed: "feed".to_owned(),
            version: "v1".to_owned(),
        }],
        first_seen: NOW,
        last_seen: NOW,
        confidence: CONFIDENCE,
        tlp: Tlp::Amber,
        expires_at: None,
        tags: Tags::default(),
    }
}


fn iocs(count: usize) -> Vec<Ioc> {
    (0..count).map(|number| ioc(&format!("host{number}.example"))).collect()
}


fn idle() -> Duration {
    Duration::ZERO
}


fn untouched(listener: &TcpListener) -> Result<bool, Box<dyn std::error::Error>> {
    listener.set_nonblocking(true)?;
    Ok(listener.accept().is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock))
}


fn joined<Output>(handle: std::thread::JoinHandle<io::Result<Output>>) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(handle.join().map_err(|_| "server thread panicked")??)
}


#[test]
fn schema_then_batches_in_order_with_the_key_in_a_header_only() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK; SCHEMA_REQUESTS + 1]);
    let outcome = load_iocs(&rig.config, &iocs(THREE), &[], NOW, &idle)?;
    assert_eq!(outcome.rows_per_batch, vec![THREE]);
    assert_eq!(outcome.failure, None);
    let seen = joined(server)?;
    let first = seen.first().ok_or("no request")?;
    assert!(first.contains("CREATE DATABASE IF NOT EXISTS `ostyr`"));
    assert!(seen.get(1).ok_or("no table")?.contains("CREATE TABLE IF NOT EXISTS `ostyr`.`iocs_v2`"));
    assert!(seen
        .get(DICTIONARY_INDEX)
        .ok_or("no dictionary")?
        .contains("CREATE DICTIONARY `ostyr`.`ioc_trie`"));
    let insert = seen.get(SCHEMA_REQUESTS).ok_or("no insert")?;
    let head = insert.lines().next().ok_or("no head")?;
    assert!(head.starts_with("POST /?query=INSERT"), "{head}");
    assert!(head.contains("FORMAT"));
    assert!(!head.contains(PASSWORD));
    assert!(seen
        .iter()
        .all(|request| request.lines().next().is_some_and(|line| !line.contains(PASSWORD))));
    assert!(seen
        .iter()
        .all(|request| request.to_lowercase().contains(&format!("x-clickhouse-key: {}", PASSWORD.to_lowercase()))));
    assert!(insert.contains("\"tenant\":\"tenant-a\""));
    assert_eq!(insert.matches("\"ioc_type\":\"domain\"").count(), THREE);
    Ok(())
}


#[test]
fn a_failed_second_batch_stops_the_load_and_reports_the_first_as_stored() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let mut statuses = vec![OK; SCHEMA_REQUESTS + 1];
    statuses.push(SERVER_ERROR);
    let server = serve(rig.listener.try_clone()?, statuses);
    let all = iocs(MAX_ROWS_PER_BATCH + SPILL);
    let plan = insert_plan(&all, &settings_for("tenant-a", &[]), NOW);
    let first = plan.batches.first().ok_or("no first batch")?.rows;
    let second = plan.batches.get(1).ok_or("no second batch")?.rows;
    let outcome = load_iocs(&rig.config, &all, &[], NOW, &idle)?;
    assert_eq!(outcome.rows_per_batch, vec![first]);
    assert_eq!(
        outcome.failure,
        Some(BatchFailure {
            index: 1,
            rows: second,
            class: InsertClass::Unavailable
        })
    );
    assert_eq!(joined(server)?.len(), SCHEMA_REQUESTS + TWO);
    let summary = summarise(&Ok(outcome));
    assert_eq!(summary.clickhouse_rows_sent, first);
    assert_eq!(summary.clickhouse_batches_stored, 1);
    assert_eq!(summary.clickhouse_batches_failed, plan.batches.len() - 1);
    assert_eq!(summary.failed_batch, Some(1));
    assert!(summary.error.is_some_and(|text| text.contains("Unavailable")));
    Ok(())
}


#[test]
fn a_redirect_is_a_refusal_and_never_followed() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let mut statuses = vec![OK; SCHEMA_REQUESTS];
    statuses.push("302 Found");
    let server = serve(rig.listener.try_clone()?, statuses);
    let outcome = load_iocs(&rig.config, &iocs(1), &[], NOW, &idle)?;
    assert_eq!(outcome.failure.map(|failure| failure.class), Some(InsertClass::Rejected));
    assert_eq!(joined(server)?.len(), SCHEMA_REQUESTS + 1);
    Ok(())
}


#[test]
fn a_refused_schema_statement_is_an_error() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec!["401 Unauthorized"]);
    let failed = load_iocs(&rig.config, &iocs(1), &[], NOW, &idle);
    assert!(matches!(failed, Err(LoadError::Schema(InsertClass::Unauthorized))));
    assert_eq!(joined(server)?.len(), 1);
    Ok(())
}


#[test]
fn a_server_that_never_answers_hits_the_deadline() -> TestResult {
    let rig = rig(STALL_TIMEOUT_MS)?;
    let (release, held) = channel();
    let server = stall(rig.listener.try_clone()?, held);
    let failed = load_iocs(&rig.config, &iocs(1), &[], NOW, &idle);
    release.send(())?;
    joined(server)?;
    assert!(matches!(failed, Err(LoadError::Schema(InsertClass::Timeout))));
    Ok(())
}


#[test]
fn a_spent_deadline_sends_nothing() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let spent = || ONE_HOUR;
    assert!(matches!(
        load_iocs(&rig.config, &iocs(1), &[], NOW, &spent),
        Err(LoadError::Schema(InsertClass::Timeout))
    ));
    assert!(untouched(&rig.listener)?);
    let calls = Cell::new(0);
    let late = || {
        calls.set(calls.get() + 1);
        if calls.get() > SCHEMA_REQUESTS {
            ONE_HOUR
        } else {
            Duration::ZERO
        }
    };
    rig.listener.set_nonblocking(false)?;
    let server = serve(rig.listener.try_clone()?, vec![OK; SCHEMA_REQUESTS]);
    let outcome = load_iocs(&rig.config, &iocs(1), &[], NOW, &late)?;
    assert_eq!(outcome.rows_per_batch, Vec::<usize>::new());
    assert_eq!(outcome.failure.map(|failure| failure.class), Some(InsertClass::Timeout));
    assert_eq!(joined(server)?.len(), SCHEMA_REQUESTS);
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_lookalike_host_is_refused_before_any_connection() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    let port = rig.listener.local_addr()?.port();
    rig.config.url = format!("http://localhost.evil.test:{port}");
    let failed = load_iocs(&rig.config, &iocs(TWO), &[], NOW, &idle);
    assert!(matches!(failed, Err(LoadError::Settings(ClickhouseError::Url(_)))));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_tenant_core_pg_refuses_is_refused_before_any_io() -> TestResult {
    let mut rig = rig(LONG_TIMEOUT_MS)?;
    rig.config.tenant = "-x".to_owned();
    fs::remove_file(&rig.config.password_file)?;
    let failed = load_iocs(&rig.config, &iocs(TWO), &[], NOW, &idle);
    assert!(matches!(failed, Err(LoadError::Settings(ClickhouseError::Tenant(_)))));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn identifiers_with_a_quote_or_a_semicolon_are_refused() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    ["io`cs", "iocs;drop", "", "1iocs", "a b"].iter().try_for_each(|name| -> TestResult {
        [0, 1, TWO, TWO + 1].iter().try_for_each(|which| -> TestResult {
            let mut config = rig.config.clone();
            match *which {
                0 => config.database = (*name).to_owned(),
                1 => config.table = (*name).to_owned(),
                TWO => config.dictionary = (*name).to_owned(),
                _ => config.dictionary_user = (*name).to_owned(),
            }
            assert!(matches!(validate_clickhouse(&config), Err(ClickhouseError::Identifier(_))));
            assert!(load_iocs(&config, &iocs(1), &[], NOW, &idle).is_err());
            Ok(())
        })
    })?;
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn a_table_name_holding_the_staging_marker_is_refused() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let staged = ClickhouseConfig {
        table: "iocs_v2_staging_x".to_owned(),
        ..rig.config.clone()
    };
    assert!(matches!(validate_clickhouse(&staged), Err(ClickhouseError::StagingName)));
    assert_eq!(
        ClickhouseError::StagingName.to_string(),
        "clickhouse.table must not contain the staging marker"
    );
    Ok(())
}


#[test]
fn load_rows_posts_the_batches_without_the_schema() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    let outcome = load_rows(&rig.config, &iocs(THREE), &[], NOW, &idle)?;
    assert_eq!(outcome.rows_per_batch, vec![THREE]);
    let seen = joined(server)?;
    assert_eq!(seen.len(), 1);
    assert!(seen.first().ok_or("no request")?.starts_with("POST /?query=INSERT"));
    Ok(())
}


#[test]
fn user_and_timeout_are_bounded() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    validate_clickhouse(&rig.config)?;
    let with_user = |user: &str| ClickhouseConfig {
        user: user.to_owned(),
        ..rig.config.clone()
    };
    ["", "a\nb", "a b", &"u".repeat(MAX_USER_BYTES + 1)]
        .iter()
        .for_each(|user| assert!(matches!(validate_clickhouse(&with_user(user)), Err(ClickhouseError::User))));
    let no_port = ClickhouseConfig {
        dictionary_port: 0,
        ..rig.config.clone()
    };
    assert!(matches!(validate_clickhouse(&no_port), Err(ClickhouseError::Port)));
    assert_eq!(ClickhouseError::Port.to_string(), "clickhouse.dictionary_port must not be 0");
    [0, MAX_TIMEOUT_MS + 1].iter().for_each(|timeout_ms| {
        let config = ClickhouseConfig {
            timeout_ms: *timeout_ms,
            ..rig.config.clone()
        };
        assert!(matches!(validate_clickhouse(&config), Err(ClickhouseError::Timeout)));
    });
    Ok(())
}


#[test]
fn a_value_with_a_newline_or_a_nul_is_refused_and_counted() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK; SCHEMA_REQUESTS]);
    let hostile = vec![ioc("a\nb\u{0}c"), ioc("x\r\ny")];
    let outcome = load_iocs(&rig.config, &hostile, &[], NOW, &idle)?;
    let seen = joined(server)?;
    assert_eq!(seen.len(), SCHEMA_REQUESTS);
    assert_eq!((outcome.not_canonical, outcome.batches_planned), (TWO as u64, 0));
    Ok(())
}


#[test]
fn the_password_file_is_checked_when_read() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let reject = |config: &ClickhouseConfig| matches!(load_iocs(config, &iocs(1), &[], NOW, &idle), Err(LoadError::Password(_)));
    write_secret(&rig.config.password_file, vec![b'p'; PASSWORD_OVERSIZE])?;
    assert!(reject(&rig.config));
    write_secret(&rig.config.password_file, "\n")?;
    assert!(reject(&rig.config));
    let fifo = rig.dir.path().join("fifo");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    let on_fifo = ClickhouseConfig {
        password_file: fifo,
        ..rig.config.clone()
    };
    assert!(reject(&on_fifo));
    write_secret(&rig.config.password_file, NOT_UTF8)?;
    assert!(matches!(
        load_iocs(&rig.config, &iocs(1), &[], NOW, &idle),
        Err(LoadError::PasswordEncoding(_))
    ));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn the_ca_file_is_bounded_regular_and_parsed() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let with_ca = |path: &Path| ClickhouseConfig {
        ca_file: Some(path.to_path_buf()),
        ..rig.config.clone()
    };
    let big = rig.dir.path().join("big.pem");
    fs::write(&big, vec![b'a'; MAX_CA_BYTES as usize + 1])?;
    assert!(matches!(agent_for(&with_ca(&big)), Err(LoadError::CaFile(_))));
    let fifo = rig.dir.path().join("fifo.pem");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    assert!(matches!(agent_for(&with_ca(&fifo)), Err(LoadError::CaFile(_))));
    let missing = rig.dir.path().join("missing.pem");
    assert!(matches!(agent_for(&with_ca(&missing)), Err(LoadError::CaFile(_))));
    let junk = rig.dir.path().join("junk.pem");
    fs::write(&junk, "-----BEGIN CERTIFICATE-----\nnot base64 !\n-----END CERTIFICATE-----\n")?;
    assert!(matches!(agent_for(&with_ca(&junk)), Err(LoadError::Agent(_))));
    assert!(agent_for(&rig.config).is_ok());
    assert!(matches!(load_iocs(&with_ca(&junk), &iocs(1), &[], NOW, &idle), Err(LoadError::Agent(_))));
    Ok(())
}


#[derive(Clone, Default)]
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


#[test]
fn a_trace_subscriber_never_sees_the_key() -> TestResult {
    tracing_log::LogTracer::init()?;
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve(rig.listener.try_clone()?, vec![OK; SCHEMA_REQUESTS + 1]);
    let expired = ioc("old.example");
    let old = Ioc {
        expires_at: Some(LONG_AGO),
        ..expired
    };
    tracing::subscriber::with_default(subscriber, || load_iocs(&rig.config, &[old, ioc("new.example")], &[], NOW, &idle))?;
    joined(server)?;
    assert!(log::STATIC_MAX_LEVEL <= log::LevelFilter::Debug);
    assert!(tracing::level_filters::STATIC_MAX_LEVEL <= tracing::level_filters::LevelFilter::DEBUG);
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(logged.contains("left out"), "{logged}");
    assert!(logged.contains("ureq"), "{logged}");
    assert!(!logged.contains(PASSWORD));
    Ok(())
}


#[test]
fn schema_statements_are_idempotent_and_post_without_a_statement_sends_the_body() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    assert!(schema_statements(&rig.config)?
        .iter()
        .all(|text| text.contains("IF NOT EXISTS") || text.starts_with("CREATE DICTIONARY") || text.starts_with("DROP DICTIONARY IF EXISTS")));
    let bad = ClickhouseConfig {
        table: "a;b".to_owned(),
        ..rig.config.clone()
    };
    assert!(schema_statements(&bad).is_err());
    let agent = agent_for(&rig.config)?;
    let server = serve(rig.listener.try_clone()?, vec![OK]);
    assert_eq!(post(&agent, &rig.config, PASSWORD, None, "SELECT 1".to_owned(), ONE_HOUR), None);
    assert!(joined(server)?.first().is_some_and(|request| request.ends_with("SELECT 1")));
    Ok(())
}


fn replies(first: &'static str, statuses: &[&'static str]) -> Vec<(&'static str, Vec<u8>)> {
    std::iter::once((OK, first.as_bytes().to_vec()))
        .chain(statuses.iter().map(|status| (*status, Vec::new())))
        .collect()
}


fn answers(exists: &'static str, statuses: &[&'static str], counts: [&'static str; COUNT_REPLIES]) -> Vec<(&'static str, Vec<u8>)> {
    let mut all = vec![(OK, exists.as_bytes().to_vec())];
    let mut bodies = statuses.iter().map(|status| (*status, Vec::new())).collect::<Vec<_>>();
    if let Some(slot) = bodies.get_mut(PREPARE_REQUESTS + THREE) {
        *slot = (slot.0, counts[0].as_bytes().to_vec());
    }
    if let Some(slot) = bodies.get_mut(PREPARE_REQUESTS + THREE + 1) {
        *slot = (slot.0, counts[1].as_bytes().to_vec());
    }
    all.extend(bodies);
    all
}


fn request_ends_with(seen: &[String], index: usize, text: &str) -> bool {
    seen.get(index).is_some_and(|request| request.ends_with(text))
}


fn request_has(seen: &[String], index: usize, parts: &[&str]) -> bool {
    seen.get(index).is_some_and(|request| parts.iter().all(|part| request.contains(part)))
}


const FRESH_REQUESTS: usize = 11;


const COUNT_REPLIES: usize = 2;


const LEGACY_ROWS: u64 = 7;


const ROW_COUNT: &str = "7\n";


#[test]
fn the_start_step_copies_through_a_staging_table_and_renames_it_last() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let statements = prepare_statements(&rig.config)?;
    assert_eq!(statements.len(), PREPARE_REQUESTS);
    let expected = [
        "CREATE DATABASE IF NOT EXISTS `ostyr`",
        "CREATE TABLE IF NOT EXISTS `ostyr`.`iocs` (",
        "ALTER TABLE `ostyr`.`iocs` ADD COLUMN IF NOT EXISTS `tlp`",
        "ALTER TABLE `ostyr`.`iocs` ADD COLUMN IF NOT EXISTS `checked`",
    ];
    assert!(statements.iter().zip(expected).all(|(statement, prefix)| statement.starts_with(prefix)));
    assert!(statements
        .iter()
        .all(|text| !text.contains("iocs_v2") && !text.contains("DROP") && !text.contains("INSERT")));
    assert!(!schema_statements(&rig.config)?.iter().any(|text| text.starts_with("INSERT")));
    let server = serve_bodies(
        rig.listener.try_clone()?,
        answers("0\n", &[OK; FRESH_REQUESTS - 1], [ROW_COUNT, ROW_COUNT]),
    );
    migrate_legacy(&rig.config, NOW, TOKEN, &idle)?;
    let seen = joined(server)?;
    assert_eq!(seen.len(), FRESH_REQUESTS);
    assert!(request_has(&seen, 0, &["EXISTS", "iocs_v2"]) && !request_has(&seen, 0, &["staging"]));
    assert!(seen
        .iter()
        .skip(1)
        .zip(statements.iter())
        .all(|(request, statement)| request.ends_with(statement.as_str())));
    assert!(request_has(
        &seen,
        PREPARE_REQUESTS + 1,
        &["system.tables", "iocs_v2_staging_", "startsWith"]
    ));
    assert!(seen.iter().all(|request| !request.contains("DROP")));
    assert!(request_has(
        &seen,
        PREPARE_REQUESTS + TWO,
        &["CREATE TABLE IF NOT EXISTS `ostyr`.`iocs_v2_staging_0123456789abcdef` ("]
    ));
    let copy = seen.get(PREPARE_REQUESTS + THREE).ok_or("no copy")?;
    assert!(copy.contains("INSERT INTO `ostyr`.`iocs_v2_staging_0123456789abcdef`") && copy.contains("concat('legacy:', `feed`)"));
    assert!(copy.contains("FROM `ostyr`.`iocs` FINAL") && copy.contains("toDateTime(1793707200)") && !copy.contains("now()"));
    assert!(request_has(&seen, PREPARE_REQUESTS + THREE + 1, &["count", "iocs", "1793707200"]));
    assert!(request_has(
        &seen,
        PREPARE_REQUESTS + THREE + TWO,
        &["count", "iocs_v2_staging_0123456789abcdef", "1793707200"]
    ));
    assert!(request_ends_with(
        &seen,
        FRESH_REQUESTS - 1,
        "RENAME TABLE `ostyr`.`iocs_v2_staging_0123456789abcdef` TO `ostyr`.`iocs_v2`"
    ));
    assert!(seen.iter().take(FRESH_REQUESTS - 1).all(|request| !request.contains("RENAME")));
    assert!(seen
        .iter()
        .all(|request| !request.contains("CREATE TABLE IF NOT EXISTS `ostyr`.`iocs_v2` (")));
    Ok(())
}


#[test]
fn a_start_that_finds_the_per_feed_table_copies_nothing_and_drops_only_leftovers() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve_bodies(rig.listener.try_clone()?, replies("1\n", &[OK; PREPARE_REQUESTS + 1]));
    migrate_legacy(&rig.config, NOW, TOKEN, &idle)?;
    let seen = joined(server)?;
    assert_eq!(seen.len(), PREPARE_REQUESTS + TWO);
    assert!(request_has(&seen, PREPARE_REQUESTS + 1, &["system.tables"]));
    assert!(seen
        .iter()
        .all(|request| !request.contains("INSERT") && !request.contains("DROP") && !request.contains("CREATE TABLE IF NOT EXISTS `ostyr`.`iocs_v2")));
    let mut leftover = replies("1\n", &[OK; PREPARE_REQUESTS]);
    leftover.push((OK, b"iocs_v2_staging_fedcba9876543210\n".to_vec()));
    leftover.push((OK, Vec::new()));
    let second = serve_bodies(rig.listener.try_clone()?, leftover);
    migrate_legacy(&rig.config, NOW, TOKEN, &idle)?;
    let again = joined(second)?;
    assert_eq!(again.len(), PREPARE_REQUESTS + THREE);
    assert!(request_ends_with(
        &again,
        PREPARE_REQUESTS + TWO,
        "DROP TABLE IF EXISTS `ostyr`.`iocs_v2_staging_fedcba9876543210`"
    ));
    assert!(again.iter().all(|request| !request.contains("INSERT") && !request.contains("RENAME")));
    Ok(())
}


#[test]
fn a_copy_failing_after_the_staging_table_is_created_is_redone_by_the_next_start() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let mut statuses = vec![OK; PREPARE_REQUESTS + TWO];
    statuses.push(SERVER_ERROR);
    let first = serve_bodies(rig.listener.try_clone()?, replies("0\n", &statuses));
    assert!(matches!(migrate_legacy(&rig.config, NOW, TOKEN, &idle), Err(LoadError::Schema(_))));
    let seen = joined(first)?;
    assert_eq!(seen.len(), PREPARE_REQUESTS + THREE + 1);
    assert!(seen
        .iter()
        .all(|request| !request.contains("RENAME") && !request.ends_with("DROP TABLE IF EXISTS `ostyr`.`iocs_v2`")));
    let second = serve_bodies(
        rig.listener.try_clone()?,
        answers("0\n", &[OK; FRESH_REQUESTS - 1], [ROW_COUNT, ROW_COUNT]),
    );
    migrate_legacy(&rig.config, NOW, TOKEN, &idle)?;
    let again = joined(second)?;
    assert_eq!(again.len(), FRESH_REQUESTS);
    assert!(request_has(&again, PREPARE_REQUESTS + 1, &["system.tables"]));
    assert!(request_ends_with(&again, FRESH_REQUESTS - 1, "TO `ostyr`.`iocs_v2`"));
    Ok(())
}


const NOW_EPOCH: u32 = 1_793_707_200;


const COPY_REQUESTS: usize = 6;


const LEFTOVER_LIST: &str = "iocs_v2_staging_fedcba9876543210\niocs_v2_staging\niocs_v2_staging_x\nother_v2_staging_fedcba9876543211\n\
                             iocs_v2_staging_FEDCBA9876543210\niocs_v2_staging_fedcba9876543212\n";


fn copy_replies(list: &str, drops: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut all = vec![(OK, list.as_bytes().to_vec())];
    all.extend(std::iter::repeat_n((OK, Vec::new()), drops + TWO));
    all.push((OK, ROW_COUNT.as_bytes().to_vec()));
    all.push((OK, ROW_COUNT.as_bytes().to_vec()));
    all.push((OK, Vec::new()));
    all
}


fn start_replies(list: &str, drops: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut all = vec![(OK, b"0\n".to_vec())];
    all.extend(std::iter::repeat_n((OK, Vec::new()), PREPARE_REQUESTS));
    all.extend(copy_replies(list, drops));
    all
}


#[test]
fn the_staging_tables_of_older_starts_are_dropped_each_by_its_own_name_and_nothing_else() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve_bodies(rig.listener.try_clone()?, start_replies(LEFTOVER_LIST, TWO));
    migrate_legacy(&rig.config, NOW, TOKEN, &idle)?;
    let seen = joined(server)?;
    assert_eq!(seen.len(), FRESH_REQUESTS + TWO);
    assert_eq!(seen.iter().filter(|request| request.contains("DROP")).count(), TWO);
    assert!(request_ends_with(
        &seen,
        PREPARE_REQUESTS + TWO,
        "DROP TABLE IF EXISTS `ostyr`.`iocs_v2_staging_fedcba9876543210`"
    ));
    assert!(request_ends_with(
        &seen,
        PREPARE_REQUESTS + THREE,
        "DROP TABLE IF EXISTS `ostyr`.`iocs_v2_staging_fedcba9876543212`"
    ));
    assert!(request_has(
        &seen,
        PREPARE_REQUESTS + THREE + 1,
        &["CREATE TABLE IF NOT EXISTS `ostyr`.`iocs_v2_staging_0123456789abcdef`"]
    ));
    assert!(request_ends_with(
        &seen,
        FRESH_REQUESTS + 1,
        "RENAME TABLE `ostyr`.`iocs_v2_staging_0123456789abcdef` TO `ostyr`.`iocs_v2`"
    ));
    assert!(seen
        .iter()
        .all(|request| !request.contains("RENAME TABLE `ostyr`.`iocs_v2_staging_fedcba")));
    Ok(())
}


#[test]
fn a_refused_staging_drop_stops_the_start_by_name_before_anything_is_created() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let mut replies = start_replies("iocs_v2_staging_fedcba9876543210\n", 1);
    replies.truncate(PREPARE_REQUESTS + TWO);
    replies.push((SERVER_ERROR, Vec::new()));
    let server = serve_bodies(rig.listener.try_clone()?, replies);
    let refused = migrate_legacy(&rig.config, NOW, TOKEN, &idle);
    assert!(matches!(refused, Err(LoadError::StagingDrop(InsertClass::Unavailable))));
    let seen = joined(server)?;
    assert_eq!(seen.len(), PREPARE_REQUESTS + THREE);
    assert!(seen
        .iter()
        .all(|request| !request.contains("CREATE TABLE IF NOT EXISTS `ostyr`.`iocs_v2_staging")));
    Ok(())
}


#[test]
fn an_unreadable_leftover_list_stops_the_start_before_anything_is_created() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let mut replies = start_replies("", 0);
    replies.truncate(PREPARE_REQUESTS + 1);
    replies.push((SERVER_ERROR, Vec::new()));
    let server = serve_bodies(rig.listener.try_clone()?, replies);
    assert!(matches!(
        migrate_legacy(&rig.config, NOW, TOKEN, &idle),
        Err(LoadError::Schema(InsertClass::Unavailable))
    ));
    assert_eq!(joined(server)?.len(), PREPARE_REQUESTS + TWO);
    Ok(())
}


fn stepping(step: Duration) -> impl Fn() -> Duration {
    let calls = Cell::<u32>::default();
    move || {
        calls.set(calls.get() + 1);
        step * calls.get()
    }
}


#[test]
fn the_copy_runs_under_its_own_deadline_and_not_under_the_round_timeout() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let agent = agent_for(&rig.config)?;
    let step = Duration::from_millis(rig.config.timeout_ms) * u32::try_from(TWO)?;
    let server = serve_bodies(rig.listener.try_clone()?, copy_replies("", 0));
    copy_legacy(&agent, &rig.config, PASSWORD, TOKEN, NOW_EPOCH, &stepping(step))?;
    assert_eq!(joined(server)?.len(), COPY_REQUESTS);
    Ok(())
}


#[test]
fn a_copy_past_its_own_deadline_sends_nothing_more_and_is_named() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let agent = agent_for(&rig.config)?;
    let step = Duration::from_millis(COPY_TIMEOUT_MS) / u32::try_from(THREE)?;
    let mut replies = copy_replies("", 0);
    replies.truncate(TWO);
    let server = serve_bodies(rig.listener.try_clone()?, replies);
    let refused = copy_legacy(&agent, &rig.config, PASSWORD, TOKEN, NOW_EPOCH, &stepping(step));
    assert!(matches!(refused, Err(LoadError::Schema(InsertClass::Timeout))));
    let seen = joined(server)?;
    assert_eq!(seen.len(), TWO);
    assert!(seen.iter().all(|request| !request.contains("INSERT") && !request.contains("RENAME")));
    Ok(())
}


#[test]
fn a_fresh_token_is_valid_and_differs_between_calls() -> TestResult {
    let first = fresh_token();
    assert!(valid_token(&first) && valid_token(&fresh_token()));
    assert_ne!(first, fresh_token());
    Ok(())
}


#[test]
fn a_count_mismatch_stops_the_start_by_name_and_nothing_is_renamed() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve_bodies(rig.listener.try_clone()?, answers("0\n", &[OK; FRESH_REQUESTS - TWO], ["7\n", "6\n"]));
    let refused = migrate_legacy(&rig.config, NOW, TOKEN, &idle);
    assert!(matches!(refused, Err(LoadError::CopyMismatch { legacy, staging }) if legacy == LEGACY_ROWS && staging == LEGACY_ROWS - 1));
    let seen = joined(server)?;
    assert_eq!(seen.len(), FRESH_REQUESTS - 1);
    assert!(seen.iter().all(|request| !request.contains("RENAME")));
    Ok(())
}


#[test]
fn a_refused_rename_and_an_unreadable_count_are_named() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let mut statuses = vec![OK; FRESH_REQUESTS - TWO];
    statuses.push(SERVER_ERROR);
    let server = serve_bodies(rig.listener.try_clone()?, answers("0\n", &statuses, [ROW_COUNT, ROW_COUNT]));
    assert!(matches!(
        migrate_legacy(&rig.config, NOW, TOKEN, &idle),
        Err(LoadError::RenameRefused(InsertClass::Unavailable))
    ));
    joined(server)?;
    let garbled = serve_bodies(
        rig.listener.try_clone()?,
        answers("0\n", &[OK; FRESH_REQUESTS - THREE], ["seven\n", ROW_COUNT]),
    );
    assert!(matches!(migrate_legacy(&rig.config, NOW, TOKEN, &idle), Err(LoadError::CountReply)));
    joined(garbled)?;
    Ok(())
}


#[test]
fn a_refused_preparation_stops_before_any_copy_and_a_bad_setting_before_any_request() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let server = serve_bodies(rig.listener.try_clone()?, replies("0\n", &[SERVER_ERROR]));
    assert!(matches!(migrate_legacy(&rig.config, NOW, TOKEN, &idle), Err(LoadError::Schema(_))));
    assert_eq!(joined(server)?.len(), TWO);
    let bad = ClickhouseConfig {
        table: "a;b".to_owned(),
        ..rig.config.clone()
    };
    assert!(matches!(migrate_legacy(&bad, NOW, TOKEN, &idle), Err(LoadError::Settings(_))));
    assert!(prepare_statements(&bad).is_err());
    let missing = ClickhouseConfig {
        password_file: rig.dir.path().join("absent"),
        ..rig.config.clone()
    };
    assert!(matches!(migrate_legacy(&missing, NOW, TOKEN, &idle), Err(LoadError::Password(_))));
    assert!(untouched(&rig.listener)?);
    Ok(())
}


#[test]
fn the_existence_read_refuses_what_is_not_a_clear_answer() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let agent = agent_for(&rig.config)?;
    let read = |reply: (&'static str, Vec<u8>)| -> Result<Result<bool, LoadError>, Box<dyn std::error::Error>> {
        let listener = rig.listener.try_clone()?;
        let server = serve_bodies(listener, vec![reply]);
        let answer = table_exists(&agent, &rig.config, PASSWORD, ONE_HOUR);
        joined(server)?;
        Ok(answer)
    };
    assert!(matches!(read((OK, b"1\n".to_vec()))?, Ok(true)));
    assert!(matches!(read((OK, b"0\n".to_vec()))?, Ok(false)));
    assert!(matches!(read((OK, b"2\n".to_vec()))?, Err(LoadError::ExistsReply)));
    assert!(matches!(read((OK, Vec::new()))?, Err(LoadError::ExistsReply)));
    assert!(matches!(
        read((OK, NOT_UTF8.to_vec()))?,
        Err(LoadError::AnswerRead(ErrorKind::InvalidData))
    ));
    assert!(matches!(read((SERVER_ERROR, b"1\n".to_vec()))?, Err(LoadError::Schema(_))));
    assert!(matches!(
        table_exists(&agent, &rig.config, PASSWORD, Duration::ZERO),
        Err(LoadError::Schema(InsertClass::Timeout))
    ));
    let (_free, port) = closed_socket()?;
    let closed = ClickhouseConfig {
        url: format!("http://127.0.0.1:{port}"),
        ..rig.config.clone()
    };
    assert!(matches!(
        table_exists(&agent, &closed, PASSWORD, ONE_HOUR),
        Err(LoadError::Schema(InsertClass::Unavailable))
    ));
    let bad = ClickhouseConfig {
        table: "a;b".to_owned(),
        ..rig.config.clone()
    };
    assert!(matches!(table_exists(&agent, &bad, PASSWORD, ONE_HOUR), Err(LoadError::Statement(_))));
    Ok(())
}


/// A bound, never listening socket: connections to it are refused and its port stays taken while it lives.
fn closed_socket() -> std::io::Result<(Socket, u16)> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("not an inet address"))?
        .port();
    Ok((socket, port))
}


#[test]
fn an_unreachable_server_is_unavailable_and_an_error_is_summarised() -> TestResult {
    let rig = rig(LONG_TIMEOUT_MS)?;
    let agent = agent_for(&rig.config)?;
    let (_free, port) = closed_socket()?;
    let config = ClickhouseConfig {
        url: format!("http://127.0.0.1:{port}"),
        ..rig.config.clone()
    };
    assert_eq!(
        post(&agent, &config, PASSWORD, None, String::new(), ONE_HOUR),
        Some(InsertClass::Unavailable)
    );
    let summary = summarise(&Err(LoadError::Schema(InsertClass::Timeout)));
    assert_eq!((summary.clickhouse_rows_sent, summary.clickhouse_rows_not_canonical), (0, 0));
    assert!(summary.error.is_some_and(|text| text.contains("Timeout")));
    let clean = summarise(&Ok(LoadOutcome::default()));
    assert_eq!(clean.error, None);
    let skipped = summarise(&Ok(LoadOutcome {
        not_canonical: TWO as u64,
        ..LoadOutcome::default()
    }));
    assert_eq!(skipped.clickhouse_rows_not_canonical, TWO as u64);
    Ok(())
}


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


#[cfg(unix)]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)?;
    std::fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)
}
