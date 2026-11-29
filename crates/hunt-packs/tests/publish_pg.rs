#![cfg(unix)]


#[path = "common/cases.rs"]
mod case_replies;
mod common;


use alerts::store::{INSERT_SQL, MIGRATIONS as ALERTS_MIGRATIONS};
use cases::store::MIGRATIONS as CASES_MIGRATIONS;
use common::types::TestResult;
use core_config::load::load_file;
use core_pg::connect::connect;
use core_pg::migrate::digest_of;
use core_pg::settings::PgSettings;
use core_pg::transaction::{BEGIN_SQL, COMMIT_SQL, ROLLBACK_SQL};
use hunt_packs::finding_alerts::{Publication, Target};
use hunt_packs::model::EntityKind;
use hunt_packs::publish::{check_alerts_current, publish_on, publish_pg, CheckError, Stage, ADD_SQL, IDLE_SQL, LOCK_SQL, PRUNE_SQL, USED_SQL};
use hunt_packs::reconnect::Link;
use hunt_packs::schedule::RunWindow;
use hunt_packs::serve::publish_owned;
use hunt_packs::store::{FINDING_INSERTED, FINDING_SQL, SET_SQL};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT8_OID, TEXT_OID};
use pg_fake::types::Handler;
use rcgen::SanType;
use socket2::{Domain, Socket, Type};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;


const PG_PASSWORD: &str = "p";


const OWNER_ONLY: u32 = 0o600;


const END: i64 = 1_700_000_000;


const START: i64 = END - 3_600;


const NOW_MICROS: u64 = 1_700_000_100_000_000;


const DRAIN_LIMIT: usize = 200;


const HANG_GUARD: Duration = Duration::from_secs(120);


const TWO: i64 = 2;


const NEXT: usize = 1;


const PAIR: usize = 2;


const DIGEST_CHARS: usize = 64;


fn settings_for(dir: &Path, port: u16, ca_pem: &str) -> Result<PgSettings, Box<dyn std::error::Error>> {
    fs::write(dir.join("pg.pass"), PG_PASSWORD)?;
    fs::set_permissions(dir.join("pg.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(dir.join("ca.pem"), ca_pem)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    Ok(load_file::<PgSettings>(&dir.join("pg.yaml"))?)
}


fn typed(parameters: &[i32], column: i32, rows: Vec<Vec<Option<Vec<u8>>>>) -> Reply {
    Reply::Typed {
        parameters: parameters.to_vec(),
        columns: vec![column],
        rows,
    }
}


/// A handler that serves every statement of a clean publish; `failing` makes one statement fail with the given reply.
fn store(failing: &'static str, reply: Reply) -> Handler {
    Arc::new(move |sql| {
        if sql == failing {
            reply.clone()
        } else if let Some(case_reply) = case_replies::case_reply(sql) {
            case_reply
        } else if sql == FINDING_SQL {
            typed(
                &[TEXT_OID, TEXT_OID, INT8_OID, INT8_OID, INT8_OID, INT8_OID],
                INT8_OID,
                vec![vec![int8_cell(FINDING_INSERTED)]],
            )
        } else if sql == LOCK_SQL {
            typed(&[TEXT_OID, TEXT_OID], INT8_OID, vec![vec![int8_cell(1)]])
        } else if sql == USED_SQL {
            typed(&[TEXT_OID, TEXT_OID, INT8_OID], INT8_OID, Vec::new())
        } else if sql == INSERT_SQL {
            typed(&[TEXT_OID, TEXT_OID], TEXT_OID, vec![vec![Some(b"1".to_vec())]])
        } else if sql == ADD_SQL {
            typed(&[TEXT_OID, TEXT_OID, INT8_OID, INT8_OID], INT8_OID, vec![vec![int8_cell(TWO)]])
        } else if sql == PRUNE_SQL {
            typed(&[TEXT_OID, INT8_OID], INT8_OID, vec![vec![int8_cell(0)]])
        } else if sql == SET_SQL {
            typed(&[TEXT_OID, TEXT_OID, INT8_OID], INT8_OID, vec![vec![int8_cell(END)]])
        } else {
            Reply::Done
        }
    })
}


fn publication() -> Publication {
    Publication {
        tenant: "a".to_owned(),
        pack_id: "rarity.rare".to_owned(),
        finding_id: "rarity.rare".to_owned(),
        window: RunWindow { start: START, end: END },
        matches: 1,
        baseline: 0,
        target: Target::Entities(EntityKind::Host),
        names: vec!["h1".to_owned(), "h2".to_owned()],
        wide: BTreeMap::new(),
        now_micros: NOW_MICROS,
    }
}


fn never() -> bool {
    false
}


async fn served(handler: Handler) -> Result<(Fake, PgSettings, tempfile::TempDir), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem)?;
    Ok((fake, settings, dir))
}


fn drain(fake: &mut Fake) -> Vec<String> {
    (0..DRAIN_LIMIT).map_while(|_| fake.statements.try_recv().ok()).collect()
}


fn position(statements: &[String], needle: &str) -> Option<usize> {
    statements.iter().position(|statement| statement.contains(needle))
}


#[tokio::test(flavor = "multi_thread")]
async fn one_real_transaction_writes_the_finding_the_alerts_and_the_state_in_order() -> TestResult {
    let (mut fake, settings, _dir) = served(store("", Reply::Done)).await?;
    let client = connect(&settings).await?;
    let published = tokio::time::timeout(HANG_GUARD, publish_on(&client, &never, &publication())).await??;
    assert_eq!((published.stored, published.inserted, published.omitted), (END, TWO as usize, 0));
    let statements = drain(&mut fake);
    let order = [
        BEGIN_SQL,
        IDLE_SQL,
        "INSERT INTO hunt_pack_findings",
        "pg_advisory_xact_lock",
        "FROM hunt_alert_budget",
        "INSERT INTO alerts",
        "INSERT INTO hunt_alert_budget",
        "DELETE FROM hunt_alert_budget",
        "hunt_case_budget/",
        "FROM hunt_case_budget",
        "INSERT INTO cases",
        "FROM cases WHERE tenant",
        "INSERT INTO hunt_case_budget",
        "DELETE FROM hunt_case_budget",
        "INSERT INTO hunt_pack_runs",
        COMMIT_SQL,
    ];
    let places: Vec<Option<usize>> = order.iter().map(|needle| position(&statements, needle)).collect();
    assert!(places.iter().all(Option::is_some), "{statements:?}");
    assert!(places.windows(PAIR).all(|pair| pair.first() < pair.get(NEXT)), "{statements:?}");
    assert!(position(&statements, ROLLBACK_SQL).is_none());
    assert!(
        statements.iter().any(|statement| statement.contains("PARAMS a|rarity.rare")),
        "{statements:?}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_locked_alerts_table_rolls_the_whole_transaction_back() -> TestResult {
    let (mut fake, settings, _dir) = served(store(INSERT_SQL, Reply::Error("55P03"))).await?;
    let client = connect(&settings).await?;
    let error = tokio::time::timeout(HANG_GUARD, publish_on(&client, &never, &publication()))
        .await?
        .err()
        .ok_or("accepted")?;
    assert_eq!((error.stage, error.broken), (Stage::Alerts, false));
    assert!(!error.reason.contains("secret-parameter-text"), "{}", error.reason);
    let statements = drain(&mut fake);
    assert!(position(&statements, ROLLBACK_SQL).is_some());
    assert!(position(&statements, COMMIT_SQL).is_none());
    assert!(position(&statements, "INSERT INTO hunt_pack_runs").is_none());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stop_before_the_first_statement_after_begin_rolls_back() -> TestResult {
    let (mut fake, settings, _dir) = served(store("", Reply::Done)).await?;
    let client = connect(&settings).await?;
    let error = tokio::time::timeout(HANG_GUARD, publish_on(&client, &|| true, &publication()))
        .await?
        .err()
        .ok_or("accepted")?;
    assert_eq!(error.stage, Stage::Stopped);
    let statements = drain(&mut fake);
    assert!(position(&statements, ROLLBACK_SQL).is_some());
    assert!(position(&statements, "INSERT INTO hunt_pack_findings").is_none());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn publish_pg_uses_the_linked_client_and_keeps_it_after_a_clean_commit() -> TestResult {
    let (_fake, settings, _dir) = served(store("", Reply::Done)).await?;
    let held = Arc::new(connect(&settings).await?);
    let link = Mutex::new(Link {
        client: Some(Arc::clone(&held)),
        failures: 0,
        retry_at: None,
    });
    let published = tokio::time::timeout(HANG_GUARD, publish_pg(&link, &settings, &never, publication())).await??;
    assert_eq!(published.stored, END);
    let state = link.lock().map_err(|_| "poisoned")?;
    assert!(state.client.as_ref().is_some_and(|client| Arc::ptr_eq(client, &held)));
    Ok(())
}


#[tokio::test]
async fn a_commit_with_an_unknown_outcome_drops_the_client_so_the_next_call_reconnects() -> TestResult {
    let inner = store("", Reply::Done);
    let pausing: Handler = Arc::new(move |sql| {
        if sql == COMMIT_SQL {
            tokio::time::pause();
            Reply::Hang
        } else {
            inner(sql)
        }
    });
    let (mut fake, settings, _dir) = served(pausing).await?;
    let link = Mutex::new(Link {
        client: Some(Arc::new(connect(&settings).await?)),
        failures: 0,
        retry_at: None,
    });
    let error = tokio::time::timeout(HANG_GUARD, publish_pg(&link, &settings, &never, publication()))
        .await?
        .err()
        .ok_or("accepted")?;
    assert_eq!((error.stage, error.broken), (Stage::Commit, true));
    assert!(link.lock().map_err(|_| "poisoned")?.client.is_none());
    assert!(position(&drain(&mut fake), COMMIT_SQL).is_some());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_hook_future_owns_its_state_and_reads_the_stop_receiver() -> TestResult {
    let (_fake, settings, _dir) = served(store("", Reply::Done)).await?;
    let link = Arc::new(Mutex::new(Link {
        client: Some(Arc::new(connect(&settings).await?)),
        failures: 0,
        retry_at: None,
    }));
    let pg = Arc::new(settings);
    let (_sender, receiver) = tokio::sync::watch::channel(false);
    let published = tokio::time::timeout(HANG_GUARD, publish_owned(Arc::clone(&link), Arc::clone(&pg), receiver, publication())).await??;
    assert_eq!(published.stored, END);
    let (_stop, stopping) = tokio::sync::watch::channel(true);
    let stopped = tokio::time::timeout(HANG_GUARD, publish_owned(link, pg, stopping, publication()))
        .await?
        .err()
        .ok_or("accepted")?;
    assert_eq!(stopped.stage, Stage::Stopped);
    Ok(())
}


/// A bound, never listening socket: connections to it are refused and its port stays taken while it lives.
fn closed_socket() -> std::io::Result<(Socket, u16)> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((loopback(), 0)).into())?;
    let port = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("not an inet address"))?
        .port();
    Ok((socket, port))
}


#[tokio::test(flavor = "multi_thread")]
async fn no_connection_is_a_begin_stage_failure_and_nothing_is_sent() -> TestResult {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let (_held, port) = closed_socket()?;
    let settings = settings_for(dir.path(), port, &pki.ca_pem)?;
    let link = Mutex::new(Link {
        client: None,
        failures: 0,
        retry_at: None,
    });
    let error = tokio::time::timeout(HANG_GUARD, publish_pg(&link, &settings, &never, publication()))
        .await?
        .err()
        .ok_or("accepted")?;
    assert_eq!((error.stage, error.broken), (Stage::Begin, false));
    Ok(())
}


fn alerts_applied(all: bool) -> Handler {
    Arc::new(move |sql| {
        if sql.contains("namespace OPERATOR(pg_catalog.=) 'alerts'") {
            Reply::Rows(
                ALERTS_MIGRATIONS
                    .iter()
                    .take(if all { ALERTS_MIGRATIONS.len() } else { 1 })
                    .map(|migration| vec!["alerts".to_owned(), migration.version.to_owned(), digest_of(migration.sql)])
                    .collect(),
            )
        } else if sql.contains(case_replies::CASES_MARK) {
            case_replies::cases_applied(usize::MAX)
        } else {
            Reply::Done
        }
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_start_check_accepts_a_current_alerts_namespace_and_names_a_pending_one() -> TestResult {
    let (_fake, settings, _dir) = served(alerts_applied(true)).await?;
    let client = connect(&settings).await?;
    check_alerts_current(&client).await?;
    let (_late, late_settings, _late_dir) = served(alerts_applied(false)).await?;
    let late = connect(&late_settings).await?;
    let error = check_alerts_current(&late).await.err().ok_or("accepted")?;
    assert!(matches!(error, CheckError::Pending { pending } if pending == ALERTS_MIGRATIONS.len() - 1));
    assert!(error.to_string().contains("alerts"));
    let (_empty, empty_settings, _empty_dir) = served(Arc::new(|_| Reply::Done)).await?;
    let none = connect(&empty_settings).await?;
    assert!(matches!(check_alerts_current(&none).await, Err(CheckError::Pending { pending }) if pending == ALERTS_MIGRATIONS.len()));
    let (_broken, broken_settings, _broken_dir) = served(Arc::new(|_| Reply::Error("XX000"))).await?;
    let failing = connect(&broken_settings).await?;
    assert!(matches!(check_alerts_current(&failing).await, Err(CheckError::Read(_))));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_applied_record_with_another_digest_is_refused_at_the_start() -> TestResult {
    let (_fake, settings, _dir) = served(Arc::new(|sql| {
        if sql.contains("namespace OPERATOR(pg_catalog.=) 'alerts'") {
            Reply::Rows(vec![vec!["alerts".to_owned(), "001_alerts".to_owned(), "0".repeat(DIGEST_CHARS)]])
        } else {
            Reply::Done
        }
    }))
    .await?;
    let client = connect(&settings).await?;
    assert!(matches!(check_alerts_current(&client).await, Err(CheckError::Read(_))));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_start_check_names_a_pending_or_unreadable_cases_namespace() -> TestResult {
    let late: Handler = Arc::new(|sql| {
        if sql.contains(case_replies::ALERTS_MARK) {
            case_replies::alerts_applied()
        } else if sql.contains(case_replies::CASES_MARK) {
            case_replies::cases_applied(CASES_APPLIED_EARLY)
        } else {
            Reply::Done
        }
    });
    let (_fake, settings, _dir) = served(late).await?;
    let client = connect(&settings).await?;
    let error = check_alerts_current(&client).await.err().ok_or("accepted")?;
    assert!(matches!(error, CheckError::PendingCases { pending } if pending == CASES_MIGRATIONS.len() - CASES_APPLIED_EARLY));
    assert!(error.to_string().contains("cases"));
    let broken: Handler = Arc::new(|sql| {
        if sql.contains(case_replies::ALERTS_MARK) {
            case_replies::alerts_applied()
        } else if sql.contains(case_replies::CASES_MARK) {
            Reply::Error("XX000")
        } else {
            Reply::Done
        }
    });
    let (_other, other_settings, _other_dir) = served(broken).await?;
    let failing = connect(&other_settings).await?;
    assert!(matches!(check_alerts_current(&failing).await, Err(CheckError::ReadCases(_))));
    Ok(())
}


const CASES_APPLIED_EARLY: usize = 4;


#[tokio::test(flavor = "multi_thread")]
async fn a_cases_record_with_another_digest_is_refused_at_the_start() -> TestResult {
    let (_fake, settings, _dir) = served(Arc::new(|sql| {
        if sql.contains(case_replies::ALERTS_MARK) {
            case_replies::alerts_applied()
        } else if sql.contains(case_replies::CASES_MARK) {
            Reply::Rows(vec![vec!["cases".to_owned(), "001_cases".to_owned(), "0".repeat(DIGEST_CHARS)]])
        } else {
            Reply::Done
        }
    }))
    .await?;
    let client = connect(&settings).await?;
    assert!(matches!(check_alerts_current(&client).await, Err(CheckError::ReadCases(_))));
    Ok(())
}
