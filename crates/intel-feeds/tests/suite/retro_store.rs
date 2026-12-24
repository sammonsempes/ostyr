#![cfg(unix)]


use crate::types::TestResult;
use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::model::{Alert, Severity, Summary};
use alerts::store::{INSERT_SQL, MIGRATIONS};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::PgSettings;
use intel_feeds::limits::RETRO_STORE_SECONDS;
use intel_feeds::retro_store::{production_store, store_alerts, RetroStore};
use intel_feeds::types::{StoreFuture, StoreWorkFn};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{start, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::future::pending;
use std::io::{self, ErrorKind, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Arc;
use std::thread::spawn;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::oneshot;
use tokio::task::spawn_blocking;
use tokio::time::sleep;


const PASSWORD: &str = "RETROPG-5b1c77e0";


const PASSWORD_MODE: u32 = 0o600;


const UNUSED_PORT: u16 = 1;


const STATEMENT_SECONDS: u64 = 7;


const HOUR_SECONDS: u64 = 3_600;


const DEADLINE_SECONDS: u64 = 120;


const JUST_BEFORE: Duration = Duration::from_millis(119_999);


const JUST_AFTER: Duration = Duration::from_millis(120_001);


const STORED: usize = 7;


const HANG_GUARD: Duration = Duration::from_secs(60);


const BAD_FUNCTION: &str = "public.planted()";


struct Site {
    dir: TempDir,
    fake: Fake,
    settings: PgSettings,
    _runtime: Runtime,
}


fn settings_at(dir: &Path, port: u16) -> PgSettings {
    PgSettings {
        host: "127.0.0.1".to_owned(),
        port,
        database: "ostyr".to_owned(),
        user: "intel".to_owned(),
        password_file: dir.join("pg.pw").display().to_string(),
        ca_file: dir.join("ca.pem").display().to_string(),
        connect_timeout_secs: HANG_GUARD.as_secs(),
        statement_timeout_secs: STATEMENT_SECONDS,
    }
}


fn write_password(dir: &Path) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PASSWORD_MODE)
        .open(dir.join("pg.pw"))?;
    writeln!(file, "{PASSWORD}")
}


fn site(handler: Handler) -> Result<Site, Box<dyn Error>> {
    let runtime = Runtime::new()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = runtime.block_on(start(Mode::Tls(pki.server), PASSWORD, handler))?;
    let dir = tempdir()?;
    write_password(dir.path())?;
    fs::write(dir.path().join("ca.pem"), pki.ca_pem)?;
    let settings = settings_at(dir.path(), fake.port);
    Ok(Site {
        dir,
        fake,
        settings,
        _runtime: runtime,
    })
}


fn answer(sql: &str) -> Reply {
    if sql.contains(INSERT_SQL) {
        Reply::Rows(vec![vec!["1".to_owned()]])
    } else {
        Reply::Done
    }
}


fn statements(site: &mut Site) -> Vec<String> {
    std::iter::from_fn(|| site.fake.statements.try_recv().ok()).collect()
}


fn connections(site: &mut Site) -> usize {
    std::iter::from_fn(|| site.fake.passwords.try_recv().ok()).count()
}


fn scope() -> Result<TenantScope, PgError> {
    tenant_scope("tenant-a")
}


fn one_alert() -> Alert {
    let event_ids = vec!["retro:1".to_owned()];
    Alert {
        id: alert_id("tenant-a", "intel.retro_match.ip", &event_ids),
        tenant: "tenant-a".to_owned(),
        rule_id: "intel.retro_match.ip".to_owned(),
        rule_title: "Past traffic".to_owned(),
        severity: Severity::Medium,
        event_time: "2026-11-03T12:00:00Z".to_owned(),
        created_micros: 1,
        host_name: None,
        user_name: None,
        event_ids,
        summary: Summary {
            text: "{}".to_owned(),
            truncated: false,
            original_bytes: "{}".len() as u64,
        },
    }
}


fn count_of(seen: &[String], text: &str) -> usize {
    seen.iter().filter(|sql| sql.contains(text)).count()
}


/// Every module's records are read by `migrate_now`, and only by it.
fn migrated(seen: &[String]) -> bool {
    MIGRATIONS.iter().all(|migration| count_of(seen, migration.sql) == 1)
}


#[test]
fn the_first_step_migrates_a_later_one_only_inserts_and_each_has_its_own_connection() -> TestResult {
    let mut site = site(Arc::new(|sql: &str| answer(sql)))?;
    let store = production_store(site.settings.clone());
    let alert = one_alert();
    assert_eq!(store_alerts(&store, &scope()?, std::slice::from_ref(&alert))?, 1);
    let first = statements(&mut site);
    assert!(migrated(&first), "{first:?}");
    assert_eq!(count_of(&first, INSERT_SQL), 1);
    let insert_at = first.iter().position(|sql| sql.contains(INSERT_SQL));
    assert!(first.iter().rposition(|sql| sql.contains("schema_migrations")) < insert_at, "{first:?}");
    let bound = first.iter().find(|sql| sql.contains(&alert.id)).ok_or("no alert was bound")?;
    assert!(bound.starts_with("PARAMS tenant-a|") && bound.contains("intel.retro_match.ip"), "{bound}");
    assert_eq!(connections(&mut site), 1);
    assert_eq!(store_alerts(&store, &scope()?, std::slice::from_ref(&alert))?, 1);
    let second = statements(&mut site);
    assert_eq!(count_of(&second, "schema_migrations"), 0, "{second:?}");
    assert_eq!(count_of(&second, INSERT_SQL), 1);
    assert_eq!(connections(&mut site), 1);
    let own_deadline = format!("SET statement_timeout = {};", Duration::from_secs(STATEMENT_SECONDS).as_millis());
    [&first, &second].iter().for_each(|seen| {
        let before_insert = seen.iter().take_while(|sql| !sql.contains(INSERT_SQL)).last();
        assert!(before_insert.is_some_and(|sql| sql.contains(&own_deadline)), "{before_insert:?}");
    });
    assert!(first.first().is_some_and(|sql| sql.contains(&own_deadline)), "{:?}", first.first());
    Ok(())
}


#[test]
fn a_step_without_alerts_still_connects_and_a_dead_server_is_an_error() -> TestResult {
    let mut site = site(Arc::new(|sql: &str| answer(sql)))?;
    let store = production_store(site.settings.clone());
    assert_eq!(store_alerts(&store, &scope()?, &[])?, 0);
    assert_eq!(connections(&mut site), 1);
    assert_eq!(store_alerts(&store, &scope()?, &[])?, 0);
    assert_eq!(connections(&mut site), 1);
    let held = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    held.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = held.local_addr()?.as_socket().ok_or("no address")?.port();
    let dead = production_store(settings_at(site.dir.path(), port));
    assert!(matches!(store_alerts(&dead, &scope()?, &[]), Err(StoreError::Pg(PgError::Client(_)))));
    Ok(())
}


#[test]
fn an_unrepaired_function_fails_the_step_at_once_and_the_next_step_migrates_again() -> TestResult {
    let repaired = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&repaired);
    let mut site = site(Arc::new(move |sql: &str| {
        if sql.contains("pg_proc") && !seen.load(Ordering::SeqCst) {
            Reply::Rows(vec![vec![BAD_FUNCTION.to_owned(), String::new()]])
        } else {
            answer(sql)
        }
    }))?;
    let store = production_store(site.settings.clone());
    let refused = store_alerts(&store, &scope()?, &[one_alert()]);
    assert!(matches!(refused, Err(StoreError::Pg(PgError::FunctionSearchPath { .. }))), "{refused:?}");
    let first = statements(&mut site);
    assert_eq!((count_of(&first, "pg_proc"), count_of(&first, INSERT_SQL)), (1, 0));
    assert!(!store.migrated.load(Ordering::SeqCst));
    repaired.store(true, Ordering::SeqCst);
    assert_eq!(store_alerts(&store, &scope()?, &[one_alert()])?, 1);
    assert!(migrated(&statements(&mut site)));
    assert!(store.migrated.load(Ordering::SeqCst));
    Ok(())
}


fn paused_runtime() -> io::Result<Runtime> {
    Builder::new_current_thread().enable_all().start_paused(true).build()
}


fn injected(dir: &Path, work: StoreWorkFn) -> RetroStore {
    RetroStore {
        runtime: paused_runtime,
        work,
        ..production_store(settings_at(dir, UNUSED_PORT))
    }
}


fn hangs<'a>(_store: &'a RetroStore, _scope: &'a TenantScope, _alerts: &'a [Alert]) -> StoreFuture<'a> {
    Box::pin(pending())
}


async fn stored_after(delay: Duration) -> Result<usize, StoreError> {
    sleep(delay).await;
    Ok(STORED)
}


fn ends_just_before<'a>(_store: &'a RetroStore, _scope: &'a TenantScope, _alerts: &'a [Alert]) -> StoreFuture<'a> {
    Box::pin(stored_after(JUST_BEFORE))
}


fn ends_just_after<'a>(_store: &'a RetroStore, _scope: &'a TenantScope, _alerts: &'a [Alert]) -> StoreFuture<'a> {
    Box::pin(stored_after(JUST_AFTER))
}


fn is_past_deadline(outcome: &Result<usize, StoreError>) -> bool {
    matches!(outcome, Err(StoreError::Pg(PgError::ClientDeadline { seconds: DEADLINE_SECONDS })))
}


#[test]
fn a_step_that_never_ends_is_a_client_deadline_at_120_seconds() -> TestResult {
    let dir = tempdir()?;
    assert_eq!(RETRO_STORE_SECONDS, DEADLINE_SECONDS);
    assert!(is_past_deadline(&store_alerts(&injected(dir.path(), hangs), &scope()?, &[])));
    assert_eq!(store_alerts(&injected(dir.path(), ends_just_before), &scope()?, &[])?, STORED);
    assert!(is_past_deadline(&store_alerts(&injected(dir.path(), ends_just_after), &scope()?, &[])));
    Ok(())
}


#[test]
fn a_connect_that_hangs_is_cut_by_the_same_deadline() -> TestResult {
    let dir = tempdir()?;
    write_password(dir.path())?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    fs::write(dir.path().join("ca.pem"), pki.ca_pem)?;
    let silent = TcpListener::bind("127.0.0.1:0")?;
    let settings = PgSettings {
        connect_timeout_secs: HOUR_SECONDS,
        statement_timeout_secs: HOUR_SECONDS,
        ..settings_at(dir.path(), silent.local_addr()?.port())
    };
    let store = RetroStore {
        runtime: paused_runtime,
        ..production_store(settings)
    };
    let outcome = store_alerts(&store, &scope()?, &[]);
    assert!(is_past_deadline(&outcome), "{outcome:?}");
    Ok(())
}


/// Starts a blocking task that reads the FIFO named by the password file until the test closes it, as a name lookup nobody answers.
async fn start_lookup(store: &RetroStore) -> Result<(), StoreError> {
    let fifo = store.settings.password_file.clone();
    let (sender, started) = oneshot::channel();
    let lookup = spawn_blocking(move || {
        let told = sender.send(()).is_ok();
        let read = fs::read(fifo).is_ok();
        tracing::debug!(told, read, "lookup ended");
    });
    started.await.map_err(|_| StoreError::TaskFailed)?;
    drop(lookup);
    Ok(())
}


async fn lookup_then_fail(store: &RetroStore) -> Result<usize, StoreError> {
    start_lookup(store).await?;
    Err(StoreError::Busy)
}


/// A runtime entered from its own task panics in tokio.
async fn lookup_then_panic(store: &RetroStore) -> Result<usize, StoreError> {
    start_lookup(store).await?;
    Handle::current().block_on(async { Ok(STORED) })
}


fn fails_in_a_lookup<'a>(store: &'a RetroStore, _scope: &'a TenantScope, _alerts: &'a [Alert]) -> StoreFuture<'a> {
    Box::pin(lookup_then_fail(store))
}


fn panics_in_a_lookup<'a>(store: &'a RetroStore, _scope: &'a TenantScope, _alerts: &'a [Alert]) -> StoreFuture<'a> {
    Box::pin(lookup_then_panic(store))
}


/// What the step answered while its blocking task was still held; the task is released before this returns.
fn answered_while_held(work: StoreWorkFn) -> Result<Result<Result<usize, StoreError>, RecvTimeoutError>, Box<dyn Error>> {
    let dir = tempdir()?;
    let fifo = dir.path().join("pg.pw");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    let store = RetroStore {
        work,
        ..production_store(settings_at(dir.path(), UNUSED_PORT))
    };
    let tenant = scope()?;
    let (sender, answers) = channel();
    let step = spawn(move || drop(sender.send(store_alerts(&store, &tenant, &[]))));
    let answered = answers.recv_timeout(HANG_GUARD);
    drop(OpenOptions::new().read(true).write(true).open(&fifo)?);
    let ended = step.join().is_ok();
    tracing::debug!(ended, "step thread joined");
    Ok(answered)
}


#[test]
fn a_blocking_lookup_still_running_never_holds_the_end_of_a_step() -> TestResult {
    let answered = answered_while_held(fails_in_a_lookup)?;
    assert!(matches!(answered, Ok(Err(StoreError::Busy))), "{answered:?}");
    Ok(())
}


#[test]
fn a_blocking_lookup_still_running_never_holds_a_step_that_panics() -> TestResult {
    let answered = answered_while_held(panics_in_a_lookup)?;
    assert!(matches!(answered, Err(RecvTimeoutError::Disconnected)), "{answered:?}");
    Ok(())
}


#[test]
fn a_runtime_that_cannot_be_built_is_a_failed_step() -> TestResult {
    let dir = tempdir()?;
    let store = RetroStore {
        runtime: || Err(io::Error::from(ErrorKind::OutOfMemory)),
        ..production_store(settings_at(dir.path(), UNUSED_PORT))
    };
    assert!(matches!(store_alerts(&store, &scope()?, &[]), Err(StoreError::TaskFailed)));
    Ok(())
}
