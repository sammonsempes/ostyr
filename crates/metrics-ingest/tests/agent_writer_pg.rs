#![cfg(unix)]
mod common;


use cmdb::error::StoreError;
use common::types::TestResult;
use core_pg::scope::tenant_scope;
use core_pg::settings::{parse_settings, PgSettings};
use metrics_ingest::agent_asset::{agent_observation, descriptive_of};
use metrics_ingest::agent_writer::{bounded_settings, pg_write, CmdbJob, Held, WriteFailure, CMDB_CONNECT_CEILING_SECONDS};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use tokio::runtime::{Builder, Runtime};


const EVENT: &[u8] = br#"{"host":{"name":"web-1","os":{"type":"linux","platform":"ubuntu","name":"Ubuntu","version":"24.04"}}}"#;


const STORED: i128 = 1_700_000_000_000_000_000;


const LONG_CONNECT: u64 = 600;


const DRAIN_LIMIT: usize = 200;


const SECRET_MODE: u32 = 0o600;


const TWO_CONNECTIONS: usize = 2;


struct Rig {
    _server: Runtime,
    client: Runtime,
    fake: Fake,
    _dir: TempDir,
    settings: PgSettings,
}


fn applied(sql: &str) -> Reply {
    if sql.contains("cmdb_tenant_room") {
        Reply::Rows(vec![["true", "[]", "[]", ""].map(str::to_owned).to_vec()])
    } else {
        Reply::Done
    }
}


fn done() -> Handler {
    Arc::new(applied)
}


fn write_secret(path: &Path, text: &str) -> TestResult {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(SECRET_MODE))?;
    Ok(())
}


fn rig(handler: Handler) -> Result<Rig, Box<dyn std::error::Error>> {
    let server = Runtime::new()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = server.block_on(fake::start(Mode::Tls(pki.server), "p", handler))?;
    let dir = tempdir()?;
    write_secret(&dir.path().join("pg.pass"), "p")?;
    fs::write(dir.path().join("ca.pem"), &pki.ca_pem)?;
    let text = format!(
        "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\nconnect_timeout_secs: {LONG_CONNECT}\n",
        fake.port,
        dir.path().join("pg.pass").display(),
        dir.path().join("ca.pem").display()
    );
    let settings = parse_settings(&text, "pg.yaml")?;
    let client = Builder::new_current_thread().enable_all().build()?;
    Ok(Rig {
        _server: server,
        client,
        fake,
        _dir: dir,
        settings,
    })
}


fn job(tenant: &str, agent: &str) -> Result<CmdbJob, Box<dyn std::error::Error>> {
    Ok(CmdbJob {
        scope: tenant_scope(tenant)?,
        agent: agent.to_owned(),
        observation: agent_observation(agent, &descriptive_of(EVENT), STORED)?,
        taken_secs: 0,
    })
}


fn drain(fake: &mut Fake) -> Vec<String> {
    std::iter::repeat_with(|| fake.statements.try_recv())
        .take(DRAIN_LIMIT)
        .take_while(Result::is_ok)
        .flatten()
        .collect()
}


fn connections(fake: &mut Fake) -> usize {
    std::iter::repeat_with(|| fake.passwords.try_recv())
        .take(DRAIN_LIMIT)
        .take_while(Result::is_ok)
        .count()
}


#[test]
fn the_connect_deadline_is_cut_at_the_ceiling() -> TestResult {
    let held = rig(done())?;
    let bounded = bounded_settings(&held.settings);
    assert_eq!(held.settings.connect_timeout_secs, LONG_CONNECT);
    assert_eq!(bounded.connect_timeout_secs, CMDB_CONNECT_CEILING_SECONDS);
    assert_eq!(bounded.host, held.settings.host);
    Ok(())
}


#[test]
fn a_write_scopes_the_tenant_and_reuses_one_connection_while_the_settings_stay_equal() -> TestResult {
    let mut rig = rig(done())?;
    let mut live = Held::default();
    let first = pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-1")?).map_err(|failure| format!("{failure:?}"))?;
    assert!(first.created);
    let second = pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-2")?).map_err(|failure| format!("{failure:?}"))?;
    assert!(second.created);
    assert_eq!(connections(&mut rig.fake), 1);
    let statements = drain(&mut rig.fake);
    assert!(statements.iter().any(|entry| entry.starts_with("PARAMS acme|")), "{statements:?}");
    assert!(live.live.is_some());
    Ok(())
}


#[test]
fn a_changed_snapshot_reconnects() -> TestResult {
    let mut rig = rig(done())?;
    let mut live = Held::default();
    pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-1")?).map_err(|failure| format!("{failure:?}"))?;
    let changed = PgSettings {
        statement_timeout_secs: rig.settings.statement_timeout_secs + 1,
        ..rig.settings.clone()
    };
    pg_write(&rig.client, &mut live, &changed, &job("acme", "agent-1")?).map_err(|failure| format!("{failure:?}"))?;
    assert_eq!(connections(&mut rig.fake), TWO_CONNECTIONS);
    Ok(())
}


#[test]
fn a_dead_database_is_a_connect_failure() -> TestResult {
    let rig = rig(done())?;
    let dead = PgSettings {
        port: 1,
        ..rig.settings.clone()
    };
    let mut live = Held::default();
    let failure = pg_write(&rig.client, &mut live, &dead, &job("acme", "agent-1")?)
        .err()
        .ok_or("connected")?;
    assert!(matches!(failure, WriteFailure::Connect(_)), "{failure:?}");
    assert!(live.live.is_none());
    Ok(())
}


#[test]
fn a_server_that_hangs_up_is_a_database_failure_and_the_connection_is_dropped() -> TestResult {
    let rig = rig(Arc::new(|_| Reply::Drop))?;
    let mut live = Held::default();
    let failure = pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-1")?)
        .err()
        .ok_or("written")?;
    assert!(matches!(failure, WriteFailure::Store(StoreError::Pg(_))), "{failure:?}");
    assert!(live.live.is_none());
    Ok(())
}


#[test]
fn a_server_error_is_a_database_failure_too() -> TestResult {
    let rig = rig(Arc::new(|_| Reply::Error("42501")))?;
    let mut live = Held::default();
    let failure = pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-1")?)
        .err()
        .ok_or("written")?;
    assert!(matches!(failure, WriteFailure::Store(StoreError::Pg(_))), "{failure:?}");
    Ok(())
}


const ONE_SECOND: u64 = 1;


fn pg_error(failure: &WriteFailure) -> bool {
    matches!(failure, WriteFailure::Store(StoreError::Pg(_)))
}


fn arm_after_first_write(armed: &Arc<AtomicUsize>) -> Handler {
    let gate = Arc::clone(armed);
    Arc::new(move |sql: &str| {
        if gate.load(Ordering::SeqCst) == 1 {
            gate.store(0, Ordering::SeqCst);
            Reply::Drop
        } else {
            applied(sql)
        }
    })
}


#[test]
fn closed_held_connection_retried_once() -> TestResult {
    let armed = Arc::new(AtomicUsize::new(0));
    let mut rig = rig(arm_after_first_write(&armed))?;
    let mut live = Held::default();
    pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-1")?).map_err(|failure| format!("{failure:?}"))?;
    armed.store(1, Ordering::SeqCst);
    let report = pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-2")?).map_err(|failure| format!("{failure:?}"))?;
    assert!(report.created);
    assert_eq!(connections(&mut rig.fake), TWO_CONNECTIONS);
    assert!(live.live.is_some());
    Ok(())
}


#[test]
fn fresh_connection_failure_not_retried() -> TestResult {
    let mut rig = rig(Arc::new(|_| Reply::Drop))?;
    let mut live = Held::default();
    let failure = pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-1")?)
        .err()
        .ok_or("written")?;
    assert!(pg_error(&failure), "{failure:?}");
    assert_eq!(connections(&mut rig.fake), 1);
    Ok(())
}


#[test]
fn closed_held_connection_failing_again_is_one_failure_after_one_retry() -> TestResult {
    let armed = Arc::new(AtomicUsize::new(0));
    let gate = Arc::clone(&armed);
    let handler: Handler = Arc::new(move |sql: &str| if gate.load(Ordering::SeqCst) == 1 { Reply::Drop } else { applied(sql) });
    let mut rig = rig(handler)?;
    let mut live = Held::default();
    pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-1")?).map_err(|failure| format!("{failure:?}"))?;
    armed.store(1, Ordering::SeqCst);
    let failure = pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-2")?)
        .err()
        .ok_or("written")?;
    assert!(pg_error(&failure), "{failure:?}");
    assert_eq!(connections(&mut rig.fake), TWO_CONNECTIONS);
    assert!(live.live.is_none());
    Ok(())
}


#[test]
fn closed_held_connection_whose_reconnect_is_refused_is_a_connect_failure() -> TestResult {
    let armed = Arc::new(AtomicUsize::new(0));
    let mut rig = rig(arm_after_first_write(&armed))?;
    let mut live = Held::default();
    pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-1")?).map_err(|failure| format!("{failure:?}"))?;
    armed.store(1, Ordering::SeqCst);
    write_secret(Path::new(&rig.settings.password_file), "wrong")?;
    let failure = pg_write(&rig.client, &mut live, &rig.settings, &job("acme", "agent-2")?)
        .err()
        .ok_or("written")?;
    assert!(matches!(failure, WriteFailure::Connect(_)), "{failure:?}");
    assert_eq!(connections(&mut rig.fake), TWO_CONNECTIONS);
    assert!(live.live.is_none());
    Ok(())
}


#[test]
fn statement_timeout_on_live_client_not_retried() -> TestResult {
    let armed = Arc::new(AtomicUsize::new(0));
    let gate = Arc::clone(&armed);
    let handler: Handler = Arc::new(move |sql: &str| if gate.load(Ordering::SeqCst) == 1 { Reply::Hang } else { applied(sql) });
    let mut rig = rig(handler)?;
    let short = PgSettings {
        statement_timeout_secs: ONE_SECOND,
        ..rig.settings.clone()
    };
    let mut live = Held::default();
    pg_write(&rig.client, &mut live, &short, &job("acme", "agent-1")?).map_err(|failure| format!("{failure:?}"))?;
    armed.store(1, Ordering::SeqCst);
    let failure = pg_write(&rig.client, &mut live, &short, &job("acme", "agent-2")?)
        .err()
        .ok_or("written")?;
    assert!(pg_error(&failure), "{failure:?}");
    assert_eq!(connections(&mut rig.fake), 1);
    Ok(())
}
