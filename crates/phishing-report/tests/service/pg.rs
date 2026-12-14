use crate::certs::{loopback, make_pki};
use crate::fake::{self, Fake, Mode, Reply};
use crate::support::HANG_GUARD;
use crate::support::{ID_CHARS, MAX_STATEMENTS_READ};
use crate::types::{Handler, TestResult};
use alerts::backend::lease;
use alerts::error::StoreError;
use alerts::model::Alert;
use core_audit::log::{append, genesis_log};
use core_config::reload::{ReloadContext, ReloadEngine};
use core_pg::scope::tenant_scope;
use core_pg::settings::{open_settings, PgSettings};
use phishing_report::backend::{pg_backend, pg_store_fn};
use phishing_report::model::Triage;
use phishing_report::raise::build_alert;
use phishing_report::report_error::ReportError;
use phishing_report::store::{NewReport, Stored};
use rcgen::SanType;
use std::io::sink;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use tokio::sync::{Notify, Semaphore};


const SECRET_MODE: u32 = 0o600;


const RECEIVED: i64 = 5;


const MAX_STATEMENTS: usize = 100;


pub struct Served {
    pub engine: Arc<ReloadEngine<PgSettings>>,
    pub fake: Fake,
    pub _dir: TempDir,
}


fn alert() -> Result<Alert, ReportError> {
    build_alert("acme", &"a".repeat(ID_CHARS), &Triage::default(), RECEIVED)
}


fn report() -> NewReport {
    NewReport {
        id: "a".repeat(ID_CHARS),
        received_micros: RECEIVED,
        reporter_key: "unverified".to_owned(),
        record: "{}".to_owned(),
    }
}


fn write_secret(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, content)?;
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


pub async fn served(handler: Handler) -> Result<Served, Box<dyn std::error::Error + Send + Sync>> {
    let pki = make_pki(SanType::IpAddress(loopback())).map_err(|error| error.to_string())?;
    let fake = fake::start(Mode::Tls(pki.server), "p", handler).await?;
    let dir = tempdir()?;
    let password_file = dir.path().join("pg.pass");
    let ca_file = dir.path().join("ca.pem");
    write_secret(&password_file, b"p")?;
    std::fs::write(&ca_file, &pki.ca_pem)?;
    let settings_text = format!(
        "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\nstatement_timeout_secs: 1\n",
        fake.port,
        password_file.display(),
        ca_file.display()
    );
    let settings_file = dir.path().join("pg.yaml");
    std::fs::write(&settings_file, settings_text)?;
    let log = genesis_log(sink());
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "acme".to_owned(),
        module: "phishing".to_owned(),
        target: settings_file.display().to_string(),
        origin: "test".to_owned(),
    };
    let engine = Arc::new(open_settings(settings_file, Box::new(move |entry| append(&log, entry)), context)?);
    Ok(Served { engine, fake, _dir: dir })
}


fn handler_for(reply: Reply) -> Handler {
    Arc::new(move |sql| {
        if sql.contains("INSERT INTO phishing_reports") {
            reply.clone()
        } else if sql.contains("INSERT INTO alerts") {
            Reply::Rows(vec![vec!["1".to_owned()]])
        } else {
            Reply::Done
        }
    })
}


async fn next_insert(fake: &mut Fake) -> TestResult {
    let mut found = false;
    let mut reads = 0;
    while !found && reads < MAX_STATEMENTS {
        reads += 1;
        let statement = tokio::time::timeout(HANG_GUARD, fake.statements.recv())
            .await
            .map_err(|_| "hang guard")?
            .ok_or("the fake stopped")?;
        found = statement.contains("INSERT INTO phishing_reports");
    }
    found.then_some(()).ok_or("no insert seen")?;
    Ok(())
}


#[tokio::test]
async fn a_statement_held_inside_the_store_keeps_the_permit_and_the_next_request_is_busy() -> TestResult {
    let release = Arc::new(Notify::new());
    let mut served = served(handler_for(Reply::Held(Arc::clone(&release)))).await?;
    let permits = Arc::new(Semaphore::new(1));
    let store = pg_store_fn(Arc::clone(&served.engine), Arc::clone(&permits));
    let held = tokio::spawn(store(tenant_scope("acme")?, report(), Some(alert()?)));
    next_insert(&mut served.fake).await?;
    assert_eq!(permits.available_permits(), 0);
    assert!(matches!(
        store(tenant_scope("acme")?, report(), Some(alert()?)).await,
        Err(ReportError::Busy)
    ));
    release.notify_one();
    let finished = held.await?;
    assert!(matches!(finished, Ok(Stored::Existing)));
    assert_eq!(permits.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn a_hung_dropped_or_malformed_answer_is_a_database_failure_and_frees_the_permit() -> TestResult {
    let dropping: Handler = Arc::new(|sql| if sql.starts_with("SET") { Reply::Drop } else { Reply::Done });
    for handler in [handler_for(Reply::Hang), dropping, handler_for(Reply::IntRows(vec![1]))] {
        let served = served(handler).await?;
        let permits = Arc::new(Semaphore::new(1));
        let store = pg_store_fn(Arc::clone(&served.engine), Arc::clone(&permits));
        assert!(matches!(
            store(tenant_scope("acme")?, report(), Some(alert()?)).await,
            Err(ReportError::Pg(_))
        ));
        assert_eq!(permits.available_permits(), 1);
    }
    Ok(())
}


async fn stored_as(reply: Reply) -> Result<Result<Stored, ReportError>, Box<dyn std::error::Error + Send + Sync>> {
    let mut served = served(handler_for(reply)).await?;
    let permits = Arc::new(Semaphore::new(1));
    let store = pg_store_fn(Arc::clone(&served.engine), Arc::clone(&permits));
    let outcome = store(tenant_scope("acme")?, report(), Some(alert()?)).await;
    assert_eq!(permits.available_permits(), 1);
    assert_eq!(served.fake.passwords.try_recv()?, b"p".to_vec());
    let bound: Vec<String> = std::iter::repeat_with(|| served.fake.statements.try_recv())
        .take(MAX_STATEMENTS_READ)
        .take_while(Result::is_ok)
        .flatten()
        .filter(|entry| entry.starts_with("PARAMS"))
        .collect();
    assert!(
        bound
            .iter()
            .filter(|entry| !entry.contains("rule_id"))
            .all(|entry| entry.starts_with(&format!("PARAMS acme|{}|{RECEIVED}|unverified|{{}}", "a".repeat(ID_CHARS)))),
        "{bound:?}"
    );
    Ok(outcome)
}


#[tokio::test]
async fn a_row_is_created_no_row_is_existing_and_each_sqlstate_is_its_refusal() -> TestResult {
    assert!(matches!(stored_as(Reply::Rows(vec![vec!["id".to_owned()]])).await?, Ok(Stored::Created)));
    assert!(matches!(stored_as(Reply::Done).await?, Ok(Stored::Existing)));
    assert!(matches!(stored_as(Reply::Error("PH001")).await?, Err(ReportError::TenantFull)));
    assert!(matches!(stored_as(Reply::Error("PH002")).await?, Err(ReportError::ReporterFull)));
    assert!(matches!(stored_as(Reply::Error("22P05")).await?, Err(ReportError::Unstorable)));
    assert!(matches!(stored_as(Reply::Error("XX000")).await?, Err(ReportError::Pg(_))));
    Ok(())
}


#[tokio::test]
async fn a_full_pool_is_busy_before_any_connection_and_the_backend_builds() -> TestResult {
    let served = served(handler_for(Reply::Done)).await?;
    let none = Arc::new(Semaphore::new(0));
    assert!(matches!(lease(&served.engine, &none).await.err(), Some(StoreError::Busy)));
    let store = pg_store_fn(Arc::clone(&served.engine), none);
    assert!(matches!(
        store(tenant_scope("acme")?, report(), Some(alert()?)).await,
        Err(ReportError::Busy)
    ));
    let settings = crate::support::site(crate::support::options())?.engine;
    let isolation = phishing_report::isolate::default_isolation()?;
    let backend = pg_backend((served.engine, Arc::new(Semaphore::new(1))), settings, isolation);
    assert_eq!(backend.children.available_permits(), phishing_report::backend::MAX_TRIAGE_CHILDREN);
    assert!((backend.clock)() > 0);
    Ok(())
}


#[tokio::test]
async fn an_alert_statement_refused_by_the_server_is_the_alert_failure_after_the_record() -> TestResult {
    let refusing: Handler = Arc::new(|sql| {
        if sql.contains("INSERT INTO phishing_reports") {
            Reply::Rows(vec![vec!["id".to_owned()]])
        } else if sql.contains("INSERT INTO alerts") {
            Reply::Error("XX000")
        } else {
            Reply::Done
        }
    });
    let mut served = served(refusing).await?;
    let permits = Arc::new(Semaphore::new(1));
    let store = pg_store_fn(Arc::clone(&served.engine), Arc::clone(&permits));
    let outcome = store(tenant_scope("acme")?, report(), Some(alert()?)).await;
    assert!(matches!(outcome, Err(ReportError::Alert(StoreError::Pg(_)))), "{outcome:?}");
    assert_eq!(permits.available_permits(), 1);
    let seen: Vec<String> = std::iter::repeat_with(|| served.fake.statements.try_recv())
        .take(MAX_STATEMENTS_READ)
        .take_while(Result::is_ok)
        .flatten()
        .collect();
    assert!(seen.iter().any(|entry| entry.contains("INSERT INTO phishing_reports")));
    assert!(seen.iter().any(|entry| entry.contains("INSERT INTO alerts")));
    Ok(())
}
