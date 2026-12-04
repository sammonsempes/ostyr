#[path = "common/types.rs"]
mod types;


use alerts::backend::MAX_CONNECTIONS;
use alerts::error::StoreError as LeaseError;
use backup_monitor::api_model::BackupBackend;
use backup_monitor::backend::{pg_backend, pool_failure};
use backup_monitor::error::ReadError;
use core_audit::log::{append, genesis_log};
use core_config::reload::{ReloadContext, ReloadEngine};
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use core_pg::settings::{open_settings, PgSettings};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::io::sink;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Semaphore;
use types::{TestError, TestResult};


const DRAIN_LIMIT: usize = 100;


const STATEMENT_TIMEOUT_SECS: u64 = 5;


const LIMIT: usize = 10;


const TENANT: &str = "acme";


const TESTED_MICROS: &str = "1796083200000000";


struct Served {
    engine: Arc<ReloadEngine<PgSettings>>,
    fake: Fake,
    _dir: TempDir,
}


fn rows_handler() -> Handler {
    let stored = ["repo-a", "host-1", "/srv/.ostyr-restore-canary", "failed", "", "", TESTED_MICROS, ""]
        .map(str::to_owned)
        .to_vec();
    Arc::new(move |sql| {
        if sql.contains("FROM backup_restore_tests") {
            Reply::Rows(vec![stored.clone()])
        } else {
            Reply::Done
        }
    })
}


fn failing_handler(reply: fn() -> Reply) -> Handler {
    Arc::new(move |_sql| reply())
}


fn drain(receiver: &mut UnboundedReceiver<String>) -> Vec<String> {
    std::iter::repeat_with(|| receiver.try_recv())
        .take(DRAIN_LIMIT)
        .take_while(Result::is_ok)
        .flatten()
        .collect()
}


async fn served(handler: Handler) -> Result<Served, TestError> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), "p", handler).await?;
    let dir = tempdir()?;
    let password_file = dir.path().join("pg.pass");
    let ca_file = dir.path().join("ca.pem");
    write_secret(&password_file, "p")?;
    std::fs::write(&ca_file, &pki.ca_pem)?;
    let settings_text = format!(
        "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\nstatement_timeout_secs: {STATEMENT_TIMEOUT_SECS}\n",
        fake.port,
        password_file.display(),
        ca_file.display()
    );
    let settings_file = dir.path().join("pg.yaml");
    std::fs::write(&settings_file, settings_text)?;
    let log = genesis_log(sink());
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: TENANT.to_owned(),
        module: "backups".to_owned(),
        target: settings_file.display().to_string(),
        request_id: "test".to_owned(),
    };
    let engine = Arc::new(open_settings(settings_file, Box::new(move |entry| append(&log, entry)), context)?);
    Ok(Served { engine, fake, _dir: dir })
}


async fn list(backend: &BackupBackend) -> Result<usize, ReadError> {
    let scope = tenant_scope(TENANT).map_err(|_refused| ReadError::BadRow)?;
    (backend.list)(scope, LIMIT).await.map(|found| found.items.len())
}


#[tokio::test]
async fn the_backend_lists_scoped_to_the_tenant_and_returns_the_permit() -> TestResult {
    let mut rig = served(rows_handler()).await?;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let backend = pg_backend(Arc::clone(&rig.engine), Arc::clone(&permits));
    assert_eq!(list(&backend).await?, 1);
    assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    let bound: Vec<String> = drain(&mut rig.fake.statements)
        .into_iter()
        .filter(|entry| entry.starts_with("PARAMS"))
        .collect();
    assert_eq!(bound, [format!("PARAMS {TENANT}|{}", LIMIT + 1)]);
    Ok(())
}


#[tokio::test]
async fn a_store_error_and_a_dropped_connection_are_reduced_and_return_the_permit() -> TestResult {
    for reply in [(|| Reply::Error("42601")) as fn() -> Reply, || Reply::Drop] {
        let rig = served(failing_handler(reply)).await?;
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let backend = pg_backend(Arc::clone(&rig.engine), Arc::clone(&permits));
        assert!(matches!(list(&backend).await, Err(ReadError::Store(_))));
        assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    }
    Ok(())
}


#[tokio::test]
async fn an_empty_pool_is_busy_before_any_connection() -> TestResult {
    let rig = served(rows_handler()).await?;
    let backend = pg_backend(Arc::clone(&rig.engine), Arc::new(Semaphore::new(0)));
    assert!(matches!(list(&backend).await, Err(ReadError::Busy)));
    Ok(())
}


#[test]
fn a_lease_failure_is_reduced_to_a_fixed_read_error() -> TestResult {
    assert!(matches!(pool_failure(LeaseError::Busy), ReadError::Busy));
    assert!(matches!(pool_failure(LeaseError::BadId), ReadError::BadRow));
    let server = PgError::Server {
        code: "42601".to_owned(),
        class: "syntax",
    };
    assert!(matches!(pool_failure(LeaseError::Pg(server)), ReadError::Store(_)));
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
