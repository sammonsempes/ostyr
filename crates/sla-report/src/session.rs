//! The PostgreSQL side of the service: one connection per round on a current-thread runtime, every call under a deadline.

use crate::error::StoreError;
use crate::model::{NewReport, StoreOutcome};
use crate::store::{store_failure, store_report, MIGRATIONS, MIGRATION_NAMESPACE};
use crate::types::{ExecFn, RowsFn};
use core_pg::connect::connect_with_driver;
use core_pg::error::PgError;
use core_pg::migrate::migrate;
use core_pg::query::{column_text, scoped_query};
use core_pg::scope::TenantScope;
use core_pg::settings::PgSettings;
use core_pg::types::SqlParameter;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_postgres::Client;
use tracing::warn;


/// Every connect and every statement of the store is given up after this long, whatever the server settings say.
pub const CALL_DEADLINE: Duration = Duration::from_secs(30);


/// The runtime and the start-only PostgreSQL settings.
pub struct StoreLink {
    pub runtime: Runtime,
    pub settings: PgSettings,
}


/// A connection and its driver task; dropping it closes the connection.
pub struct Session {
    pub client: Client,
    pub driver: JoinHandle<()>,
}


/// The reason is logged by category only, never the driver error.
pub fn failed(error: &PgError) -> StoreError {
    let failure = store_failure(error);
    warn!(category = "store_database", "a database call failed");
    failure
}


pub fn open_session(link: &StoreLink) -> Result<Session, StoreError> {
    let attempt = async { timeout(CALL_DEADLINE, connect_with_driver(&link.settings)).await };
    match link.runtime.block_on(attempt) {
        Ok(Ok((client, driver))) => Ok(Session { client, driver }),
        Ok(Err(error)) => Err(failed(&error)),
        Err(_elapsed) => Err(StoreError::Deadline),
    }
}


/// Applies the embedded migration under core-pg's migration lock.
pub fn migrate_store(link: &StoreLink) -> Result<(), StoreError> {
    let session = open_session(link)?;
    let deadline = Duration::from_secs(link.settings.statement_timeout_secs);
    link.runtime
        .block_on(migrate(&session.client, MIGRATION_NAMESPACE, &MIGRATIONS, deadline))
        .map(|_applied| ())
        .map_err(|error| failed(&error))
}


/// `scoped_query` binds the tenant as `$1`, `params` start at `$2`, every column is read as text.
pub async fn pg_rows(
    client: &Client,
    deadline: Duration,
    scope: &TenantScope,
    sql: &'static str,
    params: Vec<String>,
) -> Result<Vec<Vec<String>>, PgError> {
    let bound: Vec<SqlParameter<'_>> = params.iter().map(|param| param as SqlParameter<'_>).collect();
    let rows = scoped_query(client, scope, sql, &bound, deadline).await?;
    rows.iter()
        .map(|row| (0..row.len()).map(|index| column_text(row, index)).collect())
        .collect()
}


/// The stop flag is read before the call; the call runs under `CALL_DEADLINE`.
pub fn pg_call(
    (link, session): (&StoreLink, &Session),
    scope: &TenantScope,
    stop: &AtomicBool,
    sql: &'static str,
    params: Vec<String>,
) -> Result<Vec<Vec<String>>, StoreError> {
    (!stop.load(Ordering::SeqCst)).then_some(()).ok_or(StoreError::Stopped)?;
    let deadline = Duration::from_secs(link.settings.statement_timeout_secs);
    let call = async { timeout(CALL_DEADLINE, pg_rows(&session.client, deadline, scope, sql, params)).await };
    match link.runtime.block_on(call) {
        Ok(Ok(rows)) => Ok(rows),
        Ok(Err(error)) => Err(failed(&error)),
        Err(_elapsed) => Err(StoreError::Deadline),
    }
}


/// The store function of one round: `cap` is the live `max_reports` read once for the round.
pub fn session_store<'a>(
    link: &'a StoreLink,
    session: &'a Session,
    scope: &'a TenantScope,
    stop: &'a AtomicBool,
    cap: u64,
) -> impl Fn(&NewReport) -> Result<StoreOutcome, StoreError> + 'a {
    move |report| {
        let exec: &ExecFn<'_> = &|sql, params| pg_call((link, session), scope, stop, sql, params);
        store_report(exec, scope, report, cap)
    }
}


/// The read routes' statement runner over one shared connection: every statement under `deadline`, the tenant bound as `$1`.
pub fn pg_rows_fn(client: Arc<Client>, deadline: Duration) -> RowsFn {
    Arc::new(move |scope, sql, params| {
        let held = Arc::clone(&client);
        Box::pin(async move { pg_rows(&held, deadline, &scope, sql, params).await })
    })
}
