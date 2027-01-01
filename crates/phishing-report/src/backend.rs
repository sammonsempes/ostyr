//! What the route runs on: the settings engine, the isolation, the child limit and the store.

use crate::isolate::Isolation;
use crate::limits::Limits;
use crate::raise::store_and_raise;
use crate::report_error::ReportError;
use crate::settings::PhishingSettings;
use crate::store::NewReport;
use crate::types::{MicrosFn, StoreFn};
use alerts::backend::lease;
use alerts::error::StoreError;
use alerts::model::Alert;
use alerts::pg::pg_executor;
use core_config::reload::ReloadEngine;
use core_pg::settings::PgSettings;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;


pub const ACTOR: &str = "phishing";


pub const MAX_TRIAGE_CHILDREN: usize = 4;


pub const MICROS_PER_SECOND: u64 = 1_000_000;


pub struct PhishingBackend {
    pub store: StoreFn,
    pub settings: Arc<ReloadEngine<PhishingSettings>>,
    pub isolation: Isolation,
    pub limits: Limits,
    pub children: Arc<Semaphore>,
    pub clock: MicrosFn,
}


/// A clock before the epoch reads as 0, which the column accepts.
pub fn unix_micros() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_micros());
    i64::try_from(elapsed).unwrap_or(i64::MAX)
}


/// A refused lease: a full pool is the 429, any other failure keeps its fixed text.
pub fn lease_failure(error: StoreError) -> ReportError {
    match error {
        StoreError::Busy => ReportError::Busy,
        other => ReportError::Lease(other),
    }
}


pub async fn pg_store(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    (scope, report, alert): (core_pg::scope::TenantScope, NewReport, Option<Alert>),
) -> Result<crate::store::Stored, ReportError> {
    let held = lease(&engine, &permits).await.map_err(lease_failure)?;
    let executor = pg_executor(&held.client, held.deadline);
    store_and_raise(&executor, &scope, &report, alert).await
}


/// One connection per request, taken inside a task that outlives a client that leaves, so its permit is held until the statement ends.
pub fn pg_store_fn(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>) -> StoreFn {
    Arc::new(move |scope, report, alert| {
        let task = tokio::spawn(pg_store(Arc::clone(&engine), Arc::clone(&permits), (scope, report, alert)));
        Box::pin(async move { task.await.unwrap_or(Err(ReportError::Task)) })
    })
}


pub fn pg_backend(
    (engine, permits): (Arc<ReloadEngine<PgSettings>>, Arc<Semaphore>),
    settings: Arc<ReloadEngine<PhishingSettings>>,
    isolation: Isolation,
) -> PhishingBackend {
    PhishingBackend {
        store: pg_store_fn(engine, permits),
        settings,
        isolation,
        limits: Limits::default(),
        children: Arc::new(Semaphore::new(MAX_TRIAGE_CHILDREN)),
        clock: unix_micros,
    }
}
