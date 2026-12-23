//! The PostgreSQL step of a retro round: connect, migrations, insert, all under one deadline, on a runtime that never waits for a stuck name lookup.

use crate::limits::RETRO_STORE_SECONDS;
use crate::types::{RuntimeFn, StoreFuture, StoreWorkFn};
use alerts::error::StoreError;
use alerts::model::Alert;
use alerts::pg::pg_executor;
use alerts::store::{insert_alerts, MIGRATIONS, MIGRATION_NAMESPACE};
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::migrate::migrate_now;
use core_pg::scope::TenantScope;
use core_pg::settings::PgSettings;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;
use tracing::warn;


/// The store of the process: `migrated` is set once the migrations have succeeded; the runtime builder and the work under the deadline are injected.
pub struct RetroStore {
    pub settings: PgSettings,
    pub migrated: AtomicBool,
    pub runtime: RuntimeFn,
    pub work: StoreWorkFn,
}


pub fn production_store(settings: PgSettings) -> RetroStore {
    RetroStore {
        settings,
        migrated: AtomicBool::new(false),
        runtime: new_runtime,
        work: store_work,
    }
}


pub fn new_runtime() -> io::Result<Runtime> {
    Builder::new_current_thread().enable_all().build()
}


/// A runtime that ends in the background on every path: a plain drop waits without limit for a blocking name lookup.
pub struct BackgroundRuntime(pub Option<Runtime>);


impl Drop for BackgroundRuntime {
    fn drop(&mut self) {
        self.0.take().into_iter().for_each(Runtime::shutdown_background);
    }
}


/// One connection per step, dropped with the step; the migrations run until they have succeeded once.
pub async fn connect_and_insert(store: &RetroStore, scope: &TenantScope, alerts: &[Alert]) -> Result<usize, StoreError> {
    let deadline = Duration::from_secs(store.settings.statement_timeout_secs);
    let client = connect(&store.settings).await?;
    if !store.migrated.load(Ordering::Acquire) {
        migrate_now(&client, MIGRATION_NAMESPACE, &MIGRATIONS, deadline).await?;
        store.migrated.store(true, Ordering::Release);
    }
    let inserted = insert_alerts(&pg_executor(&client, deadline), scope, alerts).await;
    inserted
}


/// The production work of a step.
pub fn store_work<'a>(store: &'a RetroStore, scope: &'a TenantScope, alerts: &'a [Alert]) -> StoreFuture<'a> {
    Box::pin(connect_and_insert(store, scope, alerts))
}


/// The whole work under `RETRO_STORE_SECONDS`; past it the outcome is unknown, which the deterministic alert ids make harmless.
pub async fn bounded(work: StoreFuture<'_>) -> Result<usize, StoreError> {
    timeout(Duration::from_secs(RETRO_STORE_SECONDS), work)
        .await
        .unwrap_or(Err(StoreError::Pg(PgError::ClientDeadline {
            seconds: RETRO_STORE_SECONDS,
        })))
}


/// The insert of one round: its own runtime, one deadline, a failure the round reports.
pub fn store_alerts(store: &RetroStore, scope: &TenantScope, alerts: &[Alert]) -> Result<usize, StoreError> {
    let built = (store.runtime)().map_err(|error| {
        let kind = error.kind();
        warn!(?kind, "retro store runtime not built");
        StoreError::TaskFailed
    })?;
    let guard = BackgroundRuntime(Some(built));
    let runtime = guard.0.as_ref().ok_or(StoreError::TaskFailed)?;
    runtime.block_on(bounded((store.work)(store, scope, alerts)))
}
