use crate::api_model::BackupBackend;
use crate::error::ReadError;
use crate::read::{list_restore_tests, RestoreTestList};
use alerts::backend::lease;
use alerts::error::StoreError as LeaseError;
use alerts::pg::pg_executor;
use core_config::reload::ReloadEngine;
use core_pg::scope::TenantScope;
use core_pg::settings::PgSettings;
use std::sync::Arc;
use tokio::sync::Semaphore;


/// A full pool is `Busy` (a 429), a connection failure is a store failure, nothing else can come out of a lease.
pub fn pool_failure(error: LeaseError) -> ReadError {
    match error {
        LeaseError::Busy => ReadError::Busy,
        LeaseError::Pg(source) => ReadError::Store(source),
        _other => ReadError::BadRow,
    }
}


pub async fn pg_list(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    limit: usize,
) -> Result<RestoreTestList, ReadError> {
    let held = lease(&engine, &permits).await.map_err(pool_failure)?;
    let executor = pg_executor(&held.client, held.deadline);
    list_restore_tests(&executor, &scope, limit).await
}


/// One connection per request through the alerts `lease`, which never queues: at most `alerts::backend::MAX_CONNECTIONS` at once, else 429.
pub fn pg_backend(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>) -> BackupBackend {
    BackupBackend {
        list: Arc::new(move |scope, limit| Box::pin(pg_list(Arc::clone(&engine), Arc::clone(&permits), scope, limit))),
    }
}
