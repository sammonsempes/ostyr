use crate::api_model::FindingsBackend;
use crate::error::StoreError;
use crate::limits::MAX_ASSET_FINDINGS;
use crate::model::{AssetFindings, TenantFindings, TenantMachines};
use crate::store::{asset_findings, tenant_findings};
use crate::systems::tenant_machines;
use alerts::backend::lease;
use alerts::pg::pg_executor;
use core_config::reload::ReloadEngine;
use core_pg::scope::TenantScope;
use core_pg::settings::PgSettings;
use std::sync::Arc;
use tokio::sync::Semaphore;


pub async fn pg_list(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    cursor: Option<Vec<String>>,
    limit: usize,
) -> Result<TenantFindings, StoreError> {
    let held = lease(&engine, &permits).await?;
    let executor = pg_executor(&held.client, held.deadline);
    tenant_findings(&executor, &scope, cursor, limit).await
}


pub async fn pg_asset(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    asset: String,
) -> Result<AssetFindings, StoreError> {
    let held = lease(&engine, &permits).await?;
    let executor = pg_executor(&held.client, held.deadline);
    asset_findings(&executor, &scope, &asset, MAX_ASSET_FINDINGS).await
}


pub async fn pg_machines(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>, scope: TenantScope) -> Result<TenantMachines, StoreError> {
    let held = lease(&engine, &permits).await?;
    let executor = pg_executor(&held.client, held.deadline);
    tenant_machines(&executor, &scope).await
}


/// One connection per request through the alerts `lease`, at most `alerts::backend::MAX_CONNECTIONS` at once, else 429.
pub fn pg_backend(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>) -> FindingsBackend {
    let list_engine = Arc::clone(&engine);
    let list_permits = Arc::clone(&permits);
    let machines_engine = Arc::clone(&engine);
    let machines_permits = Arc::clone(&permits);
    FindingsBackend {
        list: Arc::new(move |scope, cursor, limit| Box::pin(pg_list(Arc::clone(&list_engine), Arc::clone(&list_permits), scope, cursor, limit))),
        asset: Arc::new(move |scope, asset| Box::pin(pg_asset(Arc::clone(&engine), Arc::clone(&permits), scope, asset))),
        machines: Arc::new(move |scope| Box::pin(pg_machines(Arc::clone(&machines_engine), Arc::clone(&machines_permits), scope))),
    }
}
