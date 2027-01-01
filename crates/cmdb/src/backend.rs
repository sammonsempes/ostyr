use crate::api_model::CmdbBackend;
use crate::error::StoreError;
use crate::model::Observation;
use crate::observe::{observe_stored, API_APPLY_DEADLINE, API_CONNECT_DEADLINE};
use crate::pg::pg_executor;
use crate::stored::{AssetDetail, AssetPage, ObservedAsset, SummaryList};
use crate::summary::{get_asset_detail, list_asset_summaries};
use alerts::backend::lease;
use alerts::error::StoreError as LeaseError;
use core_config::reload::ReloadEngine;
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use core_pg::settings::PgSettings;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::time::{timeout, Instant};


pub const ACTOR: &str = "cmdb";


pub async fn pg_list(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    page: AssetPage,
) -> Result<SummaryList, StoreError> {
    let held = lease(&engine, &permits).await?;
    let executor = pg_executor(&held.client, held.deadline);
    list_asset_summaries(&executor, &scope, &page).await
}


pub async fn pg_get(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    id: String,
) -> Result<Option<AssetDetail>, StoreError> {
    let held = lease(&engine, &permits).await?;
    let executor = pg_executor(&held.client, held.deadline);
    get_asset_detail(&executor, &scope, &id).await
}


/// The connect did not finish in `API_CONNECT_DEADLINE`: the lease's own connect timeout, so nothing was written.
pub fn connect_cut() -> StoreError {
    StoreError::Lease(LeaseError::Pg(PgError::ConnectTimeout {
        seconds: API_CONNECT_DEADLINE.as_secs(),
    }))
}


/// The connect is cut at `API_CONNECT_DEADLINE`, the apply runs on its own executor with the smaller of the lease deadline and `API_APPLY_DEADLINE`.
pub async fn pg_observe(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    observation: Observation,
) -> Result<ObservedAsset, StoreError> {
    let started = Instant::now();
    let held = timeout(API_CONNECT_DEADLINE, lease(&engine, &permits))
        .await
        .map_err(|_elapsed| connect_cut())??;
    let read = pg_executor(&held.client, held.deadline);
    let apply = pg_executor(&held.client, held.deadline.min(API_APPLY_DEADLINE));
    observe_stored(&read, &apply, &scope, &observation, started).await
}


/// One connection per request through the alerts `lease`, at most `alerts::backend::MAX_CONNECTIONS` at once, else 429.
pub fn pg_backend(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>) -> CmdbBackend {
    let list_engine = Arc::clone(&engine);
    let list_permits = Arc::clone(&permits);
    let observe_engine = Arc::clone(&engine);
    let observe_permits = Arc::clone(&permits);
    CmdbBackend {
        list: Arc::new(move |scope, page| Box::pin(pg_list(Arc::clone(&list_engine), Arc::clone(&list_permits), scope, page))),
        get: Arc::new(move |scope, id| Box::pin(pg_get(Arc::clone(&engine), Arc::clone(&permits), scope, id))),
        observe: Arc::new(move |scope, observation| {
            Box::pin(pg_observe(Arc::clone(&observe_engine), Arc::clone(&observe_permits), scope, observation))
        }),
    }
}
