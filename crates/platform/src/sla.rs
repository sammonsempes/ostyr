use alerts::backend::lease;
use alerts::error::StoreError as LeaseError;
use axum::Router;
use core_api::types::SharedState;
use core_config::reload::ReloadEngine;
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use core_pg::settings::PgSettings;
use sla_report::api::{new_state, sla_router};
use sla_report::session::pg_rows;
use sla_report::types::RowsFn;
use std::sync::Arc;
use tokio::sync::Semaphore;


pub const BUSY_CODE: &str = "53300";


pub const BUSY_CLASS: &str = "too_many_connections";


/// A failed connection keeps its cause; a full pool, which the request pool of the router makes unreachable, is a fixed server refusal.
pub fn pool_failure(error: LeaseError) -> PgError {
    match error {
        LeaseError::Pg(source) => source,
        _full_or_other => PgError::Server {
            code: BUSY_CODE.to_owned(),
            class: BUSY_CLASS,
        },
    }
}


/// The leased connection stays in scope until the statement ends, so the module permit is held for the whole read.
pub async fn leased_rows(
    (engine, permits): (Arc<ReloadEngine<PgSettings>>, Arc<Semaphore>),
    scope: TenantScope,
    sql: &'static str,
    params: Vec<String>,
) -> Result<Vec<Vec<String>>, PgError> {
    let held = lease(&engine, &permits).await.map_err(pool_failure)?;
    pg_rows(&held.client, held.deadline, &scope, sql, params).await
}


/// One connection per request under the module permit, dropped with the request, never one long-lived client.
pub fn sla_rows(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>) -> RowsFn {
    Arc::new(move |scope, sql, params| {
        let pool = (Arc::clone(&engine), Arc::clone(&permits));
        Box::pin(leased_rows(pool, scope, sql, params))
    })
}


/// The router's own read pool is the module cap: the semaphore holds exactly that many permits when it is mounted.
pub fn sla_mounted(engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> Router<SharedState> {
    let reads = permits.available_permits();
    sla_router(new_state(sla_rows(Arc::clone(engine), Arc::clone(permits)), reads))
}
