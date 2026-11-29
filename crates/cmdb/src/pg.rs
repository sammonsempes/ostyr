use crate::error::StoreError;
use crate::store::legacy_mac_count;
use crate::types::{Row, RowFuture};
use core_pg::error::PgError;
use core_pg::query::{column_text, scoped_query};
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::types::SqlParameter;
use std::time::Duration;
use tokio_postgres::Client;


/// `scoped_query` binds the tenant as `$1`, `params` start at `$2`, every column is read as text.
pub async fn pg_rows(client: &Client, deadline: Duration, scope: TenantScope, sql: &'static str, params: Vec<String>) -> Result<Vec<Row>, PgError> {
    let bound: Vec<SqlParameter<'_>> = params.iter().map(|param| param as SqlParameter<'_>).collect();
    let rows = scoped_query(client, &scope, sql, &bound, deadline).await?;
    rows.iter()
        .map(|row| (0..row.len()).map(|index| column_text(row, index)).collect())
        .collect()
}


/// The executor the store runs on against a real connection.
pub fn pg_executor<'a>(client: &'a Client, deadline: Duration) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> { Box::pin(pg_rows(client, deadline, scope, sql, params)) }
}


/// The error class a failed legacy count is logged under: fixed text, never the error.
pub fn legacy_failure_class(error: &StoreError) -> &'static str {
    match error {
        StoreError::Pg(_) => "database",
        _ => "malformed",
    }
}


/// One warning when the count is above zero, a fixed class when it failed, nothing when it is zero.
pub fn log_legacy_count(outcome: &Result<u64, StoreError>, tenant: &str) {
    match outcome {
        Ok(0) => {}
        Ok(count) => {
            let line = format!("cmdb.mac_legacy count={count} tenant={tenant}");
            tracing::warn!("{line}");
        }
        Err(error) => {
            let class = legacy_failure_class(error);
            tracing::warn!(class, tenant, "cmdb.mac_legacy count failed");
        }
    }
}


/// Counts and logs the tenant's legacy `mac` rows once at start; a failure is logged, never a start failure.
pub async fn report_legacy_macs(client: &Client, deadline: Duration, scope: &TenantScope) {
    let outcome = legacy_mac_count(&pg_executor(client, deadline), scope).await;
    log_legacy_count(&outcome, tenant_of(scope));
}
