use crate::access_api::append_record;
use crate::access_api_model::{AccessBackend, ApproveInput, NewAccess, NewDeployment, PendingInput};
use crate::api_model::SessionsBackend;
use crate::approval::record_approval;
use crate::command_request::command_pending_page;
use crate::command_request_model::CommandPendingPage;
use crate::deployment_request::create_deployment_request;
use crate::deployment_request_model::NewDeploymentRequest;
use crate::error::{ApprovalError, RequestError, StoreError};
use crate::open::Approval;
use crate::request::{create_request, pending_page, read_request};
use crate::request_model::{CreatedRequest, NewRequest, PendingPage, RequestRow};
use crate::serve::{get_session, list_page};
use crate::store_model::{Cell, ListFilter, Page, Param, SessionRow, Statement};
use crate::types::{Row, Seconds, SharedStore};
use alerts::backend::lease;
use core_auth::random::os_random;
use core_config::reload::ReloadEngine;
use core_pg::query::scoped_query;
use core_pg::scope::TenantScope;
use core_pg::settings::PgSettings;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_postgres::types::ToSql;
use tokio_postgres::Client;


pub const TYPE_INT8: &str = "int8";


pub const TYPE_BYTEA: &str = "bytea";


pub fn bound(params: &[Param]) -> Vec<Box<dyn ToSql + Send + Sync>> {
    params
        .iter()
        .map(|param| -> Box<dyn ToSql + Send + Sync> {
            match param {
                Param::Int(value) => Box::new(*value),
                Param::Text(value) => Box::new(value.clone()),
                Param::Bool(value) => Box::new(*value),
                Param::Bytes(value) => Box::new(value.clone()),
            }
        })
        .collect()
}


/// A value the driver cannot decode becomes `Cell::Unreadable`, which no decoder accepts: only its row is refused.
pub fn cell_of(row: &tokio_postgres::Row, index: usize, type_name: &str) -> Cell {
    let cell = match type_name {
        TYPE_INT8 => row.try_get::<_, Option<i64>>(index).map(|value| value.map_or(Cell::Null, Cell::Int)),
        TYPE_BYTEA => row
            .try_get::<_, Option<Vec<u8>>>(index)
            .map(|value| value.map_or(Cell::Null, Cell::Bytes)),
        _ => row.try_get::<_, Option<String>>(index).map(|value| value.map_or(Cell::Null, Cell::Text)),
    };
    cell.unwrap_or_else(|_unreadable| {
        tracing::debug!(index, "a stored value cannot be decoded");
        Cell::Unreadable
    })
}


/// The tenant is bound as `$1` by `scoped_query`, the statement parameters start at `$2`.
pub async fn pg_execute(client: &Client, deadline: Duration, scope: TenantScope, statement: Statement) -> Result<Vec<Row>, StoreError> {
    let boxed = bound(&statement.params);
    let refs: Vec<&(dyn ToSql + Sync)> = boxed.iter().map(|value| value.as_ref() as &(dyn ToSql + Sync)).collect();
    let rows = scoped_query(client, &scope, statement.sql, &refs, deadline).await?;
    Ok(rows
        .iter()
        .map(|row| {
            row.columns()
                .iter()
                .enumerate()
                .map(|(index, column)| cell_of(row, index, column.type_().name()))
                .collect()
        })
        .collect())
}


/// One connection per request from the shared pool (a full pool is `Busy`); the permit goes back when the future ends or is dropped.
pub async fn pg_list(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    filter: ListFilter,
    after: Option<String>,
    limit: u32,
) -> Result<Page, StoreError> {
    let held = lease(&engine, &permits).await?;
    let mut exec = |bound_scope: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound_scope.clone(), statement);
    list_page(&mut exec, &scope, &filter, after.as_deref(), limit).await
}


pub async fn pg_get(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    session_id: String,
) -> Result<Option<SessionRow>, StoreError> {
    let held = lease(&engine, &permits).await?;
    let mut exec = |bound_scope: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound_scope.clone(), statement);
    get_session(&mut exec, &scope, &session_id).await
}


/// One connection per request through the alerts `lease`, at most `alerts::backend::MAX_CONNECTIONS` at once, else 429.
pub fn pg_backend(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>) -> SessionsBackend {
    let list_engine = Arc::clone(&engine);
    let list_permits = Arc::clone(&permits);
    SessionsBackend {
        list: Arc::new(move |scope, filter, after, limit| {
            Box::pin(pg_list(Arc::clone(&list_engine), Arc::clone(&list_permits), scope, filter, after, limit))
        }),
        get: Arc::new(move |scope, session_id| Box::pin(pg_get(Arc::clone(&engine), Arc::clone(&permits), scope, session_id))),
    }
}


pub async fn pg_create(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    new: NewAccess,
    now: Seconds,
) -> Result<CreatedRequest, RequestError> {
    let held = lease(&engine, &permits).await.map_err(StoreError::from)?;
    let mut exec = |bound_scope: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound_scope.clone(), statement);
    let request = NewRequest {
        requester: &new.requester,
        kind: new.kind,
        asset: &new.asset,
        ticket: &new.ticket,
    };
    create_request(&mut exec, &scope, &request, now, os_random).await
}


pub async fn pg_create_deployment(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    new: NewDeployment,
    now: Seconds,
) -> Result<CreatedRequest, RequestError> {
    let held = lease(&engine, &permits).await.map_err(StoreError::from)?;
    let mut exec = |bound_scope: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound_scope.clone(), statement);
    let request = NewDeploymentRequest {
        requester: &new.requester,
        deployment: &new.deployment,
        digest: &new.digest,
    };
    create_deployment_request(&mut exec, &scope, &request, now, os_random).await
}


pub async fn pg_approve(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    input: ApproveInput,
    now: Seconds,
) -> Result<Approval, ApprovalError> {
    let held = lease(&engine, &permits).await.map_err(StoreError::from)?;
    let mut exec = |bound_scope: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound_scope.clone(), statement);
    record_approval(&mut exec, &scope, &input.request_id, input.kind, &input.approver, now).await
}


pub async fn pg_pending(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    input: PendingInput,
    now: Seconds,
) -> Result<PendingPage, RequestError> {
    let held = lease(&engine, &permits).await.map_err(StoreError::from)?;
    let mut exec = |bound_scope: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound_scope.clone(), statement);
    pending_page(&mut exec, &scope, input.kind, &input.caller, now).await
}


/// The pending command requests the caller may approve, one connection per call.
pub async fn pg_command_pending(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    caller: String,
    now: Seconds,
) -> Result<CommandPendingPage, RequestError> {
    let held = lease(&engine, &permits).await.map_err(StoreError::from)?;
    let mut exec = |bound_scope: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound_scope.clone(), statement);
    command_pending_page(&mut exec, &scope, &caller, now).await
}


/// The row of this tenant by its id, used or not: the step-up routes' read, one connection per call.
pub async fn pg_read(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    scope: TenantScope,
    request_id: String,
) -> Result<Option<RequestRow>, RequestError> {
    let held = lease(&engine, &permits).await.map_err(StoreError::from)?;
    let mut exec = |bound_scope: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound_scope.clone(), statement);
    read_request(&mut exec, &scope, &request_id).await
}


/// One connection per call from the shared pool, as `pg_backend`: a full pool is `Busy`, which the routes answer 429.
pub fn pg_access_backend(engine: Arc<ReloadEngine<PgSettings>>, permits: Arc<Semaphore>) -> AccessBackend {
    let create_engine = Arc::clone(&engine);
    let create_permits = Arc::clone(&permits);
    let deployment_engine = Arc::clone(&engine);
    let deployment_permits = Arc::clone(&permits);
    let approve_engine = Arc::clone(&engine);
    let approve_permits = Arc::clone(&permits);
    let pending_engine = Arc::clone(&engine);
    let pending_permits = Arc::clone(&permits);
    let command_engine = Arc::clone(&engine);
    let command_permits = Arc::clone(&permits);
    AccessBackend {
        create: Arc::new(move |scope, new, now| Box::pin(pg_create(Arc::clone(&create_engine), Arc::clone(&create_permits), scope, new, now))),
        create_deployment: Arc::new(move |scope, new, now| {
            Box::pin(pg_create_deployment(
                Arc::clone(&deployment_engine),
                Arc::clone(&deployment_permits),
                scope,
                new,
                now,
            ))
        }),
        approve: Arc::new(move |scope, input, now| {
            Box::pin(pg_approve(Arc::clone(&approve_engine), Arc::clone(&approve_permits), scope, input, now))
        }),
        pending: Arc::new(move |scope, input, now| {
            Box::pin(pg_pending(Arc::clone(&pending_engine), Arc::clone(&pending_permits), scope, input, now))
        }),
        command_pending: Arc::new(move |scope, caller, now| {
            Box::pin(pg_command_pending(
                Arc::clone(&command_engine),
                Arc::clone(&command_permits),
                scope,
                caller,
                now,
            ))
        }),
        read: Arc::new(move |scope, request_id| Box::pin(pg_read(Arc::clone(&engine), Arc::clone(&permits), scope, request_id))),
        append: append_record,
    }
}


/// One lease per statement, dropped when the statement ends: no request holds one permit while it waits for another.
pub fn pg_store_fn(engine: &Arc<ReloadEngine<PgSettings>>, permits: &Arc<Semaphore>) -> SharedStore {
    let (shared_engine, shared_permits) = (Arc::clone(engine), Arc::clone(permits));
    Arc::new(move |scope, statement: Statement| {
        let (statement_engine, statement_permits) = (Arc::clone(&shared_engine), Arc::clone(&shared_permits));
        Box::pin(async move {
            let held = lease(&statement_engine, &statement_permits).await.map_err(StoreError::from)?;
            pg_execute(&held.client, held.deadline, scope, statement).await
        })
    })
}
