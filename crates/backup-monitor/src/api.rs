use crate::api_model::{BackupBackend, Caller, ListQuery};
use crate::error::ReadError;
use crate::read::{RestoreTestItem, RestoreTestList, MAX_LIST_LIMIT};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::failure::{error_response, reply};
use core_api::model::{ApiError, ApiIdentity, Authenticated, ErrorBody, RequestId, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_auth::rbac::PERMISSION_BACKUP_READ;
use core_pg::scope::{tenant_scope, TenantScope};
use std::sync::Arc;
use tokio::task::JoinError;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const DEFAULT_LIMIT: usize = 100;


pub const LIST_PATH: &str = "/backups/restore-tests";


pub const ACTION_READ: &str = "backup.read";


pub const LIST_TARGET: &str = "list";


pub const UNKNOWN_ACTOR: &str = "unknown";


pub const AUDIT_DECLARED_KEYS: [&str; 1] = ["status"];


#[derive(OpenApi)]
#[openapi(paths(list_endpoint), components(schemas(RestoreTestItem, RestoreTestList)))]
pub struct BackupDoc;


/// The tenant is the one of the identity snapshot core-api's `guard` admitted the request under: no request value selects it.
pub fn scope_of(identity: &ApiIdentity) -> Result<TenantScope, ApiError> {
    tenant_scope(&identity.tenant).map_err(|_refused| {
        tracing::warn!("backup read refused: the module tenant is unusable");
        ApiError::Internal
    })
}


pub fn parse_limit(text: Option<&str>) -> Result<usize, ApiError> {
    text.map_or(Ok(DEFAULT_LIMIT), |digits| {
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse::<usize>().ok())
            .flatten()
            .filter(|size| (1..=MAX_LIST_LIMIT).contains(size))
            .ok_or(ApiError::BadRequest)
    })
}


/// A full pool is 429; the rest is logged by its fixed text and answered with a generic error, never a cell or the database text.
pub fn store_failure(error: &ReadError) -> ApiError {
    match error {
        ReadError::Busy => ApiError::TooManyRequests,
        other => {
            tracing::warn!(error = %other, "backup read failed in the store");
            ApiError::Internal
        }
    }
}


pub async fn list_flow(identity: &ApiIdentity, backend: &BackupBackend, query: Result<ListQuery, ApiError>) -> Result<Response, ApiError> {
    let parsed = query?;
    let scope = scope_of(identity)?;
    let limit = parse_limit(parsed.limit.as_deref())?;
    let found = (backend.list)(scope, limit).await.map_err(|error| store_failure(&error))?;
    Ok(Json(found).into_response())
}


/// Records the read with the actor and the target, never a row; when the append fails the body is dropped and the caller gets a 500.
pub fn audited(caller: &Caller, response: Response) -> Response {
    let status = response.status();
    let outcome = if status.is_success() { Outcome::Success } else { Outcome::Failure };
    let actor = caller.user.clone().unwrap_or_else(|| UNKNOWN_ACTOR.to_owned());
    let entry = NewEntry {
        timestamp: (caller.app.clock)(),
        actor: Actor {
            kind: ActorKind::User,
            id: actor,
        },
        tenant: caller.identity.tenant.clone(),
        module: caller.identity.module.clone(),
        action: ACTION_READ.to_owned(),
        target: LIST_TARGET.to_owned(),
        outcome,
        request_id: caller.request_id.clone(),
        justification: None,
        parameters: [("status".to_owned(), status.as_u16().to_string())].into_iter().collect(),
    };
    match append_declared(&caller.app.audit, entry, &AUDIT_DECLARED_KEYS) {
        Ok(_record) => response,
        Err(error) => {
            tracing::error!(%error, "backup read audit failed");
            error_response(&ApiError::Internal)
        }
    }
}


pub async fn list_task(caller: Caller, backend: BackupBackend, query: Result<ListQuery, ApiError>) -> Response {
    let response = reply(list_flow(&caller.identity, &backend, query).await);
    audited(&caller, response)
}


/// A handler task that panicked is a fixed 500, never the payload.
pub fn finished(joined: Result<Response, JoinError>) -> Response {
    joined.unwrap_or_else(|_error| {
        tracing::error!("backup read task failed");
        error_response(&ApiError::Internal)
    })
}


pub fn caller_of(app: SharedState, identity: Arc<ApiIdentity>, request_id: RequestId, session: Option<Extension<Authenticated>>) -> Caller {
    Caller {
        app,
        identity,
        request_id: request_id.0,
        user: session.map(|found| found.0.user),
    }
}


#[utoipa::path(
    get,
    path = "/backups/restore-tests",
    params(ListQuery),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The first `limit` rows by repository, host and path; `truncated` when the tenant holds more", body = RestoreTestList),
        (status = 400, description = "Bad limit or an unknown query key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 429, description = "Too many requests", body = ErrorBody)
    )
)]
pub async fn list_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<BackupBackend>,
    session: Option<Extension<Authenticated>>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let caller = caller_of(app, identity, request_id, session);
    let parsed = query.map(|found| found.0).map_err(|_rejection| ApiError::BadRequest);
    finished(tokio::spawn(list_task(caller, backend, parsed)).await)
}


/// The read runs in its own task: a client that leaves never cancels it between its answer and its audit record.
pub fn backup_router(backend: BackupBackend) -> Router<SharedState> {
    Router::new().route(LIST_PATH, get(list_endpoint)).layer(Extension(backend))
}


/// `backup.read`, deny by default: a role without it is a 403 before any handler. Not `sensitive`: the handler writes its own `backup.read` record.
pub fn backup_access() -> AccessTable {
    [(
        route_key("GET", LIST_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_BACKUP_READ.to_owned()),
            sensitive: false,
        },
    )]
    .into_iter()
    .collect()
}


pub fn backup_document() -> OpenApiDocument {
    BackupDoc::openapi()
}
