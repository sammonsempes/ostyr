use crate::access_api_model::{
    AccessBackend, ApproveBody, ApproveInput, ApprovedView, Caller, CommandPendingListView, CommandPendingView, CreateBody, CreatedView,
    DeploymentBody, DeploymentCreatedView, NewAccess, NewDeployment, PendingInput, PendingListView, PendingView, Refusal,
};
use crate::api::{rfc3339, scope_of};
use crate::approval::{check_approvable, request_kind_of};
use crate::command_request_model::{CommandPendingPage, CommandRow};
use crate::error::{ApprovalError, RequestError, StoreError};
use crate::open::{permissions_of, AccessKind};
use crate::request::{valid_request_id, REQUEST_LIFETIME_SECONDS};
use crate::request_model::{PendingPage, RequestRow};
use crate::step_up_api::{
    command_change_policy_step_up_begin, command_change_policy_step_up_complete, command_update_step_up_begin, command_update_step_up_complete,
    deployment_step_up_begin, deployment_step_up_complete, desktop_step_up_begin, desktop_step_up_complete, shell_step_up_begin,
    shell_step_up_complete, StepUpDoc, COMMAND_CHANGE_POLICY_STEP_UP_BEGIN_PATH, COMMAND_CHANGE_POLICY_STEP_UP_COMPLETE_PATH,
    COMMAND_UPDATE_STEP_UP_BEGIN_PATH, COMMAND_UPDATE_STEP_UP_COMPLETE_PATH, DEPLOYMENT_STEP_UP_BEGIN_PATH, DEPLOYMENT_STEP_UP_COMPLETE_PATH,
    DESKTOP_STEP_UP_BEGIN_PATH, DESKTOP_STEP_UP_COMPLETE_PATH, SHELL_STEP_UP_BEGIN_PATH, SHELL_STEP_UP_COMPLETE_PATH,
};
use axum::body::{to_bytes, Body, Bytes};
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use core_api::middleware::body_failure;
use core_api::model::{ApiError, ApiIdentity, Authenticated, ErrorBody, ErrorDetail, RequestId, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_auth::rbac::{PERMISSION_COMMAND_CHANGE_POLICY, PERMISSION_COMMAND_UPDATE};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const BODY_LIMIT: usize = 1_024;


pub const SHELL_PATH: &str = "/access-requests/shell";


pub const SHELL_APPROVE_PATH: &str = "/access-requests/shell/{id}/approve";


pub const SHELL_PENDING_PATH: &str = "/access-requests/shell/pending";


pub const DESKTOP_PATH: &str = "/access-requests/desktop";


pub const DESKTOP_APPROVE_PATH: &str = "/access-requests/desktop/{id}/approve";


pub const DESKTOP_PENDING_PATH: &str = "/access-requests/desktop/pending";


pub const COMMAND_APPROVE_PATH: &str = "/access-requests/command/{id}/approve";


pub const COMMAND_PENDING_PATH: &str = "/access-requests/command/pending";


pub const DEPLOYMENT_PATH: &str = "/access-requests/deployment";


pub const DIGEST_PREFIX_CHARS: usize = 12;


pub const AUDIT_ACTION: &str = "remote_shell.access";


pub const AUDIT_KEYS: [&str; 3] = ["op", "kind", "reason"];


pub const OP_CREATE: &str = "create";


pub const OP_APPROVE: &str = "approve";


pub const REASON_OK: &str = "ok";


pub const NO_TARGET: &str = "-";


pub const BAD_REQUEST: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "bad_request",
    message: "the request is malformed",
};


pub const IDENTITY_REFUSED: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "identity_refused",
    message: "this identity cannot use access requests",
};


pub const NOT_FOUND: Refusal = Refusal {
    status: StatusCode::NOT_FOUND,
    code: "not_found",
    message: "no such access request",
};


pub const SELF_APPROVAL: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "self_approval",
    message: "the requester cannot approve their own request",
};


pub const ALREADY_APPROVED: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "already_approved",
    message: "this approver already approved the request",
};


pub const TOO_MANY: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "too_many",
    message: "too many requests, retry later",
};


pub const TOO_LARGE: Refusal = Refusal {
    status: StatusCode::PAYLOAD_TOO_LARGE,
    code: "payload_too_large",
    message: "the request body is too large",
};


pub const UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "unavailable",
    message: "the register is unavailable, retry later",
};


pub const INTERNAL: Refusal = Refusal {
    status: StatusCode::INTERNAL_SERVER_ERROR,
    code: "internal",
    message: "the request could not be processed",
};


#[derive(OpenApi)]
#[openapi(
    paths(
        shell_create,
        shell_approve,
        shell_pending,
        desktop_create,
        desktop_approve,
        desktop_pending,
        command_approve,
        command_pending,
        deployment_create
    ),
    components(schemas(
        CreateBody,
        ApproveBody,
        CreatedView,
        ApprovedView,
        PendingView,
        PendingListView,
        CommandPendingView,
        CommandPendingListView,
        DeploymentBody,
        DeploymentCreatedView
    ))
)]
pub struct AccessDoc;


pub fn refusal_response(refusal: &Refusal) -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: refusal.code.to_owned(),
            message: refusal.message.to_owned(),
        },
    };
    (refusal.status, Json(body)).into_response()
}


pub fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}


/// A pool that is full is the caller's 429; any other store failure is a fixed 503 or 500, never its cause.
pub fn refusal_of_store(error: &StoreError) -> Refusal {
    match error {
        StoreError::Lease(alerts::error::StoreError::Busy) => TOO_MANY,
        StoreError::Pg(_) | StoreError::Lease(_) => UNAVAILABLE,
        _other => INTERNAL,
    }
}


/// A bad asset, ticket or digest is the caller's 400; a refused requester identity is a 403; a cap is a counted 429.
pub fn refusal_of_request(error: &RequestError) -> Refusal {
    match error {
        RequestError::Invalid {
            field: "asset" | "ticket" | "digest",
        } => BAD_REQUEST,
        RequestError::Invalid { field: "requester" } => IDENTITY_REFUSED,
        RequestError::RequesterFull | RequestError::TenantFull | RequestError::DayFull => TOO_MANY,
        RequestError::Store(inner) => refusal_of_store(inner),
        _other => INTERNAL,
    }
}


/// An unknown, foreign, other-kind, used, expired or malformed request is one 404.
pub fn refusal_of_approval(error: &ApprovalError) -> Refusal {
    match error {
        ApprovalError::NotAvailable | ApprovalError::Invalid { field: "request_id" } => NOT_FOUND,
        ApprovalError::Invalid { field: "approver" } => IDENTITY_REFUSED,
        ApprovalError::SelfApproval => SELF_APPROVAL,
        ApprovalError::Duplicate => ALREADY_APPROVED,
        ApprovalError::TooMany => TOO_MANY,
        ApprovalError::Store(inner) => refusal_of_store(inner),
        _other => INTERNAL,
    }
}


pub fn now_of(caller: &Caller) -> i64 {
    (caller.app.clock)().unix_timestamp()
}


pub fn caller_of(app: SharedState, identity: Arc<ApiIdentity>, session: Authenticated, request_id: RequestId, backend: AccessBackend) -> Caller {
    Caller {
        app,
        identity,
        user: session.user,
        request_id: request_id.0,
        backend,
    }
}


pub fn kind_name(kind: AccessKind) -> &'static str {
    match kind {
        AccessKind::Shell => "shell",
        AccessKind::Desktop => "desktop",
        AccessKind::Command => "command",
        AccessKind::Deployment => "deployment",
    }
}


/// The production append: the process audit log of core-api, with the declared keys.
pub fn append_record(app: &SharedState, entry: NewEntry) -> Result<(), crate::types::BoxedCause> {
    append_declared(&app.audit, entry, &AUDIT_KEYS)
        .map(|_record| ())
        .map_err(crate::types::BoxedCause::from)
}


pub fn audit_entry(caller: &Caller, op: &str, kind: AccessKind, target: &str, outcome: (Outcome, &str)) -> NewEntry {
    let parameters: BTreeMap<String, String> = [("op", op), ("kind", kind_name(kind)), ("reason", outcome.1)]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    NewEntry {
        timestamp: (caller.app.clock)(),
        actor: Actor {
            kind: ActorKind::User,
            id: caller.user.clone(),
        },
        tenant: caller.identity.tenant.clone(),
        module: caller.identity.module.clone(),
        action: AUDIT_ACTION.to_owned(),
        target: target.to_owned(),
        outcome: outcome.0,
        request_id: caller.request_id.clone(),
        justification: None,
        parameters,
    }
}


/// The module's own record of a state-changing request, allowed or denied; a failed append is logged and the answer still goes out, the store already holds the fact.
pub fn record(caller: &Caller, op: &str, kind: AccessKind, target: &str, outcome: (Outcome, &str)) {
    if let Err(error) = try_record(caller, op, kind, target, outcome) {
        tracing::error!(%error, "remote shell access audit failed");
    }
}


/// The same append, its failure handed back: a step-up success whose record is lost is refused.
pub fn try_record(caller: &Caller, op: &str, kind: AccessKind, target: &str, outcome: (Outcome, &str)) -> Result<(), crate::types::BoxedCause> {
    (caller.backend.append)(&caller.app, audit_entry(caller, op, kind, target, outcome))
}


/// A server failure is `failure`, any other refusal `denied`.
pub fn denied_outcome(refusal: &Refusal) -> Outcome {
    if refusal.status.is_server_error() {
        Outcome::Failure
    } else {
        Outcome::Denied
    }
}


/// Audits, then answers: a refusal is `denied` with its fixed code, a server failure `failure`, and every answer carries `no-store`.
pub fn conclude(caller: &Caller, op: &str, kind: AccessKind, target: &str, outcome: Result<Response, Refusal>) -> Response {
    let response = match outcome {
        Ok(done) => {
            record(caller, op, kind, target, (Outcome::Success, REASON_OK));
            done
        }
        Err(refusal) => {
            record(caller, op, kind, target, (denied_outcome(&refusal), refusal.code));
            refusal_response(&refusal)
        }
    };
    no_store(response)
}


/// The body is read up to `BODY_LIMIT` before any decode; a longer one is a 413, an unreadable one a 400.
pub async fn read_body(body: Body) -> Result<Bytes, Refusal> {
    read_bounded(body, BODY_LIMIT).await
}


/// The body read up to `limit` before any decode.
pub async fn read_bounded(body: Body, limit: usize) -> Result<Bytes, Refusal> {
    to_bytes(body, limit).await.map_err(|error| match body_failure(&error) {
        ApiError::PayloadTooLarge => TOO_LARGE,
        _other => BAD_REQUEST,
    })
}


pub fn parse_create(bytes: &[u8]) -> Result<CreateBody, Refusal> {
    serde_json::from_slice(bytes).map_err(|_refused| BAD_REQUEST)
}


pub fn parse_deployment(bytes: &[u8]) -> Result<DeploymentBody, Refusal> {
    serde_json::from_slice(bytes).map_err(|_refused| BAD_REQUEST)
}


/// Empty or an object with no key (`ApproveBody`): a body naming a tenant, requester, approver or subject is refused.
pub fn parse_approve(bytes: &[u8]) -> Result<(), Refusal> {
    if bytes.is_empty() {
        Ok(())
    } else {
        serde_json::from_slice::<Map<String, Value>>(bytes)
            .ok()
            .filter(Map::is_empty)
            .map(|_empty| ())
            .ok_or(BAD_REQUEST)
    }
}


pub fn created_view(created_at: i64, request_id: &str) -> Option<CreatedView> {
    Some(CreatedView {
        request_id: request_id.to_owned(),
        created_at: rfc3339(created_at)?,
        expires_at: rfc3339(created_at.checked_add(REQUEST_LIFETIME_SECONDS)?)?,
    })
}


pub fn deployment_created_view(created_at: i64, request_id: &str) -> Option<DeploymentCreatedView> {
    Some(DeploymentCreatedView {
        request_id: request_id.to_owned(),
        created_at: rfc3339(created_at)?,
    })
}


pub fn pending_view(row: &RequestRow) -> Option<PendingView> {
    Some(PendingView {
        request_id: row.request_id.clone(),
        asset: row.asset.clone(),
        requester: row.requester.clone(),
        ticket: row.ticket.clone(),
        created_at: rfc3339(row.created_at)?,
    })
}


/// A row whose time cannot be written is left out and counted with the rows the store refused.
pub fn pending_list(page: &PendingPage) -> PendingListView {
    let items: Vec<PendingView> = page.rows.iter().filter_map(pending_view).collect();
    let skipped = page.skipped + (page.rows.len() - items.len());
    PendingListView {
        items,
        skipped,
        truncated: page.truncated,
    }
}


pub fn command_view(row: &CommandRow) -> Option<CommandPendingView> {
    Some(CommandPendingView {
        request_id: row.request.request_id.clone(),
        asset: row.request.asset.clone(),
        requester: row.request.requester.clone(),
        ticket: row.request.ticket.clone(),
        action: row.action.clone(),
        summary: row.summary.clone(),
        digest12: row.digest.chars().take(DIGEST_PREFIX_CHARS).collect(),
        created_at: rfc3339(row.request.created_at)?,
    })
}


/// A row whose time cannot be written is left out and counted with the rows the store refused.
pub fn command_list(page: &CommandPendingPage) -> CommandPendingListView {
    let items: Vec<CommandPendingView> = page.rows.iter().filter_map(command_view).collect();
    let skipped = page.skipped + (page.rows.len() - items.len());
    CommandPendingListView {
        items,
        skipped,
        truncated: page.truncated,
    }
}


pub async fn create_outcome(caller: &Caller, kind: AccessKind, body: Body) -> Result<CreatedView, Refusal> {
    let bytes = read_body(body).await?;
    let parsed = parse_create(&bytes)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let now = now_of(caller);
    let new = NewAccess {
        requester: caller.user.clone(),
        kind: request_kind_of(kind),
        asset: parsed.asset,
        ticket: parsed.ticket,
    };
    let created = (caller.backend.create)(scope, new, now)
        .await
        .map_err(|error| refusal_of_request(&error))?;
    created_view(created.created_at, &created.request_id).ok_or(INTERNAL)
}


/// The requester is the session subject and the request id the store's: nothing in the body names either.
pub async fn create_flow(caller: &Caller, kind: AccessKind, body: Body) -> Response {
    let outcome = create_outcome(caller, kind, body).await;
    let target = outcome.as_ref().map_or(NO_TARGET, |view| view.request_id.as_str()).to_owned();
    let answered = outcome.map(|view| (StatusCode::CREATED, Json(view)).into_response());
    conclude(caller, OP_CREATE, kind, &target, answered)
}


/// A query string is refused before the body is read; the digest and the name travel to the store only.
pub async fn deployment_outcome(caller: &Caller, query: Option<String>, body: Body) -> Result<DeploymentCreatedView, Refusal> {
    query.is_none().then_some(()).ok_or(BAD_REQUEST)?;
    let bytes = read_body(body).await?;
    let parsed = parse_deployment(&bytes)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let new = NewDeployment {
        requester: caller.user.clone(),
        deployment: parsed.deployment,
        digest: parsed.digest,
    };
    let created = (caller.backend.create_deployment)(scope, new, now_of(caller))
        .await
        .map_err(|error| refusal_of_request(&error))?;
    deployment_created_view(created.created_at, &created.request_id).ok_or(INTERNAL)
}


/// The record names the request id only, never the deployment or its digest.
pub async fn deployment_flow(caller: &Caller, query: Option<String>, body: Body) -> Response {
    let outcome = deployment_outcome(caller, query, body).await;
    let target = outcome.as_ref().map_or(NO_TARGET, |view| view.request_id.as_str()).to_owned();
    let answered = outcome.map(|view| (StatusCode::CREATED, Json(view)).into_response());
    conclude(caller, OP_CREATE, AccessKind::Deployment, &target, answered)
}


/// A deployment request has no approver and no list: the one 404, before any store call.
pub fn approvable(kind: AccessKind) -> Result<(), Refusal> {
    check_approvable(kind).map_err(|error| refusal_of_approval(&error))
}


pub async fn approve_outcome(caller: &Caller, kind: AccessKind, id: Option<String>, body: Body) -> Result<ApprovedView, Refusal> {
    approvable(kind)?;
    let bytes = read_body(body).await?;
    parse_approve(&bytes)?;
    let request_id = id.ok_or(NOT_FOUND)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let now = now_of(caller);
    let input = ApproveInput {
        request_id,
        kind,
        approver: caller.user.clone(),
    };
    let approval = (caller.backend.approve)(scope, input, now)
        .await
        .map_err(|error| refusal_of_approval(&error))?;
    rfc3339(approval.approved_at)
        .map(|approved_at| ApprovedView {
            request_id: approval.request_id,
            approved_at,
        })
        .ok_or(INTERNAL)
}


/// A malformed id, or one the extractor refuses, is the same 404 as an unknown one, without a store call and without echoing it.
pub async fn approve_flow(caller: &Caller, kind: AccessKind, id: Option<String>, body: Body) -> Response {
    let valid = id.filter(|text| valid_request_id(text));
    let target = valid.clone().unwrap_or_else(|| NO_TARGET.to_owned());
    let answered = approve_outcome(caller, kind, valid, body).await.map(|view| Json(view).into_response());
    conclude(caller, OP_APPROVE, kind, &target, answered)
}


pub async fn pending_outcome(caller: &Caller, kind: AccessKind, query: Option<String>) -> Result<PendingListView, Refusal> {
    approvable(kind)?;
    query.is_none().then_some(()).ok_or(BAD_REQUEST)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let input = PendingInput {
        kind: request_kind_of(kind),
        caller: caller.user.clone(),
    };
    let page = (caller.backend.pending)(scope, input, now_of(caller))
        .await
        .map_err(|error| refusal_of_request(&error))?;
    Ok(pending_list(&page))
}


/// Lists what the caller may approve: this tenant, this kind, not their own, still inside the lifetime; no query string is read.
pub async fn pending_flow(caller: &Caller, kind: AccessKind, query: Option<String>) -> Response {
    let answered = match pending_outcome(caller, kind, query).await {
        Ok(view) => Json(view).into_response(),
        Err(refusal) => {
            let reason = refusal.code;
            tracing::debug!(reason, "pending access requests refused");
            refusal_response(&refusal)
        }
    };
    no_store(answered)
}


pub async fn command_pending_outcome(caller: &Caller, query: Option<String>) -> Result<CommandPendingListView, Refusal> {
    query.is_none().then_some(()).ok_or(BAD_REQUEST)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let page = (caller.backend.command_pending)(scope, caller.user.clone(), now_of(caller))
        .await
        .map_err(|error| refusal_of_request(&error))?;
    Ok(command_list(&page))
}


/// Lists the command requests the caller may approve: this tenant, not their own, still inside the lifetime; no query string is read.
pub async fn command_pending_flow(caller: &Caller, query: Option<String>) -> Response {
    let answered = match command_pending_outcome(caller, query).await {
        Ok(view) => Json(view).into_response(),
        Err(refusal) => {
            let reason = refusal.code;
            tracing::debug!(reason, "pending command requests refused");
            refusal_response(&refusal)
        }
    };
    no_store(answered)
}


pub fn path_id(id: Result<Path<String>, PathRejection>) -> Option<String> {
    id.ok().map(|found| found.0)
}


#[utoipa::path(
    post,
    path = "/access-requests/shell",
    request_body(content = CreateBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The request is registered; its id is the store's", body = CreatedView),
        (status = 400, description = "Malformed body, unknown key, bad asset or ticket", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Too many pending requests", body = ErrorBody),
        (status = 503, description = "The register is unavailable", body = ErrorBody)
    )
)]
pub async fn shell_create(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    body: Body,
) -> Response {
    create_flow(&caller_of(app, identity, session, request_id, backend), AccessKind::Shell, body).await
}


#[utoipa::path(
    post,
    path = "/access-requests/shell/{id}/approve",
    params(("id" = String, Path, description = "Request id")),
    request_body(content = ApproveBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The approval is recorded", body = ApprovedView),
        (status = 400, description = "A body with any key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the requester approving their own request", body = ErrorBody),
        (status = 404, description = "No such request of this tenant and kind", body = ErrorBody),
        (status = 409, description = "Already approved by this approver", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Too many approvals", body = ErrorBody)
    )
)]
pub async fn shell_approve(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    body: Body,
) -> Response {
    approve_flow(
        &caller_of(app, identity, session, request_id, backend),
        AccessKind::Shell,
        path_id(id),
        body,
    )
    .await
}


#[utoipa::path(
    get,
    path = "/access-requests/shell/pending",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "What the caller may approve", body = PendingListView),
        (status = 400, description = "A query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody)
    )
)]
pub async fn shell_pending(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    RawQuery(query): RawQuery,
) -> Response {
    pending_flow(&caller_of(app, identity, session, request_id, backend), AccessKind::Shell, query).await
}


#[utoipa::path(
    post,
    path = "/access-requests/desktop",
    request_body(content = CreateBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The request is registered; its id is the store's", body = CreatedView),
        (status = 400, description = "Malformed body, unknown key, bad asset or ticket", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Too many pending requests", body = ErrorBody),
        (status = 503, description = "The register is unavailable", body = ErrorBody)
    )
)]
pub async fn desktop_create(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    body: Body,
) -> Response {
    create_flow(&caller_of(app, identity, session, request_id, backend), AccessKind::Desktop, body).await
}


#[utoipa::path(
    post,
    path = "/access-requests/desktop/{id}/approve",
    params(("id" = String, Path, description = "Request id")),
    request_body(content = ApproveBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The approval is recorded", body = ApprovedView),
        (status = 400, description = "A body with any key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the requester approving their own request", body = ErrorBody),
        (status = 404, description = "No such request of this tenant and kind", body = ErrorBody),
        (status = 409, description = "Already approved by this approver", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Too many approvals", body = ErrorBody)
    )
)]
pub async fn desktop_approve(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    body: Body,
) -> Response {
    approve_flow(
        &caller_of(app, identity, session, request_id, backend),
        AccessKind::Desktop,
        path_id(id),
        body,
    )
    .await
}


#[utoipa::path(
    get,
    path = "/access-requests/desktop/pending",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "What the caller may approve", body = PendingListView),
        (status = 400, description = "A query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody)
    )
)]
pub async fn desktop_pending(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    RawQuery(query): RawQuery,
) -> Response {
    pending_flow(&caller_of(app, identity, session, request_id, backend), AccessKind::Desktop, query).await
}


#[utoipa::path(
    post,
    path = "/access-requests/command/{id}/approve",
    params(("id" = String, Path, description = "Request id")),
    request_body(content = ApproveBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The approval is recorded", body = ApprovedView),
        (status = 400, description = "A body with any key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the requester approving their own request", body = ErrorBody),
        (status = 404, description = "No such request of this tenant and kind", body = ErrorBody),
        (status = 409, description = "Already approved by this approver", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Too many approvals", body = ErrorBody)
    )
)]
pub async fn command_approve(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    id: Result<Path<String>, PathRejection>,
    body: Body,
) -> Response {
    approve_flow(
        &caller_of(app, identity, session, request_id, backend),
        AccessKind::Command,
        path_id(id),
        body,
    )
    .await
}


#[utoipa::path(
    get,
    path = "/access-requests/command/pending",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The command requests the caller may approve", body = CommandPendingListView),
        (status = 400, description = "A query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody)
    )
)]
pub async fn command_pending(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    RawQuery(query): RawQuery,
) -> Response {
    command_pending_flow(&caller_of(app, identity, session, request_id, backend), query).await
}


#[utoipa::path(
    post,
    path = "/access-requests/deployment",
    request_body(content = DeploymentBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The request is registered; its id is the store's", body = DeploymentCreatedView),
        (status = 400, description = "A query string, malformed body, unknown key, bad name or digest", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "Too many pending requests", body = ErrorBody),
        (status = 503, description = "The register is unavailable", body = ErrorBody)
    )
)]
pub async fn deployment_create(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<AccessBackend>,
    RawQuery(query): RawQuery,
    body: Body,
) -> Response {
    deployment_flow(&caller_of(app, identity, session, request_id, backend), query, body).await
}


pub fn access_router(backend: AccessBackend) -> Router<SharedState> {
    Router::new()
        .route(SHELL_PATH, post(shell_create))
        .route(SHELL_APPROVE_PATH, post(shell_approve))
        .route(SHELL_PENDING_PATH, get(shell_pending))
        .route(DESKTOP_PATH, post(desktop_create))
        .route(DESKTOP_APPROVE_PATH, post(desktop_approve))
        .route(DESKTOP_PENDING_PATH, get(desktop_pending))
        .route(COMMAND_APPROVE_PATH, post(command_approve))
        .route(COMMAND_PENDING_PATH, get(command_pending))
        .route(SHELL_STEP_UP_BEGIN_PATH, post(shell_step_up_begin))
        .route(SHELL_STEP_UP_COMPLETE_PATH, post(shell_step_up_complete))
        .route(DESKTOP_STEP_UP_BEGIN_PATH, post(desktop_step_up_begin))
        .route(DESKTOP_STEP_UP_COMPLETE_PATH, post(desktop_step_up_complete))
        .route(DEPLOYMENT_PATH, post(deployment_create))
        .route(DEPLOYMENT_STEP_UP_BEGIN_PATH, post(deployment_step_up_begin))
        .route(DEPLOYMENT_STEP_UP_COMPLETE_PATH, post(deployment_step_up_complete))
        .route(COMMAND_UPDATE_STEP_UP_BEGIN_PATH, post(command_update_step_up_begin))
        .route(COMMAND_UPDATE_STEP_UP_COMPLETE_PATH, post(command_update_step_up_complete))
        .route(COMMAND_CHANGE_POLICY_STEP_UP_BEGIN_PATH, post(command_change_policy_step_up_begin))
        .route(COMMAND_CHANGE_POLICY_STEP_UP_COMPLETE_PATH, post(command_change_policy_step_up_complete))
        .layer(Extension(backend))
}


pub fn rule_of(permission: &str) -> Rule {
    Rule {
        requirement: Requirement::Permission(permission.to_owned()),
        sensitive: true,
    }
}


/// Each route needs its own kind's permission and a privileged idp freshness; a command step-up needs the right of the order itself.
pub fn access_requests_access() -> AccessTable {
    let shell = permissions_of(AccessKind::Shell);
    let desktop = permissions_of(AccessKind::Desktop);
    let command = permissions_of(AccessKind::Command);
    let deployment = permissions_of(AccessKind::Deployment);
    [
        ("POST", SHELL_STEP_UP_BEGIN_PATH, shell.open),
        ("POST", SHELL_STEP_UP_COMPLETE_PATH, shell.open),
        ("POST", DESKTOP_STEP_UP_BEGIN_PATH, desktop.open),
        ("POST", DESKTOP_STEP_UP_COMPLETE_PATH, desktop.open),
        ("POST", SHELL_PATH, shell.open),
        ("POST", SHELL_APPROVE_PATH, shell.approve),
        ("GET", SHELL_PENDING_PATH, shell.approve),
        ("POST", DESKTOP_PATH, desktop.open),
        ("POST", DESKTOP_APPROVE_PATH, desktop.approve),
        ("GET", DESKTOP_PENDING_PATH, desktop.approve),
        ("POST", COMMAND_APPROVE_PATH, command.approve),
        ("GET", COMMAND_PENDING_PATH, command.approve),
        ("POST", DEPLOYMENT_PATH, deployment.open),
        ("POST", DEPLOYMENT_STEP_UP_BEGIN_PATH, deployment.open),
        ("POST", DEPLOYMENT_STEP_UP_COMPLETE_PATH, deployment.open),
        ("POST", COMMAND_UPDATE_STEP_UP_BEGIN_PATH, PERMISSION_COMMAND_UPDATE),
        ("POST", COMMAND_UPDATE_STEP_UP_COMPLETE_PATH, PERMISSION_COMMAND_UPDATE),
        ("POST", COMMAND_CHANGE_POLICY_STEP_UP_BEGIN_PATH, PERMISSION_COMMAND_CHANGE_POLICY),
        ("POST", COMMAND_CHANGE_POLICY_STEP_UP_COMPLETE_PATH, PERMISSION_COMMAND_CHANGE_POLICY),
    ]
    .into_iter()
    .map(|(method, path, permission)| (route_key(method, path), rule_of(permission)))
    .collect()
}


pub fn access_requests_document() -> OpenApiDocument {
    let mut document = AccessDoc::openapi();
    document.merge(StepUpDoc::openapi());
    document
}
