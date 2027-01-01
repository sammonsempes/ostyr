//! `POST /commands/<action>/requests`: the platform builds the action, computes its digest and registers the approval request itself (AC2E3).
#![cfg(unix)]


use crate::commands::{
    action_text, body_bytes, caller_of, check_present, finished, issue_entry, parse_json, policy_digest, policy_text, refusal_response, target_of,
    update_action, Caller, CommandsState, PolicyBody, Refusal, UpdateBody, BODY_LIMIT, IDENTITY_REFUSED, INTERNAL, INVALID_AGENT, INVALID_TARGET,
    INVALID_TICKET, POOL_FULL, REQUESTS_FULL, UNAVAILABLE,
};
use crate::types::{EncodeFn, StoreCommandFn, StoreFuture};
use agent_command::model::Action;
use agent_command::sign::os_random;
use alerts::backend::lease;
use alerts::error::StoreError as LeaseError;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Extension, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use command_issue::issue::{action_of, IssueAction};
use core_api::model::{ApiIdentity, Authenticated, ErrorBody, RequestId, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_audit::model::Outcome;
use core_auth::rbac::{PERMISSION_COMMAND_CHANGE_POLICY, PERMISSION_COMMAND_UPDATE};
use core_config::reload::ReloadEngine;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::PgSettings;
use remote_shell::backend::pg_execute;
use remote_shell::command_request::{check_new_command, create_command_request};
use remote_shell::command_request_model::NewCommandRequest;
use remote_shell::error::{RequestError, StoreError};
use remote_shell::request::REQUEST_LIFETIME_SECONDS;
use remote_shell::store_model::Statement;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const UPDATE_REQUEST_PATH: &str = "/commands/update/requests";


pub const CHANGE_POLICY_REQUEST_PATH: &str = "/commands/change_policy/requests";


pub const ACTION_REQUEST: &str = "command.request";


pub const ACTION_UPDATE: &str = "update";


pub const ACTION_CHANGE_POLICY: &str = "change_policy";


pub const DIGEST_DOMAIN: &[u8] = b"ostyr-command-approval/v1\0";


pub const SEPARATOR: &[u8] = &[0];


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateRequestBody {
    pub agent: String,
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub release_signature: String,
    pub ticket: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequestBody {
    pub agent: String,
    pub version: u64,
    pub policy_name: String,
    pub ticket: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RequestedView {
    pub request_id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub agent: String,
    pub action: String,
    pub ticket: String,
    pub digest: String,
    pub summary: String,
}


/// What the register stores for one command request: every field is the platform's, none is a client digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCommand {
    pub requester: String,
    pub asset: String,
    pub ticket: String,
    pub action: String,
    pub digest: String,
    pub summary: String,
}


/// One request to register: the action as built from the bytes read, its agent, the operator's ticket and the bounded summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub action: IssueAction,
    pub agent: String,
    pub ticket: String,
    pub summary: String,
}


#[derive(OpenApi)]
#[openapi(
    paths(update_request_endpoint, change_policy_request_endpoint),
    components(schemas(UpdateRequestBody, PolicyRequestBody, RequestedView))
)]
pub struct RequestsDoc;


impl From<postcard::Error> for Refusal {
    fn from(_error: postcard::Error) -> Self {
        tracing::error!("a command could not be encoded for its digest");
        INTERNAL
    }
}


pub fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}


/// SHA-256 of the domain, tenant, agent and the postcard of the action that is signed, each part separated by a zero byte.
pub fn command_digest(encode: EncodeFn, tenant: &str, agent: &str, action: &Action) -> Result<String, postcard::Error> {
    let encoded = encode(action)?;
    let digest = Sha256::new()
        .chain_update(DIGEST_DOMAIN)
        .chain_update(tenant.as_bytes())
        .chain_update(SEPARATOR)
        .chain_update(agent.as_bytes())
        .chain_update(SEPARATOR)
        .chain_update(&encoded)
        .finalize();
    Ok(hex_of(&digest))
}


/// The approver reads this text: only validated fields, so it is printable ASCII and bounded.
pub fn update_summary(version: &str, sha256: &str, size: u64) -> String {
    format!("update version={version} sha256={sha256} size={size}")
}


pub fn policy_summary(name: &str, version: u64, digest12: &str) -> String {
    format!("change_policy name={name} version={version} digest12={digest12}")
}


pub fn update_body_of(body: &UpdateRequestBody) -> UpdateBody {
    UpdateBody {
        agent: body.agent.clone(),
        version: body.version.clone(),
        sha256: body.sha256.clone(),
        size: body.size,
        release_signature: body.release_signature.clone(),
        request_id: None,
    }
}


pub fn policy_body_of(body: &PolicyRequestBody) -> PolicyBody {
    PolicyBody {
        agent: body.agent.clone(),
        version: body.version,
        policy_name: body.policy_name.clone(),
        request_id: None,
    }
}


/// A bad ticket or agent is the caller's 400, a refused identity a 403, a cap a 429, a store outage a 503; nothing else is told.
pub fn request_refusal(error: &RequestError) -> Refusal {
    match error {
        RequestError::Invalid { field: "ticket" } => INVALID_TICKET,
        RequestError::Invalid { field: "asset" } => INVALID_AGENT,
        RequestError::Invalid { field: "requester" } => IDENTITY_REFUSED,
        RequestError::RequesterFull | RequestError::TenantFull | RequestError::DayFull => REQUESTS_FULL,
        RequestError::Store(StoreError::Lease(LeaseError::Busy)) => POOL_FULL,
        RequestError::Store(StoreError::Pg(_) | StoreError::Lease(_)) => UNAVAILABLE,
        _other => INTERNAL,
    }
}


/// The form the register checks and stores.
pub fn new_command(stored: &StoredCommand) -> NewCommandRequest<'_> {
    NewCommandRequest {
        requester: &stored.requester,
        asset: &stored.asset,
        ticket: &stored.ticket,
        action: &stored.action,
        digest: &stored.digest,
        summary: &stored.summary,
    }
}


/// One connection per request from the module's own pool (a full pool is a 429); the tenant scope is built here from the identity's tenant.
pub async fn pg_store(
    engine: Arc<ReloadEngine<PgSettings>>,
    permits: Arc<Semaphore>,
    tenant: String,
    stored: StoredCommand,
    now: i64,
) -> Result<String, RequestError> {
    let scope = tenant_scope(&tenant).map_err(StoreError::from)?;
    let held = lease(&engine, &permits).await.map_err(StoreError::from)?;
    let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&held.client, held.deadline, bound.clone(), statement);
    create_command_request(&mut exec, &scope, &new_command(&stored), now, os_random).await
}


pub fn pg_store_fn() -> StoreCommandFn {
    Arc::new(|engine, permits, tenant, stored, now| -> StoreFuture { Box::pin(pg_store(engine, permits, tenant, stored, now)) })
}


pub fn now_of(caller: &Caller) -> i64 {
    (caller.app.clock)().unix_timestamp()
}


/// A fixed record, never a digest or a summary; a failed append is logged and the answer still goes out (the register already holds the request).
pub fn request_recorded(caller: &Caller, outcome: Outcome, target: &str, parameters: Vec<(&'static str, String)>) {
    if let Err(error) = (caller.append)(&caller.app, issue_entry(caller, ACTION_REQUEST, outcome, target, parameters)) {
        tracing::error!(%error, "command request audit failed");
    }
}


pub fn request_denied(caller: &Caller, action: &str, target: &str, refusal: Refusal) -> Refusal {
    request_recorded(
        caller,
        Outcome::Denied,
        target,
        vec![("reason", refusal.code.to_owned()), ("action", action.to_owned())],
    );
    refusal
}


pub fn request_granted(caller: &Caller, action: &str, agent: &str, view: &RequestedView) {
    request_recorded(
        caller,
        Outcome::Success,
        agent,
        vec![("action", action.to_owned()), ("approval_request", view.request_id.clone())],
    );
}


/// What the requester confirms, as the register holds it.
pub fn requested_view(stored: StoredCommand, request_id: String, now: i64) -> RequestedView {
    RequestedView {
        request_id,
        created_at: now,
        expires_at: now.saturating_add(REQUEST_LIFETIME_SECONDS),
        agent: stored.asset,
        action: stored.action,
        ticket: stored.ticket,
        digest: stored.digest,
        summary: stored.summary,
    }
}


/// The digest and the summary are the platform's; the row is for the session user, never a body field.
pub fn stored_command(caller: &Caller, commands: &CommandsState, spec: CommandSpec) -> Result<StoredCommand, Refusal> {
    let digest = command_digest(commands.runtime.encode, &caller.identity.tenant, &spec.agent, &action_of(&spec.action))?;
    Ok(StoredCommand {
        requester: caller.user.clone(),
        asset: spec.agent,
        ticket: spec.ticket,
        action: action_text(&spec.action).to_owned(),
        digest,
        summary: spec.summary,
    })
}


pub async fn create_command(caller: &Caller, commands: &CommandsState, stored: StoredCommand) -> Result<RequestedView, Refusal> {
    let runtime = &commands.runtime;
    let tenant = &caller.identity.tenant;
    let now = now_of(caller);
    let kept = stored.clone();
    let request_id = (runtime.store_request)(Arc::clone(&commands.engine), Arc::clone(&commands.permits), tenant.clone(), stored, now)
        .await
        .map_err(|error| request_refusal(&error))?;
    Ok(requested_view(kept, request_id, now))
}


/// The register's own checks of the form come first, so an absent machine never hides a wrong ticket; then the machine is asked for, before any row.
pub async fn request_update(caller: &Caller, commands: &CommandsState, body: &UpdateRequestBody) -> Result<RequestedView, Refusal> {
    let plain = update_body_of(body);
    let target = target_of(&body.agent);
    let deny = |refusal: Refusal| request_denied(caller, ACTION_UPDATE, &target, refusal);
    let action = update_action(commands, &plain).map_err(deny)?;
    let summary = update_summary(&plain.version, &plain.sha256, plain.size);
    let spec = CommandSpec {
        action,
        agent: body.agent.clone(),
        ticket: body.ticket.clone(),
        summary,
    };
    let stored = stored_command(caller, commands, spec).map_err(deny)?;
    check_new_command(&new_command(&stored)).map_err(|error| deny(request_refusal(&error)))?;
    check_present(caller, commands, &body.agent).await.map_err(deny)?;
    let view = create_command(caller, commands, stored).await.map_err(deny)?;
    request_granted(caller, ACTION_UPDATE, &body.agent, &view);
    Ok(view)
}


/// The policy file is read once: the same bytes are digested and summarised.
pub async fn request_policy(caller: &Caller, commands: &CommandsState, body: &PolicyRequestBody) -> Result<RequestedView, Refusal> {
    let plain = policy_body_of(body);
    let target = target_of(&body.agent);
    let deny = |refusal: Refusal| request_denied(caller, ACTION_CHANGE_POLICY, &target, refusal);
    let policy = policy_text(commands, &plain).await.map_err(deny)?;
    let summary = policy_summary(&plain.policy_name, plain.version, &policy_digest(&policy));
    let spec = CommandSpec {
        action: IssueAction::ChangePolicy {
            version: plain.version,
            policy,
        },
        agent: body.agent.clone(),
        ticket: body.ticket.clone(),
        summary,
    };
    let stored = stored_command(caller, commands, spec).map_err(deny)?;
    let view = create_command(caller, commands, stored).await.map_err(deny)?;
    request_granted(caller, ACTION_CHANGE_POLICY, &body.agent, &view);
    Ok(view)
}


pub fn created_answer(outcome: Result<RequestedView, Refusal>) -> Response {
    match outcome {
        Ok(view) => (StatusCode::CREATED, Json(view)).into_response(),
        Err(refusal) => refusal_response(&refusal),
    }
}


pub async fn update_request_task(caller: Caller, commands: CommandsState, input: Result<UpdateRequestBody, Refusal>) -> Response {
    let outcome = match input {
        Ok(body) => request_update(&caller, &commands, &body).await,
        Err(refusal) => Err(request_denied(&caller, ACTION_UPDATE, INVALID_TARGET, refusal)),
    };
    created_answer(outcome)
}


pub async fn policy_request_task(caller: Caller, commands: CommandsState, input: Result<PolicyRequestBody, Refusal>) -> Response {
    let outcome = match input {
        Ok(body) => request_policy(&caller, &commands, &body).await,
        Err(refusal) => Err(request_denied(&caller, ACTION_CHANGE_POLICY, INVALID_TARGET, refusal)),
    };
    created_answer(outcome)
}


pub fn request_input<Body: serde::de::DeserializeOwned>(query: Option<String>, body: Result<Bytes, BytesRejection>) -> Result<Body, Refusal> {
    body_bytes(query, body).and_then(|bytes| parse_json::<Body>(&bytes))
}


#[utoipa::path(
    post,
    path = "/commands/update/requests",
    request_body(content = UpdateRequestBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "A pending request bound to this exact update, agent and tenant, to confirm with a passkey before the order; the digest is the platform's", body = RequestedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, ticket or payload, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied or identity refused", body = ErrorBody),
        (
            status = 409,
            description = "`machine_absent`: not heard from in the last two minutes, off or busy with an installation; no request is made",
            body = ErrorBody
        ),
        (status = 413, description = "Body over its limit", body = ErrorBody),
        (status = 429, description = "Too many pending requests or pool full", body = ErrorBody),
        (
            status = 503,
            description = "`presence_unavailable`: whether the machine is there cannot be read; or not configured, or the register is unavailable",
            body = ErrorBody
        )
    )
)]
pub async fn update_request_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(request_id): Extension<RequestId>,
    Extension(commands): Extension<CommandsState>,
    Extension(session): Extension<Authenticated>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, request_id, session, &commands);
    finished(tokio::spawn(update_request_task(caller, commands, request_input(query, body))).await)
}


#[utoipa::path(
    post,
    path = "/commands/change_policy/requests",
    request_body(content = PolicyRequestBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "A pending request bound to the policy text read now, the agent and the tenant, to confirm with a passkey before the order", body = RequestedView),
        (status = 400, description = "Malformed body, unknown field, bad agent id, ticket or policy name, or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied or identity refused", body = ErrorBody),
        (status = 404, description = "No such policy", body = ErrorBody),
        (status = 413, description = "Body over its limit", body = ErrorBody),
        (status = 422, description = "The policy file is refused", body = ErrorBody),
        (status = 429, description = "Too many pending requests or pool full", body = ErrorBody),
        (status = 503, description = "Not configured or the register is unavailable", body = ErrorBody)
    )
)]
pub async fn change_policy_request_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(request_id): Extension<RequestId>,
    Extension(commands): Extension<CommandsState>,
    Extension(session): Extension<Authenticated>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let caller = caller_of(app, identity, request_id, session, &commands);
    finished(tokio::spawn(policy_request_task(caller, commands, request_input(query, body))).await)
}


pub fn request_routes() -> Router<SharedState> {
    Router::new()
        .route(
            UPDATE_REQUEST_PATH,
            post(update_request_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
        .route(
            CHANGE_POLICY_REQUEST_PATH,
            post(change_policy_request_endpoint).layer(DefaultBodyLimit::max(BODY_LIMIT)),
        )
}


/// Each route is under the action's own permission, sensitive, so every call is also an `api.request` record.
pub fn request_access() -> AccessTable {
    [
        (UPDATE_REQUEST_PATH, PERMISSION_COMMAND_UPDATE),
        (CHANGE_POLICY_REQUEST_PATH, PERMISSION_COMMAND_CHANGE_POLICY),
    ]
    .into_iter()
    .map(|(path, permission)| {
        (
            route_key("POST", path),
            Rule {
                requirement: Requirement::Permission(permission.to_owned()),
                sensitive: true,
            },
        )
    })
    .collect()
}


pub fn request_document() -> OpenApiDocument {
    RequestsDoc::openapi()
}
