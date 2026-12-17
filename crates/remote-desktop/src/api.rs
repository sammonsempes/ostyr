use crate::api_model::{Caller, DesktopBackend, Failure, ListQuery, OpenBody, OpenedView, SessionView, SessionsView};
use crate::register::{list_own_page, live_until_of, mark_refused, open_session, view_state, view_word, MAX_SESSION_SECONDS};
use crate::register_model::{ConsentRule, OpenRow, Page, RefusalReason, RegisterError, SessionRecord};
use axum::body::Body;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use command_issue::error::IssueError;
use command_issue::issue::IssueAction;
use command_issue::limits::ISSUE_LIFETIME_SECONDS;
use core_api::mfa_step_up::{mfa_proof_of, StepUpCaller, StepUpProof};
use core_api::model::{ApiIdentity, Authenticated, ErrorBody, ErrorDetail, RequestId};
use core_api::routes::route_key;
use core_api::state::{lock_auth, roles_of};
use core_api::types::{AccessTable, SharedState};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_pg::scope::{tenant_of, TenantScope};
use remote_shell::access_api::{denied_outcome, no_store, read_bounded, refusal_of_request, refusal_of_store, refusal_response, rule_of};
use remote_shell::access_api::{BAD_REQUEST, INTERNAL, NOT_FOUND, REASON_OK, TOO_MANY};
use remote_shell::access_api_model::Refusal;
use remote_shell::api::{parse_limit, rfc3339, scope_of};
use remote_shell::approval::evidence_of;
use remote_shell::approval_model::ApproverStanding;
use remote_shell::error::{ApprovalError, RequestError};
use remote_shell::open::{decide_open, permissions_of, Access, AccessKind, Evidence, MfaProof, OpenDecision, OpenRequest};
use remote_shell::request::{consume_request, read_request, valid_request_id, REQUEST_LIFETIME_SECONDS};
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use remote_shell::store_model::Statement;
use std::collections::BTreeMap;
use std::sync::Arc;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const OPEN_PATH: &str = "/remote-desktop/sessions";


pub const BODY_LIMIT: usize = 1_024;


pub const NANOS_PER_SECOND: i64 = 1_000_000_000;


pub const STATE_REQUESTED: &str = "requested";


pub const AUDIT_OPEN: &str = "remote_desktop.open";


pub const AUDIT_PUBLISH_FAILED: &str = "remote_desktop.publish_failed";


pub const AUDIT_KEYS: [&str; 3] = ["op", "kind", "reason"];


pub const OPEN_REFUSED_MESSAGE: &str = "the open was refused";


pub const BAD_CURSOR: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    code: "bad_cursor",
    message: "the page cursor is malformed",
};


pub const ASSET_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::NOT_FOUND,
    code: "asset_unavailable",
    message: "no remote desktop is available for this asset",
};


pub const NO_KEY: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "no_key",
    message: "no desktop signing key is usable",
};


pub const SEQUENCE_GAP: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "sequence_gap",
    message: "too many orders of this class are unconfirmed for this device",
};


pub const ORDER_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "order_unavailable",
    message: "the order could not be published",
};


#[derive(OpenApi)]
#[openapi(paths(open_endpoint, list_endpoint), components(schemas(OpenBody, OpenedView, SessionView, SessionsView)))]
pub struct DesktopDoc;


/// The body is `{"request_id": "<32 lowercase hex>"}` and nothing else.
pub fn parse_body(bytes: &[u8]) -> Result<String, Refusal> {
    serde_json::from_slice::<OpenBody>(bytes)
        .ok()
        .map(|body| body.request_id)
        .filter(|id| valid_request_id(id))
        .ok_or(BAD_REQUEST)
}


/// This kind, this requester, pending and inside the lifetime, else the one 404.
pub fn pending_row(row: Option<RequestRow>, user: &str, now: i64) -> Result<RequestRow, Refusal> {
    row.filter(|found| found.kind == RequestKind::Desktop && found.requester == user && found.state == RequestState::Pending)
        .filter(|found| now.saturating_sub(found.created_at) < REQUEST_LIFETIME_SECONDS)
        .ok_or(NOT_FOUND)
}


/// Field for field from the stored proof, never from the request, so the checks of `check_mfa` compare two independent values.
pub fn mfa_of(proof: StepUpProof) -> MfaProof {
    MfaProof {
        request_id: proof.request_id,
        tenant: proof.tenant,
        subject: proof.subject,
        verified_at: proof.verified_at,
    }
}


/// The revocation marker is in nanoseconds, an approval time in seconds: the marker is floored to seconds, so an approval of the same second is void.
pub fn standing_of(app: &SharedState, tenant: &str, approver: &str) -> ApproverStanding {
    let auth = lock_auth(app);
    let same_tenant = app.identity.load().tenant == tenant;
    same_tenant.then(|| auth.accounts.get(approver)).flatten().map_or_else(
        || ApproverStanding {
            roles: Vec::new(),
            sessions_valid_after: None,
        },
        |account| ApproverStanding {
            roles: account.roles.iter().cloned().collect(),
            sessions_valid_after: account.sessions_valid_after.map(|marker| marker.div_euclid(NANOS_PER_SECOND)),
        },
    )
}


pub fn open_request(tenant: &str, user: &str, row: &RequestRow) -> OpenRequest {
    OpenRequest {
        request_id: row.request_id.clone(),
        tenant: tenant.to_owned(),
        requester: user.to_owned(),
        asset: row.asset.clone(),
        ticket: row.ticket.clone(),
        created_at: row.created_at,
    }
}


/// The agent both operator files name for the asset: a missing entry or two different agents is one refusal.
pub fn agent_of(backend: &DesktopBackend, tenant: &str, asset: &str) -> Result<String, Refusal> {
    let peer = (backend.peer_agent)(tenant, asset);
    let shell = (backend.shell_agent)(tenant, asset);
    peer.filter(|found| shell.as_ref() == Some(found)).ok_or(ASSET_UNAVAILABLE)
}


/// The signed duration is the policy's, never above the register's own ceiling.
pub fn capped_seconds(max_duration: u64) -> u32 {
    u32::try_from(max_duration.min(u64::from(MAX_SESSION_SECONDS))).unwrap_or(MAX_SESSION_SECONDS)
}


/// The decision is `decide_open`, called and never copied; the criticality is the injected declared one.
pub fn decided_seconds(caller: &Caller, (request, evidence): (&OpenRequest, &Evidence), now: i64) -> Result<u32, Failure> {
    let backend = &caller.backend;
    let catalog = caller.app.catalog.load_full();
    let access = Access {
        catalog: &catalog,
        kind: AccessKind::Desktop,
    };
    let roles = roles_of(&caller.app, &request.tenant, &request.requester).into_iter().collect();
    let criticality = (backend.criticality)(&request.tenant, &request.asset);
    match decide_open(&(backend.policy)(), &access, request, &roles, criticality, evidence, now) {
        OpenDecision::Allowed { max_duration, .. } => Ok(capped_seconds(max_duration)),
        OpenDecision::Refused(reason) => Err(Failure::Open(reason)),
    }
}


/// A cap is the caller's counted 429; a store failure keeps its fixed shape; anything else is a fixed 500.
pub fn refusal_of_register(error: &RegisterError) -> Refusal {
    match error {
        RegisterError::TenantCap | RegisterError::AccountCap | RegisterError::DeviceBusy => TOO_MANY,
        RegisterError::Store(inner) => refusal_of_store(inner),
        _other => INTERNAL,
    }
}


/// Used, foreign, other-kind, expired and unknown are one 404.
pub fn refusal_of_consume(error: &RequestError) -> Refusal {
    match error {
        RequestError::NotAvailable => NOT_FOUND,
        other => refusal_of_request(other),
    }
}


pub fn refusal_of_evidence(error: &ApprovalError) -> Refusal {
    match error {
        ApprovalError::Store(inner) => refusal_of_store(inner),
        _other => INTERNAL,
    }
}


pub fn refusal_of_order(error: &IssueError) -> Refusal {
    match error {
        IssueError::NoKey | IssueError::KeyUnusable(_) => NO_KEY,
        IssueError::SequenceGap => SEQUENCE_GAP,
        _other => ORDER_UNAVAILABLE,
    }
}


pub fn code_of(failure: &Failure) -> String {
    match failure {
        Failure::Fixed(refusal) | Failure::Publish(refusal) => refusal.code.to_owned(),
        Failure::Open(reason) => reason.to_string(),
    }
}


pub fn outcome_of(failure: &Failure) -> Outcome {
    match failure {
        Failure::Fixed(refusal) | Failure::Publish(refusal) => denied_outcome(refusal),
        Failure::Open(_reason) => Outcome::Denied,
    }
}


pub fn action_of(failure: &Failure) -> &'static str {
    match failure {
        Failure::Publish(_refusal) => AUDIT_PUBLISH_FAILED,
        _other => AUDIT_OPEN,
    }
}


pub fn failure_response(failure: &Failure) -> Response {
    match failure {
        Failure::Fixed(refusal) | Failure::Publish(refusal) => refusal_response(refusal),
        Failure::Open(reason) => {
            let body = ErrorBody {
                error: ErrorDetail {
                    code: reason.to_string(),
                    message: OPEN_REFUSED_MESSAGE.to_owned(),
                },
            };
            (StatusCode::FORBIDDEN, Json(body)).into_response()
        }
    }
}


pub fn now_of(caller: &Caller) -> i64 {
    (caller.app.clock)().unix_timestamp()
}


pub fn audit_entry(caller: &Caller, action: &str, target: &str, outcome: (Outcome, &str)) -> NewEntry {
    let parameters: BTreeMap<String, String> = [("op", "open"), ("kind", "desktop"), ("reason", outcome.1)]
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
        action: action.to_owned(),
        target: target.to_owned(),
        outcome: outcome.0,
        request_id: caller.request_id.clone(),
        justification: None,
        parameters,
    }
}


/// The append of the platform's process audit log with this route's declared keys.
pub fn append_open(app: &SharedState, entry: NewEntry) -> Result<(), remote_shell::types::BoxedCause> {
    core_audit::log::append_declared(&app.audit, entry, &AUDIT_KEYS)
        .map(|_record| ())
        .map_err(remote_shell::types::BoxedCause::from)
}


pub fn try_record(caller: &Caller, action: &str, target: &str, outcome: (Outcome, &str)) -> Result<(), remote_shell::types::BoxedCause> {
    (caller.backend.append)(&caller.app, audit_entry(caller, action, target, outcome))
}


/// A refusal is audited as denied or failure with its code; a failed append is logged, the answer still goes out.
pub fn record_failure(caller: &Caller, target: &str, failure: &Failure) {
    let code = code_of(failure);
    if let Err(error) = try_record(caller, action_of(failure), target, (outcome_of(failure), &code)) {
        tracing::error!(%error, "remote desktop open audit failed");
    }
}


/// The row is refused when its order could not leave: nobody can claim it, and its slot frees at the claim deadline.
pub async fn withdraw(caller: &Caller, scope: &TenantScope, session_id: &str) {
    let store = Arc::clone(&caller.backend.store);
    let mut exec = |found: &TenantScope, statement: Statement| (store)(found.clone(), statement);
    if let Err(error) = mark_refused(&mut exec, scope, session_id, RefusalReason::Rejected, None).await {
        tracing::error!(%error, "remote desktop withdraw failed");
    }
}


/// Signs and publishes the order; any refusal withdraws the row first, then names the cause.
pub async fn publish(caller: &Caller, scope: &TenantScope, row: &OpenRow, now: u64) -> Result<(), Failure> {
    let action = IssueAction::OpenDesktop {
        session_id: row.session_id.clone(),
        requester: row.requester.clone(),
        max_seconds: row.max_seconds,
    };
    match (caller.backend.order)(tenant_of(scope).to_owned(), row.agent_id.clone(), action, now).await {
        Ok(_issued) => Ok(()),
        Err(error) => {
            withdraw(caller, scope, &row.session_id).await;
            Err(Failure::Publish(refusal_of_order(&error)))
        }
    }
}


pub async fn open_outcome(caller: &Caller, body: Body) -> Result<OpenedView, Failure> {
    let bytes = read_bounded(body, BODY_LIMIT).await?;
    let request_id = parse_body(&bytes)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let tenant = tenant_of(&scope).to_owned();
    let now = now_of(caller);
    let store = Arc::clone(&caller.backend.store);
    let mut exec = |found: &TenantScope, statement: Statement| (store)(found.clone(), statement);
    let stored = read_request(&mut exec, &scope, &request_id)
        .await
        .map_err(|error| refusal_of_request(&error))?;
    let row = pending_row(stored, &caller.user, now)?;
    let asker = StepUpCaller {
        tenant: tenant.clone(),
        user: caller.user.clone(),
        binding: None,
    };
    let proof = mfa_proof_of(&caller.app, &asker, &request_id).map(mfa_of);
    let standing = |found_tenant: &str, approver: &str| standing_of(&caller.app, found_tenant, approver);
    let evidence = evidence_of(&mut exec, &scope, &request_id, AccessKind::Desktop, proof, &standing, now)
        .await
        .map_err(|error| refusal_of_evidence(&error))?;
    let request = open_request(&tenant, &caller.user, &row);
    let max_seconds = decided_seconds(caller, (&request, &evidence), now)?;
    let agent_id = agent_of(&caller.backend, &tenant, &row.asset)?;
    let now_seconds = now.unsigned_abs();
    let open = OpenRow {
        session_id: request_id.clone(),
        requester: caller.user.clone(),
        asset: row.asset.clone(),
        agent_id,
        max_seconds,
        consent_rule: ConsentRule::Required,
        opened_at: now,
        order_expires_at: now_seconds.saturating_add(ISSUE_LIFETIME_SECONDS),
    };
    let expires_at = live_until_of(&open).ok().and_then(rfc3339).ok_or(INTERNAL)?;
    consume_request(&mut exec, &scope, &request_id, &caller.user, RequestKind::Desktop, now)
        .await
        .map_err(|error| refusal_of_consume(&error))?;
    try_record(caller, AUDIT_OPEN, &request_id, (Outcome::Success, REASON_OK)).map_err(|error| {
        tracing::error!(%error, "remote desktop open audit failed");
        INTERNAL
    })?;
    open_session(&mut exec, &scope, &open, now)
        .await
        .map_err(|error| refusal_of_register(&error))?;
    publish(caller, &scope, &open, now_seconds).await?;
    Ok(OpenedView {
        session_id: request_id,
        state: STATE_REQUESTED.to_owned(),
        expires_at,
    })
}


/// Audits a refusal, then answers; every answer carries `no-store` and no peer, agent id or command id.
pub async fn open_flow(caller: &Caller, body: Body) -> Response {
    let answered = match open_outcome(caller, body).await {
        Ok(view) => (StatusCode::CREATED, Json(view)).into_response(),
        Err(failure) => {
            record_failure(caller, NO_TARGET, &failure);
            failure_response(&failure)
        }
    };
    no_store(answered)
}


pub const NO_TARGET: &str = "-";


/// A bad cursor is its own fixed 400; every other value outside its grammar is the generic 400; a store failure keeps its fixed shape.
pub fn refusal_of_list(error: &RegisterError) -> Refusal {
    match error {
        RegisterError::BadCursor => BAD_CURSOR,
        RegisterError::Invalid { .. } | RegisterError::LimitOutOfRange { .. } => BAD_REQUEST,
        RegisterError::Store(inner) => refusal_of_store(inner),
        _other => INTERNAL,
    }
}


/// The row as served: the state is the derived one, and a time that RFC 3339 cannot write leaves the row out.
pub fn session_view(record: &SessionRecord, now: i64) -> Option<SessionView> {
    Some(SessionView {
        session_id: record.session_id.clone(),
        asset: record.asset.clone(),
        requester: record.requester.clone(),
        state: view_word(view_state(record, now)).to_owned(),
        opened_at: rfc3339(record.opened_at)?,
        live_until: rfc3339(record.live_until)?,
        issued_at: record.issued_at.map_or(Some(None), |seconds| rfc3339(seconds).map(Some))?,
        closed_at: record.closed_at.map_or(Some(None), |seconds| rfc3339(seconds).map(Some))?,
    })
}


pub fn sessions_view(page: &Page, now: i64) -> SessionsView {
    let rows: Vec<SessionView> = page.rows.iter().filter_map(|record| session_view(record, now)).collect();
    let skipped = page.skipped + (page.rows.len() - rows.len());
    if skipped > 0 {
        tracing::warn!(skipped, "remote desktop sessions skipped");
    }
    SessionsView {
        rows,
        skipped,
        next_cursor: page.next_cursor.clone(),
    }
}


/// Every value is checked before any statement; the requester is the authenticated user and the tenant is the identity snapshot's.
pub async fn list_outcome(caller: &Caller, query: Result<ListQuery, Refusal>) -> Result<SessionsView, Refusal> {
    let parsed = query?;
    let limit = parse_limit(parsed.limit.as_deref()).map_err(|_invalid| BAD_REQUEST)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let store = Arc::clone(&caller.backend.store);
    let mut exec = |found: &TenantScope, statement: Statement| (store)(found.clone(), statement);
    let page = list_own_page(&mut exec, &scope, &caller.user, parsed.asset.as_deref(), parsed.cursor.as_deref(), limit)
        .await
        .map_err(|error| refusal_of_list(&error))?;
    Ok(sessions_view(&page, now_of(caller)))
}


pub async fn list_flow(caller: &Caller, query: Result<ListQuery, Refusal>) -> Response {
    let answered = match list_outcome(caller, query).await {
        Ok(view) => Json(view).into_response(),
        Err(refusal) => refusal_response(&refusal),
    };
    no_store(answered)
}


#[utoipa::path(
    post,
    path = "/remote-desktop/sessions",
    request_body(content = OpenBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The session is registered and its order published; no credential is released", body = OpenedView),
        (status = 400, description = "Malformed body or unknown key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, or the opening decision refused", body = ErrorBody),
        (status = 404, description = "No such pending request, or no desktop for its asset", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "A live-desktop cap is reached", body = ErrorBody),
        (status = 503, description = "The register or the order path is unavailable", body = ErrorBody)
    )
)]
pub async fn open_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<DesktopBackend>,
    body: Body,
) -> Response {
    let caller = Caller {
        app,
        identity,
        user: session.user,
        request_id: request_id.0,
        backend,
    };
    open_flow(&caller, body).await
}


#[utoipa::path(
    get,
    path = "/remote-desktop/sessions",
    params(ListQuery),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One page of the caller's own sessions, newest first", body = SessionsView),
        (status = 400, description = "Malformed asset, cursor or limit, or an unknown key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 429, description = "Too many requests", body = ErrorBody),
        (status = 503, description = "The register is unavailable", body = ErrorBody)
    )
)]
pub async fn list_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<DesktopBackend>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let caller = Caller {
        app,
        identity,
        user: session.user,
        request_id: request_id.0,
        backend,
    };
    list_flow(&caller, query.map(|found| found.0).map_err(|_rejection| BAD_REQUEST)).await
}


pub fn rd_router(backend: DesktopBackend) -> Router<SharedState> {
    Router::new()
        .route(OPEN_PATH, post(open_endpoint).get(list_endpoint))
        .layer(Extension(backend))
}


/// Two entries, one per method of the sessions path: the open permission of the desktop kind, held by a custom role only, with a privileged idp freshness.
pub fn rd_access() -> AccessTable {
    ["POST", "GET"]
        .into_iter()
        .map(|method| (route_key(method, OPEN_PATH), rule_of(permissions_of(AccessKind::Desktop).open)))
        .collect()
}


pub fn rd_document() -> OpenApiDocument {
    DesktopDoc::openapi()
}
