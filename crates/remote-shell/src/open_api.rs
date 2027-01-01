use crate::access_api::{denied_outcome, no_store, read_bounded, refusal_of_request, refusal_of_store, refusal_response, rule_of};
use crate::access_api::{BAD_REQUEST, INTERNAL, NOT_FOUND, REASON_OK};
use crate::access_api_model::Refusal;
use crate::agent_map::{resolve_entry, word_of_criticality, AgentMap, CRITICAL_WORD};
use crate::api::{rfc3339, scope_of};
use crate::approval::evidence_of;
use crate::approval_model::ApproverStanding;
use crate::attach_ticket::{ticket_fill, ticket_release, ticket_reserve};
use crate::attach_ticket_model::Binding;
use crate::error::{ApprovalError, IssueFailure, SignError, TicketError};
use crate::open::{permissions_of, AccessKind, Evidence, MfaProof, OpenRefusal, OpenRequest};
use crate::open_api_model::{Caller, Failure, OpenBody, OpenedView, Subject};
use crate::open_store::{close_without_recording, open_from_request};
use crate::request::{read_request, valid_request_id, REQUEST_LIFETIME_SECONDS};
use crate::request_model::{RequestKind, RequestRow, RequestState};
use crate::session::CloseReason;
use crate::sign::{recompute, sign_open_shell};
use crate::sign_model::{SignInputs, SignedShell, Signing};
use crate::store_model::{SessionRow, Statement};
use crate::types::{BoxedCause, Seconds, StoreExec};
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use core_api::mfa_step_up::{mfa_proof_of, remove_proof, StepUpCaller, StepUpProof};
use core_api::model::{ApiIdentity, Authenticated, ErrorBody, ErrorDetail, RequestId};
use core_api::routes::route_key;
use core_api::state::{lock_auth, roles_of};
use core_api::types::{AccessTable, SharedState};
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_auth::types::RoleSet;
use core_pg::scope::{tenant_of, TenantScope};
use std::collections::BTreeMap;
use std::sync::Arc;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const OPEN_PATH: &str = "/remote-shell/sessions";


pub const BODY_LIMIT: usize = 1_024;


pub const NANOS_PER_SECOND: i64 = 1_000_000_000;


pub const AUDIT_OPEN: &str = "shell.open";


/// `shell_id`, never `session_id`: the audit redacts every key with a `session` segment; the session id is also the record's target.
pub const AUDIT_KEYS: [&str; 5] = ["shell_id", "asset", "ticket", "criticality", "reason"];


pub const AUDIT_TICKET: &str = "shell.ticket";


pub const NO_VALUE: &str = "-";


pub const OPEN_REFUSED_MESSAGE: &str = "the open was refused";


pub const NOT_REQUESTER: Refusal = Refusal {
    status: StatusCode::FORBIDDEN,
    code: "not_requester",
    message: "only the requester can open the session",
};


pub const ALREADY_USED: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "already_used",
    message: "this request already opened a session",
};


pub const ASSET_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::NOT_FOUND,
    code: "asset_unavailable",
    message: "no remote shell is available for this asset",
};


pub const TENANT_FULL: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "tenant_full",
    message: "too many shells are waiting to start, retry later",
};


pub const NO_KEY: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "no_key",
    message: "no shell signing key is usable",
};


pub const SEQUENCE_GAP: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "sequence_gap",
    message: "too many orders of this class are unconfirmed for this device",
};


pub const ISSUE_FAILED: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "issue_failed",
    message: "the order could not be issued",
};


pub const PUBLISH_UNCONFIRMED: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "publish_unconfirmed",
    message: "the order may have been published",
};


pub const TICKET_BUSY: Refusal = Refusal {
    status: StatusCode::TOO_MANY_REQUESTS,
    code: "busy",
    message: "too many terminal tickets are waiting, retry later",
};


pub const TICKET_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "ticket_unavailable",
    message: "no terminal ticket could be issued",
};


#[derive(OpenApi)]
#[openapi(paths(open_endpoint), components(schemas(OpenBody, OpenedView)))]
pub struct OpenDoc;


/// The body is `{"request_id": "<32 lowercase hex>"}` and nothing else.
pub fn parse_body(bytes: &[u8]) -> Result<String, Refusal> {
    serde_json::from_slice::<OpenBody>(bytes)
        .ok()
        .map(|body| body.request_id)
        .filter(|id| valid_request_id(id))
        .ok_or(BAD_REQUEST)
}


/// A shell request of the caller, pending and inside the lifetime; the requester is checked before the state, so another subject never learns a state.
pub fn live_row(row: Option<RequestRow>, user: &str, now: Seconds) -> Result<RequestRow, Refusal> {
    let found = row.filter(|stored| stored.kind == RequestKind::Shell).ok_or(NOT_FOUND)?;
    (found.requester == user).then_some(()).ok_or(NOT_REQUESTER)?;
    (found.state == RequestState::Pending).then_some(()).ok_or(ALREADY_USED)?;
    (now.saturating_sub(found.created_at) < REQUEST_LIFETIME_SECONDS)
        .then_some(found)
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


pub fn refusal_of_evidence(error: &ApprovalError) -> Failure {
    match error {
        ApprovalError::TooMany => Failure::Open(OpenRefusal::TooManyApprovals),
        ApprovalError::Store(inner) => Failure::Fixed(refusal_of_store(inner)),
        _other => Failure::Fixed(INTERNAL),
    }
}


/// A used request is `already_used`, anything else the one 404: read after a lost consume, never written.
pub async fn refusal_of_lost(mut exec: &mut StoreExec<'_>, scope: &TenantScope, request_id: &str) -> Refusal {
    match read_request(&mut exec, scope, request_id).await {
        Ok(Some(row)) if row.kind == RequestKind::Shell && row.state == RequestState::Used => ALREADY_USED,
        Ok(_other) => NOT_FOUND,
        Err(error) => refusal_of_request(&error),
    }
}


/// The request moves to used and the register row opens in one statement; the loser of a race reads `already_used`.
pub async fn register_session(
    mut exec: &mut StoreExec<'_>,
    scope: &TenantScope,
    (request_id, user): (&str, &str),
    now: Seconds,
) -> Result<SessionRow, Refusal> {
    match open_from_request(&mut exec, scope, request_id, user, now).await {
        Ok(row) => Ok(row),
        Err(crate::error::RequestError::NotAvailable) => Err(refusal_of_lost(exec, scope, request_id).await),
        Err(other) => Err(refusal_of_request(&other)),
    }
}


/// The order may still run, so its row stays open until its expiry and the platform's close job.
pub fn leaves_open(error: &SignError) -> bool {
    matches!(
        error,
        SignError::Issue(IssueFailure::Unconfirmed) | SignError::SequenceRecord | SignError::SequenceRange | SignError::SequenceStore(_)
    )
}


pub fn refusal_of_sign(error: &SignError) -> Failure {
    match error {
        SignError::Refused(reason) => Failure::Open(*reason),
        SignError::UnknownAsset => Failure::Fixed(ASSET_UNAVAILABLE),
        SignError::TenantFull => Failure::Fixed(TENANT_FULL),
        SignError::Issue(IssueFailure::NoKey) => Failure::Fixed(NO_KEY),
        SignError::Issue(IssueFailure::SequenceGap) => Failure::Fixed(SEQUENCE_GAP),
        SignError::Issue(IssueFailure::Unconfirmed) => Failure::Fixed(PUBLISH_UNCONFIRMED),
        SignError::Store(inner) | SignError::SequenceStore(inner) => Failure::Fixed(refusal_of_store(inner)),
        _other => Failure::Fixed(ISSUE_FAILED),
    }
}


/// No open row without an order: a refusal before the order existed closes the row at once, and a failed close is logged for the platform's close job.
pub async fn close_after_refusal(mut exec: &mut StoreExec<'_>, scope: &TenantScope, session_id: &str, now: Seconds) {
    if let Err(error) = close_without_recording(&mut exec, scope, session_id, CloseReason::IssueFailed, now).await {
        let reason = error.to_string();
        tracing::error!(issue_failed_close = reason);
    }
}


/// A full table is the counted 429, any other ticket failure the fixed 503.
pub fn refusal_of_ticket(error: &TicketError) -> Refusal {
    match error {
        TicketError::Busy => TICKET_BUSY,
        _other => TICKET_UNAVAILABLE,
    }
}


pub fn view_of(session_id: &str, ticket: &str, signed: &SignedShell) -> Result<OpenedView, Refusal> {
    Ok(OpenedView {
        session_id: session_id.to_owned(),
        attach_ticket: ticket.to_owned(),
        expires_at: rfc3339(signed.expires_at).ok_or(INTERNAL)?,
        max_seconds: signed.max_seconds,
        idle_seconds: signed.idle_seconds,
    })
}


pub fn now_of(caller: &Caller) -> Seconds {
    (caller.app.clock)().unix_timestamp()
}


/// The approvals of the request and the caller's step-up proof, read once; the proof comes from the stored one, never from the request.
pub async fn evidence_for(
    mut exec: &mut StoreExec<'_>,
    scope: &TenantScope,
    caller: &Caller,
    request_id: &str,
    now: Seconds,
) -> Result<Evidence, Failure> {
    let asker = StepUpCaller {
        tenant: tenant_of(scope).to_owned(),
        user: caller.user.clone(),
        binding: None,
    };
    let proof = mfa_proof_of(&caller.app, &asker, request_id).map(mfa_of);
    let standing = |found_tenant: &str, approver: &str| standing_of(&caller.app, found_tenant, approver);
    evidence_of(&mut exec, scope, request_id, AccessKind::Shell, proof, &standing, now)
        .await
        .map_err(|error| refusal_of_evidence(&error))
}


/// The decision is `recompute`, which calls `decide_open`: nothing is burnt when it refuses.
pub fn check_open_now(inputs: &SignInputs<'_>, (tenant, user, row): (&str, &str, &RequestRow), now: Seconds) -> Result<(), Failure> {
    recompute(inputs, &open_request(tenant, user, row), now)
        .map(|_decision| ())
        .map_err(|error| refusal_of_sign(&error))
}


pub async fn open_outcome(caller: &Caller, subject: &mut Subject, body: Body) -> Result<OpenedView, Failure> {
    let bytes = read_bounded(body, BODY_LIMIT).await?;
    let request_id = parse_body(&bytes)?;
    subject.session_id.clone_from(&request_id);
    let scope = scope_of(&caller.identity).map_err(|_refused| INTERNAL)?;
    let tenant = tenant_of(&scope).to_owned();
    let now = now_of(caller);
    let backend = &caller.backend;
    let store = Arc::clone(&backend.store);
    let mut exec = |found: &TenantScope, statement: Statement| (store)(found.clone(), statement);
    let stored = read_request(&mut exec, &scope, &request_id)
        .await
        .map_err(|error| refusal_of_request(&error))?;
    let row = live_row(stored, &caller.user, now)?;
    subject.asset.clone_from(&row.asset);
    subject.ticket.clone_from(&row.ticket);
    let evidence = evidence_for(&mut exec, &scope, caller, &request_id, now).await?;
    let policy = (backend.policy)();
    let catalog = caller.app.catalog.load_full();
    let roles: RoleSet = roles_of(&caller.app, &tenant, &caller.user).into_iter().collect();
    let agents = (backend.agents)(&tenant).ok_or(ASSET_UNAVAILABLE)?;
    let (_identity, criticality) = resolve_entry(&agents, &tenant, &row.asset).ok_or(ASSET_UNAVAILABLE)?;
    subject.criticality = criticality.map_or(CRITICAL_WORD, word_of_criticality).to_owned();
    let inputs = SignInputs {
        policy: &policy,
        catalog: &catalog,
        requester_roles: &roles,
        criticality,
        evidence: &evidence,
    };
    check_open_now(&inputs, (&tenant, &caller.user, &row), now)?;
    let binding = Binding {
        tenant: tenant.clone(),
        subject: caller.user.clone(),
        session_id: request_id.clone(),
    };
    let reserved = ticket_reserve(&backend.tickets, &binding, now).map_err(|error| refusal_of_ticket(&error))?;
    let opened = open_reserved(&mut exec, &scope, caller, (&request_id, &inputs, &agents), now).await;
    let answered = match opened {
        Ok(signed) => ticket_fill(&backend.tickets, &reserved.digest, now_of(caller))
            .map_err(|error| Failure::Fixed(refusal_of_ticket(&error)))
            .and_then(|()| view_of(&request_id, &reserved.ticket, &signed).map_err(Failure::from)),
        Err(failure) => Err(failure),
    };
    if answered.is_err() {
        ticket_release(&backend.tickets, &reserved.digest);
    } else {
        remove_proof(&caller.app, &(tenant, caller.user.clone(), request_id));
    }
    answered
}


/// Registers the row and signs the order; the ticket slot is already held, so a full table refused before this ran.
pub async fn open_reserved(
    mut exec: &mut StoreExec<'_>,
    scope: &TenantScope,
    caller: &Caller,
    (request_id, inputs, agents): (&str, &SignInputs<'_>, &Arc<AgentMap>),
    now: Seconds,
) -> Result<SignedShell, Failure> {
    let session = register_session(&mut exec, scope, (request_id, &caller.user), now).await?;
    let issuer = (caller.backend.issuer)();
    let signing = Signing {
        key_id: &issuer.key_id,
        issue: &*issuer.issue,
    };
    match sign_open_shell(&mut exec, scope, &session, inputs, agents, &signing, now).await {
        Ok(signed) => Ok(signed),
        Err(error) => {
            if !leaves_open(&error) {
                close_after_refusal(&mut exec, scope, request_id, now).await;
            }
            Err(refusal_of_sign(&error))
        }
    }
}


pub fn code_of(failure: &Failure) -> String {
    match failure {
        Failure::Fixed(refusal) => refusal.code.to_owned(),
        Failure::Open(reason) => reason.to_string(),
    }
}


pub fn outcome_of(failure: &Failure) -> Outcome {
    match failure {
        Failure::Fixed(refusal) => denied_outcome(refusal),
        Failure::Open(_reason) => Outcome::Denied,
    }
}


pub fn failure_response(failure: &Failure) -> Response {
    match failure {
        Failure::Fixed(refusal) => refusal_response(refusal),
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


pub fn audit_entry(caller: &Caller, subject: &Subject, outcome: (Outcome, &str)) -> NewEntry {
    let parameters: BTreeMap<String, String> = [
        ("shell_id", subject.session_id.as_str()),
        ("asset", subject.asset.as_str()),
        ("ticket", subject.ticket.as_str()),
        ("criticality", subject.criticality.as_str()),
        ("reason", outcome.1),
    ]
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
        action: AUDIT_OPEN.to_owned(),
        target: subject.session_id.clone(),
        outcome: outcome.0,
        request_id: caller.request_id.clone(),
        justification: None,
        parameters,
    }
}


/// The ticket record names the session only: no digest, no ticket text.
pub fn ticket_audit_entry(caller: &Caller, subject: &Subject) -> NewEntry {
    NewEntry {
        action: AUDIT_TICKET.to_owned(),
        parameters: [
            ("shell_id".to_owned(), subject.session_id.clone()),
            ("reason".to_owned(), REASON_OK.to_owned()),
        ]
        .into_iter()
        .collect(),
        ..audit_entry(caller, subject, (Outcome::Success, REASON_OK))
    }
}


/// The append of the platform's process audit log with this route's declared keys.
pub fn append_open(app: &SharedState, entry: NewEntry) -> Result<(), BoxedCause> {
    append_declared(&app.audit, entry, &AUDIT_KEYS)
        .map(|_record| ())
        .map_err(BoxedCause::from)
}


/// A failed append is logged and the answer still goes out: the register and the order already hold the fact.
pub fn record(caller: &Caller, subject: &Subject, outcome: (Outcome, &str)) {
    append_logged(caller, audit_entry(caller, subject, outcome));
}


pub fn append_logged(caller: &Caller, entry: NewEntry) {
    if let Err(error) = (caller.backend.append)(&caller.app, entry) {
        let reason = error.to_string();
        tracing::error!(open_audit_failed = reason);
    }
}


/// Audits, then answers; every answer carries `no-store` and no agent id, key id or sequence.
pub async fn open_flow(caller: &Caller, body: Body) -> Response {
    let mut subject = Subject {
        session_id: NO_VALUE.to_owned(),
        asset: NO_VALUE.to_owned(),
        ticket: NO_VALUE.to_owned(),
        criticality: NO_VALUE.to_owned(),
    };
    let answered = match open_outcome(caller, &mut subject, body).await {
        Ok(view) => {
            record(caller, &subject, (Outcome::Success, REASON_OK));
            append_logged(caller, ticket_audit_entry(caller, &subject));
            (StatusCode::CREATED, Json(view)).into_response()
        }
        Err(failure) => {
            record(caller, &subject, (outcome_of(&failure), &code_of(&failure)));
            failure_response(&failure)
        }
    };
    no_store(answered)
}


#[utoipa::path(
    post,
    path = "/remote-shell/sessions",
    request_body(content = OpenBody, content_type = "application/json"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "The session is registered and its order published; `attach_ticket` is a 30-second single-use ticket for the terminal stream", body = OpenedView),
        (status = 400, description = "Malformed body or unknown key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied, not the requester, or the opening decision refused", body = ErrorBody),
        (status = 404, description = "No such pending request, or no shell for its asset", body = ErrorBody),
        (status = 409, description = "The request already opened a session", body = ErrorBody),
        (status = 413, description = "Body over 1 KiB", body = ErrorBody),
        (status = 429, description = "The pool, the tenant's waiting shells or the live terminal tickets are full", body = ErrorBody),
        (status = 503, description = "The register, the order path or the ticket source is unavailable", body = ErrorBody)
    )
)]
pub async fn open_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<crate::open_api_model::OpenBackend>,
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


pub fn open_router(backend: crate::open_api_model::OpenBackend) -> Router<SharedState> {
    Router::new().route(OPEN_PATH, post(open_endpoint)).layer(Extension(backend))
}


/// One entry: the open permission of the shell kind, held by the administrator among the built-in roles, with a privileged idp freshness.
pub fn open_access() -> AccessTable {
    [(route_key("POST", OPEN_PATH), rule_of(permissions_of(AccessKind::Shell).open))]
        .into_iter()
        .collect()
}


pub fn open_document() -> OpenApiDocument {
    OpenDoc::openapi()
}
