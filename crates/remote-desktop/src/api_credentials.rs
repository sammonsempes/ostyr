use crate::api::NO_TARGET;
use crate::api_model::{CredentialsBackend, CredentialsCaller, CredentialsView, Denied, ReadCounts};
use crate::claim_model::Pair;
use crate::credentials::{prune, take_once};
use crate::register::{get_session, view_state};
use crate::register_model::{RegisterError, SessionRecord, ViewState};
use agent_command::action::valid_desktop_session_id;
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_TYPE, PRAGMA};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use core_api::model::{ApiIdentity, Authenticated, ErrorBody, RequestId, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_pg::scope::{tenant_of, TenantScope};
use remote_shell::access_api::{denied_outcome, no_store, refusal_of_store, refusal_response, rule_of, INTERNAL, REASON_OK, TOO_MANY};
use remote_shell::access_api_model::Refusal;
use remote_shell::api::{rfc3339, scope_of};
use remote_shell::open::{permissions_of, AccessKind};
use remote_shell::store_model::Statement;
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, PoisonError};
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;
use zeroize::Zeroizing;


pub const CREDENTIALS_PATH: &str = "/remote-desktop/sessions/{id}/credentials";


pub const MAX_CREDENTIAL_READS: u32 = 3;


pub const MAX_COUNTED_SESSIONS: usize = 4_096;


pub const BODY_CAPACITY: usize = 512;


pub const AUDIT_READ: &str = "remote_desktop.credentials_read";


pub const AUDIT_REFUSED: &str = "remote_desktop.credentials_refused";


pub const NO_CACHE: &str = "no-cache";


pub const JSON_TYPE: &str = "application/json";


pub const NOT_A_SESSION: Refusal = Refusal {
    status: StatusCode::NOT_FOUND,
    code: "not_found",
    message: "no such remote desktop session",
};


pub const CREDENTIALS_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::CONFLICT,
    code: "credentials_unavailable",
    message: "the credentials are not available: open the remote desktop again",
};


pub const AUDIT_UNAVAILABLE: Refusal = Refusal {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "audit_unavailable",
    message: "the read could not be recorded, so nothing was released: open the remote desktop again",
};


#[derive(OpenApi)]
#[openapi(paths(credentials_endpoint), components(schemas(CredentialsView)))]
pub struct CredentialsDoc;


pub fn denied(refusal: Refusal, reason: &'static str, target: &str) -> Denied {
    Denied {
        refusal,
        reason,
        target: target.to_owned(),
    }
}


/// Counts one attempt of this session; the entry is forgotten at the row's slot end, and a full table refuses a new session.
pub fn count_attempt(reads: &ReadCounts, key: (String, String), forget_at: i64, now: i64) -> Result<(), Refusal> {
    let mut table = reads.table.lock().unwrap_or_else(PoisonError::into_inner);
    table.retain(|_key, (_attempts, until)| *until > now);
    if !table.contains_key(&key) && table.len() >= MAX_COUNTED_SESSIONS {
        Err(TOO_MANY)
    } else {
        let entry = table.entry(key).or_insert((0, forget_at));
        if entry.0 >= MAX_CREDENTIAL_READS {
            Err(TOO_MANY)
        } else {
            entry.0 += 1;
            Ok(())
        }
    }
}


/// Absent, another tenant's and a malformed id are one answer; the target is the id only once it parsed.
pub fn checked_id(id: Result<Path<String>, PathRejection>) -> Result<String, Denied> {
    id.ok()
        .map(|found| found.0)
        .filter(|text| valid_desktop_session_id(text))
        .ok_or_else(|| denied(NOT_A_SESSION, "bad_id", NO_TARGET))
}


pub async fn record_of(caller: &CredentialsCaller, scope: &TenantScope, session_id: &str) -> Result<SessionRecord, Denied> {
    let store = Arc::clone(&caller.backend.store);
    let mut exec = |found: &TenantScope, statement: Statement| (store)(found.clone(), statement);
    get_session(&mut exec, scope, session_id).await.map_err(|error| match error {
        RegisterError::NotFound => denied(NOT_A_SESSION, "absent", session_id),
        RegisterError::Store(inner) => denied(refusal_of_store(&inner), "store", session_id),
        _other => denied(INTERNAL, "internal", session_id),
    })
}


/// Only the requester of the session: any other account of the tenant, an administrator included, gets the answer of an absent session.
pub fn check_requester(record: &SessionRecord, user: &str) -> Result<(), Denied> {
    if record.requester == user {
        Ok(())
    } else {
        Err(denied(NOT_A_SESSION, "not_requester", &record.session_id))
    }
}


/// The row is issued and its screen is live, and the asset has a peer now; the peer is read before the pair is taken, so a missing one loses nothing.
pub fn check_ready(caller: &CredentialsCaller, record: &SessionRecord, tenant: &str, now: i64) -> Result<String, Denied> {
    let live = view_state(record, now) == ViewState::Issued && record.live_until > now;
    let peer = (caller.backend.peer_of)(tenant, &record.asset);
    match (live, peer) {
        (true, Some(found)) => Ok(found),
        (true, None) => Err(denied(CREDENTIALS_UNAVAILABLE, "no_peer", &record.session_id)),
        (false, _peer) => Err(denied(CREDENTIALS_UNAVAILABLE, "not_issued", &record.session_id)),
    }
}


/// Removes the pair under the store's guard after pruning at this request's clock: the second reader finds nothing.
pub fn take_pair(caller: &CredentialsCaller, tenant: &str, record: &SessionRecord, now: i64) -> Result<Pair, Denied> {
    let seconds = now.unsigned_abs();
    prune(&caller.backend.credentials, seconds);
    take_once(&caller.backend.credentials, tenant, &record.session_id).ok_or_else(|| denied(CREDENTIALS_UNAVAILABLE, "taken", &record.session_id))
}


pub fn audit_entry(caller: &CredentialsCaller, action: &str, target: &str, outcome: (Outcome, &str)) -> NewEntry {
    let parameters: BTreeMap<String, String> = [("op", "credentials"), ("kind", "desktop"), ("reason", outcome.1)]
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


pub fn try_record(caller: &CredentialsCaller, action: &str, target: &str, outcome: (Outcome, &str)) -> Result<(), remote_shell::types::BoxedCause> {
    (caller.backend.append)(&caller.app, audit_entry(caller, action, target, outcome))
}


/// The one JSON object, written into a buffer sized so it never grows: no unwiped copy is left by a reallocation.
pub fn write_view<Sink: Write>(sink: Sink, view: &CredentialsView) -> Result<(), serde_json::Error> {
    serde_json::to_writer(sink, view)
}


pub fn body_into<Sink: Write>(sink: Sink, fields: (&str, &str, &str)) -> Result<(), Denied> {
    let (password, peer, expires_at) = fields;
    write_view(sink, &CredentialsView { password, peer, expires_at }).map_err(|_failed| denied(INTERNAL, "internal", NO_TARGET))
}


pub fn body_of(fields: (&str, &str, &str)) -> Result<Zeroizing<Vec<u8>>, Denied> {
    let mut buffer = Zeroizing::new(Vec::with_capacity(BODY_CAPACITY));
    body_into(&mut *buffer, fields).map(|()| buffer)
}


/// The order is fixed: grammar, register row, requester, attempt count, readiness, the take, the audit, and only then the body.
pub async fn credentials_outcome(caller: &CredentialsCaller, id: Result<Path<String>, PathRejection>) -> Result<Zeroizing<Vec<u8>>, Denied> {
    let session_id = checked_id(id)?;
    let scope = scope_of(&caller.identity).map_err(|_refused| denied(INTERNAL, "internal", &session_id))?;
    let tenant = tenant_of(&scope).to_owned();
    let now = (caller.app.clock)().unix_timestamp();
    let record = record_of(caller, &scope, &session_id).await?;
    check_requester(&record, &caller.user)?;
    count_attempt(
        &caller.backend.reads,
        (tenant.clone(), session_id.clone()),
        record.live_until.saturating_add(crate::register::LIVE_SKEW_SECONDS),
        now,
    )
    .map_err(|refusal| denied(refusal, "read_cap", &session_id))?;
    let peer = check_ready(caller, &record, &tenant, now)?;
    let expires_at = rfc3339(record.live_until).ok_or_else(|| denied(INTERNAL, "internal", &session_id))?;
    let pair = take_pair(caller, &tenant, &record, now)?;
    try_record(caller, AUDIT_READ, &session_id, (Outcome::Success, REASON_OK)).map_err(|error| {
        tracing::error!(%error, "remote desktop credentials audit failed");
        denied(AUDIT_UNAVAILABLE, "audit_failed", &session_id)
    })?;
    body_of((&pair.grant.password, &peer, &expires_at))
}


/// Every answer carries `no-store` and `Pragma: no-cache`; the password is only ever in a `200` body.
pub fn hardened(mut response: Response) -> Response {
    response.headers_mut().insert(PRAGMA, HeaderValue::from_static(NO_CACHE));
    no_store(response)
}


pub fn ok_response(body: Zeroizing<Vec<u8>>) -> Response {
    let mut response = (StatusCode::OK, Body::from(body.to_vec())).into_response();
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(JSON_TYPE));
    response
}


/// Audits a refusal, then answers; a failed append is logged and the answer still goes out.
pub async fn credentials_flow(caller: &CredentialsCaller, id: Result<Path<String>, PathRejection>) -> Response {
    let answered = match credentials_outcome(caller, id).await {
        Ok(body) => ok_response(body),
        Err(refused) => {
            let outcome = denied_outcome(&refused.refusal);
            if let Err(error) = try_record(caller, AUDIT_REFUSED, &refused.target, (outcome, refused.reason)) {
                tracing::error!(%error, "remote desktop credentials audit failed");
            }
            refusal_response(&refused.refusal)
        }
    };
    hardened(answered)
}


#[utoipa::path(
    get,
    path = "/remote-desktop/sessions/{id}/credentials",
    params(("id" = String, Path, description = "Session id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The one-time password and the peer of the caller's own session; read once", body = CredentialsView),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such session of the caller", body = ErrorBody),
        (status = 409, description = "The credentials are not available: open again", body = ErrorBody),
        (status = 429, description = "Too many reads of this session", body = ErrorBody),
        (status = 503, description = "The register or the audit is unavailable; nothing was released", body = ErrorBody)
    )
)]
pub async fn credentials_endpoint(
    State(app): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(session): Extension<Authenticated>,
    Extension(request_id): Extension<RequestId>,
    Extension(backend): Extension<CredentialsBackend>,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    let caller = CredentialsCaller {
        app,
        identity,
        user: session.user,
        request_id: request_id.0,
        backend,
    };
    credentials_flow(&caller, id).await
}


pub fn rd_credentials_router(backend: CredentialsBackend) -> Router<SharedState> {
    Router::new().route(CREDENTIALS_PATH, get(credentials_endpoint)).layer(Extension(backend))
}


/// One entry, the same permission as the open route; the guard re-checks it on every request.
pub fn rd_credentials_access() -> AccessTable {
    let rule: Rule = rule_of(permissions_of(AccessKind::Desktop).open);
    [(route_key("GET", CREDENTIALS_PATH), rule)].into_iter().collect()
}


pub fn rd_credentials_document() -> OpenApiDocument {
    CredentialsDoc::openapi()
}
