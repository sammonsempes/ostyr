use crate::limits::{admit_request, bump, count_oversized_at};
use crate::model::{
    ClaimRecord, ClaimResult, ConsentRule, ConsentVerdict, DesktopError, DesktopGate, DesktopSecrets, Identity, PendingDesktop, ServerState,
    AUDIT_ACTOR, AUDIT_MODULE, DESKTOP_CLAIM_ACTION, DESKTOP_CONSENT_SECONDS, DESKTOP_PATH, MAX_DESKTOP_CLAIM_BYTES, MAX_DESKTOP_SESSIONS,
    MAX_DESKTOP_SESSIONS_PER_TENANT,
};
use crate::proto::{DesktopClaim, DesktopConsent, DesktopGrant};
use crate::services::{channel_router, guarded, identity_of};
use crate::types::{ClockFn, DesktopTable, GrpcResponse, SharedDesktop, SharedState};
use agent_command::action::valid_desktop_session_id;
use agent_command::model::CLOCK_SKEW_SECONDS;
use axum::body::Body;
use axum::Router;
use core_audit::error::AuditError;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome, Record};
use http::Request;
use secrecy::ExposeSecret;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use time::OffsetDateTime;
use tonic::server::Grpc;
use tonic::Status;
use tonic_prost::ProstCodec;
use tower::service_fn;


/// The text of every claim refused by the gate.
pub const DESKTOP_REFUSED_TEXT: &str = "desktop session refused";


/// The channel router plus the claim route; `channel_router` alone does not serve it.
#[doc = "```compile_fail\nfn show(grant: &agent_channel::proto::DesktopGrant) -> String {\n    format!(\"{grant:?}\")\n}\n```\n"]
pub fn desktop_router(state: SharedState, desktop: SharedDesktop) -> Router {
    let route_state = Arc::clone(&state);
    channel_router(state).route_service(
        DESKTOP_PATH,
        service_fn(move |request| desktop_route(Arc::clone(&route_state), Arc::clone(&desktop), request)),
    )
}


pub fn new_desktop_gate(clock: Box<ClockFn>) -> DesktopGate {
    DesktopGate {
        table: Mutex::new(DesktopTable::default()),
        clock,
    }
}


/// No code holding the lock can panic, so a poisoned lock still guards consistent data.
pub fn lock_desktop(gate: &DesktopGate) -> MutexGuard<'_, DesktopTable> {
    gate.table.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn prune_desktop(table: &mut DesktopTable, now: u64) {
    table.retain(|_key, entry| entry.claim_deadline >= now);
}


/// The last moment a claim is taken: the envelope expiry, the clock skew and the time left to consent.
pub fn desktop_claim_deadline(expires_at: u64) -> u64 {
    expires_at.saturating_add(CLOCK_SKEW_SECONDS).saturating_add(DESKTOP_CONSENT_SECONDS)
}


pub fn tenant_desktops(table: &DesktopTable, tenant: &str) -> usize {
    table.keys().filter(|(owner, _session)| owner.tenant == tenant).count()
}


/// Orders one session for one agent; refused for a bad id, a duplicate, a full table or a full tenant.
pub fn desktop_add(
    gate: &DesktopGate,
    tenant: &str,
    agent_id: &str,
    session_id: &str,
    claim_deadline: u64,
    consent_rule: ConsentRule,
) -> Result<(), DesktopError> {
    let now = (gate.clock)();
    let key = (
        Identity {
            tenant: tenant.to_owned(),
            agent_id: agent_id.to_owned(),
        },
        session_id.to_owned(),
    );
    let mut table = lock_desktop(gate);
    prune_desktop(&mut table, now);
    if !valid_desktop_session_id(session_id) {
        Err(DesktopError::InvalidSessionId)
    } else if table.contains_key(&key) {
        Err(DesktopError::Duplicate)
    } else if table.len() >= MAX_DESKTOP_SESSIONS {
        Err(DesktopError::Full)
    } else if tenant_desktops(&table, tenant) >= MAX_DESKTOP_SESSIONS_PER_TENANT {
        Err(DesktopError::TenantFull)
    } else {
        table.insert(
            key,
            PendingDesktop {
                claim_deadline,
                consent_rule,
            },
        );
        Ok(())
    }
}


/// Whether the agent has any session still open to a claim.
pub fn desktop_has_pending(gate: &DesktopGate, identity: &Identity) -> bool {
    let now = (gate.clock)();
    lock_desktop(gate)
        .iter()
        .any(|((owner, _session), entry)| owner == identity && entry.claim_deadline >= now)
}


/// Removes the entry of this exact identity in one step, under one lock; a second call finds nothing.
pub fn desktop_take(gate: &DesktopGate, identity: &Identity, session_id: &str) -> Option<PendingDesktop> {
    let now = (gate.clock)();
    let mut table = lock_desktop(gate);
    prune_desktop(&mut table, now);
    table.remove(&(identity.clone(), session_id.to_owned()))
}


pub fn request_identity(request: &Request<Body>) -> Result<Identity, Status> {
    request
        .extensions()
        .get::<Identity>()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("no verified agent identity"))
}


/// Checks (a) and (b), before any byte of the body is decoded: the identity, the request rate, a session ordered for this agent.
pub fn expect_claim(state: &SharedState, desktop: &SharedDesktop, request: &Request<Body>) -> Result<(), Status> {
    let identity = request_identity(request)?;
    admit_request(state, &identity)?;
    if desktop_has_pending(&desktop.gate, &identity) {
        Ok(())
    } else {
        bump(&state.counters.desktop_unexpected);
        tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, "desktop claim without a pending session refused");
        Err(Status::permission_denied(DESKTOP_REFUSED_TEXT))
    }
}


/// Unary failures reach the caller as a response head: this counts the ones refused for size against the claim bound.
pub fn count_oversized_claim(state: &SharedState, response: GrpcResponse) -> GrpcResponse {
    if let Some(status) = Status::from_header_map(response.headers()) {
        count_oversized_at(state, &status, MAX_DESKTOP_CLAIM_BYTES);
    }
    response
}


pub async fn desktop_route(state: SharedState, desktop: SharedDesktop, request: Request<Body>) -> Result<GrpcResponse, Infallible> {
    let route_state = Arc::clone(&state);
    guarded(&route_state, request, move |admitted| async move {
        match expect_claim(&state, &desktop, &admitted) {
            Ok(()) => {
                let handler_state = Arc::clone(&state);
                let response = Grpc::new(ProstCodec::<DesktopGrant, DesktopClaim>::default())
                    .max_decoding_message_size(MAX_DESKTOP_CLAIM_BYTES)
                    .unary(
                        service_fn(move |claim| claim_desktop(Arc::clone(&handler_state), Arc::clone(&desktop), claim)),
                        admitted,
                    )
                    .await;
                Ok(count_oversized_claim(&state, response))
            }
            Err(status) => Ok(status.into_http()),
        }
    })
    .await
}


pub fn consent_verdict(rule: ConsentRule, consent: DesktopConsent) -> ConsentVerdict {
    match (rule, consent) {
        (_, DesktopConsent::Granted) | (ConsentRule::NotRequired, DesktopConsent::NotRequired) => ConsentVerdict::Accepted,
        (_, DesktopConsent::Refused) => ConsentVerdict::Refused,
        _ => ConsentVerdict::Missing,
    }
}


pub fn result_word(result: ClaimResult) -> &'static str {
    match result {
        ClaimResult::Issued => "issued",
        ClaimResult::ConsentRefused => "consent_refused",
        ClaimResult::ConsentMissing => "consent_missing",
        ClaimResult::IssueFailed => "issue_failed",
        ClaimResult::AuditFailed => "audit_failed",
    }
}


pub fn result_outcome(result: ClaimResult) -> Outcome {
    match result {
        ClaimResult::Issued => Outcome::Success,
        ClaimResult::ConsentRefused | ClaimResult::ConsentMissing => Outcome::Denied,
        ClaimResult::IssueFailed | ClaimResult::AuditFailed => Outcome::Failure,
    }
}


/// The audit record of one claim: tenant, agent, session, consent, result word and expiry; never a secret.
pub fn claim_entry(record: &ClaimRecord<'_>) -> NewEntry {
    let expires_at = record.expires_at.map_or_else(|| "none".to_owned(), |value| value.to_string());
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: AUDIT_ACTOR.to_owned(),
        },
        tenant: record.identity.tenant.clone(),
        module: AUDIT_MODULE.to_owned(),
        action: DESKTOP_CLAIM_ACTION.to_owned(),
        target: record.identity.agent_id.clone(),
        outcome: result_outcome(record.result),
        request_id: format!("{DESKTOP_CLAIM_ACTION}:{}", record.identity.agent_id),
        justification: None,
        parameters: [
            ("session_id".to_owned(), record.session_id.to_owned()),
            ("consent".to_owned(), record.consent.to_string()),
            ("result".to_owned(), result_word(record.result).to_owned()),
            ("expires_at".to_owned(), expires_at),
        ]
        .into(),
    }
}


pub fn write_claim(state: &ServerState, record: &ClaimRecord<'_>) -> Result<Record, AuditError> {
    (state.audit)(claim_entry(record))
}


/// A refusal is audited best effort: a failing log is logged, the refusal stands.
pub fn audit_logged(state: &ServerState, record: &ClaimRecord<'_>) {
    if let Err(error) = write_claim(state, record) {
        tracing::warn!(%error, "desktop claim audit record not written");
    }
}


pub fn known_consent(state: &ServerState, claim: &DesktopClaim) -> Result<DesktopConsent, Status> {
    let consent = DesktopConsent::try_from(claim.consent)
        .ok()
        .filter(|known| *known != DesktopConsent::Unspecified);
    consent.filter(|_| valid_desktop_session_id(&claim.session_id)).ok_or_else(|| {
        bump(&state.counters.desktop_malformed);
        tracing::warn!("desktop claim malformed, refused");
        Status::invalid_argument("malformed desktop claim")
    })
}


pub fn take_entry(state: &ServerState, desktop: &SharedDesktop, identity: &Identity, session_id: &str) -> Result<PendingDesktop, Status> {
    desktop_take(&desktop.gate, identity, session_id).ok_or_else(|| {
        bump(&state.counters.desktop_gate_refused);
        tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, "desktop claim refused by the gate");
        Status::permission_denied(DESKTOP_REFUSED_TEXT)
    })
}


/// The entry is already spent: a refused consent audits, draws nothing and answers a fixed status.
pub fn check_consent(
    state: &ServerState,
    identity: &Identity,
    claim: &DesktopClaim,
    consent: DesktopConsent,
    rule: ConsentRule,
) -> Result<(), Status> {
    let result = match consent_verdict(rule, consent) {
        ConsentVerdict::Accepted => None,
        ConsentVerdict::Refused => Some(ClaimResult::ConsentRefused),
        ConsentVerdict::Missing => Some(ClaimResult::ConsentMissing),
    };
    match result {
        None => Ok(()),
        Some(refusal) => {
            bump(&state.counters.desktop_consent_refused);
            tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, "desktop claim without consent refused");
            audit_logged(
                state,
                &ClaimRecord {
                    identity,
                    session_id: &claim.session_id,
                    consent: claim.consent,
                    result: refusal,
                    expires_at: None,
                },
            );
            Err(Status::failed_precondition("desktop consent refused"))
        }
    }
}


pub fn issue_secrets(state: &ServerState, desktop: &SharedDesktop, identity: &Identity, claim: &DesktopClaim) -> Result<DesktopSecrets, Status> {
    (desktop.issuer)(identity, &claim.session_id).map_err(|_failed| {
        bump(&state.counters.desktop_issue_failed);
        tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, "desktop credentials not issued");
        audit_logged(
            state,
            &ClaimRecord {
                identity,
                session_id: &claim.session_id,
                consent: claim.consent,
                result: ClaimResult::IssueFailed,
                expires_at: None,
            },
        );
        Status::unavailable("desktop credentials unavailable")
    })
}


/// The audit record is written before the reply; a failed write drops the secrets.
pub fn record_issued(state: &ServerState, identity: &Identity, claim: &DesktopClaim, secrets: &DesktopSecrets) -> Result<(), Status> {
    let issued = ClaimRecord {
        identity,
        session_id: &claim.session_id,
        consent: claim.consent,
        result: ClaimResult::Issued,
        expires_at: Some(secrets.expires_at),
    };
    write_claim(state, &issued).map(|_record| ()).map_err(|error| {
        bump(&state.counters.desktop_audit_failed);
        tracing::error!(%error, "desktop claim audit record not written, credentials dropped");
        audit_logged(
            state,
            &ClaimRecord {
                result: ClaimResult::AuditFailed,
                expires_at: None,
                ..issued
            },
        );
        Status::unavailable("desktop claim not recorded")
    })
}


/// Checks (c) to (h) in order; the identity is the one the connection attached.
pub async fn claim_desktop(
    state: SharedState,
    desktop: SharedDesktop,
    request: tonic::Request<DesktopClaim>,
) -> Result<tonic::Response<DesktopGrant>, Status> {
    let identity = identity_of(&request)?;
    let claim = request.into_inner();
    let consent = known_consent(&state, &claim)?;
    let entry = take_entry(&state, &desktop, &identity, &claim.session_id)?;
    check_consent(&state, &identity, &claim, consent, entry.consent_rule)?;
    let secrets = issue_secrets(&state, &desktop, &identity, &claim)?;
    record_issued(&state, &identity, &claim, &secrets)?;
    bump(&state.counters.desktop_issued);
    tracing::info!(tenant = %identity.tenant, agent = %identity.agent_id, "desktop credentials issued");
    Ok(tonic::Response::new(DesktopGrant {
        device_token: secrets.device_token.expose_secret().to_owned(),
        password: secrets.password.expose_secret().to_owned(),
    }))
}
