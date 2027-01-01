//! `POST /enrol/device`: source cap, grammar, claim, CSR checks, signature, spend, and only then the reply; the source is always the address core-api folded.

use crate::admission::admit_claim;
use crate::cert::{check_tenant, issue_certificate};
use crate::code::is_well_formed;
use crate::csr::public_key_from_csr;
use crate::error::EnrolError;
use crate::limits::MAX_BODY_BYTES;
use crate::serve::Runtime;
use crate::store::{claim, spend};
use crate::types::{FillFn, NowFn};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use core_api::failure::error_response;
use core_api::middleware::rate_key;
use core_api::model::{ApiError, RequestId};
use core_api::types::SharedState;
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::reload::current_config;
use core_pg::connect::connect_current;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;


pub const NOT_USABLE_BODY: &str = "{\"error\":{\"code\":\"enrolment_not_usable\",\"message\":\"enrolment is not usable\"}}";


pub const UNAVAILABLE_BODY: &str = "{\"error\":{\"code\":\"enrolment_unavailable\",\"message\":\"enrolment is not available\"}}";


pub const JSON_TYPE: &str = "application/json";


pub const AUDIT_ACTION: &str = "enrol.device";


pub const AUDIT_ACTOR: &str = "enrol-code";


pub const AUDIT_KEYS: [&str; 5] = ["tenant", "agent_id", "serial", "source", "reason"];


pub const REASON_CSR: &str = "csr_refused";


pub const REASON_SIGN: &str = "sign_refused";


/// The one body an enrolment accepts.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolBody {
    pub tenant: String,
    pub code: String,
    pub csr: String,
}


/// The two answers a refused enrolment gives; the first covers every cause the code holder could probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotUsable,
    Unavailable,
}


/// What the audit records for a refusal after the claim: tenant and a fixed reason, never the code, a digest or a request byte.
#[derive(Debug, PartialEq, Eq)]
pub struct AuditNote {
    pub tenant: String,
    pub reason: &'static str,
}


#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub refusal: Refusal,
    pub audited: Option<AuditNote>,
}


/// A minted identity: the leaf, the platform CA, and what the audit records.
#[derive(Debug)]
pub struct Enrolled {
    pub tenant: String,
    pub agent_id: String,
    pub serial: String,
    pub certificate: String,
    pub platform_ca: String,
}


pub fn plain(refusal: Refusal) -> Refused {
    Refused { refusal, audited: None }
}


/// The body within its cap, then the tenant through the channel's grammar and core-pg's, and the code through the store's, before any query.
pub fn parse_body(body: &[u8]) -> Result<(TenantScope, String, String), Refusal> {
    let bounded = Some(body).filter(|bytes| bytes.len() <= MAX_BODY_BYTES).ok_or(Refusal::NotUsable)?;
    let parsed: EnrolBody = serde_json::from_slice(bounded).map_err(|_refused| Refusal::NotUsable)?;
    check_tenant(&parsed.tenant).map_err(|_refused| Refusal::NotUsable)?;
    let scope = tenant_scope(&parsed.tenant).map_err(|_refused| Refusal::NotUsable)?;
    Some(()).filter(|()| is_well_formed(&parsed.code)).ok_or(Refusal::NotUsable)?;
    Ok((scope, parsed.code, parsed.csr))
}


/// A refusal after the claim: the claim stays held until it expires and the refusal is audited.
pub fn refused_after_claim(tenant: &str, reason: &'static str) -> Refused {
    Refused {
        refusal: Refusal::NotUsable,
        audited: Some(AuditNote {
            tenant: tenant.to_owned(),
            reason,
        }),
    }
}


pub fn logged_unavailable(error: &EnrolError, what: &str) -> Refused {
    tracing::warn!(%error, what, "enrolment failed");
    plain(Refusal::Unavailable)
}


/// The whole enrolment under one slot (one per folded source, one database permit) and one settings snapshot; the reply exists only after `spend` returned Ok.
pub async fn run_enrol(runtime: &Runtime, peer: IpAddr, body: &[u8], (fill, now): (FillFn, NowFn)) -> Result<Enrolled, Refused> {
    let _slot = admit_claim(&runtime.admission, peer).map_err(|_busy| plain(Refusal::Unavailable))?;
    let (scope, code, csr) = parse_body(body).map_err(plain)?;
    let tenant = tenant_of(&scope);
    let settings = current_config(&runtime.service);
    let client = connect_current(&runtime.pg).await.map_err(|error| {
        tracing::warn!(%error, "enrolment cannot connect");
        plain(Refusal::Unavailable)
    })?;
    let deadline = Duration::from_secs(current_config(&runtime.pg).statement_timeout_secs);
    let claimed = claim(&client, &scope, &code, Duration::from_secs(settings.claim_seconds), deadline)
        .await
        .map_err(|error| match error {
            EnrolError::NotUsable => plain(Refusal::NotUsable),
            other => logged_unavailable(&other, "claim"),
        })?;
    let key = public_key_from_csr(csr.as_bytes()).map_err(|_refused| refused_after_claim(tenant, REASON_CSR))?;
    let issued = issue_certificate(
        tenant,
        &key,
        &runtime.issuer.issuer,
        runtime.issuer.not_after,
        now(),
        settings.validity_days,
        fill,
    )
    .map_err(|error| {
        tracing::warn!(%error, "enrolment cannot sign");
        refused_after_claim(tenant, REASON_SIGN)
    })?;
    spend(&client, &claimed, &issued.agent_id, issued.serial_bytes.as_slice(), deadline)
        .await
        .map_err(|error| match error {
            EnrolError::ClaimLost => plain(Refusal::NotUsable),
            other => logged_unavailable(&other, "spend"),
        })?;
    Ok(Enrolled {
        tenant: tenant.to_owned(),
        agent_id: issued.agent_id,
        serial: issued.serial,
        certificate: issued.pem,
        platform_ca: runtime.platform_ca.clone(),
    })
}


/// One `enrol.device` record: folded source and either the identity or a fixed reason, never the code, a digest or a request byte.
pub fn append_record(
    app: &SharedState,
    request_id: &str,
    (target, parameters): (&str, Vec<(&str, String)>),
    outcome: Outcome,
) -> Result<(), AuditError> {
    let identity = app.identity.load();
    append_declared(
        &app.audit,
        NewEntry {
            timestamp: (app.clock)(),
            actor: Actor {
                kind: ActorKind::User,
                id: AUDIT_ACTOR.to_owned(),
            },
            tenant: identity.tenant.clone(),
            module: identity.module.clone(),
            action: AUDIT_ACTION.to_owned(),
            target: target.to_owned(),
            outcome,
            request_id: request_id.to_owned(),
            justification: None,
            parameters: parameters.into_iter().map(|(key, value)| (key.to_owned(), value)).collect(),
        },
        &AUDIT_KEYS,
    )
    .map(|_record| ())
}


pub fn source_text(peer: IpAddr) -> String {
    rate_key(peer).to_string()
}


pub fn audit_enrolled(app: &SharedState, request_id: &str, enrolled: &Enrolled, peer: IpAddr) -> Result<(), AuditError> {
    append_record(
        app,
        request_id,
        (
            &enrolled.agent_id,
            vec![
                ("tenant", enrolled.tenant.clone()),
                ("agent_id", enrolled.agent_id.clone()),
                ("serial", enrolled.serial.clone()),
                ("source", source_text(peer)),
            ],
        ),
        Outcome::Success,
    )
}


/// One failure record for a refusal after the claim; none for a refusal before it.
pub fn audit_refused(app: &SharedState, request_id: &str, refused: &Refused, peer: IpAddr) -> Result<(), AuditError> {
    refused.audited.iter().try_for_each(|note| {
        append_record(
            app,
            request_id,
            (
                &note.tenant,
                vec![
                    ("tenant", note.tenant.clone()),
                    ("reason", note.reason.to_owned()),
                    ("source", source_text(peer)),
                ],
            ),
            Outcome::Failure,
        )
    })
}


pub fn refusal_response(refusal: Refusal) -> Response {
    match refusal {
        Refusal::NotUsable => (StatusCode::BAD_REQUEST, [(CONTENT_TYPE, JSON_TYPE)], NOT_USABLE_BODY).into_response(),
        Refusal::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, [(CONTENT_TYPE, JSON_TYPE)], UNAVAILABLE_BODY).into_response(),
    }
}


pub fn enrolled_body(enrolled: &Enrolled) -> Value {
    json!({"agent_id": enrolled.agent_id, "certificate": enrolled.certificate, "ca": enrolled.platform_ca})
}


/// The audit record is written after `spend` and before the reply: a failure to audit sends an internal error and no certificate.
pub fn answer(app: &SharedState, request_id: &str, peer: IpAddr, outcome: Result<Enrolled, Refused>) -> Response {
    let audited = match &outcome {
        Ok(enrolled) => audit_enrolled(app, request_id, enrolled, peer),
        Err(refused) => audit_refused(app, request_id, refused, peer),
    };
    match (audited, outcome) {
        (Err(error), _) => {
            tracing::error!(%error, "enrolment audit append failed");
            error_response(&ApiError::Internal)
        }
        (Ok(()), Ok(enrolled)) => (StatusCode::OK, [(CONTENT_TYPE, JSON_TYPE)], enrolled_body(&enrolled).to_string()).into_response(),
        (Ok(()), Err(refused)) => refusal_response(refused.refusal),
    }
}


/// The source is the `ConnectInfo` core-api's `edge` stored (the TCP peer, or the client a trusted forwarder named), never a header read here.
pub async fn device_endpoint(
    State(app): State<SharedState>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(request_id): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let outcome = run_enrol(&runtime, peer.ip(), &body, (getrandom::fill, time::OffsetDateTime::now_utc)).await;
    answer(&app, &request_id.0, peer.ip(), outcome)
}
