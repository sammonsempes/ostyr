//! `POST /enrol/start`: caps, the claim, the Zitadel user check and registration, and the reply the browser needs; the source is always the address core-api folded.

use crate::ceremony::creation_options;
use crate::code::is_well_formed;
use crate::error::{EnrolError, ZitadelFault};
use crate::limits::{CEREMONY_ID_BYTES, ENROL_CEREMONY_SECONDS};
use crate::registry::{admit_claim, attach, confirm, reserve, Ceremony};
use crate::seal::code_key;
use crate::selfcheck::{enrolment_open, identity_of};
use crate::serve::{take_snapshot, Runtime, Snapshot, JSON_TYPE, UNAVAILABLE_BODY};
use crate::store::{claim, Claim};
use crate::types::{FillFn, StoreKeyFn};
use crate::zitadel::{start_passkey, ZitadelTarget};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use core_api::failure::error_response;
use core_api::model::{ApiError, RequestId};
use core_api::types::SharedState;
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::reload::current_config;
use core_pg::connect::connect_current;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};


pub const NOT_USABLE_BODY: &str = "{\"error\":{\"code\":\"enrolment_not_usable\",\"message\":\"enrolment is not usable\"}}";


pub const AUDIT_ACTION: &str = "enrol.passkey";


pub const AUDIT_KEYS: [&str; 2] = ["tenant", "reason"];


pub const AUDIT_ACTOR: &str = "enrol-link";


pub const REASON_USER: &str = "user_not_usable";


pub const REASON_UNAVAILABLE: &str = "zitadel_unavailable";


pub const REASON_OPTIONS: &str = "options_refused";


/// The one body a start accepts.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartBody {
    pub tenant: String,
    pub code: String,
}


/// The two answers a refused start gives; the first covers every cause the link holder could probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartRefusal {
    NotUsable,
    Unavailable,
}


/// A row of the table that this service did not write as it stands; fixed text, the reason is in the audit.
pub const REJECTED_LOG: &str = "an enrolment code was refused: this service did not sign its row as it stands";


/// What the audit records for a refusal after the claim: tenant, Zitadel user and a fixed reason, never the code or a digest.
#[derive(Debug, PartialEq, Eq)]
pub struct AuditNote {
    pub tenant: String,
    pub user_id: String,
    pub reason: &'static str,
}


#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub refusal: StartRefusal,
    pub audited: Option<AuditNote>,
    pub outcome: Outcome,
}


pub fn plain(refusal: StartRefusal) -> Refused {
    Refused {
        refusal,
        audited: None,
        outcome: Outcome::Failure,
    }
}


/// The tenant through core-pg's grammar and the code through the store's, before anything is reserved.
pub fn parse_start(body: &[u8]) -> Result<(TenantScope, String), StartRefusal> {
    let parsed: StartBody = serde_json::from_slice(body).map_err(|_| StartRefusal::NotUsable)?;
    let scope = tenant_scope(&parsed.tenant).map_err(|_| StartRefusal::NotUsable)?;
    is_well_formed(&parsed.code).then_some(()).ok_or(StartRefusal::NotUsable)?;
    Ok((scope, parsed.code))
}


/// A fresh 32-byte random id, base64url.
pub fn new_ceremony_id(fill: FillFn) -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; CEREMONY_ID_BYTES];
    fill(&mut bytes)?;
    Ok(BASE64URL_NOPAD.encode(&bytes))
}


/// The organisation of a tenant the snapshot lists; `None` for any other tenant.
pub fn organisation_of(snapshot: &Snapshot, tenant: &str) -> Option<String> {
    snapshot
        .settings
        .tenants
        .iter()
        .find(|entry| entry.tenant == tenant)
        .map(|entry| entry.organisation_id.clone())
}


/// What the holder of a code is told for a failed claim, always the one refusal for a code; a row that was not signed here is logged and audited.
pub fn refused_claim(error: EnrolError, tenant: &str) -> Refused {
    match error {
        EnrolError::NotUsable => plain(StartRefusal::NotUsable),
        EnrolError::Rejected { reason, user_id } => {
            tracing::error!(reason, "{REJECTED_LOG}");
            Refused {
                refusal: StartRefusal::NotUsable,
                audited: Some(AuditNote {
                    tenant: tenant.to_owned(),
                    user_id,
                    reason,
                }),
                outcome: Outcome::Denied,
            }
        }
        other => {
            tracing::warn!(%other, "enrolment claim failed");
            plain(StartRefusal::Unavailable)
        }
    }
}


/// One claim: one in flight per source and a database permit, both try-only; the live key is taken once, for this claim.
pub async fn claim_one(
    runtime: &Runtime,
    peer: IpAddr,
    (scope, code): (&TenantScope, &str),
    hold: Duration,
    store_key: StoreKeyFn<'_>,
) -> Result<Claim, Refused> {
    let _slot = admit_claim(&runtime.admission, peer).map_err(|_| plain(StartRefusal::Unavailable))?;
    let client = connect_current(&runtime.pg).await.map_err(|error| {
        tracing::warn!(%error, "enrolment claim cannot connect");
        plain(StartRefusal::Unavailable)
    })?;
    let deadline = Duration::from_secs(current_config(&runtime.pg).statement_timeout_secs);
    let tenant = tenant_of(scope);
    let key = code_key(&store_key()).map_err(|error| refused_claim(error, tenant))?;
    let now = (runtime.selfcheck.clock)().unix_timestamp();
    claim(&client, scope, code, hold, (&key, now), deadline)
        .await
        .map_err(|error| refused_claim(error, tenant))
}


/// A Zitadel refusal after the claim: the claim stays held until it expires, and the refusal is audited.
pub fn refused_after_claim(fault: ZitadelFault, tenant: &str, claim: &Claim) -> Refused {
    let (refusal, reason) = match fault {
        ZitadelFault::NotUsable => (StartRefusal::NotUsable, REASON_USER),
        ZitadelFault::Unavailable => (StartRefusal::Unavailable, REASON_UNAVAILABLE),
        ZitadelFault::Options => (StartRefusal::Unavailable, REASON_OPTIONS),
    };
    Refused {
        refusal,
        audited: Some(AuditNote {
            tenant: tenant.to_owned(),
            user_id: claim.user_id.clone(),
            reason,
        }),
        outcome: Outcome::Failure,
    }
}


/// The whole start: caps, claim, user check, registration, ceremony kept. One settings snapshot serves the whole call.
pub async fn run_start(runtime: &Arc<Runtime>, peer: IpAddr, body: &[u8], fill: FillFn, store_key: StoreKeyFn<'_>) -> Result<Value, Refused> {
    let (scope, code) = parse_start(body).map_err(plain)?;
    let tenant = tenant_of(&scope);
    let snapshot = take_snapshot(runtime).map_err(|_| plain(StartRefusal::Unavailable))?;
    let organisation = organisation_of(&snapshot, tenant).ok_or_else(|| plain(StartRefusal::NotUsable))?;
    let identity = identity_of(&snapshot.settings, &snapshot.origin);
    enrolment_open(&runtime.selfcheck, &identity)
        .then_some(())
        .ok_or_else(|| plain(StartRefusal::Unavailable))?;
    let ceremony_id = new_ceremony_id(fill).map_err(|_| plain(StartRefusal::Unavailable))?;
    let hold = Duration::from_secs(ENROL_CEREMONY_SECONDS);
    let reservation = reserve(&runtime.registry, Instant::now(), peer, tenant, hold).map_err(|_| plain(StartRefusal::Unavailable))?;
    let claimed = claim_one(runtime, peer, (&scope, &code), hold, store_key).await?;
    let started = tokio::task::block_in_place(|| {
        let target = ZitadelTarget {
            origin: &snapshot.origin,
            organisation_id: &organisation,
            http: &runtime.http,
            token: &snapshot.token,
        };
        start_passkey(&target, &claimed, &snapshot.settings.rp_id)
    })
    .map_err(|fault| refused_after_claim(fault, tenant, &claimed))?;
    let options = creation_options(
        &started.options,
        (&snapshot.settings.rp_id, &snapshot.settings.rp_name),
        ENROL_CEREMONY_SECONDS,
    );
    attach(
        &reservation,
        Ceremony {
            ceremony_id: ceremony_id.clone(),
            claim: claimed,
            passkey_id: started.passkey_id,
            challenge: started.options.challenge,
            rp_id: snapshot.settings.rp_id.clone(),
            rp_origin: snapshot.settings.rp_origin.clone(),
            organisation_id: organisation,
        },
    );
    confirm(reservation);
    Ok(json!({"ceremony_id": ceremony_id, "options": options}))
}


/// One `enrol.passkey` record: tenant, Zitadel user and a fixed reason, never the code, a digest or the ceremony id.
pub fn append_note(app: &SharedState, request_id: &str, note: &AuditNote, outcome: Outcome) -> Result<(), AuditError> {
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
            target: note.user_id.clone(),
            outcome,
            request_id: request_id.to_owned(),
            justification: None,
            parameters: [("tenant".to_owned(), note.tenant.clone()), ("reason".to_owned(), note.reason.to_owned())]
                .into_iter()
                .collect(),
        },
        &AUDIT_KEYS,
    )
    .map(|_record| ())
}


/// One `enrol.passkey` record for a refusal after the claim, `denied` for a row this service did not sign; none for a refusal before it.
pub fn audit_refused(app: &SharedState, request_id: &str, refused: &Refused) -> Result<(), AuditError> {
    refused
        .audited
        .iter()
        .try_for_each(|note| append_note(app, request_id, note, refused.outcome))
}


pub fn refusal_response(refusal: StartRefusal) -> Response {
    match refusal {
        StartRefusal::NotUsable => (StatusCode::BAD_REQUEST, [(CONTENT_TYPE, JSON_TYPE)], NOT_USABLE_BODY).into_response(),
        StartRefusal::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, [(CONTENT_TYPE, JSON_TYPE)], UNAVAILABLE_BODY).into_response(),
    }
}


/// The source is the `ConnectInfo` core-api's `edge` stored (the TCP peer, or the client a trusted forwarder named), never a header read here.
pub async fn start_endpoint(
    State(app): State<SharedState>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(request_id): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    match run_start(&runtime, peer.ip(), &body, getrandom::fill, &|| app.key.load_full()).await {
        Ok(reply) => (StatusCode::OK, [(CONTENT_TYPE, JSON_TYPE)], reply.to_string()).into_response(),
        Err(refused) => match audit_refused(&app, &request_id.0, &refused) {
            Ok(()) => refusal_response(refused.refusal),
            Err(error) => {
                tracing::error!(%error, "enrolment audit append failed");
                error_response(&ApiError::Internal)
            }
        },
    }
}
