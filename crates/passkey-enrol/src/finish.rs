//! `POST /enrol/finish`: admission, the ceremony taken first, the credential checked against its own snapshot, the code spent, then Zitadel; all in a spawned task.

use crate::ceremony::{check_credential, parse_credential, CreateCredential};
use crate::error::EnrolError;
use crate::registry::{admit_finish, take_ceremony, Ceremony, FinishSlot};
use crate::serve::{take_snapshot, Runtime, Snapshot, JSON_TYPE};
use crate::start::{append_note, refusal_response, AuditNote, StartRefusal};
use crate::store::{spend, Claim};
use crate::types::SnapshotFn;
use crate::zitadel::{passkey_name, verify, VerifyOutcome, ZitadelTarget};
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
use core_audit::model::Outcome;
use core_config::reload::current_config;
use core_pg::connect::connect_current;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinError;


pub const ENROLLED_BODY: &str = "{\"enrolled\":true}";


pub const REASON_ENROLLED: &str = "enrolled";


pub const REASON_CREDENTIAL: &str = "credential_refused";


pub const REASON_CLAIM_LOST: &str = "claim_lost";


pub const REASON_SPEND: &str = "spend_unavailable";


pub const REASON_SETTINGS: &str = "settings_unavailable";


pub const REASON_ZITADEL_REFUSED: &str = "zitadel_refused";


pub const REASON_ZITADEL_UNKNOWN: &str = "zitadel_unknown";


/// The one body a finish accepts: the ceremony id and the browser's credential JSON, checked later by `parse_credential`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinishBody {
    pub ceremony_id: String,
    pub credential: Box<RawValue>,
}


/// What the browser is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Enrolled,
    Refused(StartRefusal),
}


/// The answer and the audit note of one finish run; no note when no ceremony was taken.
#[derive(Debug, PartialEq, Eq)]
pub struct Finished {
    pub answer: Answer,
    pub note: Option<AuditNote>,
}


pub fn end(claim: &Claim, answer: Answer, reason: &'static str) -> Finished {
    Finished {
        answer,
        note: Some(AuditNote {
            tenant: claim.tenant.clone(),
            user_id: claim.user_id.clone(),
            reason,
        }),
    }
}


/// The ceremony id from the body, the ceremony taken out of the registry under the lock before anything else is read from the credential.
pub fn take_by_body(runtime: &Runtime, body: &[u8]) -> Result<(Ceremony, Box<RawValue>), StartRefusal> {
    let parsed: FinishBody = serde_json::from_slice(body).map_err(|_| StartRefusal::NotUsable)?;
    take_ceremony(&runtime.registry, Instant::now(), &parsed.ceremony_id)
        .map(|ceremony| (ceremony, parsed.credential))
        .ok_or(StartRefusal::NotUsable)
}


/// One `spend` on its own connection; a lost claim is the one refusal, anything else is unavailable.
pub async fn spend_one(runtime: &Runtime, claim: &Claim) -> Result<(), StartRefusal> {
    let client = connect_current(&runtime.pg).await.map_err(|error| {
        tracing::warn!(%error, "enrolment spend cannot connect");
        StartRefusal::Unavailable
    })?;
    let deadline = Duration::from_secs(current_config(&runtime.pg).statement_timeout_secs);
    spend(&client, claim, deadline).await.map_err(|error| match error {
        EnrolError::ClaimLost => StartRefusal::NotUsable,
        other => {
            tracing::warn!(%other, "enrolment spend failed");
            StartRefusal::Unavailable
        }
    })
}


/// What the verify call means for the browser and for the audit; the code is spent in every case.
pub fn after_verify(claim: &Claim, outcome: VerifyOutcome) -> Finished {
    match outcome {
        VerifyOutcome::Verified => end(claim, Answer::Enrolled, REASON_ENROLLED),
        VerifyOutcome::Refused => end(claim, Answer::Refused(StartRefusal::NotUsable), REASON_ZITADEL_REFUSED),
        VerifyOutcome::Unknown => end(claim, Answer::Refused(StartRefusal::Unavailable), REASON_ZITADEL_UNKNOWN),
    }
}


/// The verify call on a blocking thread, so the awaiting task is the only thing a cancellation could drop; a failed thread is `Unknown`.
pub async fn verify_blocking(
    runtime: &Arc<Runtime>,
    snapshot: Snapshot,
    date: &str,
    ceremony: &Arc<Ceremony>,
    credential: CreateCredential,
) -> VerifyOutcome {
    let name = passkey_name(date);
    let shared = Arc::clone(runtime);
    let kept = Arc::clone(ceremony);
    let call = tokio::task::spawn_blocking(move || {
        let target = ZitadelTarget {
            origin: &snapshot.origin,
            organisation_id: &kept.organisation_id,
            http: &shared.http,
            token: &snapshot.token,
        };
        verify(&target, (&kept.claim, &kept.passkey_id), (&credential, &name))
    })
    .await;
    verify_joined(call)
}


/// A verify thread that failed is `Unknown`: the call may have reached Zitadel.
pub fn verify_joined(joined: Result<VerifyOutcome, JoinError>) -> VerifyOutcome {
    joined.unwrap_or_else(|error| {
        tracing::error!(%error, "enrolment verify task failed");
        VerifyOutcome::Unknown
    })
}


/// The spend, then the verify call, never retried: the relying party, passkey id and organisation are the ceremony's, the Zitadel origin and token the live settings'.
pub async fn spend_then_verify(runtime: &Arc<Runtime>, date: &str, ceremony: Ceremony, credential: CreateCredential) -> Finished {
    spend_then_verify_with(runtime, take_snapshot, date, ceremony, credential).await
}


/// The same with the settings snapshot taker injected: a snapshot that fails after the spend is `settings_unavailable`, and nothing is sent to Zitadel.
pub async fn spend_then_verify_with(
    runtime: &Arc<Runtime>,
    take: SnapshotFn,
    date: &str,
    ceremony: Ceremony,
    credential: CreateCredential,
) -> Finished {
    let spent = spend_one(runtime, &ceremony.claim).await;
    match spent {
        Err(StartRefusal::NotUsable) => end(&ceremony.claim, Answer::Refused(StartRefusal::NotUsable), REASON_CLAIM_LOST),
        Err(StartRefusal::Unavailable) => end(&ceremony.claim, Answer::Refused(StartRefusal::Unavailable), REASON_SPEND),
        Ok(()) => {
            let kept = Arc::new(ceremony);
            match take(runtime) {
                Err(_) => {
                    tracing::warn!("enrolment settings unavailable after the spend");
                    end(&kept.claim, Answer::Refused(StartRefusal::Unavailable), REASON_SETTINGS)
                }
                Ok(snapshot) => {
                    let outcome = verify_blocking(runtime, snapshot, date, &kept, credential).await;
                    after_verify(&kept.claim, outcome)
                }
            }
        }
    }
}


/// Every check on the ceremony's own snapshot (relying party, origin, challenge), then the spend and the verify call; `date` names the passkey.
pub async fn finish_ceremony(runtime: &Arc<Runtime>, date: &str, ceremony: Ceremony, credential: &RawValue) -> Finished {
    let checked = parse_credential(credential.get().as_bytes())
        .and_then(|parsed| check_credential(&parsed, &ceremony.challenge, (&ceremony.rp_id, &ceremony.rp_origin)).map(|()| parsed));
    match checked {
        Err(_) => end(&ceremony.claim, Answer::Refused(StartRefusal::NotUsable), REASON_CREDENTIAL),
        Ok(parsed) => spend_then_verify(runtime, date, ceremony, parsed).await,
    }
}


/// The whole run after admission: no note and a plain refusal when no ceremony was taken.
pub async fn run_finish(runtime: &Arc<Runtime>, date: &str, body: &[u8]) -> Finished {
    match take_by_body(runtime, body) {
        Err(refusal) => Finished {
            answer: Answer::Refused(refusal),
            note: None,
        },
        Ok((ceremony, credential)) => finish_ceremony(runtime, date, ceremony, &credential).await,
    }
}


/// One `enrol.passkey` record for a run that took a ceremony: success for an enrolment, failure for every other answer.
pub fn audit_finished(app: &SharedState, request_id: &str, finished: &Finished) -> Result<(), AuditError> {
    let outcome = if finished.answer == Answer::Enrolled {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    finished.note.iter().try_for_each(|note| append_note(app, request_id, note, outcome))
}


pub fn answer_response(answer: Answer) -> Response {
    match answer {
        Answer::Enrolled => (StatusCode::OK, [(CONTENT_TYPE, JSON_TYPE)], ENROLLED_BODY).into_response(),
        Answer::Refused(refusal) => refusal_response(refusal),
    }
}


/// The spawned work: run, audit, answer. The slot is held until the audit is written, whatever the client does.
pub async fn complete_finish(app: SharedState, runtime: Arc<Runtime>, request_id: String, (slot, body): (FinishSlot, Bytes)) -> Response {
    let date = (app.clock)().date().to_string();
    let finished = run_finish(&runtime, &date, &body).await;
    let audited = audit_finished(&app, &request_id, &finished);
    drop(slot);
    match audited {
        Ok(()) => answer_response(finished.answer),
        Err(error) => {
            tracing::error!(%error, "enrolment audit append failed");
            error_response(&ApiError::Internal)
        }
    }
}


/// Admission first (try-only, before the ceremony is taken), then the work in a spawned task the handler only awaits: a client that drops cancels nothing.
pub async fn finish_endpoint(
    State(app): State<SharedState>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(request_id): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    match admit_finish(&runtime.finish, peer.ip()) {
        Err(_) => refusal_response(StartRefusal::Unavailable),
        Ok(slot) => task_outcome(tokio::spawn(complete_finish(app, runtime, request_id.0, (slot, body))).await),
    }
}


/// A finish task that failed to complete is a 500; the audit may be missing, which the log says.
pub fn task_outcome(joined: Result<Response, JoinError>) -> Response {
    joined.unwrap_or_else(|error| {
        tracing::error!(%error, "enrolment finish task failed");
        error_response(&ApiError::Internal)
    })
}
