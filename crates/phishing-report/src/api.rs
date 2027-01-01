//! `POST /phishing/reports`: one reported message in, one stored triage record out.

use crate::backend::PhishingBackend;
use crate::error::TriageError;
use crate::isolate::{triage_isolated, Isolation};
use crate::limits::{Limits, MAX_MESSAGE_BYTES};
use crate::model::Triage;
use crate::policy::reporter_policy;
use crate::raise::build_alert;
use crate::report_error::ReportError;
use crate::settings::PhishingSettings;
use crate::store::{report_id, reporter_key, NewReport, Stored};
use crate::types::Held;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use core_api::model::{AdmittedSender, ApiIdentity, ErrorBody, ErrorDetail, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, ModuleParts, SharedState};
use core_config::reload::current_config;
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use serde::Serialize;
use std::sync::Arc;
use tokio::task::JoinError;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const REPORTS_PATH: &str = "/phishing/reports";


pub const RETRY_AFTER_SECONDS: &str = "1";


pub const CODE_SENDER_NOT_ALLOWED: &str = "sender_not_allowed";


pub const CODE_BUSY: &str = "busy";


pub const CODE_INTERNAL: &str = "internal_error";


pub const CODE_REPORTS_FULL: &str = "reports_full";


pub const CODE_REPORTER_FULL: &str = "reporter_full";


pub const CODE_ALERT_FAILED: &str = "alert_failed";


pub const CODE_RECORD_TOO_LARGE: &str = "record_too_large";


pub const CODE_RECORD_UNSTORABLE: &str = "record_unstorable";


pub const CLASS_CREATED: &str = "created";


pub const CLASS_EXISTING: &str = "existing";


/// A refusal of this message alone: its status, its fixed code and whether the client may retry at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub status: StatusCode,
    pub code: &'static str,
    pub retry: bool,
}


#[derive(Debug, Serialize, ToSchema)]
pub struct ReportAccepted {
    pub id: String,
}


#[derive(OpenApi)]
#[openapi(paths(report_endpoint), components(schemas(ReportAccepted)))]
pub struct PhishingDoc;


pub fn failure(status: StatusCode, code: &'static str) -> Failure {
    Failure { status, code, retry: false }
}


pub fn triage_code(error: TriageError) -> &'static str {
    match error {
        TriageError::TooLarge => "too_large",
        TriageError::PolicyRefused => "policy_refused",
        TriageError::Unparsable => "unparsable",
        TriageError::ChildMemory
        | TriageError::ChildUnwaitable
        | TriageError::ChildDeadline
        | TriageError::ChildFailed
        | TriageError::ChildOutput
        | TriageError::ChildProgram
        | TriageError::LimitsRefused => "child_failed",
    }
}


pub fn report_failure(error: &ReportError) -> Failure {
    match error {
        ReportError::TenantFull => failure(StatusCode::TOO_MANY_REQUESTS, CODE_REPORTS_FULL),
        ReportError::ReporterFull => failure(StatusCode::TOO_MANY_REQUESTS, CODE_REPORTER_FULL),
        ReportError::Unstorable => failure(StatusCode::UNPROCESSABLE_ENTITY, CODE_RECORD_UNSTORABLE),
        ReportError::RecordTooLarge => failure(StatusCode::UNPROCESSABLE_ENTITY, CODE_RECORD_TOO_LARGE),
        ReportError::Busy => Failure {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: CODE_BUSY,
            retry: true,
        },
        ReportError::AlertBuild | ReportError::Alert(_) => failure(StatusCode::INTERNAL_SERVER_ERROR, CODE_ALERT_FAILED),
        ReportError::Lease(_) | ReportError::Pg(_) | ReportError::Task | ReportError::Encode => {
            failure(StatusCode::INTERNAL_SERVER_ERROR, CODE_INTERNAL)
        }
    }
}


pub fn store_refusal(error: ReportError) -> Failure {
    report_failure(&error)
}


pub fn join_failure(_failed: JoinError) -> Failure {
    failure(StatusCode::INTERNAL_SERVER_ERROR, CODE_INTERNAL)
}


pub fn scope_failure(_refused: PgError) -> Failure {
    failure(StatusCode::INTERNAL_SERVER_ERROR, CODE_INTERNAL)
}


pub fn encode_failure(_encoding: serde_json::Error) -> ReportError {
    ReportError::Encode
}


pub fn failure_response(refused: Failure) -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: refused.code.to_owned(),
            message: refused.code.to_owned(),
        },
    };
    let mut response = (refused.status, Json(body)).into_response();
    if refused.retry {
        response.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_SECONDS));
    }
    response
}


/// The child runs under the isolation with the snapshot's policy; a bad policy is refused before any child starts.
pub fn run_triage(raw: &[u8], settings: &PhishingSettings, limits: &Limits, isolation: &Isolation) -> Result<Triage, TriageError> {
    let policy = reporter_policy(&settings.internal_domains)?;
    triage_isolated(raw, &settings.trusted_authserv_ids, &policy, limits, isolation)
}


/// Runs the child off the async worker; both permits move into the closure, so a client that leaves keeps them until the child ends.
pub async fn triage_off_worker(backend: &PhishingBackend, settings: Arc<PhishingSettings>, held: Held, body: Bytes) -> Result<Triage, Failure> {
    let limits = backend.limits.clone();
    let isolation = backend.isolation.clone();
    let task = tokio::task::spawn_blocking(move || {
        let permits = held;
        let outcome = run_triage(&body, &settings, &limits, &isolation);
        drop(permits);
        outcome
    });
    task.await
        .map_err(join_failure)?
        .map_err(|error| failure(StatusCode::UNPROCESSABLE_ENTITY, triage_code(error)))
}


pub fn new_report(tenant: &str, raw: &[u8], triage: &Triage, received_micros: i64) -> Result<NewReport, ReportError> {
    let record = serde_json::to_string(triage).map_err(encode_failure)?;
    Ok(NewReport {
        id: report_id(tenant, raw),
        received_micros,
        reporter_key: reporter_key(triage),
        record,
    })
}


/// One request: the sender is checked against the snapshot's collectors, then triage, then the store.
pub async fn handle(backend: &PhishingBackend, tenant: &str, admitted: AdmittedSender, body: Bytes) -> Result<(Stored, String), Failure> {
    let settings = current_config(&backend.settings);
    settings
        .collectors
        .contains(&admitted.name)
        .then_some(())
        .ok_or_else(|| failure(StatusCode::FORBIDDEN, CODE_SENDER_NOT_ALLOWED))?;
    let scope = tenant_scope(tenant).map_err(scope_failure)?;
    let child = Arc::clone(&backend.children).try_acquire_owned().map_err(|_full| Failure {
        status: StatusCode::TOO_MANY_REQUESTS,
        code: CODE_BUSY,
        retry: true,
    })?;
    let triage = triage_off_worker(backend, settings, (admitted, child), body.clone()).await?;
    let report = new_report(tenant, &body, &triage, (backend.clock)()).map_err(store_refusal)?;
    let id = report.id.clone();
    let alert = build_alert(tenant, &id, &triage, report.received_micros).map_err(log_alert_failure).ok();
    let stored = (backend.store)(scope, report, alert).await.map_err(store_refusal)?;
    Ok((stored, id))
}


pub fn log_alert_failure(_error: ReportError) {
    tracing::warn!("phishing alert not built");
}


pub fn log_outcome(class: &str, bytes: usize, tenant: &str, sender: &str) {
    tracing::info!(class, bytes, tenant, sender, "phishing report handled");
}


pub fn success_response(stored: Stored, id: String) -> Response {
    let status = match stored {
        Stored::Created => StatusCode::CREATED,
        Stored::Existing => StatusCode::OK,
    };
    (status, Json(ReportAccepted { id })).into_response()
}


#[utoipa::path(
    post,
    path = "/phishing/reports",
    request_body(content = Vec<u8>, content_type = "message/rfc822"),
    security(("bearer" = [])),
    responses(
        (status = 201, description = "A new record was stored", body = ReportAccepted),
        (status = 200, description = "The same message was already stored for this tenant", body = ReportAccepted),
        (status = 401, description = "Unknown token"),
        (status = 403, description = "The sender is not a listed collector"),
        (status = 413, description = "Body over the limit"),
        (status = 415, description = "Not message/rfc822, or a content encoding"),
        (status = 422, description = "This message alone is refused: too_large, policy_refused, unparsable, child_failed, record_too_large, record_unstorable"),
        (status = 429, description = "busy, reports_full or reporter_full"),
        (status = 500, description = "internal_error, or alert_failed: the record is stored, retry the same message")
    )
)]
pub async fn report_endpoint(
    State(backend): State<Arc<PhishingBackend>>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(admitted): Extension<AdmittedSender>,
    body: Bytes,
) -> Response {
    let sender = admitted.name.clone();
    let length = body.len();
    match handle(&backend, &identity.tenant, admitted, body).await {
        Ok((stored, id)) => {
            let class = if stored == Stored::Created { CLASS_CREATED } else { CLASS_EXISTING };
            log_outcome(class, length, &identity.tenant, &sender);
            success_response(stored, id)
        }
        Err(refused) => {
            log_outcome(refused.code, length, &identity.tenant, &sender);
            failure_response(refused)
        }
    }
}


/// The ceiling is the route's body limit: core-api refuses a larger body with 413 while streaming.
pub fn phishing_access_with(ceiling: usize) -> AccessTable {
    [(
        route_key("POST", REPORTS_PATH),
        Rule {
            requirement: Requirement::MailSender(ceiling),
            sensitive: false,
        },
    )]
    .into_iter()
    .collect()
}


pub fn phishing_access() -> AccessTable {
    phishing_access_with(MAX_MESSAGE_BYTES)
}


pub fn phishing_document() -> OpenApiDocument {
    PhishingDoc::openapi()
}


pub fn phishing_router(backend: PhishingBackend) -> Router<SharedState> {
    Router::new().route(REPORTS_PATH, post(report_endpoint).with_state(Arc::new(backend)))
}


/// The router, the access table and the document a binary hands to `run_loaded`.
pub fn phishing_parts(backend: PhishingBackend) -> ModuleParts {
    (phishing_router(backend), phishing_access(), vec![phishing_document()])
}
