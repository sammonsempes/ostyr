use crate::api::{call_window, valid_desktop_id, valid_id, CallWindow};
use crate::error::ApiFailure;
use crate::model::{Principal, WebState};
use crate::passkey::{json_refusal, key_shaped, parse_body, read_bounded, require_json, KeyView, OptionsView, ASSERTION_BODY_MAX, CSRF_HEADER};
use crate::routes::failure_class;
use crate::session::{csrf_matches, drop_session, find_session};
use crate::types::{Refused, SharedWeb};
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::RawValue;
use std::net::{IpAddr, SocketAddr};
use tokio::time::Instant;


pub const DEPLOYMENT_KIND: &str = "deployment";


pub const UPDATE_KIND: &str = "update";


pub const POLICY_KIND: &str = "change_policy";


pub const SHELL_KIND: &str = "shell";


pub const SHELL_REQUEST_PATH: &str = "access-requests/shell";


/// One kind of request: its word, its API path, and whether the platform gives a digest of what is confirmed.
#[derive(Debug, Clone, Copy)]
pub struct StepUpKind {
    pub word: &'static str,
    pub path: &'static str,
    pub digest: bool,
}


/// The kinds a browser may name; a new kind adds its row with its consumer.
pub const STEP_UP_KINDS: [StepUpKind; 4] = [
    StepUpKind {
        word: DEPLOYMENT_KIND,
        path: "access-requests/deployment",
        digest: true,
    },
    StepUpKind {
        word: UPDATE_KIND,
        path: "access-requests/command/update",
        digest: true,
    },
    StepUpKind {
        word: POLICY_KIND,
        path: "access-requests/command/change_policy",
        digest: true,
    },
    StepUpKind {
        word: SHELL_KIND,
        path: SHELL_REQUEST_PATH,
        digest: false,
    },
];


pub const STEP_UP_REPLY_BYTES: usize = 4_096;


/// The 1 024 devices of `patch_rollout::MAX_DEPLOYMENT_DEVICES` plus 32 other facts: change both together.
pub const STEP_UP_ROWS_MAX: usize = 1_056;


pub const STEP_UP_VALUE_CHARS: usize = 256;


pub const API_UNAVAILABLE: u16 = StatusCode::SERVICE_UNAVAILABLE.as_u16();


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpPart {
    Begin,
    Complete,
}


/// What the confirmation page shows and posts: every value comes from one API reply, except the machine and the ticket of a shell, which the API does not send back.
#[derive(Debug, Clone)]
pub struct StepUpSummary {
    /// A word of `STEP_UP_KINDS`: the proxies the script calls.
    pub kind: &'static str,
    pub request_id: String,
    /// `None` exactly for a kind of `STEP_UP_KINDS` without a digest.
    pub digest: Option<String>,
    pub rows: Vec<(&'static str, String)>,
    pub action: String,
    pub fields: Vec<(&'static str, String)>,
}


#[derive(Debug, Deserialize)]
pub struct BegunView {
    pub request_id: String,
    pub options: OptionsView,
}


#[derive(Debug, Deserialize)]
pub struct CompletedView {
    pub request_id: String,
}


#[derive(Debug, Serialize)]
pub struct BrowserOptions {
    #[serde(rename = "publicKey")]
    pub public_key: KeyView,
}


/// A request that passed the session, target and CSRF checks, in that order.
pub struct StepUpCall {
    pub principal: Principal,
    pub base: &'static str,
    pub id: String,
}


pub fn step_up_kind(word: &str) -> Option<StepUpKind> {
    STEP_UP_KINDS.into_iter().find(|kind| kind.word == word)
}


pub fn step_up_base(word: &str) -> Option<&'static str> {
    step_up_kind(word).map(|kind| kind.path)
}


/// A digest is there, and well formed, exactly when the kind has one.
pub fn digest_fits(kind: &StepUpKind, digest: Option<&str>) -> bool {
    digest.map_or(!kind.digest, |shown| kind.digest && valid_id(shown))
}


pub fn step_up_path(base: &str, id: &str, part: StepUpPart) -> String {
    match part {
        StepUpPart::Begin => format!("{base}/{id}/step-up/begin"),
        StepUpPart::Complete => format!("{base}/{id}/step-up/complete"),
    }
}


/// Exactly one token header, equal to the session's token.
pub fn session_csrf_valid(principal: &Principal, headers: &HeaderMap) -> bool {
    let mut given = headers.get_all(CSRF_HEADER).iter();
    let first = given.next().and_then(|value| value.to_str().ok());
    given.next().is_none() && first.is_some_and(|token| csrf_matches(&principal.csrf, token))
}


pub fn step_up_status(failure: &ApiFailure) -> StatusCode {
    match failure {
        ApiFailure::Unauthorized => StatusCode::UNAUTHORIZED,
        ApiFailure::Forbidden => StatusCode::FORBIDDEN,
        ApiFailure::NotFound => StatusCode::NOT_FOUND,
        ApiFailure::Throttled => StatusCode::TOO_MANY_REQUESTS,
        ApiFailure::Unavailable(_) | ApiFailure::Status(API_UNAVAILABLE) => StatusCode::SERVICE_UNAVAILABLE,
        ApiFailure::BadId
        | ApiFailure::BadRequest
        | ApiFailure::Handshake(_)
        | ApiFailure::Conflict(_)
        | ApiFailure::OpenRefused(_, _)
        | ApiFailure::Unreadable
        | ApiFailure::ReadLimit
        | ApiFailure::RowsOverBound
        | ApiFailure::Status(_)
        | ApiFailure::TooLarge
        | ApiFailure::Malformed(_)
        | ApiFailure::Json { .. } => StatusCode::BAD_GATEWAY,
    }
}


/// One fixed JSON answer per status, the class only in the log; an API `401` ends the session here too.
pub fn step_up_failure(state: &WebState, principal: &Principal, failure: &ApiFailure) -> Response {
    let class = failure_class(failure);
    tracing::warn!(class, "step-up call failed");
    let status = step_up_status(failure);
    if status == StatusCode::UNAUTHORIZED {
        drop_session(state, &principal.key);
    }
    json_refusal(status)
}


/// Session, then kind and id, then CSRF: all before the body is read and before any API call.
pub fn step_up_gate(state: &WebState, target: Option<(String, String)>, headers: &HeaderMap) -> Result<StepUpCall, Refused> {
    let principal = find_session(state, headers).ok_or_else(|| Box::new(json_refusal(StatusCode::UNAUTHORIZED)))?;
    let (base, id) = target
        .and_then(|(kind, id)| step_up_base(&kind).map(|base| (base, id)))
        .filter(|(_, id)| valid_desktop_id(id))
        .ok_or_else(|| Box::new(json_refusal(StatusCode::NOT_FOUND)))?;
    require_json(session_csrf_valid(&principal, headers), StatusCode::FORBIDDEN)?;
    Ok(StepUpCall { principal, base, id })
}


/// One JSON object, kept as the bytes the browser sent; its fields are the API's to check.
pub fn assertion_text(bytes: &[u8]) -> Result<String, Refused> {
    let raw: &RawValue = parse_body(bytes)?;
    require_json(raw.get().starts_with('{'), StatusCode::BAD_REQUEST)?;
    Ok(raw.get().to_owned())
}


pub async fn post_step_up(
    state: &WebState,
    source: IpAddr,
    call: &StepUpCall,
    part: StepUpPart,
    body: Option<String>,
) -> Result<Vec<u8>, ApiFailure> {
    let client = state.api.load_full();
    let window = CallWindow {
        until: Instant::now() + client.deadline,
        limit: STEP_UP_REPLY_BYTES,
    };
    let path = step_up_path(call.base, &call.id, part);
    call_window(&client, &window, source, Method::POST, &path, Some(&call.principal.token), body).await
}


pub fn begun_options(bytes: &[u8], id: &str) -> Result<BrowserOptions, ApiFailure> {
    let reply: BegunView = serde_json::from_slice(bytes)?;
    if reply.request_id == id && key_shaped(&reply.options.public_key) {
        Ok(BrowserOptions {
            public_key: reply.options.public_key,
        })
    } else {
        Err(ApiFailure::Malformed("step-up options"))
    }
}


pub fn check_completed(bytes: &[u8], id: &str) -> Result<(), ApiFailure> {
    let reply: CompletedView = serde_json::from_slice(bytes)?;
    if reply.request_id == id {
        Ok(())
    } else {
        Err(ApiFailure::Malformed("step-up completion"))
    }
}


pub async fn submit_step_up_begin(
    state: &WebState,
    source: IpAddr,
    target: Option<(String, String)>,
    headers: &HeaderMap,
) -> Result<Response, Refused> {
    let call = step_up_gate(state, target, headers)?;
    let options = post_step_up(state, source, &call, StepUpPart::Begin, None)
        .await
        .and_then(|bytes| begun_options(&bytes, &call.id))
        .map_err(|failure| Box::new(step_up_failure(state, &call.principal, &failure)))?;
    Ok(Json(options).into_response())
}


pub async fn submit_step_up_complete(
    state: &WebState,
    source: IpAddr,
    target: Option<(String, String)>,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, Refused> {
    let call = step_up_gate(state, target, headers)?;
    let bytes = read_bounded(body, &state.limits, ASSERTION_BODY_MAX).await?;
    let assertion = assertion_text(&bytes)?;
    post_step_up(state, source, &call, StepUpPart::Complete, Some(assertion))
        .await
        .and_then(|reply| check_completed(&reply, &call.id))
        .map_err(|failure| Box::new(step_up_failure(state, &call.principal, &failure)))?;
    Ok(Json(json!({})).into_response())
}


/// A segment axum cannot decode is a target that does not exist, answered after the session check.
pub fn target_of(path: Result<Path<(String, String)>, PathRejection>) -> Option<(String, String)> {
    path.map(|Path(target)| target)
        .inspect_err(|_rejection| tracing::warn!("step-up path refused"))
        .ok()
}


pub async fn step_up_begin_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    path: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    submit_step_up_begin(&state, peer.ip(), target_of(path), &headers)
        .await
        .unwrap_or_else(|refused| *refused)
}


pub async fn step_up_complete_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    path: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    submit_step_up_complete(&state, peer.ip(), target_of(path), &headers, body)
        .await
        .unwrap_or_else(|refused| *refused)
}
