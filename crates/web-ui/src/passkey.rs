use crate::api::{acquire, call_until, valid_token, TokenReply};
use crate::error::ApiFailure;
use crate::model::{ApiClient, WebLimits, WebState};
use crate::routes::{cookie_header, end_remote, failure_class, language_of, open_session, refusal, MAX_USERNAME_BYTES};
use crate::session::{admit_login, clear_cookie, cookie_value, csrf_matches, set_cookie, LOGIN_COOKIE, SESSION_COOKIE};
use crate::types::{Refused, SharedWeb};
use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use core_api::passkey::valid_rp_id;
use ecs_normalise::suricata::is_unsafe;
use reqwest::Method;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::RawValue;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use tokio::time::{timeout, Instant};


pub const START_PATH: &str = "auth/passkey/start";


pub const FINISH_PATH: &str = "auth/passkey/finish";


pub const ME_PATH: &str = "auth/me";


pub const CSRF_HEADER: &str = "x-csrf-token";


pub const START_BODY_MAX: usize = 2048;


pub const ASSERTION_BODY_MAX: usize = 16_384;


pub const FINISH_SLACK_BYTES: usize = 256;


pub const FINISH_BODY_MAX: usize = ASSERTION_BODY_MAX + FINISH_SLACK_BYTES;


pub const CHALLENGE_ID_CHARS: usize = 43;


pub const CHALLENGE_MIN_CHARS: usize = 22;


pub const CHALLENGE_MAX_CHARS: usize = 171;


pub const MAX_RP_ID_BYTES: usize = 253;


pub const MAX_TIMEOUT_MILLIS: u64 = 120_000;


pub const USER_VERIFICATION: &str = "required";


pub const REFUSED_TEXT: &str = "refused";


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    pub username: String,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinishRequest {
    pub challenge_id: String,
    pub response: Box<RawValue>,
}


#[derive(Serialize)]
pub struct FinishForward<'body> {
    pub challenge_id: &'body str,
    pub response: &'body RawValue,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct KeyView {
    pub challenge: String,
    #[serde(rename = "rpId")]
    pub rp_id: String,
    pub timeout: u64,
    #[serde(rename = "userVerification")]
    pub user_verification: String,
}


#[derive(Debug, Deserialize)]
pub struct OptionsView {
    #[serde(rename = "publicKey")]
    pub public_key: KeyView,
}


#[derive(Debug, Deserialize)]
pub struct StartReplyView {
    pub challenge_id: String,
    pub options: OptionsView,
}


#[derive(Debug, Serialize)]
pub struct BrowserStart {
    pub challenge_id: String,
    #[serde(rename = "publicKey")]
    pub public_key: KeyView,
}


#[derive(Debug, Deserialize)]
pub struct MeView {
    pub username: String,
}


pub fn base64url_shaped(text: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}


pub fn challenge_id_shaped(text: &str) -> bool {
    base64url_shaped(text, CHALLENGE_ID_CHARS, CHALLENGE_ID_CHARS)
}


/// The only shape of a start reply web-ui hands to the browser.
pub fn start_reply_shaped(reply: &StartReplyView) -> bool {
    challenge_id_shaped(&reply.challenge_id) && key_shaped(&reply.options.public_key)
}


/// The only request options web-ui hands to the browser, at sign-in and at a step-up.
pub fn key_shaped(key: &KeyView) -> bool {
    base64url_shaped(&key.challenge, CHALLENGE_MIN_CHARS, CHALLENGE_MAX_CHARS)
        && key.rp_id.len() <= MAX_RP_ID_BYTES
        && valid_rp_id(&key.rp_id)
        && key.timeout <= MAX_TIMEOUT_MILLIS
        && key.user_verification == USER_VERIFICATION
}


/// A name core-api returned for the session: non-empty, bounded, with no character the pages refuse.
pub fn session_name_shaped(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_USERNAME_BYTES && !name.chars().any(is_unsafe)
}


pub fn header_csrf_valid(headers: &HeaderMap) -> bool {
    cookie_value(headers, LOGIN_COOKIE)
        .zip(headers.get(CSRF_HEADER).and_then(|value| value.to_str().ok()))
        .is_some_and(|(cookie, header)| !cookie.is_empty() && csrf_matches(&cookie, header))
}


pub fn json_refusal(status: StatusCode) -> Response {
    (status, Json(json!({ "error": REFUSED_TEXT }))).into_response()
}


pub fn require_json(accepted: bool, status: StatusCode) -> Result<(), Refused> {
    if accepted {
        Ok(())
    } else {
        Err(Box::new(json_refusal(status)))
    }
}


pub fn refusal_status(failure: &ApiFailure) -> StatusCode {
    match failure {
        ApiFailure::Throttled => StatusCode::TOO_MANY_REQUESTS,
        ApiFailure::Unavailable(_) | ApiFailure::Handshake(_) | ApiFailure::Status(_) | ApiFailure::TooLarge => StatusCode::SERVICE_UNAVAILABLE,
        ApiFailure::Malformed(_) | ApiFailure::Json { .. } => StatusCode::BAD_GATEWAY,
        _ => StatusCode::UNAUTHORIZED,
    }
}


/// One fixed JSON answer per class of failure: the API's text never reaches the browser, and the log holds the class only.
pub fn passkey_refusal(failure: &ApiFailure) -> Response {
    let class = failure_class(failure);
    tracing::warn!(class, "passkey call failed");
    json_refusal(refusal_status(failure))
}


/// Mode, then the per-source throttle, then the CSRF double-submit: all before the body is read.
pub fn passkey_gate(state: &WebState, source: IpAddr, headers: &HeaderMap) -> Result<(), Refused> {
    require_passkey_mode(state, headers)?;
    require_json(admit_login(state, source), StatusCode::TOO_MANY_REQUESTS)?;
    require_json(header_csrf_valid(headers), StatusCode::FORBIDDEN)
}


pub fn require_passkey_mode(state: &WebState, headers: &HeaderMap) -> Result<(), Refused> {
    if state.passkey.load(Ordering::SeqCst) {
        Ok(())
    } else {
        Err(Box::new(refusal(language_of(headers), StatusCode::NOT_FOUND, "error_not_found")))
    }
}


pub async fn read_bounded(body: Body, limits: &WebLimits, max: usize) -> Result<Bytes, Refused> {
    let read = timeout(limits.form_timeout, to_bytes(body, max))
        .await
        .map_err(|_elapsed| Box::new(json_refusal(StatusCode::REQUEST_TIMEOUT)))?;
    read.map_err(|_refused| Box::new(json_refusal(StatusCode::PAYLOAD_TOO_LARGE)))
}


pub fn parse_body<'text, Parsed: Deserialize<'text>>(bytes: &'text [u8]) -> Result<Parsed, Refused> {
    serde_json::from_slice(bytes).map_err(|error| {
        let category = format!("{:?}", error.classify());
        tracing::warn!(category, "passkey body refused");
        Box::new(json_refusal(StatusCode::BAD_REQUEST))
    })
}


/// A login slot and the shared deadline, as `api::login`: never the page-load permits.
pub async fn slot_call(
    client: &ApiClient,
    until: Instant,
    source: IpAddr,
    path: &str,
    token: Option<&SecretString>,
    body: Option<String>,
) -> Result<Vec<u8>, ApiFailure> {
    let _slot = acquire(&client.login_permits, until).await?;
    let method = if body.is_some() { Method::POST } else { Method::GET };
    call_until(client, until, source, method, path, token, body).await
}


pub async fn start_ceremony(client: &ApiClient, source: IpAddr, username: &str) -> Result<BrowserStart, ApiFailure> {
    let until = Instant::now() + client.deadline;
    let body = json!({ "username": username }).to_string();
    let bytes = slot_call(client, until, source, START_PATH, None, Some(body)).await?;
    let reply: StartReplyView = serde_json::from_slice(&bytes)?;
    if start_reply_shaped(&reply) {
        Ok(BrowserStart {
            challenge_id: reply.challenge_id,
            public_key: reply.options.public_key,
        })
    } else {
        Err(ApiFailure::Malformed("passkey options"))
    }
}


pub async fn finish_ceremony(client: &ApiClient, until: Instant, source: IpAddr, request: &FinishRequest) -> Result<SecretString, ApiFailure> {
    let forward = FinishForward {
        challenge_id: &request.challenge_id,
        response: &request.response,
    };
    let body = serde_json::to_string(&forward)?;
    let bytes = slot_call(client, until, source, FINISH_PATH, None, Some(body)).await?;
    let reply: TokenReply = serde_json::from_slice(&bytes)?;
    if valid_token(&reply.token) {
        Ok(SecretString::from(reply.token))
    } else {
        Err(ApiFailure::Malformed("token"))
    }
}


/// The session name is what core-api says the token belongs to, never a value from the browser.
pub async fn session_name(client: &ApiClient, until: Instant, source: IpAddr, token: &SecretString) -> Result<String, ApiFailure> {
    let bytes = slot_call(client, until, source, ME_PATH, Some(token), None).await?;
    let view: MeView = serde_json::from_slice(&bytes)?;
    if session_name_shaped(&view.username) {
        Ok(view.username)
    } else {
        Err(ApiFailure::Unauthorized)
    }
}


pub async fn submit_passkey_start(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    passkey_gate(state, source, headers)?;
    let bytes = read_bounded(body, &state.limits, START_BODY_MAX).await?;
    let request: StartRequest = parse_body(&bytes)?;
    require_json(
        !request.username.is_empty() && request.username.len() <= MAX_USERNAME_BYTES,
        StatusCode::UNAUTHORIZED,
    )?;
    let client = state.api.load_full();
    let started = start_ceremony(&client, source, &request.username)
        .await
        .map_err(|failure| Box::new(passkey_refusal(&failure)))?;
    Ok(Json(started).into_response())
}


pub async fn submit_passkey_finish(state: &WebState, source: IpAddr, headers: &HeaderMap, body: Body) -> Result<Response, Refused> {
    passkey_gate(state, source, headers)?;
    let bytes = read_bounded(body, &state.limits, FINISH_BODY_MAX).await?;
    let request: FinishRequest = parse_body(&bytes)?;
    require_json(challenge_id_shaped(&request.challenge_id), StatusCode::UNAUTHORIZED)?;
    let client = state.api.load_full();
    let until = Instant::now() + client.deadline;
    let token = finish_ceremony(&client, until, source, &request)
        .await
        .map_err(|failure| Box::new(passkey_refusal(&failure)))?;
    match session_name(&client, until, source, &token).await {
        Ok(username) => {
            let opened = open_session(state, &client, source, headers, &username, token)
                .await
                .map_err(|_page| Box::new(json_refusal(StatusCode::SERVICE_UNAVAILABLE)))?;
            Ok(opened_reply(&opened.id, state.limits.session_seconds))
        }
        Err(failure) => {
            end_remote(&client, source, &[token]).await;
            Err(Box::new(passkey_refusal(&failure)))
        }
    }
}


/// The session cookie and the cleared login cookie; the body is `{}`: the target comes from the page, never from this answer.
pub fn opened_reply(session_id: &str, session_seconds: u64) -> Response {
    let mut response = Json(json!({})).into_response();
    [set_cookie(SESSION_COOKIE, session_id, session_seconds), clear_cookie(LOGIN_COOKIE)]
        .iter()
        .for_each(|cookie| {
            response.headers_mut().append(SET_COOKIE, cookie_header(cookie));
        });
    response
}


pub async fn passkey_start_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    submit_passkey_start(&state, peer.ip(), &headers, body)
        .await
        .unwrap_or_else(|refused| *refused)
}


pub async fn passkey_finish_submit(
    State(state): State<SharedWeb>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    submit_passkey_finish(&state, peer.ip(), &headers, body)
        .await
        .unwrap_or_else(|refused| *refused)
}
