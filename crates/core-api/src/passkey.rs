//! Passwordless passkey login routes `POST /auth/passkey/start` and `POST /auth/passkey/finish`, over the `core-auth` flow.

use crate::error::StartupError;
use crate::failure::{auth_failure, reply};
use crate::middleware::{count_refusal, rate_key};
use crate::model::{ApiError, ApiState, LoginReply, PasskeyFinishBody, PasskeyStartBody, PasskeyStartReply, RequestId, WebauthnRuntime};
use crate::reload::content_digest;
use crate::routes::{check_room, check_table_room, update_under_store, REASON_INTERNAL, REASON_TABLE_FULL, TOKEN_TYPE};
use crate::server::public_refusal;
use crate::state::{auth_context, auth_inputs, lock_auth};
use crate::types::SharedState;
use crate::zitadel_flow::ensure_local_login;
use crate::zitadel_passkey_flow::{zitadel_passkey_finish, zitadel_passkey_start};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use core_audit::model::Outcome;
use core_auth::error::AuthError;
use core_auth::limiter::passkey_start_key;
use core_auth::model::ChallengeKind;
use core_auth::service::{is_break_glass, marked, record, State as AuthState, ACTION_LOGIN, ANONYMOUS_ACTOR};
use core_auth::session::{hash_token, revoke_session};
use core_auth::store::Updated;
use core_auth::webauthn::{build_webauthn, parse_webauthn_config, passkey_login_start, webauthn_login_finish, Assertion, WebauthnConfig};
use core_config::parse::read_bytes_capped;
use secrecy::{ExposeSecret, SecretString};
use serde::de::IgnoredAny;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::Path;
use time::OffsetDateTime;
use webauthn_rs::prelude::Url;


/// A relying party file is three short lines.
pub const WEBAUTHN_FILE_MAX_BYTES: u64 = 4_096;


pub const WEBAUTHN_LINES: usize = 3;


pub const PRINTABLE_ASCII: RangeInclusive<u8> = 0x20..=0x7E;


/// YAML indicators that hide text: anchors, aliases, tags, block scalars and escapes.
pub const FORBIDDEN_BYTES: &[u8] = b"&*!|>\\";


pub const FORBIDDEN_PAIR: &[u8] = b"<<";


pub const HTTPS_SCHEME: &str = "https";


pub const ROOT_PATH: &str = "/";


pub fn allowed_byte(byte: u8) -> bool {
    byte == b'\n' || (PRINTABLE_ASCII.contains(&byte) && !FORBIDDEN_BYTES.contains(&byte))
}


/// The line of the first byte outside the allowlist, or of a `<<` merge key.
pub fn forbidden_line(bytes: &[u8]) -> Option<usize> {
    let offender = bytes
        .iter()
        .position(|byte| !allowed_byte(*byte))
        .or_else(|| bytes.windows(FORBIDDEN_PAIR.len()).position(|pair| pair == FORBIDDEN_PAIR));
    offender.map(|index| 1 + bytes.iter().take(index).filter(|byte| **byte == b'\n').count())
}


/// The file as text once every byte is known to be ASCII, so the lossy conversion changes nothing.
pub fn plain_text(bytes: &[u8]) -> Result<Cow<'_, str>, StartupError> {
    match forbidden_line(bytes) {
        Some(line) => Err(StartupError::WebauthnForbiddenByte { line }),
        None => Ok(String::from_utf8_lossy(bytes)),
    }
}


pub fn check_shape(text: &str) -> Result<(), StartupError> {
    let lines: Vec<&str> = text.lines().collect();
    let plain = |line: &&str| line.starts_with(|first: char| first.is_ascii_lowercase()) && line.contains(": ");
    if lines.len() == WEBAUTHN_LINES && lines.iter().all(plain) {
        Ok(())
    } else {
        Err(StartupError::WebauthnFile("exactly three key: value lines are expected"))
    }
}


pub fn valid_rp_id(rp_id: &str) -> bool {
    !rp_id.is_empty()
        && !rp_id.starts_with('-')
        && rp_id
            .chars()
            .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-' || character == '.')
}


/// The origin is `https`, bare (no userinfo, path, query or fragment) and its host is the relying party id or one of its subdomains.
pub fn valid_origin(origin: &Url, rp_id: &str) -> bool {
    origin.scheme() == HTTPS_SCHEME
        && origin.username().is_empty()
        && origin.password().is_none()
        && origin.path() == ROOT_PATH
        && origin.query().is_none()
        && origin.fragment().is_none()
        && origin
            .host_str()
            .is_some_and(|host| host == rp_id || host.ends_with(&format!(".{rp_id}")))
}


pub fn check_relying_party(config: &WebauthnConfig) -> Result<(), StartupError> {
    let origin = Url::parse(&config.rp_origin).map_err(|_| StartupError::WebauthnFile("rp_origin is not a URL"))?;
    if valid_rp_id(&config.rp_id) && valid_origin(&origin, &config.rp_id) {
        Ok(())
    } else {
        Err(StartupError::WebauthnFile("rp_id or rp_origin is not an https relying party"))
    }
}


/// Reads the relying party file once (capped, regular file), checks the bytes and builds the runtime; the digest is of those bytes.
pub fn load_webauthn(path: &Path) -> Result<WebauthnRuntime, StartupError> {
    let bytes = read_bytes_capped(path, WEBAUTHN_FILE_MAX_BYTES).map_err(public_refusal)?;
    let text = plain_text(&bytes)?;
    check_shape(&text)?;
    let config = parse_webauthn_config(&text, &path.display().to_string())?;
    check_relying_party(&config)?;
    Ok(WebauthnRuntime {
        webauthn: build_webauthn(&config)?,
        fingerprint: content_digest(&bytes),
    })
}


/// Removes every passwordless challenge, which no longer belongs to the relying party or the accounts in force; returns how many.
pub fn clear_passwordless(auth: &mut AuthState) -> usize {
    let before = auth.challenges.len();
    auth.challenges
        .retain(|_, challenge| !matches!(challenge.kind, ChallengeKind::Passwordless(_)));
    before - auth.challenges.len()
}


/// The one mapping of a `core-auth` refusal to a reply: refusals of an assertion are indistinguishable.
pub fn passkey_failure(error: &AuthError) -> ApiError {
    match error {
        AuthError::Locked { .. } => ApiError::TooManyRequests,
        AuthError::TooManyChallenges => ApiError::Busy,
        AuthError::SourceChallengesFull => ApiError::TooManyRequests,
        AuthError::InvalidCredentials
        | AuthError::ChallengeInvalid
        | AuthError::ChallengeExpired
        | AuthError::UnknownCredential
        | AuthError::CounterRegression
        | AuthError::ExternalAccount
        | AuthError::WebauthnRequired
        | AuthError::Webauthn(_) => ApiError::InvalidCredentials,
        other => {
            tracing::warn!(error = %other, "internal passkey failure");
            ApiError::Internal
        }
    }
}


/// Counts a start refused for a full anonymous pool and warns when the count is a power of two.
pub fn note_pool_full(app: &ApiState) -> u64 {
    let count = count_refusal(&app.passkey_refused);
    if count.is_power_of_two() {
        tracing::dispatcher::with_default(&app.dispatch, || {
            tracing::warn!(count, "passkey challenge pool full");
        });
    }
    count
}


/// Counts a start refused for a full per-source share and warns when the count is a power of two.
pub fn note_source_full(app: &ApiState) -> u64 {
    let count = count_refusal(&app.passkey_source_refused);
    if count.is_power_of_two() {
        tracing::dispatcher::with_default(&app.dispatch, || {
            tracing::warn!(count, "passkey challenges per source full");
        });
    }
    count
}


pub fn start_room(auth: &AuthState, source: &str) -> usize {
    usize::from(!auth.attempts.contains_key(&passkey_start_key(source)))
}


/// A full failure table is a counted 429, audited `denied` like a login's.
pub fn refuse_table_full(app: &ApiState, request_id: &str, source: &str) -> ApiError {
    let inputs = auth_inputs(app);
    let context = auth_context(app, request_id, &app.verify, &inputs);
    let parameters = [("reason", REASON_TABLE_FULL.to_owned()), ("source", source.to_owned())];
    record(
        &context,
        (app.clock)(),
        ANONYMOUS_ACTOR,
        ACTION_LOGIN,
        ANONYMOUS_ACTOR,
        Outcome::Denied,
        &parameters,
    )
    .map_or_else(|failure| auth_failure(&failure), |()| ApiError::TooManyRequests)
}


pub fn refused_start(app: &ApiState, error: &AuthError) -> ApiError {
    if matches!(error, AuthError::TooManyChallenges) {
        note_pool_full(app);
    }
    if matches!(error, AuthError::SourceChallengesFull) {
        note_source_full(app);
    }
    passkey_failure(error)
}


/// An empty body or a JSON object with no key.
pub fn parse_start_body(body: &[u8]) -> Result<(), ApiError> {
    let keys = (!body.is_empty())
        .then(|| serde_json::from_slice::<BTreeMap<String, IgnoredAny>>(body))
        .transpose()
        .map_err(|_| ApiError::BadRequest)?;
    if keys.is_none_or(|found| found.is_empty()) {
        Ok(())
    } else {
        Err(ApiError::BadRequest)
    }
}


/// Takes the auth lock first and reads the relying party inside it, so one request uses one relying party.
pub fn start_flow(app: &ApiState, request_id: &str, peer: IpAddr, body: &[u8]) -> Result<Response, ApiError> {
    ensure_local_login(app)?;
    let source = rate_key(peer).to_string();
    let mut auth = lock_auth(app);
    let runtime = app.webauthn.load_full().ok_or(ApiError::PasskeysUnavailable)?;
    parse_start_body(body)?;
    check_room(app, &mut auth, &source, start_room).map_err(|_| refuse_table_full(app, request_id, &source))?;
    let inputs = auth_inputs(app);
    let context = auth_context(app, request_id, &app.verify, &inputs);
    passkey_login_start(&mut auth, &context, &runtime.webauthn, (app.clock)(), &source)
        .map(|(challenge_id, options)| Json(PasskeyStartReply { challenge_id, options }).into_response())
        .map_err(|error| refused_start(app, &error))
}


/// A store that could not be saved after the login ends the session it created and replies like a refusal.
pub fn settle_saved(
    auth: &mut AuthState,
    context: &core_auth::service::Context<std::fs::File>,
    (now, source): (OffsetDateTime, &str),
    updated: Updated<SecretString>,
) -> Result<Response, ApiError> {
    let token = updated.value;
    match updated.saved {
        Ok(()) => Ok(Json(LoginReply {
            token: token.expose_secret().to_owned(),
            token_type: TOKEN_TYPE.to_owned(),
        })
        .into_response()),
        Err(error) => {
            tracing::warn!(%error, "account store save failed after passkey login, session discarded");
            let owner = auth.sessions.get(&hash_token(token.expose_secret())).map(|session| session.user.clone());
            revoke_session(&mut auth.sessions, token.expose_secret());
            owner.iter().for_each(|name| {
                let flag = is_break_glass(&auth.accounts, context.catalog, name);
                let parameters = marked(vec![("reason", REASON_INTERNAL.to_owned()), ("source", source.to_owned())], flag);
                record(context, now, name, ACTION_LOGIN, name, Outcome::Failure, &parameters)
                    .inspect_err(|failure| tracing::error!(error = %failure, "internal_error audit record failed"))
                    .ok();
            });
            Err(ApiError::InvalidCredentials)
        }
    }
}


/// The assertion is settled inside the store update, as a password login is: the counter and `last_used` are written back.
pub fn finish_flow(app: &ApiState, request_id: &str, peer: IpAddr, body: &[u8]) -> Result<Response, ApiError> {
    ensure_local_login(app)?;
    let source = rate_key(peer).to_string();
    let mut auth = lock_auth(app);
    let runtime = app.webauthn.load_full().ok_or(ApiError::PasskeysUnavailable)?;
    let parsed: PasskeyFinishBody = serde_json::from_slice(body).map_err(|_| ApiError::BadRequest)?;
    check_table_room(app, &mut auth, &source).map_err(|_| refuse_table_full(app, request_id, &source))?;
    let assertion = Assertion {
        challenge_id: parsed.challenge_id,
        response: parsed.response,
        source,
    };
    let inputs = auth_inputs(app);
    let context = auth_context(app, request_id, &app.verify, &inputs);
    let now = (app.clock)();
    let updated = update_under_store(app, &mut auth, &|working| {
        webauthn_login_finish(working, &context, &runtime.webauthn, now, &assertion)
    })
    .map_err(|failure| passkey_failure(&failure))?;
    settle_saved(&mut auth, &context, (now, &assertion.source), updated)
}


/// With `zitadel_login` set the start runs through Zitadel's session API; otherwise it is the local `core-auth` flow.
pub async fn start_dispatch(app: &SharedState, request_id: &str, peer: IpAddr, body: &[u8]) -> Result<Response, ApiError> {
    match app.oidc.load_full().filter(|runtime| runtime.zitadel.is_some()) {
        Some(runtime) => zitadel_passkey_start(app, runtime, request_id, peer, body).await,
        None => start_flow(app, request_id, peer, body),
    }
}


/// With `zitadel_login` set the finish settles through Zitadel's session API; otherwise it is the local `core-auth` flow.
pub async fn finish_dispatch(app: &SharedState, request_id: &str, peer: IpAddr, body: &[u8]) -> Result<Response, ApiError> {
    match app.oidc.load_full().filter(|runtime| runtime.zitadel.is_some()) {
        Some(runtime) => zitadel_passkey_finish(app, &runtime, request_id, peer, body).await,
        None => finish_flow(app, request_id, peer, body),
    }
}


#[utoipa::path(
    post,
    path = "/auth/passkey/start",
    request_body(content = PasskeyStartBody, description = "Empty, or an object with no key; with zitadel_login, an object with username only"),
    responses(
        (status = 200, description = "A challenge id and the WebAuthn request options", body = PasskeyStartReply),
        (status = 400, description = "Malformed request", body = crate::model::ErrorBody),
        (status = 408, description = "Request body not received in time", body = crate::model::ErrorBody),
        (status = 413, description = "Request body too large", body = crate::model::ErrorBody),
        (status = 429, description = "Too many requests or source locked", body = crate::model::ErrorBody),
        (status = 503, description = "Passkeys are not configured, or the challenge pool is full", body = crate::model::ErrorBody)
    )
)]
pub async fn start_endpoint(
    State(app): State<SharedState>,
    Extension(request_id): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    reply(start_dispatch(&app, &request_id.0, peer.ip(), &body).await)
}


#[utoipa::path(
    post,
    path = "/auth/passkey/finish",
    request_body = PasskeyFinishBody,
    responses(
        (status = 200, description = "A session token", body = LoginReply),
        (status = 400, description = "Malformed request", body = crate::model::ErrorBody),
        (status = 401, description = "Invalid credentials", body = crate::model::ErrorBody),
        (status = 408, description = "Request body not received in time", body = crate::model::ErrorBody),
        (status = 413, description = "Request body too large", body = crate::model::ErrorBody),
        (status = 429, description = "Too many requests or source locked", body = crate::model::ErrorBody),
        (status = 503, description = "Passkeys are not configured", body = crate::model::ErrorBody)
    )
)]
pub async fn finish_endpoint(
    State(app): State<SharedState>,
    Extension(request_id): Extension<RequestId>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    reply(finish_dispatch(&app, &request_id.0, peer.ip(), &body).await)
}
