//! `POST /login/start` and `POST /login/finish`: the server-side Zitadel passkey flow on this service's own ceremony map and runtime.

use crate::endpoint::{Runtime, NO_STORE};
use crate::limits::{MAX_LOGIN_BODY_BYTES, MAX_SESSION_GROUPS};
use crate::login::{
    end_challenges, fixed, gate, is_json, issue_code, origin_is_auth, request_id_of, Gated, LoginRuntime, NO_REFERRER, WORD_BAD_ORIGIN,
    WORD_NO_CONTEXT,
};
use crate::login_state::{attach_challenge, clear_login_cookie_text, has_context, login_cookie_value, take_context};
use crate::rights::valid_group;
use crate::session::{mint_cookie, set_cookie_text};
use crate::session_error::SessionError;
use crate::types::{Finished, MintRequest, RdTarget, Rights, SessionSettings};
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::header::{CACHE_CONTROL, REFERRER_POLICY, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{AppendHeaders, IntoResponse, Response};
use axum::{Extension, Json};
use core_api::failure::{auth_failure, error_response};
use core_api::middleware::rate_key;
use core_api::model::{ApiError, ApiState, Ceremony, OidcRuntime, Opened, Stage, ZitadelFinishBody, ZitadelStartBody, ZitadelStartReply};
use core_api::oidc::{admit_with_room, count_callback_failure, deny, fetch, refusal, take_login, REASON_BAD_BINDING};
use core_api::types::SharedState;
use core_api::zitadel_flow::{admit_zitadel, discard_pending, exchange_refusal, needed_login_room, note_provider};
use core_api::zitadel_login::{AuthRequest, ZitadelError, ZitadelRuntime};
use core_api::zitadel_passkey::{is_encoded, parse_assertion, passkey_login, PasskeyChallenge, PASSKEY_CEREMONY_SECONDS};
use core_api::zitadel_passkey_flow::{
    checked_entry, delete_ceremony_session, expire_stale, finish_refusal, note_decoy_missing, passkey_rp_id, random_texts, refuse_cap, start_reply,
    take_stale, ID_ENCODED_LEN, PASSKEY_PENDING_MAX, PASSKEY_PENDING_PER_SOURCE,
};
use core_audit::model::Outcome;
use core_auth::oidc::Identity;
use core_auth::service::{record, ACTION_LOGIN};
use serde_json::value::RawValue;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::task::spawn_blocking;


pub const WORD_TOO_MANY_GROUPS: &str = "too_many_groups";


pub const WORD_NO_GROUP: &str = "no_group";


pub const WORD_MINT: &str = "mint_failed";


pub const WORD_BAD_SUBJECT: &str = "bad_subject";


pub const LOGIN_TARGET: &str = "forward-auth-login";


pub const REASON_LOGIN: &str = "login";


pub const NEXT_ROOT: &str = "/";


/// What a start needs once admitted.
pub struct StartCall {
    pub username: String,
    pub key: String,
    pub source: String,
    pub rp_id: String,
    pub request_id: String,
}


/// What a finish needs once admitted.
pub struct FinishCall {
    pub challenge_id: String,
    pub response: Box<RawValue>,
    pub key: String,
    pub source: String,
    pub request_id: String,
}


pub fn denied(app: &ApiState, call: (&str, &str), reason: &str) -> ApiError {
    refusal(app, call.0, call.1, reason, Outcome::Denied, ApiError::InvalidCredentials)
}


/// Under the map lock: the stale entries go (those of another runtime too), both caps are checked, then the reservation is taken.
pub fn reserve_own(
    app: &ApiState,
    login: &LoginRuntime,
    runtime: &Arc<OidcRuntime>,
    request_id: &str,
    (source, id): (&str, &str),
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let (verdict, stale) = {
        let mut map = login.ceremonies.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let stale = take_stale(&mut map, Some(runtime), now);
        let from_source = map.values().filter(|entry| entry.source == source).count();
        let verdict = if map.len() >= PASSKEY_PENDING_MAX {
            Err(false)
        } else if from_source >= PASSKEY_PENDING_PER_SOURCE {
            Err(true)
        } else {
            map.insert(
                id.to_owned(),
                Ceremony {
                    runtime: runtime.clone(),
                    source: source.to_owned(),
                    expires: now + Duration::from_secs(PASSKEY_CEREMONY_SECONDS),
                    stage: Stage::Reserved,
                },
            );
            Ok(())
        };
        (verdict, stale)
    };
    expire_stale(app, request_id, stale, now);
    verdict.map_err(|per_source| refuse_cap(app, request_id, source, per_source))
}


/// The open ceremony replaces the reservation and is named in the context; a context that vanished meanwhile ends it.
pub fn settle_start(
    app: &ApiState,
    login: &LoginRuntime,
    call: &StartCall,
    (id, opened, shown): (String, Opened, String),
    runtime: &Arc<OidcRuntime>,
) -> Result<ZitadelStartReply, ApiError> {
    let entry = Ceremony {
        runtime: runtime.clone(),
        source: call.source.clone(),
        expires: (app.clock)() + Duration::from_secs(PASSKEY_CEREMONY_SECONDS),
        stage: Stage::Open(Box::new(opened)),
    };
    login
        .ceremonies
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(id.clone(), entry);
    note_provider(app, true);
    match attach_challenge(&login.contexts, &call.key, (app.clock)(), &id) {
        None => {
            end_challenges(login, std::slice::from_ref(&id));
            Err(denied(app, (&call.request_id, &call.source), WORD_NO_CONTEXT))
        }
        Some(older) => {
            end_challenges(login, older.as_slice());
            Ok(start_reply(id, shown, &call.rp_id))
        }
    }
}


/// Reserve, call Zitadel, hold the floor on every outcome that reached it, then open the ceremony.
pub fn start_worker(
    app: &ApiState,
    login: &LoginRuntime,
    runtime: &Arc<OidcRuntime>,
    call: &StartCall,
    admitted: Instant,
) -> Result<ZitadelStartReply, ApiError> {
    let zitadel = runtime.zitadel.as_ref().ok_or(ApiError::PasskeysUnavailable)?;
    let (id, fallback) = random_texts(app)?;
    reserve_own(app, login, runtime, &call.request_id, (&call.source, &id), (app.clock)())?;
    let reached = core_api::zitadel_passkey_flow::open_ceremony(app, runtime, zitadel, &call.request_id, (&call.source, &call.username));
    (app.passkey_floor)(runtime, admitted);
    match reached {
        Err(error) => {
            end_challenges_silent(login, &id);
            Err(error)
        }
        Ok(opened) => {
            let shown = opened.challenge.as_ref().map_or(fallback, |found| found.challenge.clone());
            settle_start(app, login, call, (id, opened, shown), runtime)
        }
    }
}


/// Drops a reservation that never opened.
pub fn end_challenges_silent(login: &LoginRuntime, id: &str) {
    login.ceremonies.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(id);
}


/// The checks every POST of the auth host shares: the auth origin, then JSON.
pub fn post_checks(gated: &Gated, parts: &axum::http::request::Parts) -> Result<(), ApiError> {
    if !origin_is_auth(&parts.headers, &gated.login.auth_host) {
        tracing::debug!(reason = WORD_BAD_ORIGIN, "login post refused");
        Err(ApiError::Forbidden)
    } else if !is_json(&parts.headers) {
        Err(ApiError::UnsupportedMediaType)
    } else {
        Ok(())
    }
}


/// The cookie must name a live context; nothing is removed here.
pub fn known_context(app: &ApiState, login: &LoginRuntime, gated: &Gated, parts: &axum::http::request::Parts) -> Result<String, ApiError> {
    let source = rate_key(gated.peer).to_string();
    login_cookie_value(&parts.headers)
        .map(core_auth::session::hash_token)
        .filter(|key| has_context(&login.contexts, key, (app.clock)()))
        .ok_or_else(|| denied(app, (&gated.request_id, &source), WORD_NO_CONTEXT))
}


pub async fn start_flow(app: &SharedState, login: Arc<LoginRuntime>, gated: Gated, request: Request) -> Result<Response, ApiError> {
    let (parts, body) = request.into_parts();
    post_checks(&gated, &parts)?;
    let key = known_context(app, &login, &gated, &parts)?;
    let bytes = to_bytes(body, MAX_LOGIN_BODY_BYTES).await.map_err(|_| ApiError::PayloadTooLarge)?;
    let parsed: ZitadelStartBody = serde_json::from_slice(&bytes).map_err(|_| ApiError::BadRequest)?;
    let rp_id = gated
        .runtime
        .zitadel
        .as_ref()
        .ok_or(ApiError::PasskeysUnavailable)
        .and_then(passkey_rp_id)?
        .to_owned();
    let source = rate_key(gated.peer).to_string();
    admit_with_room(app, &gated.request_id, &source, needed_login_room)?;
    let admitted = admit_zitadel(app, &gated.request_id, rate_key(gated.peer), &source)?;
    let call = StartCall {
        username: parsed.username,
        key,
        source,
        rp_id,
        request_id: gated.request_id.clone(),
    };
    let (worker, runtime) = (app.clone(), gated.runtime.clone());
    spawn_blocking(move || {
        let held = admitted;
        let reply = start_worker(&worker, &login, &runtime, &call, Instant::now());
        drop(held);
        reply
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "login start task failed");
        ApiError::Internal
    })?
    .map(|reply| Json(reply).into_response())
}


/// `POST /login/start`.
pub async fn start_endpoint(
    State(app): State<SharedState>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(login): Extension<Arc<LoginRuntime>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    match gate(&runtime, &login, &parts) {
        Err(status) => fixed(status),
        Ok(gated) => start_flow(&app, login, gated, Request::from_parts(parts, body))
            .await
            .unwrap_or_else(|error| error_response(&error)),
    }
}


/// Removes the entry named by the id first, then the stale ones: single use.
pub fn take_entry_own(login: &LoginRuntime, id: &str, live: Option<&Arc<OidcRuntime>>, now: OffsetDateTime) -> (Option<Ceremony>, Vec<Ceremony>) {
    let mut map = login.ceremonies.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let taken = is_encoded(id, ID_ENCODED_LEN, ID_ENCODED_LEN).then(|| map.remove(id)).flatten();
    let stale = take_stale(&mut map, live, now);
    (taken, stale)
}


/// The assertion goes to Zitadel on the started challenge; the Zitadel session lives until the code is exchanged and is deleted when `granted` drops.
pub fn login_on_challenge(
    app: &ApiState,
    runtime: &OidcRuntime,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    (request, decoy, found, source): (&AuthRequest, bool, PasskeyChallenge, &str),
    response: &RawValue,
) -> Result<Identity, ApiError> {
    match parse_assertion(response.get().as_bytes()) {
        Ok(assertion) => {
            let started = (app.clock)();
            let granted = passkey_login(zitadel, &runtime.config, request, (found, &assertion), (started, source))
                .map_err(|error| finish_refusal(app, request_id, source, error))?;
            note_provider(app, true);
            if decoy {
                note_decoy_missing(app);
                Err(finish_refusal(app, request_id, source, ZitadelError::AssertionRefused))
            } else {
                let (pending, _) = take_login(app, runtime, request_id, &granted.callback)?;
                fetch(runtime, pending, &granted.callback.code).map_err(|denial| exchange_refusal(app, request_id, source, denial))
            }
        }
        Err(error) => {
            delete_ceremony_session(runtime, &found.session.id);
            Err(finish_refusal(app, request_id, source, error))
        }
    }
}


/// One opened ceremony: a decoy without a session sends nothing and is refused; the pending login goes on every exit.
pub fn finish_open(
    app: &ApiState,
    runtime: &OidcRuntime,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    (opened, source): (Opened, &str),
    response: &RawValue,
) -> Result<Identity, ApiError> {
    let Opened {
        challenge, request, decoy, ..
    } = opened;
    let outcome = match challenge {
        Some(found) => login_on_challenge(app, runtime, zitadel, request_id, (&request, decoy, found, source), response),
        None => Err(finish_refusal(app, request_id, source, ZitadelError::AssertionRefused)),
    };
    discard_pending(runtime, &request.state);
    outcome
}


/// The entry's own runtime decides from here on, never the live one read again.
pub fn finish_entry(app: &ApiState, request_id: &str, source: &str, entry: Ceremony, response: &RawValue) -> Result<Identity, ApiError> {
    let Ceremony { runtime, stage, .. } = entry;
    let zitadel = runtime.zitadel.as_ref().ok_or(ApiError::Unauthorized)?;
    match stage {
        Stage::Reserved => Err(denied(app, (request_id, source), core_api::zitadel_passkey_flow::REASON_EXPIRED)),
        Stage::Open(opened) => finish_open(app, &runtime, zitadel, request_id, (*opened, source), response),
    }
}


/// The groups of the ID token the rights file names anywhere, in the rights grammar: never truncated.
pub fn named_groups(rights: &Rights, wanted: BTreeSet<String>) -> Vec<String> {
    let named: BTreeSet<&String> = rights.services.iter().flat_map(|service| service.groups.iter()).collect();
    wanted.into_iter().filter(|group| valid_group(group) && named.contains(group)).collect()
}


/// The tenant filter, then the rights filter, then the bound.
pub fn session_groups(
    app: &ApiState,
    call: (&str, &str),
    runtime: &OidcRuntime,
    rights: &Rights,
    identity: &Identity,
) -> Result<Vec<String>, ApiError> {
    let tenant = core_auth::oidc::tenant_groups(&runtime.config, identity).map_err(|denial| deny(app, call.0, call.1, denial))?;
    let groups = named_groups(rights, tenant);
    if groups.len() > MAX_SESSION_GROUPS {
        Err(denied(app, call, WORD_TOO_MANY_GROUPS))
    } else if groups.is_empty() {
        Err(denied(app, call, WORD_NO_GROUP))
    } else {
        Ok(groups)
    }
}


/// The opaque subject and the group count are audited, never a name, a code or a cookie.
pub fn audit_login(app: &ApiState, request_id: &str, source: &str, (subject, count): (&str, usize)) -> Result<(), ApiError> {
    let inputs = core_api::state::auth_inputs(app);
    let context = core_api::state::auth_context(app, request_id, &app.verify, &inputs);
    let parameters = [
        ("reason", REASON_LOGIN.to_owned()),
        ("source", source.to_owned()),
        ("count", count.to_string()),
    ];
    record(
        &context,
        (app.clock)(),
        subject,
        ACTION_LOGIN,
        LOGIN_TARGET,
        Outcome::Success,
        &parameters,
    )
    .map_err(|failure| auth_failure(&failure))
}


/// Our own crypto or random failure is a 500; any other refusal (a subject outside the cookie grammar) is the one 401.
pub fn mint_refusal(app: &ApiState, call: &FinishCall, error: &SessionError) -> ApiError {
    if matches!(error, SessionError::Crypto | SessionError::Random) {
        refusal(app, &call.request_id, &call.source, WORD_MINT, Outcome::Failure, ApiError::Internal)
    } else {
        denied(app, (&call.request_id, &call.source), WORD_BAD_SUBJECT)
    }
}


/// The session cookie of the auth host, minted from the verified identity, and the exchange address when the login came with an `rd`.
pub fn mint_session(
    app: &ApiState,
    (runtime, gated): (&Runtime, &Gated),
    call: &FinishCall,
    (identity, rd): (&Identity, Option<&RdTarget>),
) -> Result<Finished, ApiError> {
    let groups = session_groups(app, (&call.request_id, &call.source), &gated.runtime, &gated.rights, identity)?;
    let settings = SessionSettings {
        session_seconds: gated.settings.session_seconds,
    };
    let request = MintRequest {
        subject: &identity.subject,
        groups: &groups,
        host: &gated.login.auth_host,
        sign_in_end: None,
    };
    let minted = mint_cookie(&gated.keys, &settings, &request, &runtime.clock, app.random).map_err(|error| mint_refusal(app, call, &error))?;
    let who = (call.request_id.as_str(), call.source.as_str());
    let next = rd
        .map(|target| issue_code(app, runtime, &gated.rights, who, (target, &identity.subject, &groups, minted.ends_at)))
        .transpose()?;
    audit_login(app, &call.request_id, &call.source, (&identity.subject, groups.len()))?;
    Ok(Finished {
        cookie: set_cookie_text(&minted),
        next,
    })
}


/// The context is removed before anything is checked, then the ceremony, then Zitadel, then the rights.
pub fn finish_steps(app: &ApiState, login: &LoginRuntime, parts: (&Runtime, &Gated), call: &FinishCall) -> Result<Finished, ApiError> {
    let gated = parts.1;
    let now = (app.clock)();
    let who = (call.request_id.as_str(), call.source.as_str());
    let context = take_context(&login.contexts, &call.key, now).ok_or_else(|| denied(app, who, WORD_NO_CONTEXT))?;
    if context.challenge_id.as_deref() == Some(call.challenge_id.as_str()) {
        let live = Some(&gated.runtime);
        let (taken, stale) = take_entry_own(login, &call.challenge_id, live, now);
        expire_stale(app, who.0, stale, now);
        let entry = checked_entry(app, who.0, who.1, (taken, live), now)?;
        let identity = finish_entry(app, who.0, who.1, entry, &call.response)?;
        mint_session(app, parts, call, (&identity, context.rd.as_ref()))
    } else {
        end_challenges(login, context.challenge_id.as_slice());
        Err(denied(app, who, REASON_BAD_BINDING))
    }
}


/// The whole finish on a blocking thread; a refused one counts one `source:` failure.
pub fn finish_worker(app: &ApiState, login: &LoginRuntime, parts: (&Runtime, &Gated), call: &FinishCall) -> Result<Finished, ApiError> {
    let outcome = finish_steps(app, login, parts, call);
    if matches!(outcome, Err(ApiError::InvalidCredentials)) {
        count_callback_failure(app, &call.request_id, &call.source);
    }
    outcome
}


/// The reply of a login: the new session cookie, the login cookie cleared, and where to go.
pub fn finished_reply(finished: Finished) -> Response {
    let mut response = (
        StatusCode::OK,
        AppendHeaders([(SET_COOKIE, finished.cookie), (SET_COOKIE, clear_login_cookie_text())]),
        Json(serde_json::json!({ "next": finished.next.as_deref().unwrap_or(NEXT_ROOT) })),
    )
        .into_response();
    finished.next.iter().for_each(|_| {
        response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
        response.headers_mut().insert(REFERRER_POLICY, HeaderValue::from_static(NO_REFERRER));
    });
    response
}


pub async fn finish_flow(app: &SharedState, login: Arc<LoginRuntime>, shared: (Arc<Runtime>, Gated), request: Request) -> Result<Response, ApiError> {
    let (runtime, gated) = shared;
    let (parts, body) = request.into_parts();
    post_checks(&gated, &parts)?;
    let key = known_context(app, &login, &gated, &parts)?;
    let bytes = to_bytes(body, MAX_LOGIN_BODY_BYTES).await.map_err(|_| ApiError::PayloadTooLarge)?;
    let parsed: ZitadelFinishBody = serde_json::from_slice(&bytes).map_err(|_| ApiError::BadRequest)?;
    let source = rate_key(gated.peer).to_string();
    admit_with_room(app, &gated.request_id, &source, needed_login_room)?;
    let admitted = admit_zitadel(app, &gated.request_id, rate_key(gated.peer), &source)?;
    let call = FinishCall {
        challenge_id: parsed.challenge_id,
        response: parsed.response,
        key,
        source,
        request_id: request_id_of(&parts),
    };
    let worker = app.clone();
    spawn_blocking(move || {
        let held = admitted;
        let reply = finish_worker(&worker, &login, (&runtime, &gated), &call);
        drop(held);
        reply
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "login finish task failed");
        ApiError::Internal
    })?
    .map(finished_reply)
}


/// `POST /login/finish`.
pub async fn finish_endpoint(
    State(app): State<SharedState>,
    Extension(runtime): Extension<Arc<Runtime>>,
    Extension(login): Extension<Arc<LoginRuntime>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    match gate(&runtime, &login, &parts) {
        Err(status) => fixed(status),
        Ok(gated) => finish_flow(&app, login, (runtime, gated), Request::from_parts(parts, body))
            .await
            .unwrap_or_else(|error| error_response(&error)),
    }
}
