//! `POST /auth/login` through Zitadel (T1098B1): the caps, then T1097's session flow, then core-auth's own settlement of the identity.

use crate::middleware::rate_key;
use crate::model::{ApiError, ApiState, ConnectionGuard, LoginBody, LoginReply, OidcRuntime};
use crate::oidc::{admit_with_room, count_callback_failure, deny, fetch, note_lockout, oidc_context, refusal, settle, store_pending, take_login};
use crate::routes::{check_room, REASON_LOCKED, TOKEN_TYPE};
use crate::server::admit_connection;
use crate::state::{auth_context, auth_inputs, lock_auth};
use crate::zitadel_login::{
    decoy_check, open_auth_request, zitadel_login, AuthRequest, Credentials, Granted, LoginMode, ZitadelError, ZitadelRuntime, REFUSED_CODE,
};
use axum::response::{IntoResponse, Response};
use axum::Json;
use core_audit::model::Outcome;
use core_auth::error::OidcDenial;
use core_auth::limiter::{account_key, clear_failures, locked_until, record_failure, source_key, ACCOUNT_MAX_FAILURES};
use core_auth::service::{log_lockout, State as AuthState, ANONYMOUS_ACTOR};
use core_auth::session::hash_token;
use core_auth::types::PendingMap;
use secrecy::{ExposeSecret, SecretString};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use time::OffsetDateTime;
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::spawn_blocking;


/// Zitadel logins one folded source may run at once; the global bound is `MAX_ZITADEL_LOGINS` (F23).
pub const ZITADEL_LOGINS_PER_SOURCE: usize = 1;


pub const USERNAME_MAX_BYTES: usize = 64;


pub const DOMAIN_MAX_BYTES: usize = 253;


pub const REASON_PROVIDER_UNAVAILABLE: &str = "provider_unavailable";


pub const REASON_REFUSED: &str = "refused";


pub const REASON_FACTOR_MISSING: &str = "factor_missing";


pub const REASON_WRONG_ORGANISATION: &str = "wrong_organisation";


pub const REASON_BAD_USERNAME: &str = "bad_username";


pub const REASON_NO_CODE: &str = "no_code";


pub const REASON_RELOADED: &str = "reloaded";


pub const REASON_BUSY: &str = "busy";


pub const REASON_PASSWORD_DISABLED: &str = "password_disabled";


pub const SCOPE_ACCOUNT: &str = "account";


/// Appended to the decoy's name for the balance lookup, a user that does not exist.
pub const BALANCE_SUFFIX: &str = "-none";


/// The password sent to the balance lookup: Zitadel answers "unknown user" before it reads it.
pub const BALANCE_PASSWORD: &str = "balance";


/// The failure entries one refused login may add: the account and the account at that source (the source entry is counted apart).
pub const LOGIN_ENTRIES_NEEDED: usize = 2;


/// The two slots of a running flow: the global one (the Zitadel pool) and the per-source one, released together when the flow ends.
pub struct Admitted {
    pub permit: OwnedSemaphorePermit,
    pub slot: ConnectionGuard,
}


/// The request of one flow, already off the wire.
pub struct FlowRequest {
    pub username: String,
    pub password: SecretString,
    pub code: Option<SecretString>,
    pub source: String,
}


pub fn zitadel_active(app: &ApiState) -> bool {
    app.oidc.load().as_ref().is_some_and(|runtime| runtime.zitadel.is_some())
}


/// With `zitadel_login` set, the local login routes (passkeys, the hosted OIDC start) answer 401 before they read anything.
pub fn ensure_local_login(app: &ApiState) -> Result<(), ApiError> {
    if zitadel_active(app) {
        Err(ApiError::Unauthorized)
    } else {
        Ok(())
    }
}


/// `^[a-z0-9][a-z0-9._-]{0,63}$`, no `@`: the username is a local part only.
pub fn valid_username(name: &str) -> bool {
    (1..=USERNAME_MAX_BYTES).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-'))
}


/// A host name made of lowercase labels.
pub fn valid_domain(domain: &str) -> bool {
    (1..=DOMAIN_MAX_BYTES).contains(&domain.len())
        && !domain.starts_with(['.', '-'])
        && domain
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-'))
}


/// The Zitadel login name: the username and the tenant organisation's primary domain.
pub fn login_name(zitadel: &ZitadelRuntime, username: &str) -> String {
    zitadel
        .config
        .login_domain
        .as_deref()
        .map_or_else(|| username.to_owned(), |domain| format!("{username}@{domain}"))
}


/// The audit reason of a provider error, and whether it says the provider (not the user) failed.
pub fn classify_error(error: ZitadelError) -> (&'static str, bool) {
    match error {
        ZitadelError::Refused | ZitadelError::UnknownUser | ZitadelError::PasswordWrong | ZitadelError::SecondFactorWrong => (REASON_REFUSED, false),
        ZitadelError::FactorMissing => (REASON_FACTOR_MISSING, false),
        ZitadelError::WrongOrganisation => (REASON_WRONG_ORGANISATION, false),
        _ => (REASON_PROVIDER_UNAVAILABLE, true),
    }
}


/// Counts and logs only the change of state: down after up, and up after down.
pub fn note_provider(app: &ApiState, up: bool) {
    let was_down = app.zitadel_down.swap(!up, Ordering::SeqCst);
    if !up && !was_down {
        let outages = app.zitadel_outages.fetch_add(1, Ordering::SeqCst) + 1;
        tracing::warn!(outages, "identity provider unavailable");
    } else if up && was_down {
        tracing::info!("identity provider reachable again");
    }
}


pub fn provider_refusal(app: &ApiState, request_id: &str, source: &str, error: ZitadelError) -> ApiError {
    let (reason, down) = classify_error(error);
    note_provider(app, !down);
    if down {
        refusal(app, request_id, source, reason, Outcome::Failure, ApiError::ProviderUnavailable)
    } else {
        refusal(app, request_id, source, reason, Outcome::Denied, ApiError::InvalidCredentials)
    }
}


/// Anything but an internal failure or a full pool is the one 401 of a refused login, whatever core-auth called it.
pub fn uniform_denial(error: ApiError) -> ApiError {
    match error {
        ApiError::Internal | ApiError::TooManyRequests => error,
        _ => ApiError::InvalidCredentials,
    }
}


/// Takes the per-source slot, then a Zitadel pool permit, never queueing: a full pool is a counted 429 before any Zitadel call.
pub fn admit_zitadel(app: &ApiState, request_id: &str, peer: IpAddr, source: &str) -> Result<Admitted, ApiError> {
    admit_connection(&app.zitadel_sources, peer, ZITADEL_LOGINS_PER_SOURCE)
        .and_then(|slot| {
            app.zitadel_pool
                .permits
                .clone()
                .try_acquire_owned()
                .inspect_err(|error| tracing::debug!(%error, "zitadel login pool full"))
                .ok()
                .map(|permit| Admitted { permit, slot })
        })
        .ok_or_else(|| {
            let refused = app.zitadel_refused.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            if refused.is_power_of_two() {
                tracing::warn!(refused, "zitadel login pool full, login refused");
            }
            refusal(app, request_id, source, REASON_BUSY, Outcome::Denied, ApiError::TooManyRequests)
        })
}


/// The checks of the request that need no Zitadel call: a bad username or a missing code is the one 401, counted.
pub fn checked_credentials(app: &ApiState, request_id: &str, request: &FlowRequest) -> Result<(String, SecretString), ApiError> {
    let name = request.username.to_ascii_lowercase();
    match (valid_username(&name), request.code.as_ref()) {
        (true, Some(code)) => Ok((name, code.clone())),
        (false, _) => Err(refusal(
            app,
            request_id,
            &request.source,
            REASON_BAD_USERNAME,
            Outcome::Denied,
            ApiError::InvalidCredentials,
        )),
        (true, None) => Err(refusal(
            app,
            request_id,
            &request.source,
            REASON_NO_CODE,
            Outcome::Denied,
            ApiError::InvalidCredentials,
        )),
    }
}


pub fn exchange_refusal(app: &ApiState, request_id: &str, source: &str, denial: OidcDenial) -> ApiError {
    if denial == OidcDenial::Provider {
        note_provider(app, false);
        refusal(
            app,
            request_id,
            source,
            REASON_PROVIDER_UNAVAILABLE,
            Outcome::Failure,
            ApiError::ProviderUnavailable,
        )
    } else {
        deny(app, request_id, source, denial)
    }
}


/// One whole login on a blocking thread: the authorize request, the session, the callback, the code exchange and the settlement; the session is deleted when this returns.
pub fn attempt(
    app: &ApiState,
    runtime: &OidcRuntime,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    request: &FlowRequest,
) -> Result<SecretString, ApiError> {
    let source = request.source.as_str();
    let (name, code) = checked_credentials(app, request_id, request)?;
    let generation = app.identity.load().generation;
    store_pending(app, runtime, request_id, source, generation, PendingMap::new())?;
    let started = (app.clock)();
    let mut fresh = PendingMap::new();
    let opened = open_auth_request(zitadel, &oidc_context(runtime), &mut fresh, started, (app.random, source))
        .map_err(|error| provider_refusal(app, request_id, source, error))?;
    store_pending(app, runtime, request_id, source, generation, fresh)?;
    let outcome = proceed(app, runtime, zitadel, request_id, (request, &opened, &name, &code));
    discard_pending(runtime, &opened.state);
    outcome
}


/// A pending login that was not taken (any refusal after it was stored) goes at once, so refusals never fill the per-source cap.
pub fn discard_pending(runtime: &OidcRuntime, state: &str) {
    let key = hash_token(state);
    runtime.pending.lock().unwrap_or_else(PoisonError::into_inner).remove(&key);
    runtime.generations.lock().unwrap_or_else(PoisonError::into_inner).remove(&key);
}


/// The counter of one account at one source: a wrong password counts here and under the source, never under the global account.
pub fn pair_key(name: &str, source: &str) -> String {
    format!("{}|{source}", account_key(name))
}


pub fn needed_login_room(auth: &AuthState, source: &str) -> usize {
    LOGIN_ENTRIES_NEEDED + usize::from(!auth.attempts.contains_key(&source_key(source)))
}


/// Whether the account is locked globally (password right, second factor failed too often) or at this source (too many wrong passwords).
pub fn account_locked(app: &ApiState, name: &str, source: &str) -> bool {
    let now = (app.clock)();
    let auth = lock_auth(app);
    locked_until(&auth.attempts, &account_key(name), now).is_some() || locked_until(&auth.attempts, &pair_key(name, source), now).is_some()
}


/// One failure under `key`, only while the table has room; a failure that starts a lockout is audited, and logged without the name.
pub fn count_account_failure(app: &ApiState, request_id: &str, source: &str, key: &str) {
    if lock_account(app, request_id, source, key).is_some() {
        note_lockout(SCOPE_ACCOUNT, source);
    }
}


/// One failure under `key` under the auth lock; the lock expiry only when the key was free before it.
pub fn lock_account(app: &ApiState, request_id: &str, source: &str, key: &str) -> Option<OffsetDateTime> {
    let now = (app.clock)();
    let mut auth = lock_auth(app);
    if check_room(app, &mut auth, source, needed_login_room).is_ok() {
        let inputs = auth_inputs(app);
        let context = auth_context(app, request_id, &app.verify, &inputs);
        let was_free = locked_until(&auth.attempts, key, now).is_none();
        record_failure(&mut auth.attempts, key, ACCOUNT_MAX_FAILURES, now)
            .inspect(|until| {
                log_lockout(&context, now, ANONYMOUS_ACTOR, (source, SCOPE_ACCOUNT), (*until, false))
                    .inspect_err(|error| tracing::error!(%error, "lockout audit record failed"))
                    .ok();
            })
            .filter(|_| was_free)
    } else {
        None
    }
}


pub fn clear_account_failures(app: &ApiState, name: &str, source: &str) {
    let mut auth = lock_auth(app);
    clear_failures(&mut auth.attempts, &account_key(name));
    clear_failures(&mut auth.attempts, &pair_key(name, source));
}


/// A decoy that did not fail on its password means the deployment lost it: counted, and warned at powers of two.
pub fn note_decoy(app: &ApiState, observed: ZitadelError) {
    if observed != ZitadelError::PasswordWrong {
        let misses = app.zitadel_decoy_misses.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if misses.is_power_of_two() {
            tracing::warn!(misses, "zitadel decoy user did not fail on its password");
        }
    }
}


/// An unknown or inactive user costs no hash at Zitadel: the same password is checked against the decoy, so the reply takes one hash like any other.
pub fn after_decoy(app: &ApiState, zitadel: &ZitadelRuntime, credentials: &Credentials) -> ZitadelError {
    let observed = decoy_check(zitadel, &login_name(zitadel, &zitadel.config.decoy_user), credentials);
    note_decoy(app, observed);
    if classify_error(observed).1 {
        observed
    } else {
        ZitadelError::UnknownUser
    }
}


/// A refusal that ran a password hash gets one cheap lookup of an unknown user, so it takes the time of the decoy path: one lookup and one hash.
pub fn balance_lookup(zitadel: &ZitadelRuntime) {
    let absent = login_name(zitadel, &format!("{}{BALANCE_SUFFIX}", zitadel.config.decoy_user));
    let password = SecretString::from(BALANCE_PASSWORD.to_owned());
    let code = SecretString::from(REFUSED_CODE.to_owned());
    let credentials = Credentials {
        username: &absent,
        password: &password,
        code: &code,
    };
    let observed = decoy_check(zitadel, &absent, &credentials);
    tracing::debug!(?observed, "zitadel balance lookup");
}


/// The failure of one check: the decoy for an unknown user, the balance lookup after a hash, the counters by kind (F18), then the reply.
pub fn failed_check(
    app: &ApiState,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    (request, name, credentials, locked): (&FlowRequest, &str, &Credentials, bool),
    error: ZitadelError,
) -> ApiError {
    let source = request.source.as_str();
    let outcome = match error {
        ZitadelError::UnknownUser => after_decoy(app, zitadel, credentials),
        ZitadelError::PasswordWrong | ZitadelError::SecondFactorWrong | ZitadelError::Refused => {
            balance_lookup(zitadel);
            error
        }
        other => other,
    };
    match outcome {
        ZitadelError::UnknownUser | ZitadelError::PasswordWrong | ZitadelError::Refused => {
            count_account_failure(app, request_id, source, &pair_key(name, source));
        }
        ZitadelError::SecondFactorWrong if !locked => count_account_failure(app, request_id, source, &account_key(name)),
        _ => {}
    }
    if locked && !classify_error(outcome).1 {
        note_provider(app, true);
        refusal(app, request_id, source, REASON_LOCKED, Outcome::Denied, ApiError::InvalidCredentials)
    } else {
        provider_refusal(app, request_id, source, outcome)
    }
}


/// The code exchange and the settlement of a granted login; the Zitadel session is kept only once `settle` returned Ok.
pub fn settle_granted(
    app: &ApiState,
    runtime: &OidcRuntime,
    request_id: &str,
    source: &str,
    granted: &mut Granted<'_>,
) -> Result<SecretString, ApiError> {
    let (pending, taken_generation) = take_login(app, runtime, request_id, &granted.callback)?;
    let identity = fetch(runtime, pending, &granted.callback.code).map_err(|denial| exchange_refusal(app, request_id, source, denial))?;
    let binding = (taken_generation, Some(granted.session.id.as_str()));
    let token = settle(app, runtime, request_id, &identity, &granted.callback, binding).map_err(uniform_denial)?;
    granted.session.keep = true;
    Ok(token)
}


pub fn proceed(
    app: &ApiState,
    runtime: &OidcRuntime,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    (request, opened, name, code): (&FlowRequest, &AuthRequest, &str, &SecretString),
) -> Result<SecretString, ApiError> {
    let source = request.source.as_str();
    let started = (app.clock)();
    let locked = account_locked(app, name, source);
    let refused_code = SecretString::from(REFUSED_CODE.to_owned());
    let login = login_name(zitadel, name);
    let credentials = Credentials {
        username: &login,
        password: &request.password,
        code: if locked { &refused_code } else { code },
    };
    let mut granted = zitadel_login(zitadel, &runtime.config, opened, &credentials, (started, source))
        .map_err(|error| failed_check(app, zitadel, request_id, (request, name, &credentials, locked), error))?;
    note_provider(app, true);
    if locked {
        Err(refusal(
            app,
            request_id,
            source,
            REASON_LOCKED,
            Outcome::Denied,
            ApiError::InvalidCredentials,
        ))
    } else {
        let token = settle_granted(app, runtime, request_id, source, &mut granted)?;
        clear_account_failures(app, name, source);
        Ok(token)
    }
}


/// The flow, then the counted failure of a refusal; a provider outage and a full pool count nothing.
pub fn run_flow(
    app: &ApiState,
    runtime: &OidcRuntime,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    request: &FlowRequest,
) -> Result<LoginReply, ApiError> {
    let result = attempt(app, runtime, zitadel, request_id, request);
    if matches!(result, Err(ApiError::InvalidCredentials)) {
        count_callback_failure(app, request_id, &request.source);
    }
    result.map(|token| LoginReply {
        token: token.expose_secret().to_owned(),
        token_type: TOKEN_TYPE.to_owned(),
    })
}


pub fn flow_on_worker(app: &ApiState, runtime: &OidcRuntime, request_id: &str, request: &FlowRequest) -> Result<LoginReply, ApiError> {
    runtime
        .zitadel
        .as_ref()
        .ok_or(ApiError::Unauthorized)
        .and_then(|zitadel| run_flow(app, runtime, zitadel, request_id, request))
}


/// In passkey mode the password route is closed: the one 401, audited `password_disabled`, no Zitadel call.
pub async fn zitadel_login_flow(
    app: &Arc<ApiState>,
    runtime: Arc<OidcRuntime>,
    request_id: &str,
    peer: IpAddr,
    body: LoginBody,
) -> Result<Response, ApiError> {
    if runtime.zitadel.as_ref().is_some_and(|zitadel| zitadel.mode == LoginMode::Passkey) {
        Err(refusal(
            app,
            request_id,
            &rate_key(peer).to_string(),
            REASON_PASSWORD_DISABLED,
            Outcome::Denied,
            ApiError::InvalidCredentials,
        ))
    } else {
        password_login_flow(app, runtime, request_id, peer, body).await
    }
}


/// The whole flow, `Granted` included, runs inside `spawn_blocking`: a slow Zitadel never holds an async worker.
pub async fn password_login_flow(
    app: &Arc<ApiState>,
    runtime: Arc<OidcRuntime>,
    request_id: &str,
    peer: IpAddr,
    body: LoginBody,
) -> Result<Response, ApiError> {
    let source = rate_key(peer);
    let request = FlowRequest {
        username: body.username,
        password: body.password,
        code: body.totp_code,
        source: source.to_string(),
    };
    admit_with_room(app, request_id, &request.source, needed_login_room)?;
    let admitted = admit_zitadel(app, request_id, source, &request.source)?;
    let (worker, id) = (app.clone(), request_id.to_owned());
    spawn_blocking(move || {
        let held = admitted;
        let reply = flow_on_worker(&worker, &runtime, &id, &request);
        drop(held);
        reply
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "zitadel login task failed");
        ApiError::Internal
    })?
    .map(|granted| Json(granted).into_response())
}
