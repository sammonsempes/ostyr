//! `POST /auth/passkey/start` through Zitadel (T1127B1): the caps, the ceremony map, the challenge of a real or a decoy user, the rebuilt options.

use crate::middleware::rate_key;
use crate::model::{
    ApiError, ApiState, Ceremony, LoginReply, OidcRuntime, Opened, Stage, ZitadelFinishBody, ZitadelOptions, ZitadelPublicKey, ZitadelStartBody,
    ZitadelStartReply,
};
use crate::oidc::{admit_with_room, count_callback_failure, oidc_context, refusal, store_pending};
use crate::routes::TOKEN_TYPE;
use crate::zitadel_flow::{
    admit_zitadel, discard_pending, needed_login_room, note_provider, provider_refusal, settle_granted, valid_username, BALANCE_SUFFIX, REASON_BUSY,
    REASON_RELOADED,
};
use crate::zitadel_login::{delete_counted, open_auth_request, AuthRequest, LoginMode, ZitadelError, ZitadelRuntime};
use crate::zitadel_passkey::{is_encoded, parse_assertion, passkey_login, start_passkey_session, PasskeyChallenge, PASSKEY_CEREMONY_SECONDS};
use axum::response::{IntoResponse, Response};
use axum::Json;
use core_audit::model::Outcome;
use core_auth::types::PendingMap;
use data_encoding::BASE64URL_NOPAD;
use secrecy::{ExposeSecret, SecretString};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::task::spawn_blocking;


/// Ceremonies one folded source may hold at once.
pub const PASSKEY_PENDING_PER_SOURCE: usize = 4;


/// Ceremonies in flight in all, reservations included; never evicting.
pub const PASSKEY_PENDING_MAX: usize = 256;


/// The random bytes of a challenge id and of the challenge shown for a decoy that is missing too.
pub const RANDOM_BYTES: usize = 32;


pub const PAIR_BYTES: usize = 64;


/// The encoded length of the challenge Zitadel issues (32 bytes, measured live on v4.20.6); any other length is a bad reply.
pub const CHALLENGE_ENCODED_LEN: usize = 43;


/// No start reply leaves earlier than this after admission, so the categories of user cost the same to the caller.
pub const PASSKEY_START_FLOOR_MILLIS: u64 = 250;


pub const MILLIS_PER_SECOND: u64 = 1_000;


pub const USER_VERIFICATION: &str = "required";


pub const REASON_PENDING_SOURCE_FULL: &str = "pending_source_full";


pub fn lock_ceremonies(app: &ApiState) -> MutexGuard<'_, BTreeMap<String, Ceremony>> {
    app.passkey_ceremonies.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The relying party id, only when this runtime is in passkey mode with a relying party; otherwise the routes are unavailable.
pub fn passkey_rp_id(zitadel: &ZitadelRuntime) -> Result<&str, ApiError> {
    zitadel
        .config
        .rp_id
        .as_deref()
        .filter(|_| zitadel.mode == LoginMode::Passkey && zitadel.rp_origin.is_some())
        .ok_or(ApiError::PasskeysUnavailable)
}


/// The challenge id and the fallback challenge for a missing decoy, from one read of the random source.
pub fn random_texts(app: &ApiState) -> Result<(String, String), ApiError> {
    let mut bytes = [0; PAIR_BYTES];
    (app.random)(&mut bytes)
        .map(|()| {
            let (first, second) = bytes.split_at(RANDOM_BYTES);
            (BASE64URL_NOPAD.encode(first), BASE64URL_NOPAD.encode(second))
        })
        .map_err(|error| {
            tracing::error!(%error, "random source failed");
            ApiError::Internal
        })
}


/// Removes the expired ceremonies and those of a runtime that is not the live one; returns them for deletion.
pub fn take_stale(map: &mut BTreeMap<String, Ceremony>, live: Option<&Arc<OidcRuntime>>, now: OffsetDateTime) -> Vec<Ceremony> {
    let keys: Vec<String> = map
        .iter()
        .filter(|(_, entry)| entry.expires <= now || live.is_none_or(|current| !Arc::ptr_eq(current, &entry.runtime)))
        .map(|(key, _)| key.clone())
        .collect();
    keys.iter().filter_map(|key| map.remove(key)).collect()
}


/// The Zitadel session is deleted with the login client token; a token that cannot be read is counted like a failed delete.
pub fn delete_ceremony_session(runtime: &OidcRuntime, id: &str) {
    runtime.zitadel.iter().for_each(|zitadel| match (zitadel.token)() {
        Ok(token) => delete_counted(zitadel, &token, id),
        Err(error) => {
            let failures = zitadel.delete_failures.fetch_add(1, Ordering::SeqCst) + 1;
            tracing::warn!(%error, failures, "passkey ceremony session not deleted");
        }
    });
}


/// An expired or dropped ceremony: its pending login goes and its Zitadel session is deleted.
pub fn end_ceremony(entry: Ceremony) {
    let Ceremony { runtime, stage, .. } = entry;
    if let Stage::Open(opened) = stage {
        discard_pending(&runtime, &opened.request.state);
        opened
            .challenge
            .iter()
            .for_each(|challenge| delete_ceremony_session(&runtime, &challenge.session.id));
    }
}


pub fn end_all(stale: Vec<Ceremony>) {
    stale.into_iter().for_each(end_ceremony);
}


/// The deletes run on a blocking thread off the request; without a runtime they run inline.
pub fn end_in_background(stale: Vec<Ceremony>) {
    if !stale.is_empty() {
        match Handle::try_current() {
            Ok(handle) => drop(handle.spawn_blocking(move || end_all(stale))),
            Err(error) => {
                tracing::debug!(%error, "no async runtime, ceremonies deleted inline");
                end_all(stale);
            }
        }
    }
}


/// An expired ceremony that was opened and never finished counts one `source:` failure (R6); then every stale one is deleted off the request.
pub fn expire_stale(app: &ApiState, request_id: &str, stale: Vec<Ceremony>, now: OffsetDateTime) {
    stale
        .iter()
        .filter(|entry| entry.expires <= now && matches!(entry.stage, Stage::Open(_)))
        .for_each(|entry| count_callback_failure(app, request_id, &entry.source));
    end_in_background(stale);
}


/// A refused start for a full map: counted, warned at powers of two, audited, before any Zitadel call.
pub fn refuse_cap(app: &ApiState, request_id: &str, source: &str, per_source: bool) -> ApiError {
    let (counter, reason, error) = if per_source {
        (&app.ceremony_source_refused, REASON_PENDING_SOURCE_FULL, ApiError::TooManyRequests)
    } else {
        (&app.ceremony_refused, REASON_BUSY, ApiError::Busy)
    };
    let count = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if count.is_power_of_two() {
        tracing::warn!(count, reason, "passkey ceremony cap reached");
    }
    refusal(app, request_id, source, reason, Outcome::Denied, error)
}


/// Sleeps out what is left of the floor since `started`; a start whose calls took longer replies at once.
pub fn hold_to_floor(_runtime: &OidcRuntime, started: Instant) {
    Duration::from_millis(PASSKEY_START_FLOOR_MILLIS)
        .checked_sub(started.elapsed())
        .iter()
        .for_each(|left| std::thread::sleep(*left));
}


/// Under the map lock: drops the stale entries, checks both caps and takes the reservation, so concurrent starts cannot pass the global cap.
pub fn reserve(
    app: &ApiState,
    runtime: &Arc<OidcRuntime>,
    request_id: &str,
    (source, id): (&str, &str),
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let live = app.oidc.load_full();
    let (verdict, stale) = {
        let mut map = lock_ceremonies(app);
        let stale = take_stale(&mut map, live.as_ref(), now);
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


/// A decoy that is missing or has no passkey means the deployment lost it: counted, and warned at powers of two.
pub fn note_decoy_missing(app: &ApiState) {
    let misses = app.zitadel_decoy_misses.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if misses.is_power_of_two() {
        tracing::warn!(misses, "zitadel passkey decoy user has no usable passkey");
    }
}


/// A challenge of any other length than Zitadel's is refused and its session deleted.
pub fn checked_challenge(zitadel: &ZitadelRuntime, token: &SecretString, found: PasskeyChallenge) -> Result<PasskeyChallenge, ZitadelError> {
    if found.challenge.len() == CHALLENGE_ENCODED_LEN {
        Ok(found)
    } else {
        delete_counted(zitadel, token, &found.session.id);
        Err(ZitadelError::BadReply)
    }
}


/// One failing lookup of a user that does not exist, so a real user's start costs what a decoyed one costs; its result is only logged.
pub fn passkey_balance(zitadel: &ZitadelRuntime, token: &SecretString) {
    let absent = format!("{}{BALANCE_SUFFIX}", zitadel.config.decoy_user);
    let observed = start_passkey_session(zitadel, token, &absent).map(|stray| delete_counted(zitadel, token, &stray.session.id));
    tracing::debug!(?observed, "zitadel passkey balance lookup");
}


pub fn decoy_challenge(app: &ApiState, zitadel: &ZitadelRuntime, token: &SecretString) -> Result<(Option<PasskeyChallenge>, bool), ZitadelError> {
    match start_passkey_session(zitadel, token, &zitadel.config.decoy_user) {
        Ok(found) => checked_challenge(zitadel, token, found).map(|challenge| (Some(challenge), true)),
        Err(ZitadelError::NoUsableUser) => {
            note_decoy_missing(app);
            Ok((None, true))
        }
        Err(other) => Err(other),
    }
}


/// The challenge of the user, else the decoy's; a bad name skips the user call and makes a failing lookup instead. Every path is one lookup that fails and one challenge.
pub fn begin_challenge(
    app: &ApiState,
    zitadel: &ZitadelRuntime,
    (name, valid): (&str, bool),
) -> Result<(Option<PasskeyChallenge>, bool), ZitadelError> {
    let token = (zitadel.token)()?;
    let first = if valid {
        start_passkey_session(zitadel, &token, name)
    } else {
        passkey_balance(zitadel, &token);
        Err(ZitadelError::NoUsableUser)
    };
    match first {
        Ok(found) => {
            passkey_balance(zitadel, &token);
            checked_challenge(zitadel, &token, found).map(|challenge| (Some(challenge), false))
        }
        Err(ZitadelError::NoUsableUser) => decoy_challenge(app, zitadel, &token),
        Err(other) => Err(other),
    }
}


/// The authorize request, stored as a pending login, then the challenge; a failure leaves no pending login.
pub fn open_ceremony(
    app: &ApiState,
    runtime: &OidcRuntime,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    (source, username): (&str, &str),
) -> Result<Opened, ApiError> {
    let name = username.to_ascii_lowercase();
    let valid = valid_username(&name);
    let generation = app.identity.load().generation;
    store_pending(app, runtime, request_id, source, generation, PendingMap::new())?;
    let mut fresh = PendingMap::new();
    let request = open_auth_request(zitadel, &oidc_context(runtime), &mut fresh, (app.clock)(), (app.random, source))
        .map_err(|error| provider_refusal(app, request_id, source, error))?;
    store_pending(app, runtime, request_id, source, generation, fresh)?;
    begin_challenge(app, zitadel, (&name, valid))
        .map(|(challenge, decoy)| Opened {
            challenge,
            request: request.clone(),
            username: valid.then_some(name),
            decoy,
        })
        .map_err(|error| {
            discard_pending(runtime, &request.state);
            provider_refusal(app, request_id, source, error)
        })
}


pub fn start_reply(id: String, challenge: String, rp_id: &str) -> ZitadelStartReply {
    ZitadelStartReply {
        challenge_id: id,
        options: ZitadelOptions {
            public_key: ZitadelPublicKey {
                challenge,
                rp_id: rp_id.to_owned(),
                timeout: PASSKEY_CEREMONY_SECONDS * MILLIS_PER_SECOND,
                user_verification: USER_VERIFICATION.to_owned(),
            },
        },
    }
}


/// Reserve, call Zitadel, then turn the reservation into an open ceremony; a failure frees the reservation.
pub fn run_start(
    app: &ApiState,
    runtime: &Arc<OidcRuntime>,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    (source, rp_id): (&str, &str),
    (username, admitted): (&str, Instant),
) -> Result<ZitadelStartReply, ApiError> {
    let now = (app.clock)();
    let (id, fallback) = random_texts(app)?;
    reserve(app, runtime, request_id, (source, &id), now)?;
    let reached = open_ceremony(app, runtime, zitadel, request_id, (source, username));
    (app.passkey_floor)(runtime, admitted);
    let outcome = reached.map(|opened| {
        let shown = opened.challenge.as_ref().map_or(fallback, |found| found.challenge.clone());
        let entry = Ceremony {
            runtime: runtime.clone(),
            source: source.to_owned(),
            expires: (app.clock)() + Duration::from_secs(PASSKEY_CEREMONY_SECONDS),
            stage: Stage::Open(Box::new(opened)),
        };
        (entry, shown)
    });
    match outcome {
        Ok((entry, shown)) => {
            lock_ceremonies(app).insert(id.clone(), entry);
            note_provider(app, true);
            Ok(start_reply(id, shown, rp_id))
        }
        Err(error) => {
            lock_ceremonies(app).remove(&id);
            Err(error)
        }
    }
}


pub fn start_on_worker(
    app: &ApiState,
    runtime: &Arc<OidcRuntime>,
    request_id: &str,
    places: (&str, &str),
    username: (&str, Instant),
) -> Result<ZitadelStartReply, ApiError> {
    runtime
        .zitadel
        .as_ref()
        .ok_or(ApiError::Unauthorized)
        .and_then(|zitadel| run_start(app, runtime, zitadel, request_id, places, username))
}


/// `POST /auth/passkey/start` with `zitadel_login` set: unavailable unless passkey mode, then the caps, then the whole flow on a blocking thread.
pub async fn zitadel_passkey_start(
    app: &Arc<ApiState>,
    runtime: Arc<OidcRuntime>,
    request_id: &str,
    peer: IpAddr,
    body: &[u8],
) -> Result<Response, ApiError> {
    let rp_id = runtime
        .zitadel
        .as_ref()
        .ok_or(ApiError::PasskeysUnavailable)
        .and_then(passkey_rp_id)?
        .to_owned();
    let parsed: ZitadelStartBody = serde_json::from_slice(body).map_err(|_| ApiError::BadRequest)?;
    let source = rate_key(peer).to_string();
    admit_with_room(app, request_id, &source, needed_login_room)?;
    let admitted = admit_zitadel(app, request_id, rate_key(peer), &source)?;
    let (worker, id) = (app.clone(), request_id.to_owned());
    spawn_blocking(move || {
        let held = admitted;
        let reply = start_on_worker(&worker, &runtime, &id, (&source, &rp_id), (&parsed.username, Instant::now()));
        drop(held);
        reply
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "zitadel passkey start task failed");
        ApiError::Internal
    })?
    .map(|reply| Json(reply).into_response())
}


/// The encoded length of a challenge id (32 random bytes).
pub const ID_ENCODED_LEN: usize = 43;


pub const REASON_ASSERTION_REFUSED: &str = "assertion_refused";


pub const REASON_EXPIRED: &str = "expired";


/// The one 401 of a refused assertion, audited `assertion_refused`; any other error goes through the provider mapping.
pub fn finish_refusal(app: &ApiState, request_id: &str, source: &str, error: ZitadelError) -> ApiError {
    if error == ZitadelError::AssertionRefused {
        note_provider(app, true);
        refusal(
            app,
            request_id,
            source,
            REASON_ASSERTION_REFUSED,
            Outcome::Denied,
            ApiError::InvalidCredentials,
        )
    } else {
        provider_refusal(app, request_id, source, error)
    }
}


/// Single use: under the map lock the entry named by the id is removed first, then the stale ones; an id of the wrong shape names nothing.
pub fn take_entry(app: &ApiState, id: &str, live: Option<&Arc<OidcRuntime>>, now: OffsetDateTime) -> (Option<Ceremony>, Vec<Ceremony>) {
    let mut map = lock_ceremonies(app);
    let taken = is_encoded(id, ID_ENCODED_LEN, ID_ENCODED_LEN).then(|| map.remove(id)).flatten();
    let stale = take_stale(&mut map, live, now);
    (taken, stale)
}


/// Why an entry that was taken cannot be finished: its time ran out, or a reload swapped the runtime it belongs to.
pub fn stale_reason(entry: &Ceremony, live: Option<&Arc<OidcRuntime>>, now: OffsetDateTime) -> Option<&'static str> {
    if entry.expires <= now {
        Some(REASON_EXPIRED)
    } else if live.is_none_or(|current| !Arc::ptr_eq(current, &entry.runtime)) {
        Some(REASON_RELOADED)
    } else {
        None
    }
}


/// The entry of a finish, or the one 401: unknown, expired and reloaded entries all end here, the stale one deleted off the request.
pub fn checked_entry(
    app: &ApiState,
    request_id: &str,
    source: &str,
    (taken, live): (Option<Ceremony>, Option<&Arc<OidcRuntime>>),
    now: OffsetDateTime,
) -> Result<Ceremony, ApiError> {
    let denied = |reason: &str| refusal(app, request_id, source, reason, Outcome::Denied, ApiError::InvalidCredentials);
    match taken {
        None => Err(denied(REASON_EXPIRED)),
        Some(entry) => match stale_reason(&entry, live, now) {
            Some(reason) => {
                end_in_background(vec![entry]);
                Err(denied(reason))
            }
            None => Ok(entry),
        },
    }
}


/// The assertion goes to Zitadel on a started challenge; a decoy that accepts it is counted and still refused, and every refusal has deleted the session.
pub fn login_on_challenge(
    app: &ApiState,
    runtime: &OidcRuntime,
    zitadel: &ZitadelRuntime,
    request_id: &str,
    (request, decoy, found, source): (&AuthRequest, bool, PasskeyChallenge, &str),
    response: &RawValue,
) -> Result<SecretString, ApiError> {
    match parse_assertion(response.get().as_bytes()) {
        Ok(assertion) => {
            let started = (app.clock)();
            let mut granted = passkey_login(zitadel, &runtime.config, request, (found, &assertion), (started, source))
                .map_err(|error| finish_refusal(app, request_id, source, error))?;
            note_provider(app, true);
            if decoy {
                note_decoy_missing(app);
                Err(finish_refusal(app, request_id, source, ZitadelError::AssertionRefused))
            } else {
                settle_granted(app, runtime, request_id, source, &mut granted)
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
) -> Result<SecretString, ApiError> {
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


/// The entry's own runtime decides everything from here on, never the live one read again.
pub fn finish_entry(app: &ApiState, request_id: &str, source: &str, entry: Ceremony, response: &RawValue) -> Result<LoginReply, ApiError> {
    let Ceremony { runtime, stage, .. } = entry;
    let zitadel = runtime.zitadel.as_ref().ok_or(ApiError::Unauthorized)?;
    match stage {
        Stage::Reserved => Err(refusal(
            app,
            request_id,
            source,
            REASON_EXPIRED,
            Outcome::Denied,
            ApiError::InvalidCredentials,
        )),
        Stage::Open(opened) => finish_open(app, &runtime, zitadel, request_id, (*opened, source), response).map(|token| LoginReply {
            token: token.expose_secret().to_owned(),
            token_type: TOKEN_TYPE.to_owned(),
        }),
    }
}


/// The whole finish on a blocking thread: stale entries out, this one taken, then the login; a refused finish counts one `source:` failure.
pub fn run_finish(app: &ApiState, request_id: &str, source: &str, (id, response): (&str, &RawValue)) -> Result<LoginReply, ApiError> {
    let now = (app.clock)();
    let live = app.oidc.load_full();
    let (taken, stale) = take_entry(app, id, live.as_ref(), now);
    expire_stale(app, request_id, stale, now);
    let outcome =
        checked_entry(app, request_id, source, (taken, live.as_ref()), now).and_then(|entry| finish_entry(app, request_id, source, entry, response));
    if matches!(outcome, Err(ApiError::InvalidCredentials)) {
        count_callback_failure(app, request_id, source);
    }
    outcome
}


/// `POST /auth/passkey/finish` with `zitadel_login` set: admission first, then the whole flow on a blocking thread holding both slots.
pub async fn zitadel_passkey_finish(
    app: &Arc<ApiState>,
    runtime: &OidcRuntime,
    request_id: &str,
    peer: IpAddr,
    body: &[u8],
) -> Result<Response, ApiError> {
    runtime.zitadel.as_ref().ok_or(ApiError::PasskeysUnavailable).and_then(passkey_rp_id)?;
    let parsed: ZitadelFinishBody = serde_json::from_slice(body).map_err(|_| ApiError::BadRequest)?;
    let source = rate_key(peer).to_string();
    admit_with_room(app, request_id, &source, needed_login_room)?;
    let admitted = admit_zitadel(app, request_id, rate_key(peer), &source)?;
    let (worker, id) = (app.clone(), request_id.to_owned());
    spawn_blocking(move || {
        let held = admitted;
        let reply = run_finish(&worker, &id, &source, (&parsed.challenge_id, &parsed.response));
        drop(held);
        reply
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "zitadel passkey finish task failed");
        ApiError::Internal
    })?
    .map(|reply| Json(reply).into_response())
}
