//! MFA step-up evidence (AC2C): a fresh Zitadel passkey proof bound to one access request, held in memory. No route (AC2F mounts it).

use crate::middleware::admit_step_up;
use crate::model::{ApiState, OidcRuntime};
use crate::oidc::count_callback_failure;
use crate::state::{auth_context, auth_inputs};
use crate::types::{PendingRequestFn, RequestKey, SharedState, StepUpKey};
use crate::zitadel_login::{
    is_digits, parse_reply, require_success, send, verified_since, Call, Factor, SessionGuard, WebAuthnFactor, ZitadelError, ZitadelRuntime,
    ID_MAX_DIGITS, SESSION_READ_LIMITS,
};
use crate::zitadel_passkey::{
    check_client_data, parse_assertion, set_passkey_assertion, start_passkey_session_by_id, PasskeyChallenge, PASSKEY_CEREMONY_SECONDS,
};
use crate::zitadel_passkey_flow::delete_ceremony_session;
use core_audit::model::Outcome;
use core_auth::model::IdpBinding;
use core_auth::service::{record, OIDC_PREFIX};
use openidconnect::http::Method;
use secrecy::SecretString;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::convert::identity;
use std::net::IpAddr;
use std::sync::{Arc, MutexGuard, PoisonError};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use tokio::runtime::Handle;
use tokio::task::spawn_blocking;


/// The ceiling of remote-shell's `mfa_max_age_seconds` (300): a proof is dropped after this, and `check_mfa` stays the authority on the policy value.
pub const STEP_UP_PROOF_SECONDS: i64 = 300;


/// An access request older than this is expired; equal to remote-shell's `REQUEST_LIFETIME_SECONDS`, pinned by a platform test (AC2F).
pub const REQUEST_LIFETIME_SECONDS: i64 = 900;


/// Live proofs one subject may hold: the AC2B pending cap per requester.
pub const MAX_PROOFS_PER_SUBJECT: usize = 8;


pub const MAX_PROOFS: usize = 1_024;


pub const MAX_STEP_UP_CEREMONIES: usize = 256;


/// Live ceremonies one (tenant, subject) may hold: one is needed, the rest absorbs a retried tab.
pub const MAX_CEREMONIES_PER_SUBJECT: usize = 4;


/// Begins plus completes per (tenant, request id), counted before the Zitadel call.
pub const MAX_STEP_UP_ATTEMPTS: u32 = 5;


pub const MAX_TRACKED_REQUESTS: usize = 1_024;


pub const REQUEST_ID_CHARS: usize = 32;


pub const MILLIS_PER_SECOND: u32 = 1_000;


pub const ACTION_STEP_UP: &str = "auth.step_up";


pub const TARGET_PREFIX: &str = "step_up:";


pub const TARGET_INVALID: &str = "step_up:invalid";


pub const REASON_BEGUN: &str = "begun";


pub const REASON_VERIFIED: &str = "verified";


/// Every refusal is one fixed variant; its text is the audit reason. No Zitadel text, assertion byte, challenge or token reaches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StepUpError {
    #[error("step_up_unavailable")]
    StepUpUnavailable,
    #[error("idp_unbound")]
    IdpUnbound,
    #[error("reloaded")]
    Reloaded,
    #[error("other_tenant")]
    OtherTenant,
    #[error("bad_request_id")]
    BadRequestId,
    #[error("no_pending_request")]
    NoPendingRequest,
    #[error("request_expired")]
    RequestExpired,
    #[error("too_many_attempts")]
    TooManyAttempts,
    #[error("busy")]
    Busy,
    #[error("too_many_ceremonies")]
    TooManyCeremonies,
    #[error("provider_unavailable")]
    ProviderUnavailable,
    #[error("ceremony_missing")]
    CeremonyMissing,
    #[error("ceremony_expired")]
    CeremonyExpired,
    #[error("assertion_refused")]
    AssertionRefused,
    #[error("other_subject")]
    OtherSubject,
    #[error("proofs_full")]
    ProofsFull,
    #[error("internal")]
    Internal,
}


impl From<ZitadelError> for StepUpError {
    fn from(error: ZitadelError) -> Self {
        match error {
            ZitadelError::AssertionRefused | ZitadelError::FactorMissing => Self::AssertionRefused,
            ZitadelError::NoUsableUser => Self::StepUpUnavailable,
            _ => Self::ProviderUnavailable,
        }
    }
}


/// Who asks: the tenant and user of the session and its Zitadel binding, read by the caller from its own session.
#[derive(Debug, Clone)]
pub struct StepUpCaller {
    pub tenant: String,
    pub user: String,
    pub binding: Option<IdpBinding>,
}


/// The HTTP request the step-up rides on: its id and source for the audit and the failure count, and its folded peer.
#[derive(Debug, Clone)]
pub struct StepUpOrigin {
    pub request_id: String,
    pub peer: IpAddr,
    pub source: String,
}


/// The access request row as AC2B reads it: its requester, creation time and whether it is still pending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRequest {
    pub requester: String,
    pub created_at: i64,
    pub pending: bool,
}


/// The AC2B request a step-up is for, and the platform's read of its row (`read_request`, not consumed).
#[derive(Clone)]
pub struct StepUpTarget {
    pub request_id: String,
    pub pending: PendingRequestFn,
}


/// What the browser needs to answer: the challenge and relying party; never a credential id.
pub struct StepUpChallenge {
    pub request_id: String,
    pub challenge: String,
    pub rp_id: String,
    pub timeout_millis: u32,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpProof {
    pub request_id: String,
    pub tenant: String,
    pub subject: String,
    pub verified_at: i64,
}


/// A started step-up held server side; the browser never sees the session.
pub struct StepUpCeremony {
    pub runtime: Arc<OidcRuntime>,
    pub challenge: PasskeyChallenge,
    pub started: OffsetDateTime,
    pub expires: OffsetDateTime,
}


#[derive(Debug, Clone, Copy)]
pub struct AttemptCount {
    pub count: u32,
    pub first: OffsetDateTime,
}


/// The three tables behind one lock, never held across a call to Zitadel.
#[derive(Default)]
pub struct StepUpTables {
    pub ceremonies: BTreeMap<StepUpKey, StepUpCeremony>,
    pub proofs: BTreeMap<StepUpKey, StepUpProof>,
    pub attempts: BTreeMap<RequestKey, AttemptCount>,
}


#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepUpUser {
    pub id: Option<String>,
    pub organization_id: Option<String>,
}


#[derive(Debug, Default, Deserialize)]
pub struct StepUpFactors {
    pub user: Option<StepUpUser>,
    #[serde(rename = "webAuthN")]
    pub web_authn: Option<WebAuthnFactor>,
}


#[derive(Debug, Default, Deserialize)]
pub struct StepUpSession {
    #[serde(default)]
    pub factors: StepUpFactors,
}


#[derive(Debug, Deserialize)]
pub struct StepUpRead {
    pub session: StepUpSession,
}


pub fn lock_tables(app: &ApiState) -> MutexGuard<'_, StepUpTables> {
    app.step_up.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn valid_request_id(text: &str) -> bool {
    text.len() == REQUEST_ID_CHARS && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// The audit target: the request id only when it is the AC2B grammar, never raw text.
pub fn target_of(request_id: &str) -> String {
    if valid_request_id(request_id) {
        format!("{TARGET_PREFIX}{request_id}")
    } else {
        TARGET_INVALID.to_owned()
    }
}


pub fn key_of(caller: &StepUpCaller, request_id: &str) -> StepUpKey {
    (caller.tenant.clone(), caller.user.clone(), request_id.to_owned())
}


/// The passkey party of a runtime in passkey mode: the Zitadel runtime, relying party id and origin; anything else is unavailable.
pub fn zitadel_of(runtime: &OidcRuntime) -> Result<(&ZitadelRuntime, &str, &str), StepUpError> {
    runtime
        .zitadel
        .as_ref()
        .and_then(|zitadel| {
            let party = zitadel.rp_origin.as_deref().zip(zitadel.config.rp_id.as_deref());
            party
                .filter(|_| zitadel.mode == crate::zitadel_login::LoginMode::Passkey)
                .map(|(origin, rp_id)| (zitadel, rp_id, origin))
        })
        .ok_or(StepUpError::StepUpUnavailable)
}


/// The checks that need no I/O: grammar, tenant, passkey mode, the Zitadel binding and its subject.
pub fn prepare(app: &ApiState, caller: &StepUpCaller, request_id: &str) -> Result<(Arc<OidcRuntime>, IdpBinding), StepUpError> {
    valid_request_id(request_id).then_some(()).ok_or(StepUpError::BadRequestId)?;
    (app.identity.load().tenant == caller.tenant)
        .then_some(())
        .ok_or(StepUpError::OtherTenant)?;
    let runtime = app.oidc.load_full().ok_or(StepUpError::StepUpUnavailable)?;
    let (zitadel, _, _) = zitadel_of(&runtime)?;
    let binding = caller.binding.clone().ok_or(StepUpError::IdpUnbound)?;
    (binding.runtime_fingerprint == zitadel.fingerprint)
        .then_some(())
        .ok_or(StepUpError::Reloaded)?;
    is_digits(&binding.subject, ID_MAX_DIGITS).then_some(()).ok_or(StepUpError::IdpUnbound)?;
    (caller.user == format!("{OIDC_PREFIX}{}", binding.subject))
        .then_some(())
        .ok_or(StepUpError::OtherSubject)?;
    Ok((runtime, binding))
}


/// The AC2B row must exist, be pending, belong to the caller and be unexpired; a stranger's or missing id is one refusal.
pub fn check_row(target: &StepUpTarget, caller: &StepUpCaller, now: OffsetDateTime) -> Result<(), StepUpError> {
    let row = (target.pending)(&caller.tenant, &target.request_id)?
        .filter(|found| found.pending && found.requester == caller.user)
        .ok_or(StepUpError::NoPendingRequest)?;
    now.unix_timestamp()
        .checked_sub(row.created_at)
        .filter(|age| *age < REQUEST_LIFETIME_SECONDS)
        .map(|_age| ())
        .ok_or(StepUpError::RequestExpired)
}


/// One more attempt on this request; expired windows go first and a full table refuses new requests only.
pub fn count_attempt(tables: &mut StepUpTables, key: &RequestKey, now: OffsetDateTime) -> Result<(), StepUpError> {
    tables
        .attempts
        .retain(|_, held| now - held.first < Duration::seconds(REQUEST_LIFETIME_SECONDS));
    let known = tables.attempts.len();
    match tables.attempts.get_mut(key) {
        Some(held) if held.count >= MAX_STEP_UP_ATTEMPTS => Err(StepUpError::TooManyAttempts),
        Some(held) => {
            held.count = held.count.saturating_add(1);
            Ok(())
        }
        None if known >= MAX_TRACKED_REQUESTS => Err(StepUpError::Busy),
        None => {
            tables.attempts.insert(key.clone(), AttemptCount { count: 1, first: now });
            Ok(())
        }
    }
}


/// Deletes the Zitadel sessions of ceremonies that left the table, each with its own runtime, inline.
pub fn end_ceremonies_inline(ended: Vec<StepUpCeremony>) {
    ended
        .iter()
        .for_each(|ceremony| delete_ceremony_session(&ceremony.runtime, &ceremony.challenge.session.id));
}


/// The deletes run on their own blocking thread, holding no login-pool permit; without a runtime they run inline.
pub fn end_ceremonies(ended: Vec<StepUpCeremony>) {
    if !ended.is_empty() {
        match Handle::try_current() {
            Ok(handle) => drop(handle.spawn_blocking(move || end_ceremonies_inline(ended))),
            Err(error) => {
                tracing::debug!(%error, "no async runtime, step-up sessions deleted inline");
                end_ceremonies_inline(ended);
            }
        }
    }
}


/// Ceremonies past their life or of a runtime that is not the live one, removed under the lock and returned for deletion.
pub fn take_stale(tables: &mut StepUpTables, live: Option<&Arc<OidcRuntime>>, now: OffsetDateTime) -> Vec<StepUpCeremony> {
    let keys: Vec<StepUpKey> = tables
        .ceremonies
        .iter()
        .filter(|(_, held)| held.expires <= now || live.is_none_or(|current| !Arc::ptr_eq(current, &held.runtime)))
        .map(|(key, _)| key.clone())
        .collect();
    keys.iter().filter_map(|key| tables.ceremonies.remove(key)).collect()
}


/// Whether the subject of `key` can hold one more ceremony: the others it holds, the one `key` replaces not counted.
pub fn subject_has_room(tables: &StepUpTables, key: &StepUpKey) -> bool {
    let held = tables
        .ceremonies
        .keys()
        .filter(|other| other.0 == key.0 && other.1 == key.1 && other.2 != key.2)
        .count();
    held < MAX_CEREMONIES_PER_SUBJECT
}


/// The per-subject cap checked before any Zitadel call, after stale ceremonies left; the stale ones are returned for deletion.
pub fn check_subject_room(
    tables: &mut StepUpTables,
    key: &StepUpKey,
    live: Option<&Arc<OidcRuntime>>,
    now: OffsetDateTime,
) -> (Result<(), StepUpError>, Vec<StepUpCeremony>) {
    let ended = take_stale(tables, live, now);
    (subject_has_room(tables, key).then_some(()).ok_or(StepUpError::TooManyCeremonies), ended)
}


/// Stores a new ceremony, replacing the one of the same key; the ones to delete (stale, replaced, or the refused new one) are returned.
pub fn store_ceremony(
    tables: &mut StepUpTables,
    (key, ceremony): (StepUpKey, StepUpCeremony),
    live: Option<&Arc<OidcRuntime>>,
    now: OffsetDateTime,
) -> (Result<(), StepUpError>, Vec<StepUpCeremony>) {
    let mut ended = take_stale(tables, live, now);
    if !subject_has_room(tables, &key) {
        ended.push(ceremony);
        (Err(StepUpError::TooManyCeremonies), ended)
    } else if tables.ceremonies.len() >= MAX_STEP_UP_CEREMONIES && !tables.ceremonies.contains_key(&key) {
        ended.push(ceremony);
        (Err(StepUpError::Busy), ended)
    } else {
        ended.extend(tables.ceremonies.insert(key, ceremony));
        (Ok(()), ended)
    }
}


/// Removes the named ceremony first (single use), then classifies it; a refused one is returned for deletion.
pub fn take_ceremony(
    tables: &mut StepUpTables,
    key: &StepUpKey,
    live: Option<&Arc<OidcRuntime>>,
    now: OffsetDateTime,
) -> (Result<StepUpCeremony, StepUpError>, Vec<StepUpCeremony>) {
    let taken = tables.ceremonies.remove(key);
    let mut ended = take_stale(tables, live, now);
    match taken {
        None => (Err(StepUpError::CeremonyMissing), ended),
        Some(held) if held.expires <= now => {
            ended.push(held);
            (Err(StepUpError::CeremonyExpired), ended)
        }
        Some(held) if live.is_none_or(|current| !Arc::ptr_eq(current, &held.runtime)) => {
            ended.push(held);
            (Err(StepUpError::Reloaded), ended)
        }
        Some(held) => (Ok(held), ended),
    }
}


/// The proof is alive for `STEP_UP_PROOF_SECONDS` after it was verified.
pub fn alive(proof: &StepUpProof, now: i64) -> bool {
    now.checked_sub(proof.verified_at).is_some_and(|age| age <= STEP_UP_PROOF_SECONDS)
}


/// Stores one proof per key, a newer one replacing the older; only expired proofs are dropped, never a live one of another subject.
pub fn store_proof(tables: &mut StepUpTables, key: StepUpKey, proof: StepUpProof, now: i64) -> Result<(), StepUpError> {
    tables.proofs.retain(|_, held| alive(held, now));
    let subject_held = tables
        .proofs
        .keys()
        .filter(|(tenant, subject, _)| *tenant == key.0 && *subject == key.1)
        .count();
    let full = subject_held >= MAX_PROOFS_PER_SUBJECT || tables.proofs.len() >= MAX_PROOFS;
    if full && !tables.proofs.contains_key(&key) {
        Err(StepUpError::ProofsFull)
    } else {
        tables.proofs.insert(key, proof);
        Ok(())
    }
}


/// The proof of this (tenant, subject, request id), readable until it expires; an expired one is dropped on this read.
pub fn proof_at(tables: &mut StepUpTables, key: &StepUpKey, now: i64) -> Option<StepUpProof> {
    tables.proofs.retain(|_, held| alive(held, now));
    tables.proofs.get(key).cloned()
}


/// A proof whose audit record could not be written is dropped: no evidence without its record.
pub fn remove_proof(app: &ApiState, key: &StepUpKey) {
    lock_tables(app).proofs.remove(key);
}


/// Drops every proof of a user: none outlives his logout or the loss of his roles.
pub fn drop_proofs(app: &ApiState, tenant: &str, user: &str) {
    lock_tables(app)
        .proofs
        .retain(|(owner, subject, _), _| owner != tenant || subject != user);
}


/// The evidence for one open: nothing unless this caller completed a step-up for this request; the login-time `amr` is never a proof.
pub fn mfa_proof_of(app: &ApiState, caller: &StepUpCaller, request_id: &str) -> Option<StepUpProof> {
    let now = (app.clock)().unix_timestamp();
    proof_at(&mut lock_tables(app), &key_of(caller, request_id), now)
}


/// The session read after the assertion: a user-verified WebAuthn factor set in this ceremony, by the bound user of the tenant organisation.
pub fn check_confirmed(read: StepUpRead, (subject, organisation): (&str, &str), started: OffsetDateTime) -> Result<(), StepUpError> {
    let factors = read.session.factors;
    let user_verified = factors.web_authn.as_ref().and_then(|found| found.user_verified);
    let stamped = factors.web_authn.map(|found| Factor {
        verified_at: found.verified_at,
        organization_id: None,
    });
    verified_since(stamped.as_ref(), started)?;
    let (user_id, user_organisation) = factors.user.map_or((None, None), |user| (user.id, user.organization_id));
    if user_verified != Some(true) {
        Err(StepUpError::AssertionRefused)
    } else if user_id.as_deref() == Some(subject) && user_organisation.as_deref() == Some(organisation) {
        Ok(())
    } else {
        Err(StepUpError::OtherSubject)
    }
}


pub fn read_confirmed(
    zitadel: &ZitadelRuntime,
    token: &SecretString,
    session_id: &str,
    (subject, started): (&str, OffsetDateTime),
) -> Result<(), StepUpError> {
    let call = Call {
        method: Method::GET,
        url: format!("{}/v2/sessions/{session_id}", zitadel.origin),
        token: Some(token),
        body: Vec::new(),
    };
    let read: StepUpRead = parse_reply(&require_success(send(zitadel, SESSION_READ_LIMITS, call)?)?)?;
    check_confirmed(read, (subject, &zitadel.config.organisation_id), started)
}


pub fn audit_step_up(
    app: &ApiState,
    (caller, origin): (&StepUpCaller, &StepUpOrigin),
    (request_id, done): (&str, &str),
    result: Result<(), StepUpError>,
) -> Result<(), StepUpError> {
    let inputs = auth_inputs(app);
    let context = auth_context(app, &origin.request_id, &app.verify, &inputs);
    let (reason, outcome) = result.map_or_else(|error| (error.to_string(), Outcome::Denied), |()| (done.to_owned(), Outcome::Success));
    let parameters = [("reason", reason), ("source", origin.source.clone())];
    record(
        &context,
        (app.clock)(),
        &caller.user,
        ACTION_STEP_UP,
        &target_of(request_id),
        outcome,
        &parameters,
    )
    .map_err(|error| {
        tracing::error!(%error, "step-up audit record failed");
        StepUpError::Internal
    })
}


/// The blocking half of a begin: the row, the attempt count, the Zitadel challenge, the ceremony in the table.
pub fn run_begin(
    app: &ApiState,
    (runtime, binding): (Arc<OidcRuntime>, IdpBinding),
    (caller, target): (&StepUpCaller, &StepUpTarget),
) -> Result<StepUpChallenge, StepUpError> {
    let (zitadel, rp_id, _) = zitadel_of(&runtime)?;
    let now = (app.clock)();
    check_row(target, caller, now)?;
    let key = key_of(caller, &target.request_id);
    let (room, stale) = check_subject_room(&mut lock_tables(app), &key, app.oidc.load_full().as_ref(), now);
    end_ceremonies(stale);
    room?;
    count_attempt(&mut lock_tables(app), &(caller.tenant.clone(), target.request_id.clone()), now)?;
    let token = (zitadel.token)()?;
    let challenge = start_passkey_session_by_id(zitadel, &token, &binding.subject)?;
    let reply = StepUpChallenge {
        request_id: target.request_id.clone(),
        challenge: challenge.challenge.clone(),
        rp_id: rp_id.to_owned(),
        timeout_millis: u32::try_from(PASSKEY_CEREMONY_SECONDS)
            .unwrap_or(u32::MAX)
            .saturating_mul(MILLIS_PER_SECOND),
    };
    let ceremony = StepUpCeremony {
        runtime: runtime.clone(),
        challenge,
        started: now,
        expires: now + Duration::seconds(i64::try_from(PASSKEY_CEREMONY_SECONDS).unwrap_or(i64::MAX)),
    };
    let live = app.oidc.load_full();
    let (stored, ended) = store_ceremony(&mut lock_tables(app), (key, ceremony), live.as_ref(), now);
    end_ceremonies(ended);
    stored.map(|()| reply)
}


/// A refused completion that proves a bad assertion counts one `source:` failure, like the passkey finish; an outage or a full pool counts nothing.
pub fn counts_as_failure(error: StepUpError) -> bool {
    matches!(
        error,
        StepUpError::AssertionRefused | StepUpError::OtherSubject | StepUpError::CeremonyMissing | StepUpError::CeremonyExpired
    )
}


/// The blocking half of a complete, in the order: row, attempt, ceremony taken, guard, assertion shape and client data, PATCH, session read, row again, proof.
pub fn run_complete(
    app: &ApiState,
    (runtime, binding): (Arc<OidcRuntime>, IdpBinding),
    (caller, target): (&StepUpCaller, &StepUpTarget),
    body: &[u8],
) -> Result<StepUpProof, StepUpError> {
    let (zitadel, rp_id, rp_origin) = zitadel_of(&runtime)?;
    let now = (app.clock)();
    check_row(target, caller, now)?;
    count_attempt(&mut lock_tables(app), &(caller.tenant.clone(), target.request_id.clone()), now)?;
    let live = app.oidc.load_full();
    let (taken, ended) = take_ceremony(&mut lock_tables(app), &key_of(caller, &target.request_id), live.as_ref(), now);
    end_ceremonies(ended);
    let ceremony = taken?;
    let token = (zitadel.token)()?;
    let guard = SessionGuard {
        runtime: zitadel,
        token: token.clone(),
        id: ceremony.challenge.session.id.clone(),
        keep: false,
    };
    let assertion = parse_assertion(body)?;
    check_client_data(&assertion, &ceremony.challenge.challenge, (rp_id, rp_origin))?;
    set_passkey_assertion(zitadel, &token, &ceremony.challenge.session, &assertion)?;
    read_confirmed(zitadel, &token, &guard.id, (&binding.subject, ceremony.started))?;
    let verified = (app.clock)();
    check_row(target, caller, verified)?;
    let proof = StepUpProof {
        request_id: target.request_id.clone(),
        tenant: caller.tenant.clone(),
        subject: caller.user.clone(),
        verified_at: verified.unix_timestamp(),
    };
    store_proof(
        &mut lock_tables(app),
        key_of(caller, &target.request_id),
        proof.clone(),
        verified.unix_timestamp(),
    )?;
    Ok(proof)
}


/// A panicked or cancelled blocking worker is a fixed internal refusal, never the payload.
pub fn join_failure(_error: tokio::task::JoinError) -> StepUpError {
    tracing::error!("step-up worker failed");
    StepUpError::Internal
}


/// Begins a step-up for one pending request of the caller: a new Zitadel passkey session for the caller's own user id, the challenge for the browser.
pub async fn begin_step_up(
    app: &SharedState,
    parties: (&StepUpCaller, &StepUpOrigin),
    target: &StepUpTarget,
) -> Result<StepUpChallenge, StepUpError> {
    let outcome = begun(app, parties.0, target).await;
    let written = audit_step_up(
        app,
        parties,
        (&target.request_id, REASON_BEGUN),
        outcome.as_ref().map(|_| ()).map_err(|error| *error),
    );
    outcome.and_then(|value| written.map(|()| value))
}


pub async fn begun(app: &SharedState, caller: &StepUpCaller, target: &StepUpTarget) -> Result<StepUpChallenge, StepUpError> {
    let prepared = prepare(app, caller, &target.request_id)?;
    let admitted = admit_step_up(app, &caller.user).ok_or(StepUpError::Busy)?;
    let (worker, owner, wanted) = (app.clone(), caller.clone(), target.clone());
    spawn_blocking(move || {
        let _held = admitted;
        run_begin(&worker, prepared, (&owner, &wanted))
    })
    .await
    .map_err(join_failure)
    .and_then(identity)
}


/// Completes a step-up with the browser's assertion bytes (bounded before any decode); the proof is stored only for the caller's own user.
pub async fn complete_step_up(
    app: &SharedState,
    parties: (&StepUpCaller, &StepUpOrigin),
    target: &StepUpTarget,
    body: Vec<u8>,
) -> Result<StepUpProof, StepUpError> {
    let (caller, origin) = parties;
    let outcome = completed(app, caller, target, body).await;
    let written = audit_step_up(
        app,
        parties,
        (&target.request_id, REASON_VERIFIED),
        outcome.as_ref().map(|_| ()).map_err(|error| *error),
    );
    outcome
        .as_ref()
        .err()
        .filter(|error| counts_as_failure(**error))
        .iter()
        .for_each(|_| count_callback_failure(app, &origin.request_id, &origin.source));
    outcome
        .as_ref()
        .ok()
        .filter(|_| written.is_err())
        .iter()
        .for_each(|proof| remove_proof(app, &key_of(caller, &proof.request_id)));
    outcome.and_then(|value| written.map(|()| value))
}


pub async fn completed(app: &SharedState, caller: &StepUpCaller, target: &StepUpTarget, body: Vec<u8>) -> Result<StepUpProof, StepUpError> {
    let prepared = prepare(app, caller, &target.request_id)?;
    let admitted = admit_step_up(app, &caller.user).ok_or(StepUpError::Busy)?;
    let (worker, owner, wanted) = (app.clone(), caller.clone(), target.clone());
    spawn_blocking(move || {
        let _held = admitted;
        run_complete(&worker, prepared, (&owner, &wanted), &body)
    })
    .await
    .map_err(join_failure)
    .and_then(identity)
}
