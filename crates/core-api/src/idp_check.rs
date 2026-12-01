//! Liveness of the Zitadel session behind a bound Ostyr session (T1104B): due rule, single flight, pool, deadline, commit and reply checks.

use crate::middleware::{audit_exchange, count_refusal};
use crate::model::{ApiError, ApiState, Decision, Exchange, OidcRuntime};
use crate::state::lock_auth;
use crate::types::{Flight, SharedState};
use crate::zitadel_flow::REASON_RELOADED;
use crate::zitadel_login::{delete_counted, parse_reply, send, Call, CallLimits, ZitadelError, ZitadelRuntime, BODY_SESSION_BYTES};
use core_auth::model::IdpBinding;
use core_auth::session::{hash_token, revoke_session, IDP_CHECK_INTERVAL_SECONDS};
use core_auth::types::Clock;
use openidconnect::http::{Method, StatusCode};
use openidconnect::HttpResponse;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use time::format_description::well_known::Rfc3339;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::{watch, OwnedSemaphorePermit};
use tokio::task::spawn_blocking;
use tracing::instrument::WithSubscriber;


/// A privileged request accepts a Zitadel check at most this old.
pub const IDP_PRIVILEGED_FRESH_SECONDS: i64 = 5;


/// Zitadel checks running at once: a pool of its own, never queued.
pub const MAX_IDP_CHECKS: u16 = 8;


/// One check's deadline, the body read included.
pub const IDP_CHECK_DEADLINE_SECONDS: u64 = 5;


/// How long past the transport deadline the waiting side holds on, so a stuck blocking thread still ends the wait.
pub const IDP_JOIN_GRACE_SECONDS: u64 = 1;


pub const REASON_IDP_ENDED: &str = "idp_session_ended";


pub const REASON_IDP_UNREACHABLE: &str = "idp_unreachable";


pub const REASON_IDP_CLIENT_REFUSED: &str = "idp_client_refused";


pub const REASON_IDP_UNBOUND: &str = "idp_unbound";


pub const IDP_CHECK_LIMITS: CallLimits = CallLimits {
    max_bytes: BODY_SESSION_BYTES,
    deadline: Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS),
};


/// What a request learns about its session: fine, ended for a named reason, or not decided (503, session kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpVerdict {
    Fresh,
    Ended(&'static str),
    Deferred,
}


/// What the request that started a check tells the audit if it leaves before the verdict.
#[derive(Debug, Clone)]
pub struct Origin {
    pub request_id: String,
    pub actor: String,
    pub route: String,
    pub source: String,
    pub forwarded_by: Option<String>,
}


/// Everything the one check of a session needs, owned by its task.
pub struct Launch {
    pub origin: Origin,
    pub runtime: Arc<OidcRuntime>,
    pub binding: IdpBinding,
    pub token: SecretString,
    pub key: String,
    pub permit: OwnedSemaphorePermit,
    pub sender: watch::Sender<Option<IdpVerdict>>,
}


pub enum Plan {
    Pass,
    End(&'static str),
    Busy,
    Join(Flight),
    Lead(Box<Launch>, Flight),
}


/// Removes the session's flight from the table when the check task ends, however it ends.
pub struct FlightEntry {
    pub app: SharedState,
    pub key: String,
}


impl Drop for FlightEntry {
    fn drop(&mut self) {
        self.app.idp_flights.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.key);
    }
}


#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundUser {
    pub id: Option<String>,
    pub organization_id: Option<String>,
}


#[derive(Debug, Default, Deserialize)]
pub struct BoundFactors {
    pub user: Option<BoundUser>,
}


#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundSession {
    pub id: Option<String>,
    #[serde(default)]
    pub factors: BoundFactors,
    pub expiration_date: Option<String>,
}


#[derive(Debug, Deserialize)]
pub struct BoundRead {
    pub session: BoundSession,
}


/// The fixed reason a refused call ends a session with: a refused login client and a provider fault are told apart from a session that is gone.
pub fn reason_of(error: ZitadelError) -> &'static str {
    match error {
        ZitadelError::ClientRejected => REASON_IDP_CLIENT_REFUSED,
        ZitadelError::Refused => REASON_IDP_ENDED,
        _ => REASON_IDP_UNREACHABLE,
    }
}


/// 401 and 403 are the login client, 429 and every non-4xx an unreachable provider, any other 4xx (404 included) a session that is gone.
pub fn read_status(reply: HttpResponse) -> Result<HttpResponse, ZitadelError> {
    let status = reply.status();
    if status.is_success() {
        Ok(reply)
    } else if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        Err(ZitadelError::ClientRejected)
    } else if status == StatusCode::TOO_MANY_REQUESTS || !status.is_client_error() {
        Err(ZitadelError::Unavailable)
    } else {
        Err(ZitadelError::Refused)
    }
}


/// The reply must name the bound session, its user and the tenant organisation, and must not be past its expiry (Zitadel answers 200 after it).
pub fn verify_reply(session: &BoundSession, binding: &IdpBinding, organisation: &str, now: OffsetDateTime) -> Result<(), ZitadelError> {
    let user = session.factors.user.as_ref();
    let named = |found: Option<&str>, wanted: &str| found.is_some_and(|text| text == wanted).then_some(()).ok_or(ZitadelError::Refused);
    named(session.id.as_deref(), &binding.session_id)?;
    named(user.and_then(|found| found.id.as_deref()), &binding.subject)?;
    named(user.and_then(|found| found.organization_id.as_deref()), organisation)?;
    let expiry = session
        .expiration_date
        .as_deref()
        .ok_or(ZitadelError::Refused)
        .and_then(|stamp| OffsetDateTime::parse(stamp, &Rfc3339).map_err(|_| ZitadelError::BadReply))?;
    (expiry > now).then_some(()).ok_or(ZitadelError::Refused)
}


/// The blocking read of the bound session with the login client token, checked against the binding.
pub fn read_bound(runtime: &ZitadelRuntime, binding: &IdpBinding, clock: Clock) -> Result<(), ZitadelError> {
    let token = (runtime.token)()?;
    let call = Call {
        method: Method::GET,
        url: format!("{}/v2/sessions/{}", runtime.origin, binding.session_id),
        token: Some(&token),
        body: Vec::new(),
    };
    let reply = read_status(send(runtime, IDP_CHECK_LIMITS, call)?)?;
    let read: BoundRead = parse_reply(&reply)?;
    verify_reply(&read.session, binding, &runtime.config.organisation_id, clock())
}


/// Counts a deferred check and warns when the count is a power of two.
pub fn note_deferred(app: &ApiState) -> u64 {
    let count = count_refusal(&app.idp_deferred);
    if count.is_power_of_two() {
        tracing::dispatcher::with_default(&app.dispatch, || {
            tracing::warn!(count, "identity provider check not decided, request refused");
        });
    }
    count
}


/// Applies a check under the lock: only to the very session and runtime it was made for, else discarded with no end.
pub fn commit(
    app: &ApiState,
    (runtime, binding, token): (&Arc<OidcRuntime>, &IdpBinding, &SecretString),
    outcome: Result<(), &'static str>,
) -> IdpVerdict {
    let key = hash_token(token.expose_secret());
    let now = (app.clock)();
    let mut auth = lock_auth(app);
    let current = app.oidc.load();
    let same_runtime = current.as_deref().is_some_and(|live| std::ptr::eq(live, runtime.as_ref()));
    let same_binding = auth
        .sessions
        .get(&key)
        .and_then(|session| session.idp.as_ref())
        .is_some_and(|held| held.session_id == binding.session_id);
    let applicable = same_runtime.then_some(()).and_then(|()| same_binding.then_some(()));
    match (applicable, outcome) {
        (None, _) => {
            note_deferred(app);
            IdpVerdict::Deferred
        }
        (Some(()), Ok(())) => {
            auth.sessions
                .get_mut(&key)
                .into_iter()
                .for_each(|session| session.idp.iter_mut().for_each(|held| held.last_checked = now));
            IdpVerdict::Fresh
        }
        (Some(()), Err(reason)) => {
            revoke_session(&mut auth.sessions, token.expose_secret());
            IdpVerdict::Ended(reason)
        }
    }
}


/// One check on a blocking thread under the deadline; the permit is held until the thread ends.
pub async fn run_flight(
    app: &SharedState,
    (runtime, binding, token): (Arc<OidcRuntime>, IdpBinding, SecretString),
    permit: OwnedSemaphorePermit,
) -> IdpVerdict {
    let (worker, bound, clock) = (runtime.clone(), binding.clone(), app.clock);
    let reading = spawn_blocking(move || {
        let _held = permit;
        worker
            .zitadel
            .as_ref()
            .map_or(Err(ZitadelError::Internal), |zitadel| read_bound(zitadel, &bound, clock))
    });
    let waited = tokio::time::timeout(Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS + IDP_JOIN_GRACE_SECONDS), reading).await;
    let outcome = match waited {
        Ok(Ok(read)) => read,
        Ok(Err(_)) => {
            tracing::error!("identity provider check task failed");
            Err(ZitadelError::Unavailable)
        }
        Err(_) => {
            tracing::warn!("identity provider check ran past its deadline");
            Err(ZitadelError::Unavailable)
        }
    };
    let verdict = outcome.map_err(|error| {
        tracing::warn!(%error, "identity provider check refused the session");
        reason_of(error)
    });
    commit(app, (&runtime, &binding, &token), verdict)
}


/// The check task of one session: its verdict goes to every request waiting on it, then its flight leaves the table.
pub async fn flight(app: SharedState, launch: Launch) {
    let Launch {
        origin,
        runtime,
        binding,
        token,
        key,
        permit,
        sender,
    } = launch;
    let _entry = FlightEntry { app: app.clone(), key };
    let verdict = run_flight(&app, (runtime, binding, token), permit).await;
    sender.send_replace(Some(verdict));
    note_unseen_end(&app, &origin, verdict, sender.receiver_count());
}


/// A check nobody waits for any more (every requester left; only the table's receiver remains) still audits the end it caused.
pub fn note_unseen_end(app: &ApiState, origin: &Origin, verdict: IdpVerdict, receivers: usize) {
    if let (IdpVerdict::Ended(reason), true) = (verdict, receivers <= 1) {
        let exchange = Exchange {
            request_id: origin.request_id.clone(),
            actor: origin.actor.clone(),
            route: origin.route.clone(),
            state_changing: false,
            sensitive: false,
            source: origin.source.clone(),
            forwarded_by: origin.forwarded_by.clone(),
            status: StatusCode::UNAUTHORIZED,
            identity: app.identity.load_full(),
            reason: Some(reason),
        };
        audit_exchange(app, &exchange).unwrap_or_else(|error| tracing::error!(%error, "audit of an unseen session end failed"));
    }
}


/// Waits for the verdict of a flight; a flight that ended without one is deferred.
pub async fn await_verdict(mut receiver: Flight) -> IdpVerdict {
    receiver
        .wait_for(Option::is_some)
        .await
        .map(|seen| seen.unwrap_or(IdpVerdict::Deferred))
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "identity provider check ended without a verdict");
            IdpVerdict::Deferred
        })
}


/// Ends a session for a reason, under the lock the caller holds.
pub fn end_under_lock(auth: &mut core_auth::service::State, token: &SecretString, reason: &'static str) -> Plan {
    revoke_session(&mut auth.sessions, token.expose_secret());
    Plan::End(reason)
}


/// The decision for one request, taken with the flight table and the auth lock together so a joiner never starts a second check after the first committed.
pub fn plan(app: &SharedState, (token, origin): (&SecretString, &Origin), privileged: bool, now: OffsetDateTime) -> Plan {
    let key = hash_token(token.expose_secret());
    let runtime = app.oidc.load_full();
    let mut flights = app.idp_flights.lock().unwrap_or_else(PoisonError::into_inner);
    let mut auth = lock_auth(app);
    let binding = auth.sessions.get(&key).and_then(|session| session.idp.clone());
    let active = runtime.and_then(|live| {
        let fingerprint = live.zitadel.as_ref().map(|zitadel| zitadel.fingerprint.clone());
        fingerprint.map(|found| (live, found))
    });
    match (binding, active) {
        (None, None) => Plan::Pass,
        (None, Some(_)) => end_under_lock(&mut auth, token, REASON_IDP_UNBOUND),
        (Some(_), None) => end_under_lock(&mut auth, token, REASON_RELOADED),
        (Some(bound), Some((live, fingerprint))) => {
            let limit = TimeDuration::seconds(if privileged {
                IDP_PRIVILEGED_FRESH_SECONDS
            } else {
                IDP_CHECK_INTERVAL_SECONDS
            });
            if bound.runtime_fingerprint != fingerprint {
                end_under_lock(&mut auth, token, REASON_RELOADED)
            } else if now - bound.last_checked < limit {
                Plan::Pass
            } else if let Some(running) = flights.get(&key) {
                Plan::Join(running.clone())
            } else {
                match app.idp_pool.permits.clone().try_acquire_owned() {
                    Err(_) => {
                        note_deferred(app);
                        Plan::Busy
                    }
                    Ok(permit) => {
                        let (sender, receiver) = watch::channel(None);
                        flights.insert(key.clone(), receiver.clone());
                        Plan::Lead(
                            Box::new(Launch {
                                origin: origin.clone(),
                                runtime: live,
                                binding: bound,
                                token: token.clone(),
                                key,
                                permit,
                                sender,
                            }),
                            receiver,
                        )
                    }
                }
            }
        }
    }
}


/// The verdict on a session at one request: nothing when it is not bound and Zitadel is not active.
pub async fn verdict_for(app: &SharedState, request: (&SecretString, &Origin), privileged: bool) -> IdpVerdict {
    match plan(app, request, privileged, (app.clock)()) {
        Plan::Pass => IdpVerdict::Fresh,
        Plan::End(reason) => IdpVerdict::Ended(reason),
        Plan::Busy => IdpVerdict::Deferred,
        Plan::Join(running) => await_verdict(running).await,
        Plan::Lead(launch, running) => {
            tokio::spawn(flight(app.clone(), *launch).with_current_subscriber());
            await_verdict(running).await
        }
    }
}


/// Turns a verdict into the request's decision: an ended session is a 401 with its reason, an undecided one a 503 that keeps the session.
pub fn apply(decision: Decision, verdict: IdpVerdict) -> Decision {
    match verdict {
        IdpVerdict::Fresh => decision,
        IdpVerdict::Ended(reason) => Decision {
            session: None,
            error: Some(ApiError::Unauthorized),
            reason: Some(reason),
            ..decision
        },
        IdpVerdict::Deferred => Decision {
            session: None,
            error: Some(ApiError::Busy),
            ..decision
        },
    }
}


/// Runs after `decide` and only for a request that holds a live, allowed session: an unknown token or a public route never reaches Zitadel.
pub async fn screen(app: &SharedState, decision: Decision, privileged: bool, origin: &Origin) -> Decision {
    match decision.session.as_ref().map(|session| session.token.clone()) {
        None => decision,
        Some(token) => {
            let verdict = verdict_for(app, (&token, origin), privileged).await;
            apply(decision, verdict)
        }
    }
}


/// Deletes the Zitadel session of a logged-out Ostyr session with the login client token, counting a failure.
pub fn delete_bound_session(runtime: &OidcRuntime, session_id: &str) {
    runtime.zitadel.iter().for_each(|zitadel| match (zitadel.token)() {
        Ok(token) => delete_counted(zitadel, &token, session_id),
        Err(error) => {
            let failures = zitadel.delete_failures.fetch_add(1, Ordering::SeqCst) + 1;
            tracing::warn!(%error, failures, "identity provider session delete failed");
        }
    });
}


/// After a logout: deletes the bound Zitadel session on a blocking thread under the check pool; a full pool is counted, nothing is awaited.
pub fn delete_after_logout(app: &ApiState, binding: IdpBinding) {
    let live = app.oidc.load_full().filter(|runtime| {
        runtime
            .zitadel
            .as_ref()
            .is_some_and(|zitadel| zitadel.fingerprint == binding.runtime_fingerprint)
    });
    live.into_iter()
        .for_each(|runtime| match app.idp_pool.permits.clone().try_acquire_owned() {
            Ok(permit) => drop(spawn_blocking({
                let session_id = binding.session_id.clone();
                move || {
                    let _held = permit;
                    delete_bound_session(&runtime, &session_id);
                }
            })),
            Err(_) => {
                runtime.zitadel.iter().for_each(|zitadel| {
                    let failures = zitadel.delete_failures.fetch_add(1, Ordering::SeqCst) + 1;
                    tracing::warn!(failures, "identity provider session delete skipped, check pool full");
                });
            }
        });
}
