//! Liveness of the Zitadel session behind a bound Ostyr session (T1104B): due rule, single flight, pool, deadline, commit and reply checks.

use crate::idp_roles::{note_unread, read_roles, GrantScope, RolesFault};
use crate::mfa_step_up::drop_proofs;
use crate::middleware::{audit_exchange, authenticate, count_refusal, deny, privileged, rate_key, REASON_ACCOUNTS_UNREADABLE};
use crate::model::{ApiError, ApiIdentity, ApiState, ClientSource, Decision, Exchange, OidcRuntime, Requirement};
use crate::state::{auth_context, auth_inputs, lock_auth};
use crate::types::{Flight, SharedState};
use crate::zitadel_flow::REASON_RELOADED;
use crate::zitadel_login::{delete_counted, parse_reply, send, Call, CallLimits, ZitadelError, ZitadelRuntime, BODY_SESSION_BYTES};
use core_audit::model::Outcome;
use core_auth::model::IdpBinding;
use core_auth::oidc::{map_roles, strip_account, ACTION_OIDC_MAP};
use core_auth::service::{join_roles, record, OIDC_PREFIX};
use core_auth::session::{hash_token, revoke_session, IDP_CHECK_INTERVAL_SECONDS};
use core_auth::types::RoleSet;
use openidconnect::http::{Method, StatusCode};
use openidconnect::HttpResponse;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, Ordering};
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


pub const REASON_IDP_ROLES: &str = "idp_roles_changed";


/// The session of a held request is unknown, expired or revoked.
pub const REASON_SESSION_ENDED: &str = "session_ended";


/// The session of a held request lives, its user no longer has the permission of the route.
pub const REASON_PERMISSION_LOST: &str = "permission_lost";


/// The route of a held request is unknown, or asks for something else than a permission.
pub const REASON_ROUTE_REFUSED: &str = "route_refused";


/// A held request refused for a cause that has no name of its own.
pub const REASON_HELD_REFUSED: &str = "refused";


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


/// A check whose session is good: the roles were not asked for, were read, or could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    Good,
    Roles(RoleSet),
    RolesUnread(RolesFault),
}


/// What a check did under the lock; its log lines and audit record are written after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    Discarded,
    Fresh,
    Unread(RolesFault),
    Ended(&'static str),
    RolesChanged(RoleSet, usize),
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


/// A request still open after its answer began: its route key, bearer and source, the id and the user of the first request.
#[derive(Debug, Clone)]
pub struct HeldRequest {
    pub route: String,
    pub bearer: SecretString,
    pub source: ClientSource,
    pub request_id: String,
    pub user: String,
}


/// Whether a held request may go on: yes, not known now (ask again), or ended for a named reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    Alive,
    Deferred,
    Ended(&'static str),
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
pub fn read_bound(
    runtime: &ZitadelRuntime,
    token: &SecretString,
    binding: &IdpBinding,
    clock: &dyn Fn() -> OffsetDateTime,
) -> Result<(), ZitadelError> {
    let call = Call {
        method: Method::GET,
        url: format!("{}/v2/sessions/{}", runtime.origin, binding.session_id),
        token: Some(token),
        body: Vec::new(),
    };
    let reply = read_status(send(runtime, IDP_CHECK_LIMITS, call)?)?;
    let read: BoundRead = parse_reply(&reply)?;
    verify_reply(&read.session, binding, &runtime.config.organisation_id, clock())
}


/// What is left of the check's one deadline; a clock that stepped back gives no more than the whole of it.
pub fn time_left(started: OffsetDateTime, now: OffsetDateTime) -> Duration {
    let spent = (now - started).max(TimeDuration::ZERO).unsigned_abs();
    IDP_CHECK_LIMITS.deadline.saturating_sub(spent)
}


/// The session, then the roles when `roles_project` is set; `alive` records the good session before the second call.
pub fn read_checked(
    runtime: &OidcRuntime,
    binding: &IdpBinding,
    clock: &dyn Fn() -> OffsetDateTime,
    alive: &AtomicBool,
) -> Result<Checked, ZitadelError> {
    let zitadel = runtime.zitadel.as_ref().ok_or(ZitadelError::Internal)?;
    let started = clock();
    let token = (zitadel.token)()?;
    read_bound(zitadel, &token, binding, clock)?;
    Ok(zitadel.config.roles_project.as_deref().map_or(Checked::Good, |project| {
        alive.store(true, Ordering::SeqCst);
        let scope = GrantScope {
            user: &binding.subject,
            project,
            organisation: &zitadel.config.organisation_id,
        };
        read_roles(zitadel, (&token, scope), time_left(started, clock()))
            .map_or_else(Checked::RolesUnread, |keys| Checked::Roles(map_roles(&runtime.config, &keys)))
    }))
}


/// A check that gave no answer: with the session already read as good only the roles are unknown, else the provider is unreachable.
pub fn lost_check(alive: &AtomicBool) -> Result<Checked, ZitadelError> {
    alive
        .load(Ordering::SeqCst)
        .then_some(Checked::RolesUnread(RolesFault::Unreadable))
        .ok_or(ZitadelError::Unavailable)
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
pub fn apply_check(
    app: &ApiState,
    (runtime, binding, token): (&Arc<OidcRuntime>, &IdpBinding, &SecretString),
    outcome: Result<Checked, &'static str>,
) -> Applied {
    let key = hash_token(token.expose_secret());
    let user = user_of(binding);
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
    let held = auth.accounts.get(&user).map_or_else(RoleSet::new, |account| account.roles.clone());
    match (applicable, outcome) {
        (None, _) => Applied::Discarded,
        (Some(()), Ok(Checked::RolesUnread(fault))) => Applied::Unread(fault),
        (Some(()), Ok(Checked::Roles(granted))) if granted.is_empty() || granted != held => {
            let revoked = strip_account(&mut auth, &user);
            Applied::RolesChanged(granted, revoked)
        }
        (Some(()), Ok(_)) => {
            auth.sessions
                .get_mut(&key)
                .into_iter()
                .for_each(|session| session.idp.iter_mut().for_each(|bound| bound.last_checked = now));
            Applied::Fresh
        }
        (Some(()), Err(reason)) => {
            revoke_session(&mut auth.sessions, token.expose_secret());
            Applied::Ended(reason)
        }
    }
}


/// The account of a bound session.
pub fn user_of(binding: &IdpBinding) -> String {
    format!("{OIDC_PREFIX}{}", binding.subject)
}


/// Records once that a user lost every session because his roles changed: the roles he would get now and the sessions ended.
pub fn note_roles_changed(app: &ApiState, request_id: &str, user: &str, (granted, revoked): (&RoleSet, usize)) {
    let inputs = auth_inputs(app);
    let context = auth_context(app, request_id, &app.verify, &inputs);
    let parameters = [
        ("reason", REASON_IDP_ROLES.to_owned()),
        ("roles", join_roles(granted)),
        ("revoked", revoked.to_string()),
    ];
    tracing::warn!(revoked, "roles changed at the identity provider, every session of the user ended");
    drop_proofs(app, &inputs.identity.tenant, user);
    record(&context, (app.clock)(), user, ACTION_OIDC_MAP, user, Outcome::Denied, &parameters)
        .unwrap_or_else(|error| tracing::error!(%error, "audit of a role change failed"));
}


/// Applies a check, then writes what it did, with the lock released.
pub fn commit(
    app: &ApiState,
    check: (&Arc<OidcRuntime>, &IdpBinding, &SecretString),
    outcome: Result<Checked, &'static str>,
    request_id: &str,
) -> IdpVerdict {
    match apply_check(app, check, outcome) {
        Applied::Fresh => IdpVerdict::Fresh,
        Applied::Ended(reason) => IdpVerdict::Ended(reason),
        Applied::Discarded => {
            note_deferred(app);
            IdpVerdict::Deferred
        }
        Applied::Unread(fault) => {
            note_unread(app, fault);
            IdpVerdict::Deferred
        }
        Applied::RolesChanged(granted, revoked) => {
            note_roles_changed(app, request_id, &user_of(check.1), (&granted, revoked));
            IdpVerdict::Ended(REASON_IDP_ROLES)
        }
    }
}


/// One check on a blocking thread under the deadline; the permit is held until the thread ends.
pub async fn run_flight(
    app: &SharedState,
    (runtime, binding, token): (Arc<OidcRuntime>, IdpBinding, SecretString),
    permit: OwnedSemaphorePermit,
    request_id: &str,
) -> IdpVerdict {
    let (worker, bound, clock) = (runtime.clone(), binding.clone(), app.clock);
    let alive = Arc::new(AtomicBool::new(false));
    let seen = alive.clone();
    let reading = spawn_blocking(move || {
        let _held = permit;
        read_checked(&worker, &bound, &clock, &seen)
    });
    let waited = tokio::time::timeout(Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS + IDP_JOIN_GRACE_SECONDS), reading).await;
    let outcome = match waited {
        Ok(Ok(read)) => read,
        Ok(Err(_)) => {
            tracing::error!("identity provider check task failed");
            lost_check(&alive)
        }
        Err(_) => {
            tracing::warn!("identity provider check ran past its deadline");
            lost_check(&alive)
        }
    };
    let verdict = outcome.map_err(|error| {
        tracing::warn!(%error, "identity provider check refused the session");
        reason_of(error)
    });
    commit(app, (&runtime, &binding, &token), verdict, request_id)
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
    let verdict = run_flight(&app, (runtime, binding, token), permit, &origin.request_id).await;
    sender.send_replace(Some(verdict));
    note_unseen_end(&app, &origin, verdict, sender.receiver_count());
}


/// Audits the end of a session as the refused request it is; a record that cannot be written changes nothing to the end.
pub fn record_end(app: &ApiState, origin: &Origin, (status, reason): (StatusCode, &'static str), identity: Arc<ApiIdentity>) {
    let exchange = Exchange {
        request_id: origin.request_id.clone(),
        actor: origin.actor.clone(),
        route: origin.route.clone(),
        state_changing: false,
        sensitive: false,
        source: origin.source.clone(),
        forwarded_by: origin.forwarded_by.clone(),
        status,
        identity,
        reason: Some(reason),
    };
    audit_exchange(app, &exchange).unwrap_or_else(|error| tracing::error!(%error, "audit of a session end failed"));
}


/// A check nobody waits for any more (every requester left; only the table's receiver remains) still audits the end it caused.
pub fn note_unseen_end(app: &ApiState, origin: &Origin, verdict: IdpVerdict, receivers: usize) {
    if let (IdpVerdict::Ended(reason), true) = (verdict, receivers <= 1) {
        record_end(app, origin, (StatusCode::UNAUTHORIZED, reason), app.identity.load_full());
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


/// True unless the method of a route key is a safe one.
pub fn route_changes_state(route: &str) -> bool {
    let method = route.split_once(' ').map_or(route, |(found, _)| found);
    !Method::from_bytes(method.as_bytes()).is_ok_and(|known| known.is_safe())
}


/// What a decision means for a held request: only what could not be known in time is deferred, an unforeseen refusal ends it.
pub fn held_outcome(decision: &Decision) -> Held {
    match (decision.error, decision.reason) {
        (None, _) => Held::Alive,
        (Some(ApiError::Busy), _) | (Some(_), Some(REASON_ACCOUNTS_UNREADABLE)) => Held::Deferred,
        (Some(_), Some(reason)) => Held::Ended(reason),
        (Some(ApiError::Unauthorized), None) => Held::Ended(REASON_SESSION_ENDED),
        (Some(ApiError::Forbidden), None) => Held::Ended(REASON_PERMISSION_LOST),
        (Some(_), None) => Held::Ended(REASON_HELD_REFUSED),
    }
}


/// Checks again the bearer of a request that is still open, as `guard` would check a new request to its route now, and audits the end it finds.
pub async fn recheck_held(app: &SharedState, held: HeldRequest) -> Held {
    let origin = Origin {
        request_id: held.request_id,
        actor: held.user,
        route: held.route,
        source: rate_key(held.source.address.ip()).to_string(),
        forwarded_by: held.source.forwarded_by.map(|forwarder| forwarder.to_string()),
    };
    let rule = app.access.get(&origin.route);
    let required = rule
        .map(|found| &found.requirement)
        .filter(|found| matches!(found, Requirement::Permission(_)));
    let decision = if required.is_some() {
        let decided = authenticate(app, required, held.bearer.expose_secret().to_owned(), (app.clock)());
        screen(app, decided, privileged(rule, route_changes_state(&origin.route)), &origin).await
    } else {
        Decision {
            reason: Some(REASON_ROUTE_REFUSED),
            ..deny(&origin.actor, ApiError::Forbidden)
        }
    };
    let outcome = held_outcome(&decision);
    if let Held::Ended(reason) = outcome {
        let status = if decision.error == Some(ApiError::Forbidden) {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::UNAUTHORIZED
        };
        record_end(
            app,
            &origin,
            (status, reason),
            decision.identity.unwrap_or_else(|| app.identity.load_full()),
        );
    }
    outcome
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
