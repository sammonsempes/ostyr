//! The periodic check, its transitions and the alert, audit record and log line each transition gives.

use crate::limits::{PENDING_ALERTS_MAX, REFUSED_CHECKS, SELFCHECK_ROUNDS, SELFCHECK_SECONDS, UNAVAILABLE_CHECKS};
use crate::selfcheck::{
    fetch_replies, identity_of, locked, micros_of, reason_word, verdict_of, CheckState, Checked, PendingAlert, Reason, Run, SelfCheck, Verdict,
};
use crate::serve::{take_snapshot, Runtime};
use crate::settings::ACTOR;
use crate::types::{CheckFn, SelfAuditFn, WaitFn};
use crate::zitadel::ZitadelTarget;
use alerts::id::alert_id;
use alerts::model::{Alert, Severity};
use alerts::pg::pg_executor;
use alerts::store::{insert_alerts, summarise, MAX_CREATED_MICROS};
use core_api::types::{SharedListener, SharedState};
use core_audit::error::AuditError;
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::reload::current_config;
use core_pg::connect::connect_current;
use core_pg::scope::tenant_scope;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_postgres::Client;


pub const RULE_ID: &str = "enrol.credential_drift";


pub const OUTAGE_RULE_ID: &str = "enrol.check_unavailable";


pub const OUTAGE_TITLE: &str = "The account that makes passkeys cannot be checked";


pub const CHANGE_TITLE: &str = "The account that makes passkeys has changed";


pub const AUDIT_ACTION: &str = "enrol.selfcheck";


pub const AUDIT_KEYS: [&str; 1] = ["reason"];


pub const AUDIT_REQUEST: &str = "enrol-selfcheck";


pub const NO_USER: &str = "unrecorded";


pub const HEALTHY_WORD: &str = "healthy";


pub const NOT_OPEN: &str = "the module audit log is not open yet";


/// What one check found: the verdict with its identity, and the tenants an alert is stored for.
#[derive(Debug)]
pub struct CheckOutcome {
    pub checked: Checked,
    pub tenants: Vec<String>,
}


/// What one check changes: starts refused from now on, a reason to tell with the time of its first check, or healthy again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    Entered(Reason),
    Told(Run),
    Recovered,
    Unchanged,
}


/// Clears the running flag when the tick ends, whatever way it ends.
pub struct Release<'a>(pub &'a AtomicBool);


impl Drop for Release<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}


/// How many checks in a row must give the reason before it is told; a real change is told at once.
pub fn checks_before_told(reason: Reason) -> u32 {
    match reason {
        Reason::Unavailable => UNAVAILABLE_CHECKS,
        Reason::Refused => REFUSED_CHECKS,
        _ => 1,
    }
}


/// The run this check belongs to: one more of the same reason, or the first of another.
pub fn next_run(previous: Option<Run>, reason: Reason, at_micros: u64) -> Run {
    previous.filter(|run| run.reason == reason).map_or(
        Run {
            reason,
            checks: 1,
            since_micros: at_micros,
        },
        |run| Run {
            checks: run.checks.saturating_add(1),
            ..run
        },
    )
}


/// Counts the check in the memory: each reason is told once until a healthy check, which alone empties what was told.
pub fn transition_of(state: &mut CheckState, checked: &Checked) -> Transition {
    let was_refusing = state.last.as_ref().is_some_and(|last| last.verdict != Verdict::Healthy);
    match checked.verdict {
        Verdict::Healthy => {
            state.run = None;
            state.told.clear();
            if was_refusing {
                Transition::Recovered
            } else {
                Transition::Unchanged
            }
        }
        Verdict::Drift(reason) => {
            let run = next_run(state.run, reason, checked.at_micros);
            state.run = Some(run);
            if run.checks >= checks_before_told(reason) && !state.told.contains(&reason) {
                state.told.push(reason);
                Transition::Told(run)
            } else if was_refusing {
                Transition::Unchanged
            } else {
                Transition::Entered(reason)
            }
        }
    }
}


/// The rule id and the title: an outage has its own, every other reason is a change with its word.
pub fn rule_of(reason: Reason) -> (&'static str, String) {
    match reason {
        Reason::Unavailable => (OUTAGE_RULE_ID, OUTAGE_TITLE.to_owned()),
        other => (RULE_ID, format!("{CHANGE_TITLE}: {}", reason_word(other))),
    }
}


/// The alert of one tenant for one told reason: the ids carry the reason and the time of its first check, so each telling is a distinct alert.
pub fn drift_alert(pending: &PendingAlert, now_micros: u64) -> Alert {
    let word = reason_word(pending.reason);
    let (rule_id, rule_title) = rule_of(pending.reason);
    let event_ids = vec![format!("reason:{word}"), format!("since:{}", pending.since_micros)];
    Alert {
        id: alert_id(&pending.tenant, rule_id, &event_ids),
        tenant: pending.tenant.clone(),
        rule_id: rule_id.to_owned(),
        rule_title,
        severity: Severity::High,
        event_time: pending.since_micros.to_string(),
        created_micros: now_micros.min(MAX_CREATED_MICROS),
        host_name: None,
        user_name: pending.user_id.clone(),
        event_ids,
        summary: summarise(&json!({"reason": word})),
    }
}


/// Adds alerts under the lock; beyond `PENDING_ALERTS_MAX` the oldest are dropped, counted and warned.
pub fn push_pending(state: &mut CheckState, added: Vec<PendingAlert>) {
    state.pending.extend(added);
    let dropped = state.pending.len().saturating_sub(PENDING_ALERTS_MAX);
    state.pending.drain(..dropped);
    if dropped > 0 {
        tracing::warn!(dropped, "enrolment drift alerts dropped, the store is behind");
    }
}


/// One `enrol.selfcheck` record: the reason word and the recorded user, never a reply byte.
pub fn append_selfcheck(app: &SharedState, reason: &str, user_id: &str, outcome: Outcome) -> Result<(), AuditError> {
    let identity = app.identity.load();
    append_declared(
        &app.audit,
        NewEntry {
            timestamp: (app.clock)(),
            actor: Actor {
                kind: ActorKind::System,
                id: ACTOR.to_owned(),
            },
            tenant: identity.tenant.clone(),
            module: identity.module.clone(),
            action: AUDIT_ACTION.to_owned(),
            target: user_id.to_owned(),
            outcome,
            request_id: AUDIT_REQUEST.to_owned(),
            justification: None,
            parameters: [("reason".to_owned(), reason.to_owned())].into_iter().collect(),
        },
        &AUDIT_KEYS,
    )
    .map(|_record| ())
}


/// The calls of one check, blocking: one snapshot of the settings, one read of the recorded ids, three Zitadel calls with the enrolment token.
pub fn blocking_check(runtime: &Runtime) -> Result<CheckOutcome, ConfigError> {
    let snapshot = take_snapshot(runtime)?;
    let identity = identity_of(&snapshot.settings, &snapshot.origin);
    let replies = identity.recorded.as_ref().map(|recorded| {
        let target = ZitadelTarget {
            origin: &snapshot.origin,
            organisation_id: "",
            http: &runtime.http,
            token: &snapshot.token,
        };
        (recorded, fetch_replies(&target, recorded))
    });
    let now = (runtime.selfcheck.clock)();
    let verdict = replies.map_or(Verdict::Drift(Reason::FilesUnreadable), |(recorded, answers)| {
        verdict_of(&answers, recorded, now.unix_timestamp())
    });
    Ok(CheckOutcome {
        checked: Checked {
            verdict,
            identity,
            at_micros: micros_of(now),
        },
        tenants: snapshot.settings.tenants.iter().map(|entry| entry.tenant.clone()).collect(),
    })
}


/// Stores the verdict and its memory under one lock, queues one alert per tenant for a told reason, and audits and logs the transition.
pub fn record(selfcheck: &SelfCheck, outcome: CheckOutcome, audit: SelfAuditFn<'_>) {
    let CheckOutcome { checked, tenants } = outcome;
    let user_id = checked.identity.recorded.as_ref().map(|recorded| recorded.user_id.clone());
    let change = {
        let mut state = locked(&selfcheck.state);
        let change = transition_of(&mut state, &checked);
        if let Transition::Told(run) = change {
            let added = tenants
                .into_iter()
                .map(|tenant| PendingAlert {
                    tenant,
                    reason: run.reason,
                    since_micros: run.since_micros,
                    user_id: user_id.clone(),
                })
                .collect();
            push_pending(&mut state, added);
        }
        state.last = Some(checked);
        change
    };
    let target = user_id.as_deref().unwrap_or(NO_USER);
    match change {
        Transition::Entered(reason) => {
            let word = reason_word(reason);
            tracing::warn!(reason = word, "enrolment credentials not confirmed, starts are refused");
            audit_logged(audit(word, target, Outcome::Failure));
        }
        Transition::Told(run) => {
            let word = reason_word(run.reason);
            let checks = run.checks;
            tracing::warn!(reason = word, checks, "enrolment credential alert raised, starts are refused");
            audit_logged(audit(word, target, Outcome::Failure));
        }
        Transition::Recovered => {
            tracing::info!("enrolment credentials are the recorded ones again, starts are allowed");
            audit_logged(audit(HEALTHY_WORD, target, Outcome::Success));
        }
        Transition::Unchanged => {}
    }
}


pub fn audit_logged(result: Result<(), AuditError>) {
    if let Err(error) = result {
        tracing::warn!(%error, "enrolment self-check audit record failed");
    }
}


/// Stores one alert; a tenant the grammar refuses is dropped, a store failure keeps it for the next tick. Answers whether it is done.
pub async fn store_one(client: &Client, deadline: Duration, pending: &PendingAlert, now_micros: u64) -> bool {
    match tenant_scope(&pending.tenant) {
        Ok(scope) => {
            let executor = pg_executor(client, deadline);
            match insert_alerts(&executor, &scope, &[drift_alert(pending, now_micros)]).await {
                Ok(_new) => true,
                Err(error) => {
                    tracing::warn!(%error, category = "insert", "enrolment drift alert not stored, retried at the next tick");
                    false
                }
            }
        }
        Err(error) => {
            tracing::warn!(%error, category = "tenant", "enrolment drift alert dropped");
            true
        }
    }
}


/// Tries every waiting alert once, so one tenant's failure never skips the others; the alerts that failed are kept.
pub async fn store_all(client: &Client, deadline: Duration, waiting: Vec<PendingAlert>, now_micros: u64) -> Vec<PendingAlert> {
    let mut kept = Vec::new();
    for pending in waiting {
        if !store_one(client, deadline, &pending, now_micros).await {
            kept.push(pending);
        }
    }
    kept
}


/// One attempt at the waiting alerts: one connection, no retry loop.
pub async fn deliver(runtime: &Runtime) {
    let waiting = std::mem::take(&mut locked(&runtime.selfcheck.state).pending);
    if !waiting.is_empty() {
        let now = micros_of((runtime.selfcheck.clock)());
        let kept = match connect_current(&runtime.pg).await {
            Ok(client) => {
                let deadline = Duration::from_secs(current_config(&runtime.pg).statement_timeout_secs);
                store_all(&client, deadline, waiting, now).await
            }
            Err(error) => {
                tracing::warn!(%error, category = "connect", "enrolment drift alerts not stored, retried at the next tick");
                waiting
            }
        };
        runtime.selfcheck.store_failures.fetch_add(kept.len() as u64, Ordering::Relaxed);
        let mut state = locked(&runtime.selfcheck.state);
        let newer = std::mem::take(&mut state.pending);
        state.pending = kept;
        push_pending(&mut state, newer);
    }
}


/// The check on the blocking pool, then the verdict recorded; a check that cannot run or panics is logged and leaves the verdict to age out.
pub async fn check_and_record(runtime: &std::sync::Arc<Runtime>, check: CheckFn, audit: SelfAuditFn<'_>) {
    let owned = std::sync::Arc::clone(runtime);
    match tokio::task::spawn_blocking(move || check(&owned)).await {
        Ok(Ok(outcome)) => record(&runtime.selfcheck, outcome, audit),
        Ok(Err(error)) => tracing::warn!(%error, "enrolment credential check could not run"),
        Err(error) => tracing::warn!(%error, "enrolment credential check task failed"),
    }
}


/// One tick: skipped and counted when the last check is still running, else check, record, then store the waiting alerts.
pub async fn tick(runtime: &std::sync::Arc<Runtime>, check: CheckFn, audit: SelfAuditFn<'_>) {
    if runtime.selfcheck.running.swap(true, Ordering::SeqCst) {
        let skipped = runtime.selfcheck.skipped.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(skipped, "enrolment credential check still running, tick skipped");
    } else {
        let _release = Release(&runtime.selfcheck.running);
        check_and_record(runtime, check, audit).await;
        deliver(runtime).await;
    }
}


/// The audit record goes to the module audit log once the server has opened it.
pub fn state_audit(listener: &SharedListener, reason: &str, user_id: &str, outcome: Outcome) -> Result<(), AuditError> {
    match listener.state.get() {
        Some(state) => append_selfcheck(state, reason, user_id, outcome),
        None => Err(AuditError::Io(std::io::Error::other(NOT_OPEN))),
    }
}


/// One tick whose audit record goes to the module audit log.
pub async fn tick_audited(runtime: &std::sync::Arc<Runtime>, listener: &SharedListener) {
    let audit = |reason: &str, user_id: &str, outcome: Outcome| state_audit(listener, reason, user_id, outcome);
    tick(runtime, blocking_check, &audit).await;
}


/// A tick every `SELFCHECK_SECONDS` after the pause; the round count is the deterministic exit.
pub async fn run_ticker(runtime: std::sync::Arc<Runtime>, listener: SharedListener, rounds: u64, wait: WaitFn) {
    for _round in 0..rounds.min(SELFCHECK_ROUNDS) {
        wait(Duration::from_secs(SELFCHECK_SECONDS)).await;
        tick_audited(&runtime, &listener).await;
    }
}
