use crate::admin::open_admin_directory;
use crate::apply::deliver;
use crate::limits::{
    REASON_MISSING, REASON_NO_ANSWER, REASON_PARAMETER, REDELIVERED_RESULT, REDELIVERY_FAILED_RESULT, REDELIVER_ACTION, RESULT_PARAMETER,
    STATUS_NOT_FOUND, STATUS_OK,
};
use crate::model::{Applied, RecheckOutcome};
use crate::types::{AuditProbeFn, RunnerFn, StatusFn, TickWaitFn};
use core_audit::model::Outcome;
use core_config::reload::{current_config, reload_entry, ReloadEngine};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::PoisonError;
use std::time::Duration;
use tracing::{debug, error, info, warn};


/// What Caddy's answer to `GET /id/<id>` means: 200 present, 404 lost, anything else (another status, a refused or silent socket) no answer.
pub fn classify(answer: io::Result<u16>) -> RecheckOutcome {
    match answer {
        Ok(STATUS_OK) => RecheckOutcome::Present,
        Ok(STATUS_NOT_FOUND) => RecheckOutcome::Missing,
        Ok(status) => {
            debug!(status, "recheck: unexpected status");
            RecheckOutcome::NoAnswer
        }
        Err(failure) => {
            let kind = failure.kind();
            debug!(?kind, "recheck: no answer");
            RecheckOutcome::NoAnswer
        }
    }
}


/// The audited reason class of a failed recheck.
pub fn reason_of(outcome: RecheckOutcome) -> &'static str {
    if outcome == RecheckOutcome::Missing {
        REASON_MISSING
    } else {
        REASON_NO_ANSWER
    }
}


/// Pushes the current applied configuration again through `deliver` and audits `waf.redeliver` with the reason class and the outcome; never the key. True when the delivery succeeded.
pub fn redeliver(engine: &ReloadEngine<Applied>, applied: &Applied, (runner, probe): (RunnerFn, Option<&AuditProbeFn>), reason: &str) -> bool {
    let delivery = deliver(applied, runner, probe);
    let (outcome, result) = match &delivery {
        Ok(_) => (Outcome::Success, REDELIVERED_RESULT),
        Err(failure) => {
            debug!(%failure, "redelivery failed");
            (Outcome::Failure, REDELIVERY_FAILED_RESULT)
        }
    };
    let mut entry = reload_entry(
        &engine.context,
        outcome,
        [(RESULT_PARAMETER, result.to_owned()), (REASON_PARAMETER, reason.to_owned())],
    );
    entry.action = REDELIVER_ACTION.to_owned();
    if let Err(audit_error) = (engine.audit)(entry) {
        error!(%audit_error, "cannot audit the redelivery");
    }
    delivery.is_ok()
}


/// One recheck under the reload gate, so it never runs beside a reload; the stop flag is read there before the status read and again after it, before any delivery. The flag is true when a redelivery succeeded.
pub fn recheck_once(engine: &ReloadEngine<Applied>, (runner, probe, status): (RunnerFn, Option<&AuditProbeFn>, StatusFn)) -> (RecheckOutcome, bool) {
    let _serial = engine.gate.lock().unwrap_or_else(PoisonError::into_inner);
    if engine.stopping.load(Ordering::SeqCst) {
        (RecheckOutcome::Stopping, false)
    } else {
        let applied = current_config(engine);
        let deadline = Duration::from_secs(applied.settings.deadline_seconds);
        let answer = open_admin_directory(&applied.settings.admin_socket)
            .map_err(io::Error::other)
            .and_then(|admin| status(&admin, &applied.id, deadline));
        let outcome = classify(answer);
        if outcome == RecheckOutcome::Present {
            (outcome, false)
        } else if engine.stopping.load(Ordering::SeqCst) {
            (RecheckOutcome::Stopping, false)
        } else {
            (outcome, redeliver(engine, &applied, (runner, probe), reason_of(outcome)))
        }
    }
}


/// The run of failed rechecks after this one: logged at counts 1, 2, 4, 8 and so on with the delivery result, and once when Caddy holds the configuration again.
pub fn recheck_step(failures: u64, (outcome, delivered): (RecheckOutcome, bool)) -> u64 {
    match outcome {
        RecheckOutcome::Stopping => failures,
        RecheckOutcome::Present => {
            if failures > 0 {
                info!(failures, "caddy holds the configuration again");
            }
            0
        }
        RecheckOutcome::Missing | RecheckOutcome::NoAnswer => {
            let count = failures.saturating_add(1);
            let result = if delivered { REDELIVERED_RESULT } else { REDELIVERY_FAILED_RESULT };
            if count.is_power_of_two() {
                warn!(count, result, "caddy does not hold the configuration");
            }
            count
        }
    }
}


/// True when the interval elapsed; false when the stop channel fired or closed.
pub fn wait_for_tick(stop: &Receiver<()>, interval: Duration) -> bool {
    matches!(stop.recv_timeout(interval), Err(RecvTimeoutError::Timeout))
}


/// One tick per `recheck_seconds` of the current settings (read again each time, so a reload changes it) until the wait says stop.
pub fn tick_source<'a>(engine: &'a ReloadEngine<Applied>, stop: &'a Receiver<()>, wait: TickWaitFn) -> impl Iterator<Item = ()> + 'a {
    std::iter::from_fn(move || {
        let interval = Duration::from_secs(current_config(engine).settings.recheck_seconds);
        wait(stop, interval).then_some(())
    })
}


/// Rechecks once per tick, at most one delivery per tick; the count of failed rechecks in a row at the end.
pub fn run_rechecks(ticks: impl Iterator<Item = ()>, engine: &ReloadEngine<Applied>, wiring: (RunnerFn, Option<&AuditProbeFn>, StatusFn)) -> u64 {
    ticks.fold(0, |failures, ()| recheck_step(failures, recheck_once(engine, wiring)))
}
