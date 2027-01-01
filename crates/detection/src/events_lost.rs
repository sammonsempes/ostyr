//! The alert that tells how many events the bus dropped before detection read them.

use crate::detect::{clock_ms, count_refused, is_permanent, kind_of, report_due};
use crate::error::SinkError;
use crate::model::{AlertRecord, Detector, LossTiming, LostEvents, PendingLoss, LOSS_REPORT_SECONDS};
use crate::retro_round::LOSS_ALERT_INTERVAL_SECONDS;
use alerts::id::alert_id;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::PoisonError;
use std::time::{Duration, Instant};
use stream_correlation::level::Level;
use tracing::warn;


/// Reserved: `check_rules` refuses a correlation that takes this id.
pub const EVENTS_LOST_RULE: &str = "detection.events-lost";


pub const LOSS_ALERT_HOLD_SECONDS: u64 = 300;


/// A loss this many times the last number told does not wait for the hour.
pub const LOSS_ALERT_GROWTH: u64 = 10;


pub const LOST_FIELD: &str = "lost_events";


pub const LOST_BEFORE_FIELD: &str = "lost_before";


pub const LOSS_TIMING: LossTiming = LossTiming {
    hold_seconds: LOSS_ALERT_HOLD_SECONDS,
    interval_seconds: LOSS_ALERT_INTERVAL_SECONDS.unsigned_abs(),
};


/// The tenant the next alert goes to: a lost event can no longer be read, so its own is unknown.
pub fn note_tenant(detector: &Detector, tenant: &str) {
    detector.lost_events.lock().unwrap_or_else(PoisonError::into_inner).last_tenant = Some(tenant.to_owned());
}


/// Due after the hold and, once something was told, after the interval, or as soon as the hold allows for a much larger loss.
pub fn loss_due(state: &LostEvents, timing: LossTiming, untold: u64, now: Instant) -> bool {
    let hold = Duration::from_secs(timing.hold_seconds);
    let held = state.since.is_some_and(|(at, _)| report_due(Some(at), now, hold));
    let spaced = report_due(state.told_at, now, Duration::from_secs(timing.interval_seconds));
    let grown = state.told_at.is_some_and(|at| report_due(Some(at), now, hold)) && untold >= state.told_count.saturating_mul(LOSS_ALERT_GROWTH);
    (held && spaced) || grown
}


/// Counts, a sequence and times of the clock only: nothing comes from an event.
pub fn loss_record(tenant: &str, (count, before, total): (u64, u64, u64), (first_ms, last_ms): (i64, i64)) -> AlertRecord {
    let event_ids = vec![format!("events-lost:{before}:{total}:{first_ms}")];
    AlertRecord {
        id: alert_id(tenant, EVENTS_LOST_RULE, &event_ids),
        tenant: tenant.to_owned(),
        rule_id: EVENTS_LOST_RULE.to_owned(),
        rule_title: format!("Events lost before detection read them: {count}"),
        level: Level::High,
        group: BTreeMap::from([
            (LOST_FIELD.to_owned(), count.to_string()),
            (LOST_BEFORE_FIELD.to_owned(), before.to_string()),
        ]),
        first_ms,
        last_ms,
        event_ids,
        dedupe: None,
        agent_id: None,
        subject: BTreeMap::new(),
    }
}


/// Builds the alert when it is due, once: what it says no longer changes, whatever is lost meanwhile. Returns how many events are not told yet.
fn prepare(detector: &Detector, state: &mut LostEvents, now: Instant, stopping: bool) -> u64 {
    let total = detector.pulls.lost_total.load(Ordering::SeqCst);
    let untold = total.saturating_sub(state.told_total);
    if untold > 0 {
        let wall_ms = clock_ms((detector.wall)());
        let (_, first_ms) = *state.since.get_or_insert((now, wall_ms));
        let due = stopping || loss_due(state, detector.loss_timing, untold, now);
        if due && state.pending.is_none() {
            let before = detector.pulls.lost_before.load(Ordering::SeqCst);
            state.pending = state.last_tenant.as_ref().map(|tenant| PendingLoss {
                total,
                count: untold,
                record: loss_record(tenant, (untold, before, total), (first_ms, wall_ms)),
            });
        }
    }
    untold
}


/// One try of the alert that waits, never a retry in place: reading goes on. True once it is stored, or refused for good.
fn send(detector: &Detector, state: &mut LostEvents, (now, stopping): (Instant, bool), untold: u64) -> bool {
    let ready = stopping || report_due(state.tried_at, now, Duration::from_secs(LOSS_REPORT_SECONDS));
    match state.pending.take_if(|_| ready) {
        Some(pending) => match (detector.commit)(&detector.store, &pending.record.tenant, std::slice::from_ref(&pending.record)) {
            Err(error) if !is_permanent(&error) => {
                warn!(untold, %error, "the alert of lost events was not stored");
                state.pending = Some(pending);
                state.tried_at = Some((detector.now)());
                false
            }
            settled => {
                count_refusal(detector, settled);
                *state = LostEvents {
                    told_total: pending.total,
                    told_count: pending.count,
                    told_at: Some(now),
                    last_tenant: state.last_tenant.take(),
                    ..LostEvents::default()
                };
                true
            }
        },
        None => false,
    }
}


fn count_refusal(detector: &Detector, settled: Result<usize, SinkError>) {
    if let Err(error) = settled {
        count_refused(detector, &kind_of(&error), 1);
    }
}


fn tell_once(detector: &Detector, state: &mut LostEvents, stopping: bool) -> bool {
    let now = (detector.now)();
    let untold = prepare(detector, state, now, stopping);
    if stopping && untold > 0 && state.last_tenant.is_none() {
        warn!(untold, "events lost before any tenant was seen, no alert raised");
    }
    send(detector, state, (now, stopping), untold)
}


/// Tells the events lost since the last alert, when it is due; `stopping` waits for nothing, and tells after a waiting alert what was lost since it was built.
pub fn tell_lost_events(detector: &Detector, stopping: bool) {
    let mut state = detector.lost_events.lock().unwrap_or_else(PoisonError::into_inner);
    if tell_once(detector, &mut state, stopping) && stopping {
        tell_once(detector, &mut state, stopping);
    }
}
