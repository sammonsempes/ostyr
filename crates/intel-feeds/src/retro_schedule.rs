//! The retro match on a schedule: one round at a time, the window ends now and covers the interval plus a margin, the settings are read again each pass.

use crate::config::{retro_settings, RetroSection};
use crate::limits::MAX_CAUSE_LINKS;
use crate::retro::{RetroError, RetroSummary};
use crate::retro_alerts::{store_run, AlertsError, StoreReport};
use crate::sample::bounded_text;
use crate::types::{AlertInsertFn, ClockFn, RunRetroFn, SaveEndFn, SnapshotFn, StopFn, WaitFn};
use core_config::heartbeat::UNREACHED_RETRY_SECONDS;
use std::error::Error;
use std::time::Duration;
use thiserror::Error;
use time::OffsetDateTime;
use tracing::{info, info_span, warn};


pub const WAIT_SLICE_SECONDS: u64 = 5;


/// `previous_end` moves only after a round whose run and insert both succeeded, so a failed round shows as a `gap` in the next summary when its span is not covered again. `failed_at` is the end of the last round when it failed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduleState {
    pub tenant: Option<String>,
    pub previous_end: Option<OffsetDateTime>,
    pub last_started: Option<OffsetDateTime>,
    pub failed_at: Option<OffsetDateTime>,
}


#[derive(Debug, Error)]
pub enum RoundFailure {
    #[error("the window start is outside the supported range")]
    Window,
    #[error("the retro run failed")]
    Run(#[source] RetroError),
    #[error("the alerts could not be stored")]
    Store(#[source] AlertsError),
}


#[derive(Debug)]
pub enum RoundOutcome {
    Failed(RoundFailure),
    Done { summary: RetroSummary, report: StoreReport },
}


/// The window ends at `now` and starts `window_seconds` before it.
pub fn window_of(section: &RetroSection, now: OffsetDateTime) -> Option<(OffsetDateTime, OffsetDateTime)> {
    i64::try_from(section.window_seconds)
        .ok()
        .and_then(|seconds| now.checked_sub(time::Duration::seconds(seconds)))
        .map(|start| (start, now))
}


/// The time the next wait counts from: the end of a failed round, else the start of the last one.
pub fn reference_of(state: &ScheduleState) -> Option<OffsetDateTime> {
    state.failed_at.or(state.last_started)
}


/// The reference is later than now: only a clock set back does that.
pub fn clock_set_back(state: &ScheduleState, now: OffsetDateTime) -> bool {
    reference_of(state).is_some_and(|reference| reference > now)
}


/// The interval, at most `UNREACHED_RETRY_SECONDS` after a failed round.
pub fn pause_seconds(section: &RetroSection, state: &ScheduleState) -> u64 {
    if state.failed_at.is_some() {
        section.interval_seconds.min(UNREACHED_RETRY_SECONDS)
    } else {
        section.interval_seconds
    }
}


/// What is left of the pause since the reference time, `None` when a round is due; a clock set back makes it due at once.
pub fn due_in(section: &RetroSection, state: &ScheduleState, now: OffsetDateTime) -> Option<Duration> {
    reference_of(state)
        .filter(|_| !clock_set_back(state, now))
        .and_then(|reference| {
            i64::try_from(pause_seconds(section, state))
                .ok()
                .and_then(|seconds| reference.checked_add(time::Duration::seconds(seconds)))
        })
        .map(|due| due - now)
        .filter(|left| left.is_positive())
        .map(time::Duration::unsigned_abs)
}


/// The error and its sources for a log, at most `MAX_CAUSE_LINKS`, each bounded and escaped; a link the previous printed one already contains is skipped.
pub fn cause_text(failure: &dyn Error) -> String {
    std::iter::successors(Some(failure), |link| (*link).source())
        .take(MAX_CAUSE_LINKS)
        .map(|link| bounded_text(&link.to_string()))
        .fold(Vec::<String>::new(), |mut printed, text| {
            if !printed.last().is_some_and(|previous| previous.contains(&text)) {
                printed.push(text);
            }
            printed
        })
        .join(": ")
}


/// One run and one insert; the state moves on only when both succeeded. A `gap` of the summary is logged here.
pub fn round(
    section: &RetroSection,
    state: ScheduleState,
    now: OffsetDateTime,
    run: &RunRetroFn,
    insert: &AlertInsertFn,
) -> (ScheduleState, RoundOutcome) {
    let settings = retro_settings(section);
    let started = ScheduleState {
        last_started: Some(now),
        tenant: Some(section.reader.tenant.clone()),
        previous_end: state.previous_end,
        failed_at: None,
    };
    let done = window_of(section, now).ok_or(RoundFailure::Window).and_then(|(start, end)| {
        let found = run(&settings, &section.ignore_networks, start, end, started.previous_end).map_err(RoundFailure::Run)?;
        let report = store_run(&settings, &found, now, insert).map_err(RoundFailure::Store)?;
        Ok((end, found.summary, report))
    });
    match done {
        Ok((end, summary, report)) => {
            summary.gap.iter().for_each(|gap| warn!(from = %gap.from, to = %gap.to, "retro gap"));
            let (groups, inserted, known) = (summary.groups, report.inserted, report.known);
            let (cut_indicators, indicators_matched) = (summary.cut.len(), summary.indicators_matched);
            let (ignored, ignored_unknown) = (summary.ignored, summary.ignored.is_none());
            let ignored_networks = section.ignore_networks.len();
            let figures = info_span!("retro_round", groups, inserted, known, cut_indicators, indicators_matched);
            figures.in_scope(|| info!(ignored, ignored_unknown, ignored_networks, "retro round done"));
            (
                ScheduleState {
                    previous_end: Some(end),
                    ..started
                },
                RoundOutcome::Done { summary, report },
            )
        }
        Err(failure) => {
            let cause = cause_text(&failure);
            warn!(cause, "retro round failed");
            (started, RoundOutcome::Failed(failure))
        }
    }
}


/// The injected edges of the schedule: settings snapshot, clock, wait, stop test, retro run, alert insert and the save of the window end.
pub struct Hooks<'a> {
    pub snapshot: &'a SnapshotFn<'a>,
    pub clock: &'a ClockFn<'a>,
    pub wait: &'a WaitFn<'a>,
    pub stop: &'a StopFn<'a>,
    pub run: &'a RunRetroFn<'a>,
    pub insert: &'a AlertInsertFn<'a>,
    pub save: &'a SaveEndFn<'a>,
}


/// After a round that ran and stored, the new window end is saved; a failed save is logged and the schedule goes on (the next restart then names a gap).
pub fn remember(hooks: &Hooks, state: &ScheduleState, outcome: &RoundOutcome) {
    if matches!(outcome, RoundOutcome::Done { .. }) {
        state.previous_end.iter().zip(state.tenant.iter()).for_each(|(end, tenant)| {
            if let Err(error) = (hooks.save)(tenant, *end) {
                let kind = error.kind();
                warn!(?kind, "retro state not saved");
            }
        });
    }
}


/// The state with no previous end when the section's tenant is not the tenant of the last round (a reload changed it); `tenant_changed` is logged once.
pub fn same_tenant(state: ScheduleState, section: &RetroSection) -> ScheduleState {
    match state.tenant.as_deref() {
        Some(tenant) if tenant != section.reader.tenant => {
            warn!("tenant_changed");
            ScheduleState { previous_end: None, ..state }
        }
        _ => state,
    }
}


/// One pass: the settings snapshot is taken now (a reload applies at the next pass), then a wait of at most `WAIT_SLICE_SECONDS` or one round; the clock is read again after a failed one. Rounds never overlap: one thread.
pub fn pass(hooks: &Hooks, state: ScheduleState) -> (ScheduleState, Option<RoundOutcome>) {
    let now = (hooks.clock)();
    match (hooks.snapshot)().and_then(|config| config.retro.clone()) {
        None => {
            (hooks.wait)(Duration::from_secs(WAIT_SLICE_SECONDS));
            (state, None)
        }
        Some(section) => match due_in(&section, &state, now) {
            Some(left) => {
                (hooks.wait)(left.min(Duration::from_secs(WAIT_SLICE_SECONDS)));
                (state, None)
            }
            None => {
                if clock_set_back(&state, now) {
                    warn!("clock_set_back");
                }
                let (next, outcome) = round(&section, same_tenant(state, &section), now, hooks.run, hooks.insert);
                remember(hooks, &next, &outcome);
                let failed_at = matches!(outcome, RoundOutcome::Failed(_)).then(|| (hooks.clock)());
                (ScheduleState { failed_at, ..next }, Some(outcome))
            }
        },
    }
}


/// At most `max_passes` passes from `initial`, stopping at the first one where `stop` answers true; every round outcome goes to `report`.
pub fn run_schedule(hooks: &Hooks, initial: ScheduleState, max_passes: u64, report: &mut dyn FnMut(&RoundOutcome)) -> ScheduleState {
    let stopped = (0..max_passes).try_fold(initial, |state, _| {
        if (hooks.stop)() {
            Err(state)
        } else {
            let (next, outcome) = pass(hooks, state);
            outcome.iter().for_each(&mut *report);
            Ok(next)
        }
    });
    stopped.unwrap_or_else(|state| state)
}
