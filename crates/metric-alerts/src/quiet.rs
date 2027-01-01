//! Since when a series is back to normal, by kind of rule.

use crate::evaluate::{leveled, stays, step, Inputs, Level, ABSENCE_INTERVALS};
use crate::model::{Condition, Rule};
use crate::query::{window_and_step, EVALUATION_STEP_SECONDS};
use crate::sets::MAX_SILENT_SECONDS;
use crate::share::Figures;
use crate::state::{active_since, AlertState};
use crate::types::{Point, Timestamp};


/// Back to normal without a break from `since` to `until`, points for a level, rounds for an absence; `seen` is the last round that answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub since: Timestamp,
    pub until: Timestamp,
    pub seen: Timestamp,
}


/// What one series says of its return; `asked` once the store gave its open alerts, until it fires again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Quiet {
    pub run: Option<Run>,
    pub asked: bool,
}


/// One series in one round: its state, its run, whether its points show it out of any breach, whether its query answered, and the newest figures of a share.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Judged {
    pub state: AlertState,
    pub run: Option<Run>,
    pub calm: bool,
    pub answered: bool,
    pub figures: Option<Figures>,
}


/// The run with one more point: it ends at a point that is not past the clear level, and starts again after a minute without a point.
pub fn lengthen(run: Option<(Timestamp, Timestamp)>, sample: &Point, level: &Level) -> Option<(Timestamp, Timestamp)> {
    let minute = |at: Timestamp| at / EVALUATION_STEP_SECONDS;
    let joined = run.filter(|(_, last)| minute(sample.0) <= minute(*last).saturating_add(1));
    let (first, last) = joined.unwrap_or((sample.0, sample.0));
    (!stays(level, sample.1)).then_some((first, last.max(sample.0)))
}


/// The run of a level over the window that starts at `from`; it goes on from the last round only when the two windows leave no time unread.
pub fn level_run(previous: Option<Run>, samples: &[Point], level: &Level, (from, now): (Timestamp, Timestamp)) -> Option<Run> {
    let kept = previous.filter(|run| from <= run.seen);
    let first = kept.map_or(0, |run| run.since);
    samples
        .iter()
        .filter(|sample| sample.0 >= first)
        .fold(kept.map(|run| (run.since, run.until)), |run, sample| lengthen(run, sample, level))
        .map(|(since, until)| Run { since, until, seen: now })
}


/// The run of a series that this round finds back to normal; it starts at `first` when the last such round is more than `longest` ago.
pub fn round_run(previous: Option<Run>, first: Timestamp, now: Timestamp, longest: u64) -> Run {
    let kept = previous.filter(|run| now.saturating_sub(run.seen) <= longest);
    Run {
        since: kept.map_or(first, |run| run.since),
        until: now,
        seen: now,
    }
}


/// The longest time between two rounds that leaves no silence of the interval unseen.
pub fn longest_pause(interval: u64, pause: u64) -> u64 {
    ABSENCE_INTERVALS.saturating_mul(interval).saturating_add(pause)
}


/// Some point leaves the series out of any breach.
pub fn was_calm(samples: &[Point], level: &Level, previous: &AlertState) -> bool {
    let mut run = active_since(previous);
    samples.iter().any(|sample| {
        run = step(run, sample, level);
        run.is_none()
    })
}


/// Judges one series whose query answered; a forecast has no way back to normal.
pub fn judged(
    rule: &Rule,
    (points, inputs): (&[Point], &Inputs<'_>),
    (previous, run): (&AlertState, Option<Run>),
    state: AlertState,
    (now, pause): (Timestamp, u64),
) -> Judged {
    let (next, calm) = match (leveled(rule, points, inputs), &rule.condition) {
        (Some((samples, level)), _) => {
            let from = now.saturating_sub(window_and_step(rule).0);
            (level_run(run, &samples, &level, (from, now)), was_calm(&samples, &level, previous))
        }
        (None, Condition::Absence { interval }) if active_since(&state).is_none() => {
            (Some(round_run(run, now, now, longest_pause(*interval, pause))), false)
        }
        (None, _) => (None, false),
    };
    Judged {
        state,
        run: next,
        calm,
        answered: true,
        figures: None,
    }
}


/// Since when the series is back, once that has lasted `close_after`, over more than one point, in a round that answered and on a point that is not old.
pub fn back_since(run: Option<Run>, close_after: u64, now: Timestamp) -> Option<Timestamp> {
    run.filter(|found| found.seen == now && now.saturating_sub(found.until) <= MAX_SILENT_SECONDS)
        .filter(|found| found.until > found.since && found.until - found.since >= close_after)
        .map(|found| found.since)
}
