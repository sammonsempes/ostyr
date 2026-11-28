//! One retro round: at most `RETRO_STEPS_PER_ROUND` steps over (tenant, rule) pairs taken in turn, the interrupt read before each step.

use crate::error::StepError;
use crate::model::AlertRecord;
use crate::retro_cursor::{prune_cursors, RetroCursors};
use crate::retro_rules::{RetroRule, LOSS_ID_PREFIX};
use crate::retro_step::{retro_step, StepInput};
use crate::types::{RetroInsertFn, RetroReadFn, RetroSaveFn};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ops::ControlFlow;
use time::OffsetDateTime;
use tracing::{info, warn};


pub const RETRO_STEPS_PER_ROUND: usize = 8;


pub const MAX_RETRO_RULES: usize = 256;


pub const MAX_RETRO_ALERTS_PER_ROUND: usize = 5_000;


pub const LOSS_ALERT_INTERVAL_SECONDS: i64 = 3_600;


pub const FINGERPRINT_LOG_CHARS: usize = 12;


/// The cursors, where the next round starts in the pair list, and when each pair last stored a loss alert.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetroState {
    pub cursors: RetroCursors,
    pub position: usize,
    pub last_loss: BTreeMap<(String, String), i64>,
}


#[derive(Debug, Clone, Copy)]
pub struct RoundInput<'a> {
    pub rules: &'a [RetroRule],
    pub tenants: &'a [String],
    pub now: OffsetDateTime,
}


pub struct RoundIo<'a> {
    pub read: &'a RetroReadFn<'a>,
    pub insert: &'a RetroInsertFn<'a>,
    pub save: &'a RetroSaveFn<'a>,
    pub stop: &'a dyn Fn() -> bool,
}


/// Counts only: `visited` pairs reached, `steps` that finished, `longest_window` the longest window read in seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoundReport {
    pub visited: usize,
    pub steps: usize,
    pub budget_skipped: usize,
    pub errors: usize,
    pub suppressed_losses: usize,
    pub longest_window: i64,
    pub stopped: bool,
}


struct Acc {
    state: RetroState,
    report: RoundReport,
    worked: BTreeMap<String, usize>,
}


/// Every (tenant, rule) pair, tenants varying fastest, so consecutive slots serve different tenants.
pub fn pairs<'a>(input: &RoundInput<'a>) -> impl Iterator<Item = (&'a String, &'a RetroRule)> + Clone + use<'a> {
    let (rules, tenants) = (input.rules, input.tenants);
    rules.iter().flat_map(move |rule| tenants.iter().map(move |tenant| (tenant, rule)))
}


pub fn live_pairs(input: &RoundInput<'_>) -> Vec<(String, String)> {
    pairs(input).map(|(tenant, rule)| (tenant.clone(), rule.fingerprint.clone())).collect()
}


pub fn step_error_kind(error: &StepError) -> &'static str {
    match error {
        StepError::Read(_) => "read",
        StepError::Insert(_) => "insert",
        StepError::Save(_) => "save",
    }
}


pub fn is_loss(record: &AlertRecord) -> bool {
    record.rule_id.starts_with(LOSS_ID_PREFIX)
}


fn run_pair(input: &RoundInput<'_>, io: &RoundIo<'_>, mut acc: Acc, (tenant, rule): (&String, &RetroRule)) -> Acc {
    acc.report.visited += 1;
    if acc.worked.get(tenant).copied().unwrap_or(0) >= MAX_RETRO_ALERTS_PER_ROUND {
        acc.report.budget_skipped += 1;
    } else {
        let now_epoch = input.now.unix_timestamp();
        let key = (tenant.clone(), rule.fingerprint.clone());
        let allow_loss = acc
            .state
            .last_loss
            .get(&key)
            .is_none_or(|last| now_epoch.saturating_sub(*last) >= LOSS_ALERT_INTERVAL_SECONDS);
        let dropped = Cell::new(usize::MIN);
        let insert = |batch_tenant: &str, records: &[AlertRecord]| {
            let kept: Vec<AlertRecord> = records.iter().filter(|record| allow_loss || !is_loss(record)).cloned().collect();
            dropped.set(dropped.get() + records.len() - kept.len());
            (io.insert)(batch_tenant, &kept)
        };
        let step = StepInput {
            rule,
            tenant,
            now: input.now,
        };
        match retro_step(&step, &acc.state.cursors, io.read, &insert, io.save) {
            Ok((cursors, report)) => {
                acc.state.cursors = cursors;
                if report.losses > 0 && allow_loss {
                    acc.state.last_loss.insert(key, now_epoch);
                }
                acc.worked.insert(
                    tenant.clone(),
                    acc.worked.get(tenant).copied().unwrap_or(0) + report.found + report.losses,
                );
                acc.report.steps += 1;
                acc.report.suppressed_losses += dropped.get();
                acc.report.longest_window = acc.report.longest_window.max(report.end.saturating_sub(report.start));
            }
            Err(error) => {
                let kind = step_error_kind(&error);
                let position = acc.report.visited;
                let rule_prefix: String = rule.fingerprint.chars().take(FINGERPRINT_LOG_CHARS).collect();
                warn!(kind, position, rule_prefix, "retro step failed");
                acc.report.errors += 1;
            }
        }
    }
    acc
}


/// Prunes the cursors and loss times to the live pairs, then runs the steps; a stop seen before a step ends the round with the steps done.
pub fn retro_round(input: &RoundInput<'_>, io: &RoundIo<'_>, state: RetroState) -> (RetroState, RoundReport) {
    let live = live_pairs(input);
    let total = live.len();
    let budget = RETRO_STEPS_PER_ROUND.min(total);
    let start = state.position.checked_rem(total).unwrap_or(0);
    let mut pruned = state;
    pruned.cursors = prune_cursors(&pruned.cursors, &live);
    pruned.last_loss.retain(|key, _| live.contains(key));
    let begin = Acc {
        state: pruned,
        report: RoundReport::default(),
        worked: BTreeMap::new(),
    };
    let ended = pairs(input).cycle().skip(start).take(budget).try_fold(begin, |acc, pair| {
        if (io.stop)() {
            ControlFlow::Break(acc)
        } else {
            ControlFlow::Continue(run_pair(input, io, acc, pair))
        }
    });
    let (mut finished, stopped) = match ended {
        ControlFlow::Break(acc) => (acc, true),
        ControlFlow::Continue(acc) => (acc, false),
    };
    finished.report.stopped = stopped;
    finished.state.position = start + finished.report.visited;
    let report = finished.report;
    let (steps, errors, budget_skipped, suppressed_losses) = (report.steps, report.errors, report.budget_skipped, report.suppressed_losses);
    info!(steps, errors, budget_skipped, suppressed_losses, "retro round done");
    (finished.state, report)
}
