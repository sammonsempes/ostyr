//! What became of each order of a deployment: the outcome lines the agents wrote, read under the events permits, then one conditional update per device.
#![cfg(unix)]


use crate::command_outcomes::{error_category, permitted_read, OutcomeState, OUTCOME_FAILURE, OUTCOME_SUCCESS};
use crate::commands::Refusal;
use crate::deployments::store_refusal;
use crate::deployments_advance::{clock_seconds, prefix_of, FailedDevice, Target, ISSUING_GRACE_SECONDS};
use crate::deployments_store::{mark_closed, mark_late, mark_outcome, read_late, read_older, read_open, OpenRun, OrderNumbers, STOP_WORDS};
use crate::types::JoinedRead;
use agent_command::deploy::{DEPLOY_FAILURE_WORDS, DEPLOY_MAX_RUN_SECONDS, DEPLOY_SUCCESS_WORDS};
use command_issue::limits::ISSUE_LIFETIME_SECONDS;
use core_api::types::SharedState;
use hunt_packs::command_outcome::{OutcomeKey, OutcomePair, OutcomeReadError, OutcomeRows};
use hunt_packs::events::FetchSettings;
use remote_shell::error::StoreError;
use remote_shell::types::SharedStore;
use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use utoipa::ToSchema;


pub const DEPLOY_KIND: &str = "deploy_package";


/// Once spent, no new read starts; the worst case adds the one read in flight.
pub const OUTCOME_CALL_BUDGET_SECONDS: u64 = 15;


pub const MAX_OUTCOME_READS_PER_CALL: usize = 32;


/// How long after the last moment of a run its outcome is still waited for.
pub const OUTCOME_WAIT_SECONDS: u64 = 3_600;


/// The word of an order nobody answered for: a silent agent is a failure, never a success.
pub const NO_OUTCOME: &str = "no_outcome";


/// The word of an order with two different outcomes.
pub const OUTCOME_CONFLICT: &str = "outcome_conflict";


/// What the audit says of an order of another run that ended well.
pub const CLOSED_SUCCEEDED: &str = "succeeded";


/// What the audit says of an old order that only stopped counting on its device.
pub const CLOSED_AGED: &str = "aged";


/// How the module reads outcomes, and where the next call begins among the devices that still wait, and among those closed by silence.
#[derive(Clone)]
pub struct DeployOutcomes {
    pub state: OutcomeState,
    pub turn: Arc<AtomicUsize>,
    pub late_turn: Arc<AtomicUsize>,
}


/// What one call learnt of the orders already given; nothing here is an order of this call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct SettleReport {
    /// The devices that reported a success
    pub settled_succeeded: Vec<String>,
    /// The devices that reported a failure, two different outcomes (`outcome_conflict`, or the stop word one of them holds) or nothing in time (`no_outcome`); a stop word that came after the silence is named here too
    pub settled_failed: Vec<FailedDevice>,
    /// The orders without an outcome yet
    pub waiting: u64,
    /// The orders this call did not look at: read cap, time budget or full pool
    pub unread: u64,
    /// The orders whose outcome could not be read or is not a known word
    pub outcome_unreadable: u64,
    /// The rows another call changed first
    pub raced: u64,
    /// The old orders that no longer count on their device: other runs, and failures already shown
    pub closed: u64,
    /// Each closed order by name, for the audit only: its word is not one of this deployment
    #[serde(skip)]
    pub closed_orders: Vec<String>,
}


/// What one read says of one order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Succeeded,
    Failed(&'static str),
    Waiting,
    /// The store answered with something that is no known outcome
    Unreadable,
    /// The store did not answer: this says nothing of the device
    StoreFailed,
}


/// What to write for one order, or why nothing is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Succeed,
    Fail(&'static str),
    Close,
    Wait,
    Unreadable,
}


/// Everything one settling works on: one store, one reader, one clock.
pub struct Settling<'a> {
    pub app: &'a SharedState,
    pub store: &'a SharedStore,
    pub outcomes: &'a DeployOutcomes,
    pub target: &'a Target,
    pub started: Instant,
}


pub fn seconds_of(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}


/// How long after its start a row may still see its order leave, and that order expire.
pub fn leave_seconds() -> i64 {
    ISSUING_GRACE_SECONDS.saturating_add(seconds_of(ISSUE_LIFETIME_SECONDS))
}


/// From the expiry of an order to the moment its silence is a failure.
pub fn patience_seconds() -> i64 {
    seconds_of(DEPLOY_MAX_RUN_SECONDS + OUTCOME_WAIT_SECONDS)
}


/// The second after which nothing more is expected of this order.
pub fn deadline_of(run: &OpenRun) -> i64 {
    run.order
        .as_ref()
        .map_or(run.started_at.saturating_add(leave_seconds()), |order| seconds_of(order.expires_at))
        .saturating_add(patience_seconds())
}


/// The key of the row, never of the caller; an order may expire long before its install ends, so the window is wider than its life.
pub fn outcome_key(device: &str, order: &OrderNumbers) -> OutcomeKey {
    OutcomeKey {
        kind: DEPLOY_KIND.to_owned(),
        agent: device.to_owned(),
        sequence: order.sequence,
        issued_at: order.issued_at,
        expires_at: order.expires_at.saturating_add(DEPLOY_MAX_RUN_SECONDS),
    }
}


/// A word is taken from our own list, so no text of an agent is ever stored.
pub fn pair_verdict(pair: &OutcomePair) -> Verdict {
    match pair.outcome.as_str() {
        OUTCOME_SUCCESS if DEPLOY_SUCCESS_WORDS.contains(&pair.reason.as_str()) => Verdict::Succeeded,
        OUTCOME_FAILURE => DEPLOY_FAILURE_WORDS
            .iter()
            .find(|word| **word == pair.reason)
            .map_or(Verdict::Unreadable, |word| Verdict::Failed(word)),
        _ => Verdict::Unreadable,
    }
}


/// The word that stops the deployment even after its order was closed by silence; any other late answer changes nothing.
pub fn late_word(verdict: Verdict) -> Option<&'static str> {
    match verdict {
        Verdict::Failed(word) if STOP_WORDS.contains(&word) => Some(word),
        _ => None,
    }
}


/// Two different outcomes are a conflict, or the stop word that one of them holds.
pub fn rows_verdict(rows: &OutcomeRows) -> Verdict {
    match rows.pairs.as_slice() {
        [] => Verdict::Waiting,
        [pair] => pair_verdict(pair),
        several => several
            .iter()
            .map(pair_verdict)
            .find(|verdict| late_word(*verdict).is_some())
            .unwrap_or(Verdict::Failed(OUTCOME_CONFLICT)),
    }
}


pub fn read_verdict(joined: &JoinedRead) -> Verdict {
    match joined {
        Ok(Ok(rows)) => rows_verdict(rows),
        Ok(Err(error)) => {
            let category = error_category(error);
            tracing::warn!(category, "deployment outcome read failed");
            match error {
                OutcomeReadError::MalformedReply | OutcomeReadError::BodyOverCap => Verdict::Unreadable,
                _ => Verdict::StoreFailed,
            }
        }
        Err(_error) => {
            tracing::error!("deployment outcome task failed");
            Verdict::StoreFailed
        }
    }
}


/// A silence or an unknown word becomes final once `late`; a store that does not answer never does, whatever the hour.
pub fn step_of(verdict: Verdict, late: bool, issued: bool) -> Step {
    match verdict {
        Verdict::Succeeded => Step::Succeed,
        Verdict::Failed(word) => Step::Fail(word),
        Verdict::Waiting | Verdict::Unreadable if late && issued => Step::Fail(NO_OUTCOME),
        Verdict::Waiting | Verdict::Unreadable if late => Step::Close,
        Verdict::Waiting => Step::Wait,
        Verdict::Unreadable | Verdict::StoreFailed => Step::Unreadable,
    }
}


/// Writes one step; false when the row was no longer the one that was read.
pub async fn write_step(store: &SharedStore, run: &OpenRun, sequence: u64, now: i64, step: Step) -> Result<bool, StoreError> {
    match step {
        Step::Succeed => mark_outcome(store, &run.key, &run.device, sequence, now, None).await,
        Step::Fail(word) => mark_outcome(store, &run.key, &run.device, sequence, now, Some(word)).await,
        Step::Close => mark_closed(store, &run.key, &run.device, now).await,
        Step::Wait | Step::Unreadable => Ok(true),
    }
}


/// The word comes first and `/` separates the names: the redaction of the audit reads `token:` as a credential.
pub fn note_closed(report: &mut SettleReport, run: &OpenRun, word: &str) {
    report.closed += 1;
    report
        .closed_orders
        .push(format!("{word}:{}/{}/{}", run.key.deployment, prefix_of(&run.key.digest), run.device));
}


/// Another run of the device is counted `closed` and never named in the answer: its words would read as those of this deployment.
pub fn note_step(report: &mut SettleReport, run: &OpenRun, own: bool, step: Step, written: bool) {
    match (own, written, step) {
        (false, true, Step::Succeed) => note_closed(report, run, CLOSED_SUCCEEDED),
        (false, true, Step::Fail(word)) => note_closed(report, run, word),
        (_, true, Step::Close) => note_closed(report, run, CLOSED_AGED),
        (false, _, _) => (),
        (true, false, _) => report.raced += 1,
        (true, true, Step::Succeed) => report.settled_succeeded.push(run.device.clone()),
        (true, true, Step::Fail(reason)) => report.settled_failed.push(FailedDevice {
            device: run.device.clone(),
            reason,
        }),
        (true, true, Step::Wait) => report.waiting += 1,
        (true, true, Step::Unreadable) => report.outcome_unreadable += 1,
    }
}


/// Reads one outcome and records it; false when the pool of the events module was full, so nothing was read.
pub async fn settle_order(
    settling: &Settling<'_>,
    settings: &FetchSettings,
    run: &OpenRun,
    order: &OrderNumbers,
    report: &mut SettleReport,
) -> Result<bool, StoreError> {
    let key = outcome_key(&run.device, order);
    let asked_at = clock_seconds(settling.app);
    match permitted_read(&settling.outcomes.state, settings.clone(), run.key.scope.clone(), key).await {
        None => Ok(false),
        Some(joined) => {
            let step = step_of(read_verdict(&joined), asked_at > deadline_of(run), run.issued);
            let written = write_step(settling.store, run, order.sequence, clock_seconds(settling.app), step).await?;
            note_step(report, run, run.key == settling.target.key, step, written);
            Ok(true)
        }
    }
}


/// Reads again an order closed by silence: only a stop word is recorded. False when the pool of the events module was full.
pub async fn settle_late(
    settling: &Settling<'_>,
    settings: &FetchSettings,
    run: &OpenRun,
    order: &OrderNumbers,
    report: &mut SettleReport,
) -> Result<bool, StoreError> {
    let key = outcome_key(&run.device, order);
    match permitted_read(&settling.outcomes.state, settings.clone(), run.key.scope.clone(), key).await {
        None => Ok(false),
        Some(joined) => {
            let verdict = read_verdict(&joined);
            if let Some(word) = late_word(verdict) {
                let written = mark_late(settling.store, &run.key, &run.device, order.sequence, clock_seconds(settling.app), word).await?;
                note_step(report, run, true, Step::Fail(word), written);
            } else if matches!(verdict, Verdict::Unreadable | Verdict::StoreFailed) {
                report.outcome_unreadable += 1;
            }
            Ok(true)
        }
    }
}


/// An order without its numbers has no line to read: it only stops counting on its device once nobody can still wait for it.
pub async fn settle_unnumbered(settling: &Settling<'_>, run: &OpenRun, report: &mut SettleReport) -> Result<(), StoreError> {
    let now = clock_seconds(settling.app);
    if now > deadline_of(run) {
        let written = mark_closed(settling.store, &run.key, &run.device, now).await?;
        note_step(report, run, run.key == settling.target.key, Step::Close, written);
    }
    Ok(())
}


/// The same orders from the turn on, so that silent ones never hide the others for ever.
pub fn rotated(mut runs: Vec<OpenRun>, turn: usize) -> Vec<OpenRun> {
    let shift = turn.checked_rem(runs.len()).unwrap_or(0);
    runs.rotate_left(shift);
    runs
}


/// The orders with a line to read: the devices of this deployment, what other runs left on them, then the ones closed by silence (`true`), each of the first and the last from its own turn on.
pub fn reading_order(own: Vec<OpenRun>, older: Vec<OpenRun>, late: Vec<OpenRun>, turns: (usize, usize)) -> Vec<(bool, OpenRun)> {
    let (turn, late_turn) = turns;
    rotated(own, turn)
        .into_iter()
        .chain(older)
        .map(|run| (false, run))
        .chain(rotated(late, late_turn).into_iter().map(|run| (true, run)))
        .collect()
}


/// Reads what is known of every open order, within the read cap, the time budget and the events permits. No transaction, no lock and no connection is held during a read; nothing is ordered here.
pub async fn settle_rows(settling: &Settling<'_>, report: &mut SettleReport) -> Result<(), StoreError> {
    let key = &settling.target.key;
    let own = read_open(settling.store, key).await?;
    let devices: Vec<&str> = settling
        .target
        .entry
        .waves
        .iter()
        .flat_map(|wave| wave.devices.iter().map(String::as_str))
        .collect();
    let before = clock_seconds(settling.app).saturating_sub(patience_seconds());
    let older = read_older(settling.store, key, &devices.join(","), leave_seconds(), before).await?;
    let late = read_late(settling.store, key).await?;
    let (numbered, unnumbered): (Vec<OpenRun>, Vec<OpenRun>) = own.into_iter().partition(|run| run.order.is_some());
    let (older_numbered, older_unnumbered): (Vec<OpenRun>, Vec<OpenRun>) = older.into_iter().partition(|run| run.order.is_some());
    for run in unnumbered.iter().chain(&older_unnumbered) {
        settle_unnumbered(settling, run, report).await?;
    }
    let settings = (settling.outcomes.state.settings)();
    let budget = Duration::from_secs(OUTCOME_CALL_BUDGET_SECONDS);
    let outcomes = settling.outcomes;
    let turns = (outcomes.turn.load(Ordering::Relaxed), outcomes.late_turn.load(Ordering::Relaxed));
    let queue = reading_order(numbered, older_numbered, late, turns);
    let mut reads = 0;
    let mut late_reads = 0;
    for (is_late, run) in &queue {
        let asked = match &run.order {
            Some(order) if reads < MAX_OUTCOME_READS_PER_CALL && settling.started.elapsed() < budget => {
                if *is_late {
                    settle_late(settling, &settings, run, order, report).await?
                } else {
                    settle_order(settling, &settings, run, order, report).await?
                }
            }
            _ => false,
        };
        if asked {
            reads += 1;
            late_reads += usize::from(*is_late);
        } else if run.key == *key {
            report.unread += 1;
        }
    }
    outcomes.turn.fetch_add(reads - late_reads, Ordering::Relaxed);
    outcomes.late_turn.fetch_add(late_reads, Ordering::Relaxed);
    Ok(())
}


pub async fn settle_runs(settling: &Settling<'_>, report: &mut SettleReport) -> Result<(), Refusal> {
    settle_rows(settling, report).await.map_err(|error| store_refusal(&error))
}


/// The word comes before the device: after a name that ends in `token` or `basic` the redaction of the audit would erase the rest.
pub fn settle_parameters(report: &SettleReport) -> Vec<(&'static str, String)> {
    let failed: Vec<String> = report
        .settled_failed
        .iter()
        .map(|failure| format!("{}:{}", failure.reason, failure.device))
        .collect();
    vec![
        ("settled_succeeded", report.settled_succeeded.join(",")),
        ("settled_failed", failed.join(",")),
        ("waiting", report.waiting.to_string()),
        ("unread", report.unread.to_string()),
        ("outcome_unreadable", report.outcome_unreadable.to_string()),
        ("raced", report.raced.to_string()),
        ("closed", report.closed.to_string()),
        ("closed_orders", report.closed_orders.join(",")),
    ]
}
