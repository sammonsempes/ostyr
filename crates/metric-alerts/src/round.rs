//! One evaluation round for one tenant: fetch every rule, evaluate it against its previous state, collect the firings.

use crate::alerting::{cause_word, firing_alerts, store_firing_alerts, Cause, Detail, Firing};
use crate::baseline::scored_of;
use crate::close::Returned;
use crate::error::RuleError;
use crate::evaluate::{evaluate_with_capacity, Inputs};
use crate::fetch::{FetchError, SeriesData};
use crate::fingerprint::fingerprint;
use crate::fleet::{step_fleet, Fleet};
use crate::hourly::{failing_firings, failing_with, told_in_hour};
use crate::model::{Condition, Rule, RuleFile};
use crate::query::{baseline_sql, capacity_sql, rule_sql};
use crate::quiet::{back_since, judged, round_run, Judged, Quiet, Run};
use crate::recover::{held_since, needs_recovery};
use crate::rules::MAX_RULES;
use crate::sets::{crowded_labels, passed_labels, read_sets, seen_state, start_of_day, LastSets, SetSeen, MAX_SETS_PER_RULE, MAX_SILENT_SECONDS};
use crate::state::AlertState;
use crate::types::{Failures, FetchFn, Labels, NotWatched, Point, QuietSeries, SeriesFirings, SetFetchFn, Timestamp, ToldSeries};
use alerts::error::StoreError;
use alerts::types::Executor;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use metrics_ingest::host::HOST_LABEL;
use siem_ingest::error::InsertClass;
use siem_schema::metrics::MetricsRetention;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use tracing::{info, warn};


pub const MAX_ROUND_STATES: usize = 1000;


/// Rules with `for_each` that fill the states of a file.
pub const MAX_WATCHING_RULES: usize = MAX_ROUND_STATES / MAX_SETS_PER_RULE;


/// The most firings a round of a loaded file stores: one per state and one per rule that cannot be judged; a rule with `for_each` takes the room of `MAX_SETS_PER_RULE` plain rules, adds one per machine at most and one for its own bound, and one when it cannot be judged.
pub const MAX_ROUND_FIRINGS: usize = MAX_ROUND_STATES + MAX_RULES + MAX_WATCHING_RULES + MAX_WATCHING_RULES;


/// The value a non-finite row carries in an absence series, where only the timestamp is read.
pub const NON_FINITE_PRESENCE: f64 = 0.0;


/// What this process knows of the levels a former one may have told: `met` the rules that answered once, `unsure` the series of their first answer never seen quiet and never looked up, `matched` those that an open alert tells already.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Known {
    pub met: BTreeSet<String>,
    pub unsure: BTreeSet<String>,
    pub matched: BTreeSet<String>,
}


/// Previous state per `fingerprint(rule id, labels of the firing)`, the last sets of each rule with `for_each` and the fleet of each one on absence, rebuilt every round, so a rule that left the file leaves all three; `told` is the table of the hourly limits, `failing` the rules that fail, `quiet` what each series says of its return, `pause` is the live time between two rounds, written by `run_pass`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundStates {
    pub tenant: Option<String>,
    pub recovered: bool,
    pub recovered_keys: BTreeSet<String>,
    pub recovery_attempts: BTreeMap<String, u32>,
    pub candidates: BTreeMap<String, Timestamp>,
    pub states: BTreeMap<String, AlertState>,
    pub sets: BTreeMap<String, LastSets>,
    pub fleets: BTreeMap<String, Fleet>,
    pub told: ToldSeries,
    pub failing: Failures,
    pub quiet: QuietSeries,
    pub known: Known,
    pub pause: u64,
}


#[derive(Debug, Error)]
pub enum RoundError {
    #[error("these round states belong to another tenant")]
    TenantMismatch,
    #[error("the stored alerts could not be read")]
    Store(#[from] PgError),
}


/// The first use records the tenant; any other tenant afterwards is refused.
pub fn bind_tenant(states: &mut RoundStates, scope: &TenantScope) -> Result<(), RoundError> {
    let tenant = states.tenant.get_or_insert_with(|| tenant_of(scope).to_owned());
    if tenant == tenant_of(scope) {
        Ok(())
    } else {
        Err(RoundError::TenantMismatch)
    }
}


/// `fetch_failures` is keyed by error class (`class_of`), a rule that could not compile included.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundCounts {
    pub evaluated: usize,
    pub fetch_failures: BTreeMap<&'static str, usize>,
    pub capacity_missing: usize,
    pub skipped_by_cap: usize,
    pub baseline_learning: usize,
    pub baseline_dropped: usize,
    pub non_finite_buckets: usize,
    pub non_finite_rules: usize,
    pub sets_not_watched: usize,
    pub sets_without_total: usize,
    pub held: usize,
    pub limited: usize,
}


/// `returned` are the series that are back to normal and whose open alerts the store has not given yet.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RoundOutcome {
    pub firings: Vec<Firing>,
    pub returned: Vec<Returned>,
    pub counts: RoundCounts,
}


#[derive(Debug, Error)]
pub enum RoundFault {
    #[error("the rule could not be compiled")]
    Query(#[from] RuleError),
    #[error("the fetch failed")]
    Fetch(#[from] FetchError),
    #[error("the restart recovery has not finished")]
    RecoveryPending,
}


/// What one rule produced: its new state and whether a metric capacity was missing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Evaluated {
    pub judged: Judged,
    pub capacity_missing: bool,
    pub learning: usize,
    pub dropped: usize,
    pub non_finite_buckets: usize,
}


/// The two reads of a round: one series, or the series of every set of a rule with `for_each`.
#[derive(Clone, Copy)]
pub struct Fetches<'a> {
    pub series: FetchFn<'a>,
    pub sets: SetFetchFn<'a>,
}


pub struct RoundContext<'a> {
    pub tenant: &'a TenantScope,
    pub now: Timestamp,
    pub settings: &'a MetricsRetention,
    pub fetch: Fetches<'a>,
    pub states: &'a RoundStates,
}


/// `firings` go out as they are, `hourly` pass the limits of the hour first; `faults` holds the class of each rule that failed.
pub struct Accumulator {
    pub next: BTreeMap<String, AlertState>,
    pub firings: Vec<Firing>,
    pub hourly: SeriesFirings,
    pub faults: BTreeMap<String, &'static str>,
    pub counts: RoundCounts,
    pub evaluated_keys: BTreeSet<String>,
    pub sets: BTreeMap<String, LastSets>,
    pub fleets: BTreeMap<String, Fleet>,
    pub quiet: QuietSeries,
    pub returned: Vec<Returned>,
    pub known: Known,
}


/// One series before its evaluation; `capped` when the round holds `MAX_ROUND_STATES` states already.
pub struct Watched {
    pub key: String,
    pub labels: Labels,
    pub previous: AlertState,
    pub capped: bool,
}


/// A fixed class name per failure, never the text of the error.
pub fn class_of(fault: &RoundFault) -> &'static str {
    match fault {
        RoundFault::Query(_) => "query",
        RoundFault::RecoveryPending => "recovery_pending",
        RoundFault::Fetch(FetchError::Failed(class)) => match class {
            InsertClass::ParseError => "parse_error",
            InsertClass::Unavailable | InsertClass::TooManyParts => "unavailable",
            InsertClass::Timeout => "timeout",
            InsertClass::Unauthorized => "unauthorized",
            InsertClass::Rejected => "rejected",
        },
        RoundFault::Fetch(FetchError::Body(_)) => "body",
        RoundFault::Fetch(FetchError::TooLarge | FetchError::TooManyPoints) => "too_large",
        RoundFault::Fetch(FetchError::Malformed(_)) => "malformed",
        RoundFault::Fetch(FetchError::UrlTooLong(_)) => "url_too_long",
        RoundFault::Fetch(FetchError::Stopped) => "stopped",
        RoundFault::Fetch(_) => "settings",
    }
}


/// The state key: the rule id and its selector, the labels of its firings.
pub fn state_key(rule: &Rule) -> String {
    series_key(rule, &rule.selector)
}


/// The key of one series of the rule, by the labels of its firings.
pub fn series_key(rule: &Rule, labels: &Labels) -> String {
    let pairs: Vec<(String, String)> = labels.iter().map(|(name, value)| (name.clone(), value.clone())).collect();
    fingerprint(&rule.id, &pairs)
}


/// The latest capacity value; a non-finite bucket at or after the latest finite point makes it missing, never an older value.
pub fn latest_capacity(data: &SeriesData) -> Option<f64> {
    let latest_bad = data.non_finite.iter().map(|bucket| bucket.ts).max();
    data.points
        .iter()
        .max_by_key(|(timestamp, _)| *timestamp)
        .filter(|(timestamp, _)| latest_bad.is_none_or(|bad| bad < *timestamp))
        .map(|(_, value)| *value)
}


/// The series a rule evaluates: the finite points, and for an absence rule the non-finite buckets too, since a row is presence whatever its value.
pub fn presence_of(rule: &Rule, data: &SeriesData) -> Vec<Point> {
    let seen = data
        .non_finite
        .iter()
        .filter(|_| matches!(rule.condition, Condition::Absence { .. }))
        .map(|bucket| (bucket.ts, NON_FINITE_PRESENCE));
    data.points.iter().copied().chain(seen).collect()
}


/// Fetches the rule's series (and the latest capacity of a metric forecast) and evaluates; any failure leaves the caller's state alone.
pub fn evaluate_rule(rule: &Rule, context: &RoundContext<'_>, previous: &AlertState, candidate: Option<Timestamp>) -> Result<Evaluated, RoundFault> {
    let query = rule_sql(rule, context.tenant, context.now, context.settings)?;
    let data = (context.fetch.series)(&query)?;
    let capacity_query = capacity_sql(rule, context.tenant, context.now, context.settings)?;
    let capacity_data = capacity_query.as_ref().map(|asked| (context.fetch.series)(asked)).transpose()?;
    let capacity = capacity_data.as_ref().and_then(latest_capacity);
    let history = baseline_sql(rule, context.tenant, context.now, context.settings)?
        .as_ref()
        .map(|asked| (context.fetch.series)(asked))
        .transpose()?
        .unwrap_or_else(SeriesData::default);
    let series = presence_of(rule, &data);
    let scored = scored_of(&rule.condition, &series, &history.points);
    let inputs = Inputs {
        capacity,
        history: &history.points,
    };
    let resumed = candidate
        .filter(|since| held_since(rule, query.table, &series, *since, context.now))
        .map_or(*previous, |since| AlertState::Firing { since });
    let state = evaluate_with_capacity(rule, &series, &inputs, &resumed, context.now);
    let before = (&resumed, last_run(context, &state_key(rule)));
    Ok(Evaluated {
        judged: judged(rule, (&series, &inputs), before, state, (context.now, context.states.pause)),
        capacity_missing: capacity_query.is_some() && capacity.is_none(),
        learning: scored.learning,
        dropped: scored.dropped,
        non_finite_buckets: data.non_finite.len() + capacity_data.map_or(0, |found| found.non_finite.len()) + history.non_finite.len(),
    })
}


pub fn firing_of(context: &RoundContext<'_>, rule: &Rule, labels: &Labels, state: &AlertState) -> Option<Firing> {
    match state {
        AlertState::Firing { since } => Some(Firing {
            tenant: context.tenant.clone(),
            rule_id: rule.id.clone(),
            labels: labels.clone(),
            severity: rule.severity,
            since: *since,
            detail: Detail::Plain,
        }),
        AlertState::Inactive | AlertState::Pending { .. } | AlertState::Resolved { .. } | AlertState::Closed => None,
    }
}


/// The previous state of one series; past `MAX_ROUND_STATES` states it starts from `Inactive`.
pub fn watched(acc: &Accumulator, rule: &Rule, labels: Labels, context: &RoundContext<'_>) -> Watched {
    let key = series_key(rule, &labels);
    let capped = acc.next.len() >= MAX_ROUND_STATES && !acc.next.contains_key(&key);
    let previous = if capped {
        AlertState::Inactive
    } else {
        context.states.states.get(&key).copied().unwrap_or(AlertState::Inactive)
    };
    Watched {
        key,
        labels,
        previous,
        capped,
    }
}


pub fn last_run(context: &RoundContext<'_>, key: &str) -> Option<Run> {
    context.states.quiet.get(key).and_then(|quiet| quiet.run)
}


/// Keeps the run of a series and lists the series once it is back since `back` and the store was not asked for it yet; a series that fires is asked for again.
pub fn note_quiet(
    mut acc: Accumulator,
    context: &RoundContext<'_>,
    (rule_id, key): (&str, &str),
    (run, back): (Option<Run>, Option<Timestamp>),
    fires: bool,
) -> Accumulator {
    let asked = !fires && context.states.quiet.get(key).is_some_and(|quiet| quiet.asked);
    acc.returned.extend(back.filter(|_| !asked).map(|since| Returned {
        key: key.to_owned(),
        rule_id: rule_id.to_owned(),
        since,
    }));
    acc.quiet.insert(key.to_owned(), Quiet { run, asked });
    acc
}


/// A level has no start of its own in the store after a restart, so a former process may have told it under another one.
pub fn is_level(rule: &Rule) -> bool {
    matches!(
        rule.condition,
        Condition::Threshold { .. } | Condition::Rate { .. } | Condition::Baseline { .. }
    )
}


/// What the round knows of the series: nothing any more once its points show it out of a breach. Answers whether an open alert tells it already.
pub fn note_known(acc: &mut Accumulator, rule: &Rule, context: &RoundContext<'_>, key: &str, judged: &Judged) -> bool {
    let old = &context.states.known;
    let first = judged.answered && is_level(rule) && !old.met.contains(&rule.id);
    let matched = !judged.calm && old.matched.contains(key);
    if !judged.calm && (first || old.unsure.contains(key)) {
        acc.known.unsure.insert(key.to_owned());
    }
    if matched {
        acc.known.matched.insert(key.to_owned());
    }
    matched
}


/// Lists the firing of the new state, unless an open alert tells it already, and keeps the state, unless the round is full.
pub fn record(mut acc: Accumulator, rule: &Rule, context: &RoundContext<'_>, series: Watched, judged: Judged) -> Accumulator {
    let state = judged.state;
    let told = note_known(&mut acc, rule, context, &series.key, &judged);
    let fires = matches!(state, AlertState::Firing { .. });
    let detail = judged.figures.map_or(Detail::Plain, Detail::Share);
    let firing = firing_of(context, rule, &series.labels, &state)
        .filter(|_| !told)
        .map(|found| Firing { detail, ..found });
    if rule.for_each.is_some() {
        acc.hourly.extend(firing.map(|found| (series.key.clone(), found)));
    } else {
        acc.firings.extend(firing);
    }
    if series.capped {
        acc.counts.skipped_by_cap += 1;
    } else {
        let back = back_since(judged.run, rule.close_after, context.now);
        acc = note_quiet(acc, context, (&rule.id, &series.key), (judged.run, back), fires);
        acc.next.insert(series.key, state);
    }
    acc
}


/// Counts one failed round of the rule by class.
pub fn count_fault(acc: &mut Accumulator, rule: &Rule, fault: &RoundFault) {
    let class = class_of(fault);
    *acc.counts.fetch_failures.entry(class).or_default() += 1;
    acc.faults.insert(rule.id.clone(), class);
}


/// A series whose query failed: its state is kept; the run of a level waits, since the next window may still show every minute, and any other ends.
pub fn unanswered(rule: &Rule, context: &RoundContext<'_>, series: &Watched) -> Judged {
    Judged {
        state: series.previous,
        run: last_run(context, &series.key).filter(|_| is_level(rule)),
        calm: false,
        answered: false,
        figures: None,
    }
}


pub fn step_rule(mut acc: Accumulator, rule: &Rule, context: &RoundContext<'_>) -> Accumulator {
    let series = watched(&acc, rule, rule.selector.clone(), context);
    let candidate = context.states.candidates.get(&series.key).copied();
    let attempt = if needs_recovery(rule) && !context.states.recovered && !context.states.recovered_keys.contains(&series.key) {
        Err(RoundFault::RecoveryPending)
    } else {
        evaluate_rule(rule, context, &series.previous, candidate)
    };
    let judged = match attempt {
        Ok(evaluated) => {
            acc.known.met.insert(rule.id.clone());
            acc.evaluated_keys.insert(series.key.clone());
            acc.counts.evaluated += 1;
            acc.counts.capacity_missing += usize::from(evaluated.capacity_missing);
            acc.counts.baseline_learning += evaluated.learning;
            acc.counts.baseline_dropped += evaluated.dropped;
            acc.counts.non_finite_buckets += evaluated.non_finite_buckets;
            acc.counts.non_finite_rules += usize::from(evaluated.non_finite_buckets > 0);
            evaluated.judged
        }
        Err(fault) => {
            count_fault(&mut acc, rule, &fault);
            unanswered(rule, context, &series)
        }
    };
    record(acc, rule, context, series, judged)
}


/// Keeps the last sets of the rule and lists one firing for each passed bound or machine without a total, dated at the start of the day.
pub fn keep_sets(mut acc: Accumulator, rule: &Rule, context: &RoundContext<'_>, last: LastSets) -> Accumulator {
    let today = AlertState::Firing {
        since: start_of_day(context.now),
    };
    let told = last.not_watched.iter().filter_map(|(labels, causes)| {
        let detail = Detail::NotWatched(causes.clone());
        firing_of(context, rule, labels, &today).map(|firing| Firing { detail, ..firing })
    });
    acc.firings.extend(told);
    acc.sets.insert(rule.id.clone(), last);
    acc
}


/// Judges one set whose data answered, by its shares for a rule with `share_of`, else by its values.
pub fn judge_set(rule: &Rule, seen: &SetSeen, series: &Watched, context: &RoundContext<'_>) -> Judged {
    let values = &seen.data.points;
    let points = seen.shared.as_ref().map_or(values, |shared| &shared.points);
    let state = seen_state(rule, values, points, &series.previous, context.now);
    let before = (&series.previous, last_run(context, &series.key));
    let found = judged(rule, (points, &Inputs::default()), before, state, (context.now, context.states.pause));
    Judged {
        figures: seen.shared.as_ref().and_then(|shared| shared.newest),
        ..found
    }
}


/// One rule over each of its sets, and one firing for each bound they pass; a failed list or data query is one failure and leaves the last sets of the rule, their states and their firings as they were.
pub fn step_sets(mut acc: Accumulator, rule: &Rule, names: &[String], context: &RoundContext<'_>) -> Accumulator {
    let (sets, not_watched): (Vec<(Labels, Option<SetSeen>)>, NotWatched) = match read_sets(rule, names, context) {
        Ok(found) => {
            let buckets: usize = found.sets.iter().map(|set| set.non_finite).sum();
            let missing = found.sets.iter().filter(|set| set.shared.as_ref().is_some_and(|shared| shared.missing));
            acc.counts.capacity_missing += missing.count();
            acc.known.met.insert(rule.id.clone());
            acc.counts.evaluated += 1;
            acc.counts.non_finite_buckets += buckets;
            acc.counts.non_finite_rules += usize::from(buckets > 0);
            acc.counts.sets_not_watched += found.more;
            acc.counts.sets_without_total += found.without_total;
            let seen = found.sets.into_iter().map(|set| (set.labels.clone(), Some(set)));
            (seen.collect(), found.not_watched)
        }
        Err(fault) => {
            count_fault(&mut acc, rule, &fault);
            let last = context.states.sets.get(&rule.id).cloned().unwrap_or_else(LastSets::default);
            (last.watched.into_iter().map(|labels| (labels, None)).collect(), last.not_watched)
        }
    };
    let last = LastSets {
        watched: sets.iter().map(|(labels, _)| labels.clone()).collect(),
        not_watched,
    };
    sets.into_iter().fold(keep_sets(acc, rule, context, last), |done, (labels, seen)| {
        let series = watched(&done, rule, labels, context);
        let judged = seen.map_or_else(|| unanswered(rule, context, &series), |found| judge_set(rule, &found, &series, context));
        record(done, rule, context, series, judged)
    })
}


/// Follows the return of each `not_watched` alert of a rule: its bound kept in every round since the day began, or the alert that the same day would raise again has the id of the closed one.
pub fn note_bounds(acc: Accumulator, rule: &Rule, context: &RoundContext<'_>, limited: &BTreeSet<(String, String)>) -> Accumulator {
    let last = acc.sets.get(&rule.id).cloned().unwrap_or_else(LastSets::default);
    let answered = !acc.faults.contains_key(&rule.id);
    let hosts: BTreeSet<&String> = last.watched.iter().filter_map(|labels| labels.get(HOST_LABEL)).collect();
    let of_hosts = hosts
        .into_iter()
        .map(|host| (crowded_labels(host), limited.contains(&(rule.id.clone(), host.clone()))));
    let longest = MAX_SILENT_SECONDS.saturating_add(context.states.pause);
    [(passed_labels(), false)].into_iter().chain(of_hosts).fold(acc, |done, (labels, over)| {
        let key = series_key(rule, &labels);
        let passed = over || last.not_watched.contains_key(&labels);
        let run = (answered && !passed).then(|| round_run(last_run(context, &key), context.now, context.now, longest));
        let back = back_since(run, rule.close_after, context.now).filter(|since| *since <= start_of_day(context.now));
        note_quiet(done, context, (&rule.id, &key), (run, back), passed)
    })
}


/// Evaluates every rule for the tenant; an absence rule waits (counted as `recovery_pending`) until the restart recovery has finished. A rule whose fetch failed keeps its previous state, a state beyond `MAX_ROUND_STATES` is counted and evaluated from `Inactive`.
pub fn evaluate_round(
    rules: &RuleFile,
    tenant: &TenantScope,
    now: Timestamp,
    settings: &MetricsRetention,
    fetch: Fetches<'_>,
    states: &mut RoundStates,
) -> Result<RoundOutcome, RoundError> {
    bind_tenant(states, tenant)?;
    let context = RoundContext {
        tenant,
        now,
        settings,
        fetch,
        states,
    };
    let start = Accumulator {
        next: BTreeMap::new(),
        firings: Vec::new(),
        hourly: SeriesFirings::new(),
        faults: BTreeMap::new(),
        counts: RoundCounts::default(),
        evaluated_keys: BTreeSet::new(),
        sets: BTreeMap::new(),
        fleets: BTreeMap::new(),
        quiet: QuietSeries::new(),
        returned: Vec::new(),
        known: Known {
            met: states.known.met.clone(),
            ..Known::default()
        },
    };
    let mut done = rules.rules.iter().fold(start, |acc, rule| match (&rule.for_each, &rule.condition) {
        (Some(names), Condition::Absence { interval }) => step_fleet(acc, rule, names, *interval, &context),
        (Some(names), _) => step_sets(acc, rule, names, &context),
        (None, _) => step_rule(acc, rule, &context),
    });
    let failed: usize = done.counts.fetch_failures.values().sum();
    let skipped = done.counts.skipped_by_cap;
    let (non_finite_buckets, non_finite_rules) = (done.counts.non_finite_buckets, done.counts.non_finite_rules);
    let capacity_missing = done.counts.capacity_missing;
    if failed > 0 || skipped > 0 || non_finite_buckets > 0 || capacity_missing > 0 {
        warn!(failed, skipped, non_finite_buckets, non_finite_rules, capacity_missing, "round faults");
    }
    let baseline_learning = done.counts.baseline_learning;
    let baseline_dropped = done.counts.baseline_dropped;
    if baseline_learning > 0 || baseline_dropped > 0 {
        warn!(baseline_learning, baseline_dropped, "baseline samples unscored or refused");
    }
    let at_least = done.counts.sets_not_watched;
    if at_least > 0 {
        let cause = cause_word(Cause::TooMany);
        warn!(at_least, cause, "label sets past the bounds are not watched");
    }
    let without_total = done.counts.sets_without_total;
    if without_total > 0 {
        let cause = cause_word(Cause::NoTotal);
        warn!(without_total, cause, "label sets with no usable total are not judged");
    }
    let failing = failing_with(&states.failing, &done.faults, now);
    let hourly = [std::mem::take(&mut done.hourly), failing_firings(&rules.rules, &failing, tenant, now)].concat();
    let hour = told_in_hour(&states.told, hourly, now);
    let (held, limited) = (hour.held, hour.limited.len());
    if held > 0 {
        info!(held, limited, "alerts held by the hourly limits");
    }
    let watching = rules.rules.iter().filter(|rule| rule.for_each.is_some());
    done = watching.fold(done, |acc, rule| note_bounds(acc, rule, &context, &hour.limited));
    states.candidates.retain(|key, _| !done.evaluated_keys.contains(key));
    states.states = done.next;
    states.sets = done.sets;
    states.fleets = done.fleets;
    states.failing = failing;
    states.told = hour.told;
    states.quiet = done.quiet;
    states.known = done.known;
    Ok(RoundOutcome {
        returned: done.returned,
        firings: [done.firings, hour.firings].concat(),
        counts: RoundCounts {
            held,
            limited,
            ..done.counts
        },
    })
}


/// Stores the round's firings as alerts under the scope; answers how many were new (a rerun answers 0).
pub async fn store_round(exec: Executor<'_, '_>, scope: &TenantScope, outcome: &RoundOutcome, now: Timestamp) -> Result<usize, StoreError> {
    store_firing_alerts(exec, scope, &firing_alerts(scope, &outcome.firings, now)).await
}
