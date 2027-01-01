//! An absence rule with `for_each: [host.id]`: a machine that stops is told by its name, a whole fleet that stops by one alert.

use crate::error::RuleError;
use crate::evaluate::ABSENCE_INTERVALS;
use crate::model::Rule;
use crate::query::{open_filters, time_column, MetricQuery, SetQuery};
use crate::quiet::{back_since, longest_pause, round_run, Judged, Run};
use crate::round::{count_fault, firing_of, keep_sets, last_run, note_quiet, record, series_key, watched, Accumulator, RoundContext, RoundFault};
use crate::sets::{labels_of, not_watched_of, quoted_time, set_columns, LastSets, SetCut, MAX_SETS_PER_RULE, SEEN_WITHIN_SECONDS};
use crate::state::{active_since, next_state, AlertState};
use crate::types::{Labels, NotWatched, Timestamp};
use core_pg::scope::TenantScope;
use metrics_ingest::host::HOST_LABEL;
use siem_schema::identifier::quote_identifier;
use siem_schema::metrics::{table_name, MetricsTable};


/// The fleet is steady when its points have no wide gap over this many intervals; as many of answers are needed before a silence of all is told.
pub const STEADY_INTERVALS: u64 = 5;


/// Half intervals of the gap that ends a steady fleet: 1.5 intervals.
pub const STEADY_GAP_HALVES: u64 = 3;


pub const HALVES: u64 = 2;


/// A machine silent for this many intervals after the newest point is told on a looser look at the fleet, over as many intervals.
pub const LONG_SILENT_INTERVALS: u64 = 10;


/// Intervals of the gap that closes the looser look.
pub const LONG_GAP_INTERVALS: u64 = 4;


/// Machines whose last points are within this many intervals of the newest stopped together.
pub const TOGETHER_INTERVALS: u64 = 10;


/// How far back the gaps are read: a gap of `LONG_GAP_INTERVALS` that began before the longer window is seen whole.
pub const GAP_INTERVALS: u64 = LONG_SILENT_INTERVALS + LONG_GAP_INTERVALS;


/// The longest interval whose gaps the raw table still holds.
pub const MAX_FLEET_INTERVAL_SECONDS: u64 = SEEN_WITHIN_SECONDS / GAP_INTERVALS;


/// The label of the alert of a whole fleet; its value is never a count, which would make a new alert each time it changes.
pub const HOSTS_LABEL: &str = "hosts";


pub const HOSTS_ALL: &str = "all";


/// The alert of the whole fleet and the first and the last round of the present run of answers; one a rule, outside `MAX_ROUND_STATES`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Fleet {
    pub state: AlertState,
    pub answers: Option<(Timestamp, Timestamp)>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub host: String,
    pub last: Timestamp,
    pub excepted: bool,
}


/// The widest gap between two points of all the machines together, over `STEADY_INTERVALS` and over `LONG_SILENT_INTERVALS`, the time since the newest point included.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Gaps {
    pub near: u64,
    pub far: f64,
}


/// One round of a rule: every machine listed, and the gaps, which nobody asks for when no machine is listed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FleetRead {
    pub machines: Vec<Machine>,
    pub gaps: Option<Gaps>,
}


/// What the fleet as a whole says in one round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signs {
    pub now: Timestamp,
    pub interval: u64,
    pub newest: Timestamp,
    pub steady: bool,
    pub loosely_steady: bool,
    pub answered: bool,
}


/// What is known of one machine in one round; `Unchanged` is neither healthy nor silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Present,
    Silent { since: Timestamp },
    Unchanged,
}


/// The machines the `except` of the rule names: never told, but heard like any other.
pub fn excepted_hosts(rule: &Rule) -> &[String] {
    rule.except.get(HOST_LABEL).map_or(&[], Vec::as_slice)
}


/// The last point of every machine over `SEEN_WITHIN_SECONDS`, from the raw table, one row each; no upper bound on time, so a point ahead of now is seen.
pub fn last_points_sql(rule: &Rule, names: &[String], tenant: &TenantScope, now: Timestamp) -> Result<SetQuery, RuleError> {
    let from = now.saturating_sub(SEEN_WITHIN_SECONDS);
    let (filters, params) = open_filters(rule, tenant, (MetricsTable::Raw, from), None, (&rule.metric, None))?;
    let (columns, column_params) = set_columns(names);
    let host = columns.concat();
    let time = quoted_time(MetricsTable::Raw)?;
    let table = quote_identifier(table_name(MetricsTable::Raw))?;
    let limit = MAX_SETS_PER_RULE + excepted_hosts(rule).len() + 1;
    let sql = format!(
        "SELECT encodeURLComponent({host}) AS `set_0`, toUnixTimestamp(max({time})) AS `ts`, 0 AS `value`\nFROM {table}\n{filters}    AND {host} != ''\nGROUP BY {host}\nORDER BY {host}\nLIMIT {limit}\n"
    );
    Ok(SetQuery {
        query: MetricQuery {
            sql,
            params: [params, column_params].concat(),
            table: MetricsTable::Raw,
        },
        label_columns: names.len(),
    })
}


/// One row: `ts` holds the widest gap that ends in the last `STEADY_INTERVALS`, `value` the one of the last `LONG_SILENT_INTERVALS`, in seconds; now counts as a point, and a first point has a gap since 1970.
pub fn gaps_sql(rule: &Rule, names: &[String], interval: u64, tenant: &TenantScope, now: Timestamp) -> Result<MetricQuery, RuleError> {
    let back = |intervals: u64| now.saturating_sub(intervals.saturating_mul(interval));
    let (filters, params) = open_filters(rule, tenant, (MetricsTable::Raw, back(GAP_INTERVALS)), Some(now), (&rule.metric, None))?;
    let (columns, column_params) = set_columns(names);
    let host = columns.concat();
    let time = quote_identifier(time_column(MetricsTable::Raw))?;
    let table = quote_identifier(table_name(MetricsTable::Raw))?;
    let widest = |bound: &str| format!("arrayMax((`at`, `before`) -> if(`at` > {{{bound}:UInt64}}, `at` - `before`, 0), `seen`, `earlier`)");
    let (near, far) = (widest("near"), widest("far"));
    let sql = format!(
        "SELECT {near} AS `ts`, toFloat64({far}) AS `value`\nFROM (\nSELECT arraySort(arrayPushBack(groupUniqArray(toUInt64(toUnixTimestamp({time}))), {{to:UInt64}})) AS `seen`, arrayPopBack(arrayPushFront(`seen`, toUInt64(0))) AS `earlier`\nFROM {table}\n{filters}    AND {host} != ''\n)\n"
    );
    let bounds = vec![
        ("near".to_owned(), back(STEADY_INTERVALS).to_string()),
        ("far".to_owned(), back(LONG_SILENT_INTERVALS).to_string()),
    ];
    Ok(MetricQuery {
        sql,
        params: [params, column_params, bounds].concat(),
        table: MetricsTable::Raw,
    })
}


/// Both queries of a round; either failing fails the round of the rule. No machine listed asks for no gap.
pub fn read_fleet(rule: &Rule, names: &[String], interval: u64, context: &RoundContext<'_>) -> Result<FleetRead, RoundFault> {
    let listed = (context.fetch.sets)(&last_points_sql(rule, names, context.tenant, context.now)?)?;
    let excepted = excepted_hosts(rule);
    let machines: Vec<Machine> = listed
        .into_iter()
        .flat_map(|(values, data)| values.into_iter().zip(data.points))
        .map(|(host, (last, _))| Machine {
            excepted: excepted.contains(&host),
            host,
            last,
        })
        .collect();
    let gaps = if machines.is_empty() {
        None
    } else {
        let found = (context.fetch.series)(&gaps_sql(rule, names, interval, context.tenant, context.now)?)?;
        found.points.first().map(|(near, far)| Gaps { near: *near, far: *far })
    };
    Ok(FleetRead { machines, gaps })
}


/// The run of answers with this one: it starts again after a gap longer than `ABSENCE_INTERVALS` and the pause of the loop.
pub fn answers_with(previous: Option<(Timestamp, Timestamp)>, now: Timestamp, interval: u64, pause: u64) -> (Timestamp, Timestamp) {
    let longest = longest_pause(interval, pause);
    let first = previous
        .filter(|(_, last)| now.saturating_sub(*last) <= longest)
        .map_or(now, |(first, _)| first);
    (first, now)
}


/// `None` when no machine is listed: such a round gives no verdict.
pub fn signs_of(read: &FleetRead, answers: (Timestamp, Timestamp), interval: u64) -> Option<Signs> {
    let now = answers.1;
    read.machines.iter().map(|machine| machine.last).max().map(|newest| Signs {
        now,
        interval,
        newest: newest.min(now),
        steady: read
            .gaps
            .is_some_and(|gaps| gaps.near.saturating_mul(HALVES) < STEADY_GAP_HALVES.saturating_mul(interval)),
        loosely_steady: read
            .gaps
            .is_some_and(|gaps| gaps.far < LONG_GAP_INTERVALS.saturating_mul(interval) as f64),
        answered: now.saturating_sub(answers.0) >= STEADY_INTERVALS.saturating_mul(interval),
    })
}


/// Some machine was heard within `ABSENCE_INTERVALS`.
pub fn heard(signs: &Signs) -> bool {
    signs.now.saturating_sub(signs.newest) < ABSENCE_INTERVALS.saturating_mul(signs.interval)
}


/// Nobody is heard and answers have come for long enough to say so.
pub fn all_silent(signs: &Signs) -> bool {
    signs.answered && !heard(signs)
}


/// The machines that stopped together, by the newest point.
pub fn together<'a>(watched: &'a [Machine], signs: &Signs) -> Vec<&'a Machine> {
    let width = TOGETHER_INTERVALS.saturating_mul(signs.interval);
    watched
        .iter()
        .filter(|machine| signs.newest.saturating_sub(machine.last) < width)
        .collect()
}


/// The other machines were heard after this one stopped, steadily for a short silence, loosely for a long one.
pub fn outlived(last: Timestamp, signs: &Signs) -> bool {
    let after = signs.newest.saturating_sub(last);
    let soon = signs.steady && after >= ABSENCE_INTERVALS.saturating_mul(signs.interval);
    let late = signs.loosely_steady && after >= LONG_SILENT_INTERVALS.saturating_mul(signs.interval);
    heard(signs) && (soon || late)
}


/// `alone` is the one machine that stopped last, told by its name when nobody is heard.
pub fn verdict_of(machine: &Machine, alone: Option<&Machine>, signs: &Signs) -> Verdict {
    let since = machine.last.saturating_add(ABSENCE_INTERVALS.saturating_mul(signs.interval));
    if signs.now < since {
        Verdict::Present
    } else if outlived(machine.last, signs) || alone == Some(machine) {
        Verdict::Silent { since }
    } else {
        Verdict::Unchanged
    }
}


/// The next state of a machine or of the fleet; an active alert keeps its start.
pub fn state_after(rule: &Rule, previous: &AlertState, verdict: Verdict, now: Timestamp) -> AlertState {
    match verdict {
        Verdict::Present => next_state(previous, None, rule, now),
        Verdict::Silent { since } => next_state(previous, Some(active_since(previous).unwrap_or(since)), rule, now),
        Verdict::Unchanged => *previous,
    }
}


/// The verdict on the whole fleet: silent when two machines or more stopped together, present once it is steady again.
pub fn fleet_verdict(group: &[&Machine], signs: &Signs) -> Verdict {
    if all_silent(signs) && group.len() > 1 {
        Verdict::Silent {
            since: signs.newest.saturating_add(ABSENCE_INTERVALS.saturating_mul(signs.interval)),
        }
    } else if signs.steady {
        Verdict::Present
    } else {
        Verdict::Unchanged
    }
}


/// The machine that nobody else stopped with; none while the alert of the whole fleet is open.
pub fn alone_of<'a>(group: &[&'a Machine], signs: &Signs, fleet: &AlertState) -> Option<&'a Machine> {
    let open = active_since(fleet).is_some();
    group.first().copied().filter(|_| all_silent(signs) && group.len() == 1 && !open)
}


/// The verdict of each machine and of the fleet; an empty list changes nothing.
pub fn judge(machines: &[Machine], signs: Option<&Signs>, fleet: &AlertState) -> (Vec<Verdict>, Verdict) {
    match signs {
        Some(seen) => {
            let group = together(machines, seen);
            let alone = alone_of(&group, seen, fleet);
            let verdicts = machines.iter().map(|machine| verdict_of(machine, alone, seen)).collect();
            (verdicts, fleet_verdict(&group, seen))
        }
        None => (Vec::new(), Verdict::Unchanged),
    }
}


/// The run of a machine or of the fleet, back to normal since `first` at the latest; any verdict but `Present` ends it.
pub fn run_after(verdict: Verdict, previous: Option<Run>, first: Timestamp, now: Timestamp, longest: u64) -> Option<Run> {
    (verdict == Verdict::Present).then(|| round_run(previous, first, now, longest))
}


/// The machines the rule watches and how many it leaves for its bound; the excepted ones are neither.
pub fn cut_machines(machines: Vec<Machine>) -> (Vec<Machine>, usize) {
    let mut watched: Vec<Machine> = machines.into_iter().filter(|machine| !machine.excepted).collect();
    let more = watched.len().saturating_sub(MAX_SETS_PER_RULE);
    watched.truncate(MAX_SETS_PER_RULE);
    (watched, more)
}


/// One round of the rule: a failed query leaves its machines, its fleet and their firings as they were, and is no answer.
pub fn step_fleet(mut acc: Accumulator, rule: &Rule, names: &[String], interval: u64, context: &RoundContext<'_>) -> Accumulator {
    let mut fleet = context.states.fleets.get(&rule.id).copied().unwrap_or_else(Fleet::default);
    let (now, longest) = (context.now, longest_pause(interval, context.states.pause));
    let mut whole = Verdict::Unchanged;
    let (judged, not_watched): (Vec<(Labels, Verdict)>, NotWatched) = match read_fleet(rule, names, interval, context) {
        Ok(read) => {
            let answers = answers_with(fleet.answers, context.now, interval, context.states.pause);
            let signs = signs_of(&read, answers, interval);
            let (machines, more) = cut_machines(read.machines);
            let (verdicts, verdict) = judge(&machines, signs.as_ref(), &fleet.state);
            whole = verdict;
            fleet = Fleet {
                state: state_after(rule, &fleet.state, whole, now),
                answers: Some(answers),
            };
            acc.counts.evaluated += 1;
            acc.counts.sets_not_watched += more;
            let cut = SetCut {
                full: more > 0,
                more,
                ..SetCut::default()
            };
            let labels = machines.into_iter().map(|machine| labels_of(rule, names, &[machine.host]));
            (labels.zip(verdicts).collect(), not_watched_of(&cut))
        }
        Err(fault) => {
            count_fault(&mut acc, rule, &fault);
            let last = context.states.sets.get(&rule.id).cloned().unwrap_or_else(LastSets::default);
            (
                last.watched.into_iter().map(|labels| (labels, Verdict::Unchanged)).collect(),
                last.not_watched,
            )
        }
    };
    let all = Labels::from([(HOSTS_LABEL.to_owned(), HOSTS_ALL.to_owned())]);
    let key = series_key(rule, &all);
    let firing = firing_of(context, rule, &all, &fleet.state);
    let steady_since = now.saturating_sub(STEADY_INTERVALS.saturating_mul(interval));
    let run = run_after(whole, last_run(context, &key), steady_since, now, longest);
    let back = back_since(run, rule.close_after, now);
    acc = note_quiet(acc, context, (&rule.id, &key), (run, back), firing.is_some());
    acc.hourly.extend(firing.map(|found| (key, found)));
    acc.fleets.insert(rule.id.clone(), fleet);
    let last = LastSets {
        watched: judged.iter().map(|(labels, _)| labels.clone()).collect(),
        not_watched,
    };
    judged.into_iter().fold(keep_sets(acc, rule, context, last), |done, (labels, verdict)| {
        let series = watched(&done, rule, labels, context);
        let found = Judged {
            state: state_after(rule, &series.previous, verdict, now),
            run: run_after(verdict, last_run(context, &series.key), now, now, longest),
            calm: false,
            answered: true,
            figures: None,
        };
        record(done, rule, context, series, found)
    })
}
