//! A rule with `for_each` watches each machine, or each value of one more label of it, apart: the sets seen lately, their data in one query, the state of each.

use crate::alerting::Cause;
use crate::error::RuleError;
use crate::evaluate::evaluate;
use crate::fetch::{pairs_bytes, param_pair, SeriesData};
use crate::fleet::MAX_FLEET_INTERVAL_SECONDS;
use crate::model::{Condition, Rule};
use crate::query::{
    aggregate_of, filters_of, hour_table, time_column, value_expression, window_and_step, MetricQuery, SetQuery, Span, EVALUATION_STEP_SECONDS,
};
use crate::round::{RoundContext, RoundFault};
use crate::rules::{bounded, MAX_LABEL_LEN};
use crate::share::{share_columns, shares_of, Shared, PART_TOTAL, PART_VALUE, SHARE_PARTS};
use crate::state::AlertState;
use crate::types::{Labels, NotWatched, Point, QueryParams, SetSeries, Timestamp};
use core_pg::scope::TenantScope;
use metrics_ingest::host::HOST_LABEL;
use serde::{Deserialize, Deserializer};
use siem_schema::error::SchemaError;
use siem_schema::identifier::{quote_identifier, validate_identifier};
use siem_schema::metrics::{pick_table, table_name, MetricsRetention, MetricsTable, DEFAULT_RAW_DAYS, SECONDS_PER_DAY};
use std::collections::BTreeSet;


/// `host.id` and at most one other label.
pub const MAX_SET_LABELS: usize = 2;


/// Longest `for` of a rule with `for_each`: it bounds the rows of the data query.
pub const MAX_SET_HOLD_SECONDS: u64 = 600;


/// A set is watched while it was seen within the retention of the raw table.
pub const SEEN_WITHIN_SECONDS: u64 = DEFAULT_RAW_DAYS as u64 * SECONDS_PER_DAY;


pub const MAX_SETS_PER_HOST: usize = 32;


pub const MAX_SETS_PER_RULE: usize = 200;


/// Alerts one rule can add to a round for its passed bounds: one for each machine that fills its own among the sets it keeps, one for the rule.
pub const MAX_NOT_WATCHED_PER_RULE: usize = MAX_SETS_PER_RULE / MAX_SETS_PER_HOST + 1;


/// Sets the list asks for one machine: one past its bound tells that it was passed.
pub const LISTED_PER_HOST: usize = MAX_SETS_PER_HOST + 1;


/// Sets the list asks in all: the kept ones, the one past the bound of each full machine before them, and one past the bound of the rule.
pub const LISTED_PER_RULE: usize = MAX_SETS_PER_RULE + MAX_NOT_WATCHED_PER_RULE;


/// Values of all the labels of one `except`.
pub const MAX_EXCEPTED_VALUES: usize = 200;


/// Bytes the values of one `except` take in the request URL, encoded, with the names of their parameters.
pub const MAX_EXCEPTED_URL_BYTES: usize = 40_000;


/// The label of the alert that a bound was passed; its value is never a count, which would make a new alert each time it changes.
pub const NOT_WATCHED_LABEL: &str = "not_watched";


pub const NOT_WATCHED_SOME: &str = "some";


/// A set whose newest point is older than this is silent: its rule starts nothing.
pub const MAX_SILENT_SECONDS: u64 = 180;


/// A `for_each` that is written is a list; a key with no value is an empty list and is refused, never a rule over the whole fleet.
pub fn written_list<'de, Source: Deserializer<'de>>(source: Source) -> Result<Option<Vec<String>>, Source::Error> {
    Option::<Vec<String>>::deserialize(source).map(|list| Some(list.unwrap_or_else(Vec::new)))
}


/// The first thing wrong in the `for_each` of the rule, by name.
pub fn set_fault(rule: &Rule) -> Option<&'static str> {
    let fleet_interval = match rule.condition {
        Condition::Absence { interval } => Some(interval),
        _ => None,
    };
    rule.for_each.as_deref().and_then(|names| {
        let checks = [
            (
                "for_each: the first label must be host.id",
                names.first().is_some_and(|name| name == HOST_LABEL),
            ),
            ("for_each: at most two labels", names.len() <= MAX_SET_LABELS),
            ("for_each: the same label twice", names.iter().skip(1).all(|name| name != HOST_LABEL)),
            (
                "for_each: a label of the selector",
                names.iter().all(|name| !rule.selector.contains_key(name)),
            ),
            (
                "for_each: a bad label name",
                names.iter().all(|name| bounded(name, MAX_LABEL_LEN) && validate_identifier(name).is_ok()),
            ),
            (
                "for_each: only with a threshold, rate or absence condition",
                matches!(
                    rule.condition,
                    Condition::Threshold { .. } | Condition::Rate { .. } | Condition::Absence { .. }
                ),
            ),
            (
                "for_each: an absence condition only with host.id alone",
                fleet_interval.is_none() || names.len() == 1,
            ),
            (
                "for_each: an absence condition only with a for of 0",
                fleet_interval.is_none() || rule.hold_for == 0,
            ),
            (
                "for_each: an absence condition only with an interval of at most 43200 seconds",
                fleet_interval.is_none_or(|interval| interval <= MAX_FLEET_INTERVAL_SECONDS),
            ),
            ("for_each: only with a for of at most 600 seconds", rule.hold_for <= MAX_SET_HOLD_SECONDS),
        ];
        checks.iter().find(|check| !check.1).map(|check| check.0)
    })
}


/// The first thing wrong in the `except` of the rule, by name.
pub fn except_fault(rule: &Rule) -> Option<&'static str> {
    let names = rule.for_each.as_deref().unwrap_or(&[]);
    let checks = [
        (
            "except: a label that is not in for_each",
            rule.except.keys().all(|name| names.contains(name)),
        ),
        (
            "except: at most 200 values",
            rule.except.values().map(Vec::len).sum::<usize>() <= MAX_EXCEPTED_VALUES,
        ),
        (
            "except: a value of 1 to 128 bytes",
            rule.except.values().flatten().all(|value| bounded(value, MAX_LABEL_LEN)),
        ),
    ];
    checks.iter().find(|check| !check.1).map(|check| check.0)
}


/// One column expression and one parameter per label of `for_each`.
pub fn set_columns(names: &[String]) -> (Vec<String>, QueryParams) {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            (
                format!("`labels`[{{set_name_{index}:String}}]"),
                (format!("set_name_{index}"), name.clone()),
            )
        })
        .unzip()
}


/// One condition and one parameter per value of `except`: the query leaves the set out, so it takes no room under the bounds.
pub fn except_clauses(rule: &Rule, names: &[String], columns: &[String]) -> (String, QueryParams) {
    names
        .iter()
        .zip(columns)
        .filter_map(|(name, column)| rule.except.get(name).map(|values| (values, column)))
        .flat_map(|(values, column)| values.iter().map(move |value| (value, column)))
        .enumerate()
        .map(|(index, (value, column))| {
            (
                format!("    AND {column} != {{except_value_{index}:String}}\n"),
                (format!("except_value_{index}"), value.clone()),
            )
        })
        .unzip()
}


/// The bytes the `except` of the rule takes in the URL of each of its two requests, by the encoder of the request itself.
pub fn except_bytes(rule: &Rule) -> usize {
    let names = rule.for_each.as_deref().unwrap_or(&[]);
    let (_, params) = except_clauses(rule, names, &set_columns(names).0);
    let pairs: Vec<(String, String)> = params.iter().map(|(name, value)| param_pair(name, value)).collect();
    pairs_bytes(&pairs)
}


/// How many minutes a window of the rule can touch: its rows in the data for one set.
pub fn minutes_of(rule: &Rule) -> u64 {
    window_and_step(rule).0.div_ceil(EVALUATION_STEP_SECONDS).saturating_add(1)
}


/// One query over the sets: a row is the text of each label, then `(ts, value)`; ordered by label, cut at `per_host` rows for each machine, then at `per_rule`.
pub fn sets_sql(
    rule: &Rule,
    names: &[String],
    tenant: &TenantScope,
    span: &Span,
    (time, value, by_time): (&str, &str, &str),
    (per_host, per_rule): (u64, u64),
) -> Result<SetQuery, RuleError> {
    let (filters, params) = filters_of(rule, tenant, span, (&rule.metric, rule.share_of.as_deref()))?;
    let (columns, column_params) = set_columns(names);
    let table = quote_identifier(table_name(span.table))?;
    let shown: String = columns
        .iter()
        .enumerate()
        .map(|(index, column)| format!("encodeURLComponent({column}) AS `set_{index}`, "))
        .collect();
    let present: String = columns.iter().map(|column| format!("    AND {column} != ''\n")).collect();
    let keys = columns.join(", ");
    let host = columns.iter().take(1).cloned().collect::<String>();
    let (excepted, except_params) = except_clauses(rule, names, &columns);
    let sql = format!(
        "SELECT {shown}{time} AS `ts`, {value} AS `value`\nFROM {table}\n{filters}{present}{excepted}GROUP BY {keys}{by_time}\nORDER BY {keys}{by_time}\nLIMIT {per_host} BY {host}\nLIMIT {per_rule}\n"
    );
    Ok(SetQuery {
        query: MetricQuery {
            sql,
            params: [params, column_params, except_params].concat(),
            table: span.table,
        },
        label_columns: names.len(),
    })
}


/// The sets of the rule seen within `SEEN_WITHIN_SECONDS`, read from the 1 h table: one row each, its value unused, one set past each bound. A rule with `share_of` lists the sets of its total too: the data holds their rows, under the same bounds.
pub fn list_sql(rule: &Rule, names: &[String], tenant: &TenantScope, now: Timestamp, settings: &MetricsRetention) -> Result<SetQuery, RuleError> {
    let span = Span {
        from: now.saturating_sub(SEEN_WITHIN_SECONDS),
        to: now,
        table: hour_table(settings, SEEN_WITHIN_SECONDS)?,
    };
    let seen = format!("toUnixTimestamp(max({}))", quoted_time(span.table)?);
    sets_sql(
        rule,
        names,
        tenant,
        &span,
        (&seen, "0", ""),
        (LISTED_PER_HOST as u64, LISTED_PER_RULE as u64),
    )
}


/// The data of every set in one query, one row per set and minute over the window of the rule, its first minute whole; with `share_of`, one row per part too, its text after the labels.
pub fn data_sql(rule: &Rule, names: &[String], tenant: &TenantScope, now: Timestamp, settings: &MetricsRetention) -> Result<SetQuery, RuleError> {
    let (window, step) = window_and_step(rule);
    let from = now.saturating_sub(window);
    let span = Span {
        from: from - from % EVALUATION_STEP_SECONDS,
        to: now,
        table: pick_table(settings, window, step)?,
    };
    let minute = format!("toUnixTimestamp(toStartOfMinute({}))", quoted_time(span.table)?);
    let value = value_expression(span.table, aggregate_of(&rule.condition));
    let caps = |rows: u64| (rows * MAX_SETS_PER_HOST as u64, rows * MAX_SETS_PER_RULE as u64);
    if rule.share_of.is_some() {
        let (part, by_part, of_part) = share_columns(span.table, value);
        let columns = (format!("{part}{minute}"), format!("{by_part}, `ts`"));
        let rows = minutes_of(rule) * SHARE_PARTS;
        let asked = sets_sql(rule, names, tenant, &span, (&columns.0, &of_part, &columns.1), caps(rows))?;
        Ok(SetQuery {
            label_columns: asked.label_columns + 1,
            ..asked
        })
    } else {
        sets_sql(rule, names, tenant, &span, (&minute, value, ", `ts`"), caps(minutes_of(rule)))
    }
}


pub fn quoted_time(table: MetricsTable) -> Result<String, SchemaError> {
    quote_identifier(time_column(table))
}


/// The labels of one set: the selector of the rule, then each label of `for_each` with its value.
pub fn labels_of(rule: &Rule, names: &[String], values: &[String]) -> Labels {
    rule.selector
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .chain(names.iter().cloned().zip(values.iter().cloned()))
        .collect()
}


/// What the two bounds keep of the list, the machines over their own, whether the rule is over its own, and how many listed sets are left.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetCut {
    pub watched: Vec<Vec<String>>,
    pub crowded: BTreeSet<String>,
    pub full: bool,
    pub more: usize,
}


/// The bounds applied to the ordered list, the machine's own first: the sets kept are those whose rows the data query keeps.
pub fn cut_sets(listed: impl Iterator<Item = Vec<String>>) -> SetCut {
    listed.fold(SetCut::default(), |mut cut, values| {
        let of_host = cut.watched.iter().filter(|kept| kept.first() == values.first()).count();
        if of_host >= MAX_SETS_PER_HOST {
            cut.crowded.extend(values.into_iter().next());
            cut.more += 1;
        } else if cut.watched.len() >= MAX_SETS_PER_RULE {
            cut.full = true;
            cut.more += 1;
        } else {
            cut.watched.push(values);
        }
        cut
    })
}


/// The labels of the alert of each passed bound: one names each machine over its own, one names none for the rule.
pub fn not_watched_of(cut: &SetCut) -> NotWatched {
    let named = cut.crowded.iter().map(|host| crowded_labels(host));
    named
        .chain(cut.full.then(passed_labels))
        .map(|labels| (labels, BTreeSet::from([Cause::TooMany])))
        .collect()
}


/// The labels of the alert of the bound of a rule.
pub fn passed_labels() -> Labels {
    Labels::from([(NOT_WATCHED_LABEL.to_owned(), NOT_WATCHED_SOME.to_owned())])
}


/// The labels of the alert of one machine that has sets nobody watches: past its bound, without a total, or past its alerts of the hour.
pub fn crowded_labels(host: &str) -> Labels {
    Labels::from([
        (NOT_WATCHED_LABEL.to_owned(), NOT_WATCHED_SOME.to_owned()),
        (HOST_LABEL.to_owned(), host.to_owned()),
    ])
}


/// The start of the UTC day: the alert of a passed bound is dated there, so it is told once a day.
pub fn start_of_day(now: Timestamp) -> Timestamp {
    now - now % SECONDS_PER_DAY
}


/// The last list of a rule: the labels of its sets, and of the alerts of its passed bounds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LastSets {
    pub watched: Vec<Labels>,
    pub not_watched: NotWatched,
}


/// One set and what the data says of it; `shared` for a rule with `share_of` alone.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SetSeen {
    pub labels: Labels,
    pub data: SeriesData,
    pub shared: Option<Shared>,
    pub non_finite: usize,
}


/// The two queries of a rule read: its sets and the data of each, the alerts of its passed bounds and missing totals, at least how many sets are past the bounds, and how many have values and no usable total.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SetsRead {
    pub sets: Vec<SetSeen>,
    pub not_watched: NotWatched,
    pub more: usize,
    pub without_total: usize,
}


/// Takes the series of one set, or of one part of it, out of the data; no row is an empty series.
pub fn taken(data: &mut SetSeries, values: &[String], part: Option<&str>) -> SeriesData {
    let key: Vec<String> = values.iter().cloned().chain(part.map(str::to_owned)).collect();
    data.remove(&key).unwrap_or_else(|| SeriesData::from(Vec::new()))
}


pub fn seen_of(rule: &Rule, names: &[String], values: &[String], data: &mut SetSeries) -> SetSeen {
    let labels = labels_of(rule, names, values);
    if rule.share_of.is_some() {
        let (found, totals) = (taken(data, values, Some(PART_VALUE)), taken(data, values, Some(PART_TOTAL)));
        SetSeen {
            labels,
            shared: Some(shares_of(&found, &totals)),
            non_finite: found.non_finite.len() + totals.non_finite.len(),
            data: found,
        }
    } else {
        let found = taken(data, values, None);
        SetSeen {
            labels,
            shared: None,
            non_finite: found.non_finite.len(),
            data: found,
        }
    }
}


/// The sets of the rule and the data of each, in the order of the list; no set seen asks for no data, a set with no row in the data has an empty series.
pub fn read_sets(rule: &Rule, names: &[String], context: &RoundContext<'_>) -> Result<SetsRead, RoundFault> {
    let listed = (context.fetch.sets)(&list_sql(rule, names, context.tenant, context.now, context.settings)?)?;
    let cut = cut_sets(listed.into_keys());
    let mut data = if cut.watched.is_empty() {
        SetSeries::new()
    } else {
        (context.fetch.sets)(&data_sql(rule, names, context.tenant, context.now, context.settings)?)?
    };
    let sets: Vec<SetSeen> = cut.watched.iter().map(|values| seen_of(rule, names, values, &mut data)).collect();
    let blind = || sets.iter().filter(|set| set.shared.as_ref().is_some_and(|shared| shared.unwatched));
    let mut not_watched = not_watched_of(&cut);
    blind().filter_map(|set| set.labels.get(HOST_LABEL)).for_each(|host| {
        not_watched.entry(crowded_labels(host)).or_default().insert(Cause::NoTotal);
    });
    Ok(SetsRead {
        without_total: blind().count(),
        sets,
        not_watched,
        more: cut.more,
    })
}


/// A point within `MAX_SILENT_SECONDS`.
pub fn is_heard(points: &[Point], now: Timestamp) -> bool {
    let newest = points.iter().map(|point| point.0).max();
    newest.is_some_and(|last| now.saturating_sub(last) <= MAX_SILENT_SECONDS)
}


/// The state of a set by the points it is judged on; one whose values are heard and whose shares are not has no verdict and stays as it was.
pub fn seen_state(rule: &Rule, values: &[Point], points: &[Point], previous: &AlertState, now: Timestamp) -> AlertState {
    if is_heard(values, now) && !is_heard(points, now) {
        *previous
    } else {
        set_state(rule, points, previous, now)
    }
}


/// A set heard within `MAX_SILENT_SECONDS` is evaluated; a silent one starts nothing: a pending breach is dropped, any other state is kept.
pub fn set_state(rule: &Rule, points: &[Point], previous: &AlertState, now: Timestamp) -> AlertState {
    match previous {
        _ if is_heard(points, now) => evaluate(rule, points, previous, now),
        AlertState::Pending { .. } => AlertState::Inactive,
        AlertState::Inactive | AlertState::Firing { .. } | AlertState::Resolved { .. } | AlertState::Closed => *previous,
    }
}
