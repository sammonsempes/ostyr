//! A rule with `for_each` watches each machine, or each value of one more label of it, apart: the sets seen lately, their data in one query, the state of each.

use crate::error::RuleError;
use crate::evaluate::evaluate;
use crate::fetch::SeriesData;
use crate::model::{Condition, Rule};
use crate::query::{
    aggregate_of, filters_of, hour_table, time_column, value_expression, window_and_step, MetricQuery, SetQuery, Span, EVALUATION_STEP_SECONDS,
};
use crate::round::{RoundContext, RoundFault};
use crate::rules::{bounded, MAX_LABEL_LEN};
use crate::state::AlertState;
use crate::types::{Labels, Point, QueryParams, SetSeries, Timestamp};
use core_pg::scope::TenantScope;
use metrics_ingest::host::HOST_LABEL;
use serde::{Deserialize, Deserializer};
use siem_schema::error::SchemaError;
use siem_schema::identifier::{quote_identifier, validate_identifier};
use siem_schema::metrics::{pick_table, table_name, MetricsRetention, MetricsTable, DEFAULT_RAW_DAYS, SECONDS_PER_DAY};


/// `host.id` and at most one other label.
pub const MAX_SET_LABELS: usize = 2;


/// Longest `for` of a rule with `for_each`: it bounds the rows of the data query.
pub const MAX_SET_HOLD_SECONDS: u64 = 600;


/// A set is watched while it was seen within the retention of the raw table.
pub const SEEN_WITHIN_SECONDS: u64 = DEFAULT_RAW_DAYS as u64 * SECONDS_PER_DAY;


pub const MAX_SETS_PER_HOST: usize = 32;


pub const MAX_SETS_PER_RULE: usize = 200;


/// A set whose newest point is older than this is silent: its rule starts nothing.
pub const MAX_SILENT_SECONDS: u64 = 180;


/// A `for_each` that is written is a list; a key with no value is an empty list and is refused, never a rule over the whole fleet.
pub fn written_list<'de, Source: Deserializer<'de>>(source: Source) -> Result<Option<Vec<String>>, Source::Error> {
    Option::<Vec<String>>::deserialize(source).map(|list| Some(list.unwrap_or_else(Vec::new)))
}


/// The first thing wrong in the `for_each` of the rule, by name.
pub fn set_fault(rule: &Rule) -> Option<&'static str> {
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
                "for_each: only with a threshold or rate condition",
                matches!(rule.condition, Condition::Threshold { .. } | Condition::Rate { .. }),
            ),
            ("for_each: only with a for of at most 600 seconds", rule.hold_for <= MAX_SET_HOLD_SECONDS),
        ];
        checks.iter().find(|check| !check.1).map(|check| check.0)
    })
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


/// How many minutes a window of the rule can touch: its rows in the data for one set.
pub fn minutes_of(rule: &Rule) -> u64 {
    window_and_step(rule).0.div_ceil(EVALUATION_STEP_SECONDS).saturating_add(1)
}


/// One query over the sets: a row is the text of each label, then `(ts, value)`; ordered by label and cut at `rows_per_set` for each set a bound admits.
pub fn sets_sql(
    rule: &Rule,
    names: &[String],
    tenant: &TenantScope,
    span: &Span,
    (time, value, by_time): (&str, &str, &str),
    rows_per_set: u64,
) -> Result<SetQuery, RuleError> {
    let (filters, params) = filters_of(rule, tenant, span, &rule.metric)?;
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
    let per_host = rows_per_set.saturating_mul(MAX_SETS_PER_HOST as u64);
    let per_rule = rows_per_set.saturating_mul(MAX_SETS_PER_RULE as u64);
    let sql = format!(
        "SELECT {shown}{time} AS `ts`, {value} AS `value`\nFROM {table}\n{filters}{present}GROUP BY {keys}{by_time}\nORDER BY {keys}{by_time}\nLIMIT {per_host} BY {host}\nLIMIT {per_rule}\n"
    );
    Ok(SetQuery {
        query: MetricQuery {
            sql,
            params: [params, column_params].concat(),
            table: span.table,
        },
        label_columns: names.len(),
    })
}


/// The sets of the rule seen within `SEEN_WITHIN_SECONDS`, read from the 1 h table: one row each, its value unused.
pub fn list_sql(rule: &Rule, names: &[String], tenant: &TenantScope, now: Timestamp, settings: &MetricsRetention) -> Result<SetQuery, RuleError> {
    let span = Span {
        from: now.saturating_sub(SEEN_WITHIN_SECONDS),
        to: now,
        table: hour_table(settings, SEEN_WITHIN_SECONDS)?,
    };
    let seen = format!("toUnixTimestamp(max({}))", quoted_time(span.table)?);
    sets_sql(rule, names, tenant, &span, (&seen, "0", ""), 1)
}


/// The data of every set in one query, one row per set and minute over the window of the rule, its first minute whole.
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
    sets_sql(rule, names, tenant, &span, (&minute, value, ", `ts`"), minutes_of(rule))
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


/// The sets of the rule and the data of each, in the order of the list; no set seen asks for no data, a set with no row in the data has an empty series.
pub fn read_sets(rule: &Rule, names: &[String], context: &RoundContext<'_>) -> Result<Vec<(Labels, SeriesData)>, RoundFault> {
    let listed = (context.fetch.sets)(&list_sql(rule, names, context.tenant, context.now, context.settings)?)?;
    let mut data = if listed.is_empty() {
        SetSeries::new()
    } else {
        (context.fetch.sets)(&data_sql(rule, names, context.tenant, context.now, context.settings)?)?
    };
    Ok(listed
        .into_keys()
        .map(|values| {
            let series = data.remove(&values).unwrap_or_else(SeriesData::default);
            (labels_of(rule, names, &values), series)
        })
        .collect())
}


/// A set heard within `MAX_SILENT_SECONDS` is evaluated; a silent one starts nothing: a pending breach is dropped, any other state is kept.
pub fn set_state(rule: &Rule, points: &[Point], previous: &AlertState, now: Timestamp) -> AlertState {
    let newest = points.iter().map(|point| point.0).max();
    let heard = newest.is_some_and(|last| now.saturating_sub(last) <= MAX_SILENT_SECONDS);
    match previous {
        _ if heard => evaluate(rule, points, previous, now),
        AlertState::Pending { .. } => AlertState::Inactive,
        AlertState::Inactive | AlertState::Firing { .. } | AlertState::Resolved { .. } | AlertState::Closed => *previous,
    }
}
