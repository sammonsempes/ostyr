//! SLA figures of one service from the `ostyr.synthetic.check.up` samples of the metrics store.

use crate::availability::availability;
use crate::error::FigureError;
use crate::model::{CheckResult, Limits, Period, SlaFigure};
use core_pg::scope::{tenant_of, TenantScope};
use metric_alerts::fetch::{SeriesData, MAX_FETCH_POINTS};
use metric_alerts::query::{time_column, value_expression, Aggregate, MetricQuery};
use metric_alerts::types::{FetchFn, Point};
use siem_schema::identifier::quote_identifier;
use siem_schema::metrics::{pick_table, resolution_seconds, table_name, MetricsRetention, MetricsTable};
use siem_schema::schema::TENANT_COLUMN;


pub const METRIC_NAME: &str = "ostyr.synthetic.check.up";


pub const LABEL_CHECK: &str = "check";


pub const UP_VALUE: f64 = 1.0;


const TABLES_FINEST_FIRST: [MetricsTable; 4] = [MetricsTable::Raw, MetricsTable::Minute, MetricsTable::Hour, MetricsTable::Day];


/// Seconds of the sample history a period needs, counted from its start to `now`.
pub fn age_seconds(now: i64, period: &Period) -> u64 {
    now.saturating_sub(period.start).max(0).unsigned_abs()
}


/// Finest table whose retention still covers the first bucket it reads for this period (the start minus one resolution, plus one second).
pub fn figure_table(now: i64, period: &Period) -> Result<MetricsTable, FigureError> {
    let retention = MetricsRetention::default();
    let now_seconds = now.max(0).unsigned_abs();
    let range_of = |table: MetricsTable| now_seconds.saturating_sub(first_second_read(period, table));
    let covering = TABLES_FINEST_FIRST.iter().find_map(|table| {
        pick_table(&retention, range_of(*table), resolution_seconds(*table))
            .ok()
            .filter(|picked| picked == table)
    });
    Ok(match covering {
        Some(table) => table,
        None => pick_table(&retention, range_of(MetricsTable::Day), u64::MAX)?,
    })
}


/// First second a bucket may start at and still overlap the period: a bucket starting up to one resolution before the period start is read.
pub fn first_second_read(period: &Period, table: MetricsTable) -> u64 {
    let reach = i64::try_from(resolution_seconds(table).saturating_sub(1)).unwrap_or(i64::MAX);
    period.start.saturating_sub(reach).max(0).unsigned_abs()
}


/// Tenant, metric, check label and bounds are parameters; the metric and the label are compared as stored, byte for byte.
pub fn figure_query(tenant: &TenantScope, service: &str, period: &Period, now: i64) -> Result<MetricQuery, FigureError> {
    let table = figure_table(now, period)?;
    let name = quote_identifier(table_name(table))?;
    let time = quote_identifier(time_column(table))?;
    let tenant_column = quote_identifier(TENANT_COLUMN)?;
    let value = value_expression(table, Aggregate::Min);
    let sql = format!(
        "SELECT toUnixTimestamp({time}) AS `ts`, {value} AS `value`\nFROM {name}\nWHERE {tenant_column} = {{tenant:String}}\n    AND `metric` = {{metric:String}}\n    AND `labels`[{{label_name:String}}] = {{label_value:String}}\n    AND {time} >= toDateTime64({{from:UInt64}}, 3, 'UTC')\n    AND {time} < toDateTime64({{to:UInt64}}, 3, 'UTC')\nGROUP BY `ts`\nORDER BY `ts` ASC\n"
    );
    let params = vec![
        ("tenant".to_owned(), tenant_of(tenant).to_owned()),
        ("metric".to_owned(), METRIC_NAME.to_owned()),
        ("label_name".to_owned(), LABEL_CHECK.to_owned()),
        ("label_value".to_owned(), service.to_owned()),
        ("from".to_owned(), first_second_read(period, table).to_string()),
        ("to".to_owned(), period.end.max(0).unsigned_abs().to_string()),
    ];
    Ok(MetricQuery { sql, params, table })
}


/// Exactly `UP_VALUE` is up; any other value counts as down, never as up.
pub fn results_of(tenant: &str, points: &[Point]) -> Result<Vec<CheckResult>, FigureError> {
    points
        .iter()
        .map(|(at, value)| {
            Ok(CheckResult {
                tenant: tenant.to_owned(),
                at: i64::try_from(*at).map_err(FigureError::Timestamp)?,
                ok: *value == UP_VALUE,
            })
        })
        .collect()
}


/// The buckets in time order for the availability fold; a bucket without a finite value is a NaN sample (never `UP_VALUE`, so down) and wins a shared second.
pub fn buckets_of(data: &SeriesData) -> Vec<Point> {
    let mut buckets: Vec<Point> = data
        .points
        .iter()
        .copied()
        .chain(data.non_finite.iter().map(|bucket| (bucket.ts, f64::NAN)))
        .collect();
    buckets.sort_by_key(|(at, value)| (*at, !value.is_nan()));
    buckets
}


/// The count of buckets without a finite value, named in the method text; nothing when there is none.
pub fn non_finite_note(data: &SeriesData) -> String {
    match data.non_finite.len() {
        0 => String::new(),
        count => format!(" {count} bucket(s) without a finite value counted as down."),
    }
}


/// A bucket that starts before the period counts from the period start, so its overlap is judged by its minimum.
pub fn clamp_to_period(points: &[Point], period: &Period) -> Vec<Point> {
    let start = period.start.max(0).unsigned_abs();
    points.iter().map(|(at, value)| ((*at).max(start), *value)).collect()
}


/// The table read and its bucket width, stated in every figure.
pub fn source_note(table: MetricsTable) -> String {
    format!(
        "Source: table {} with buckets of {} s; on a rollup table a bucket whose minimum is not 1 counts its whole overlap with the period as down, \
and a bucket that starts before the period start counts from the period start.",
        table_name(table),
        resolution_seconds(table)
    )
}


/// A bucket of a rollup stands for its whole width, so the gap allowed after a sample grows by the table resolution.
pub fn effective_gap(max_gap_seconds: i64, table: MetricsTable) -> i64 {
    max_gap_seconds.saturating_add(resolution_seconds(table) as i64)
}


pub fn period_figure(
    fetch: FetchFn<'_>,
    tenant: &TenantScope,
    service: &str,
    period: &Period,
    objective_ppm: u32,
    max_gap_seconds: i64,
    now: i64,
) -> Result<SlaFigure, FigureError> {
    let query = figure_query(tenant, service, period, now)?;
    let data = fetch(&query)?;
    let results = results_of(tenant_of(tenant), &clamp_to_period(&buckets_of(&data), period))?;
    let limits = Limits {
        max_results: MAX_FETCH_POINTS,
        max_incidents: 0,
        max_windows: 0,
        max_gap_seconds: effective_gap(max_gap_seconds, query.table),
    };
    let figure = availability(&results, &[], &[], period, objective_ppm, &limits)?;
    let method = format!("{} {}{}", figure.method, source_note(query.table), non_finite_note(&data));
    Ok(SlaFigure { method, ..figure })
}
