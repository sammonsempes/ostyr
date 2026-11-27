//! SLA figures of one service from the `ostyr.synthetic.check.up` samples of the metrics store.

use crate::availability::availability;
use crate::error::FigureError;
use crate::model::{CheckResult, Limits, Period, SlaFigure};
use core_pg::scope::{tenant_of, TenantScope};
use metric_alerts::fetch::MAX_FETCH_POINTS;
use metric_alerts::query::{time_column, value_expression, Aggregate, MetricQuery};
use metric_alerts::types::{FetchFn, Point};
use siem_schema::identifier::quote_identifier;
use siem_schema::metrics::{pick_table, resolution_seconds, table_name, MetricsRetention, MetricsTable};
use siem_schema::schema::TENANT_COLUMN;


pub const METRIC_NAME: &str = "ostyr.synthetic.check.up";


pub const LABEL_CHECK: &str = "check";


pub const UP_VALUE: f64 = 1.0;


/// Seconds of the sample history a period needs, counted from its start to `now`.
pub fn age_seconds(now: i64, period: &Period) -> u64 {
    now.saturating_sub(period.start).max(0).unsigned_abs()
}


/// Finest table that still holds the period start; the minute and hour rollups give their minimum, so one failed sample in a bucket reads as down.
pub fn figure_table(now: i64, period: &Period) -> Result<MetricsTable, FigureError> {
    Ok(pick_table(&MetricsRetention::default(), age_seconds(now, period), u64::MAX)?)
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
        ("from".to_owned(), period.start.max(0).unsigned_abs().to_string()),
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
    let points = fetch(&query)?;
    let results = results_of(tenant_of(tenant), &points)?;
    let limits = Limits {
        max_results: MAX_FETCH_POINTS,
        max_incidents: 0,
        max_windows: 0,
        max_gap_seconds: effective_gap(max_gap_seconds, query.table),
    };
    Ok(availability(&results, &[], &[], period, objective_ppm, &limits)?)
}
