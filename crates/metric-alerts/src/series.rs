use crate::fetch::{
    agent_for, check_profile, left_of, parse_line, read_key, send_statement, validate_fetch_settings, FetchError, FetchSettings, FORMAT_SUFFIX,
};
use crate::query::{label_clauses, time_column, MetricQuery};
use crate::rules::MAX_LABELS;
use crate::types::{ElapsedFn, Point};
use core_pg::scope::{tenant_of, TenantScope};
use metrics_ingest::decode::text_problem;
use metrics_ingest::model::{DEFAULT_MAX_FUTURE_SKEW_SECONDS, DEFAULT_MAX_LABEL_VALUE_BYTES, DEFAULT_MAX_NAME_BYTES};
use percent_encoding::percent_decode_str;
use siem_ingest::clickhouse::{classify_reply, exception_code};
use siem_ingest::error::InsertClass;
use siem_ingest::reader_profile::pin_clause;
use siem_schema::identifier::validate_identifier;
use siem_schema::metrics::{pick_table, resolution_seconds, table_name, MetricsRetention, MetricsTable};
use siem_schema::schema::TENANT_COLUMN;
use std::collections::BTreeSet;
use std::io::Read;
use std::time::{Duration, Instant};
use thiserror::Error;


/// Most buckets one series holds; the reader's result rows are pinned at one more.
pub const MAX_POINTS: usize = 2_000;


pub const MAX_RESULT_ROWS: u64 = MAX_POINTS as u64 + 1;


pub const SECONDS_PER_DAY: u64 = 86_400;


pub const MAX_RANGE_DAYS: u64 = 31;


pub const MAX_RANGE_SECONDS: u64 = MAX_RANGE_DAYS * SECONDS_PER_DAY;


pub const MIN_STEP_SECONDS: u64 = 10;


pub const MAX_STEP_SECONDS: u64 = SECONDS_PER_DAY;


pub const MAX_QUERY_BYTES: usize = 4_096;


pub const MAX_QUERY_PAIRS: usize = MAX_LABELS + 8;


pub const MAX_FUTURE_SKEW_SECONDS: u64 = DEFAULT_MAX_FUTURE_SKEW_SECONDS;


pub const METRICS_READ_TIMEOUT: Duration = Duration::from_secs(30);


pub const MAX_EXECUTION_SECONDS: u64 = 8;


pub const MAX_RESULT_BYTES: u64 = 1_048_576;


pub const MAX_ROWS_TO_READ: u64 = 20_000_000;


pub const MAX_BYTES_TO_READ: u64 = 2_000_000_000;


pub const MAX_LINE_BYTES: u64 = 64;


pub const MAX_BODY_BYTES: u64 = (MAX_RESULT_ROWS + 1) * MAX_LINE_BYTES;


pub const MAX_DECIMAL_DIGITS: usize = 20;


pub const CODE_ROWS: u32 = 158;


pub const CODE_TIME: u32 = 159;


pub const CODE_TOO_SLOW: u32 = 160;


pub const CODE_BYTES: u32 = 307;


pub const CODE_RESULT_ROWS: u32 = 396;


pub const BOUND_CODES: [u32; 5] = [CODE_ROWS, CODE_TIME, CODE_TOO_SLOW, CODE_BYTES, CODE_RESULT_ROWS];


pub const KEY_METRIC: &str = "metric";


pub const KEY_FROM: &str = "from";


pub const KEY_TO: &str = "to";


pub const KEY_STEP: &str = "step";


pub const KEY_AGG: &str = "agg";


pub const KEY_LABEL: &str = "label";


pub const KEYS: [&str; 6] = [KEY_METRIC, KEY_FROM, KEY_TO, KEY_STEP, KEY_AGG, KEY_LABEL];


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeriesAggregate {
    Avg,
    Min,
    Max,
    Sum,
    Count,
}


/// A checked request: every field passed `parse_series_query`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeriesRequest {
    pub metric: String,
    pub labels: Vec<(String, String)>,
    pub from: u64,
    pub to: u64,
    pub step: u64,
    pub aggregate: SeriesAggregate,
}


/// Every text is fixed: no parser, serde or server text, and no request value, ever reaches an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SeriesError {
    #[error("the request is not valid")]
    BadRequest,
    #[error("the step is not a multiple of the table resolution")]
    StepNotAligned,
    #[error("no table covers the range at this step")]
    NoTable,
    #[error("the tenant is not valid")]
    Tenant,
    #[error("the reader settings could not be used")]
    Setup,
    #[error("the reader profile changed")]
    ProfileChanged,
    #[error("a read bound was reached")]
    BoundReached,
    #[error("the reply is malformed")]
    Malformed,
    #[error("the metric store is unavailable")]
    Unavailable,
    #[error("the metric store refused the read")]
    Refused,
    #[error("the metrics read pool is full")]
    Busy,
    #[error("the read task ended without a result")]
    Join,
}


pub fn aggregate_name(aggregate: SeriesAggregate) -> &'static str {
    match aggregate {
        SeriesAggregate::Avg => "avg",
        SeriesAggregate::Min => "min",
        SeriesAggregate::Max => "max",
        SeriesAggregate::Sum => "sum",
        SeriesAggregate::Count => "count",
    }
}


pub fn aggregate_of_name(name: &str) -> Result<SeriesAggregate, SeriesError> {
    match name {
        "avg" => Ok(SeriesAggregate::Avg),
        "min" => Ok(SeriesAggregate::Min),
        "max" => Ok(SeriesAggregate::Max),
        "sum" => Ok(SeriesAggregate::Sum),
        "count" => Ok(SeriesAggregate::Count),
        _ => Err(SeriesError::BadRequest),
    }
}


/// A canonical decimal: ASCII digits only, no sign, no space, no leading zero.
pub fn canonical_u64(text: &str) -> Result<u64, SeriesError> {
    let plain = !text.is_empty()
        && text.len() <= MAX_DECIMAL_DIGITS
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse::<u64>().ok()).flatten().ok_or(SeriesError::BadRequest)
}


/// The decoded pairs of the raw query: bounded in bytes and count, strictly UTF-8.
pub fn pairs_of(raw: &str) -> Result<Vec<(String, String)>, SeriesError> {
    if raw.len() > MAX_QUERY_BYTES || percent_decode_str(raw).decode_utf8().is_err() {
        Err(SeriesError::BadRequest)
    } else {
        let pairs: Vec<(String, String)> = form_urlencoded::parse(raw.as_bytes())
            .take(MAX_QUERY_PAIRS + 1)
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        (pairs.len() <= MAX_QUERY_PAIRS).then_some(pairs).ok_or(SeriesError::BadRequest)
    }
}


/// The one value of a key that must appear exactly once.
pub fn single<'a>(pairs: &'a [(String, String)], key: &str) -> Result<&'a str, SeriesError> {
    let mut found = pairs.iter().filter(|(name, _)| name == key).map(|(_, value)| value.as_str());
    match (found.next(), found.next()) {
        (Some(value), None) => Ok(value),
        _ => Err(SeriesError::BadRequest),
    }
}


/// `name=value` labels split at the first `=`: at most `MAX_LABELS`, each name once and an identifier, each value free of control characters.
pub fn labels_of(pairs: &[(String, String)]) -> Result<Vec<(String, String)>, SeriesError> {
    let labels = pairs
        .iter()
        .filter(|(name, _)| name == KEY_LABEL)
        .map(|(_, text)| {
            text.split_once('=')
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .ok_or(SeriesError::BadRequest)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let names: BTreeSet<&str> = labels.iter().map(|(name, _)| name.as_str()).collect();
    let named = labels.iter().all(|(name, _)| validate_identifier(name).is_ok());
    let valued = labels
        .iter()
        .all(|(_, value)| text_problem(value, DEFAULT_MAX_LABEL_VALUE_BYTES).is_none());
    if labels.len() <= MAX_LABELS && names.len() == labels.len() && named && valued {
        Ok(labels)
    } else {
        Err(SeriesError::BadRequest)
    }
}


/// The window checks, all before any I/O: order, future skew, range, step and the point count with checked arithmetic.
pub fn check_window(from: u64, to: u64, step: u64, now: u64) -> Result<(), SeriesError> {
    (from < to).then_some(()).ok_or(SeriesError::BadRequest)?;
    (to <= now.saturating_add(MAX_FUTURE_SKEW_SECONDS))
        .then_some(())
        .ok_or(SeriesError::BadRequest)?;
    (to - from <= MAX_RANGE_SECONDS).then_some(()).ok_or(SeriesError::BadRequest)?;
    (MIN_STEP_SECONDS..=MAX_STEP_SECONDS)
        .contains(&step)
        .then_some(())
        .ok_or(SeriesError::BadRequest)?;
    let points = (to - from).div_ceil(step).saturating_add(1);
    (points <= MAX_POINTS as u64).then_some(()).ok_or(SeriesError::BadRequest)
}


/// The request of a raw query string: every key exactly once but `label`, no other key, nothing outside its bound.
pub fn parse_series_query(raw: Option<&str>, now: u64) -> Result<SeriesRequest, SeriesError> {
    let pairs = pairs_of(raw.ok_or(SeriesError::BadRequest)?)?;
    pairs
        .iter()
        .all(|(name, _)| KEYS.contains(&name.as_str()))
        .then_some(())
        .ok_or(SeriesError::BadRequest)?;
    let metric = single(&pairs, KEY_METRIC)?;
    (!metric.is_empty() && text_problem(metric, DEFAULT_MAX_NAME_BYTES).is_none())
        .then_some(())
        .ok_or(SeriesError::BadRequest)?;
    let from = canonical_u64(single(&pairs, KEY_FROM)?)?;
    let to = canonical_u64(single(&pairs, KEY_TO)?)?;
    let step = canonical_u64(single(&pairs, KEY_STEP)?)?;
    check_window(from, to, step, now)?;
    Ok(SeriesRequest {
        metric: metric.to_owned(),
        labels: labels_of(&pairs)?,
        from,
        to,
        step,
        aggregate: aggregate_of_name(single(&pairs, KEY_AGG)?)?,
    })
}


/// A table or column name taken from the schema constants, which are plain identifiers.
pub fn quoted(name: &str) -> String {
    format!("`{name}`")
}


/// The aggregate over the raw `value`, or its merge over the rollup's stored aggregates.
pub fn series_value(table: MetricsTable, aggregate: SeriesAggregate) -> &'static str {
    match (table, aggregate) {
        (MetricsTable::Raw, SeriesAggregate::Avg) => "avg(`value`)",
        (MetricsTable::Raw, SeriesAggregate::Min) => "min(`value`)",
        (MetricsTable::Raw, SeriesAggregate::Max) => "max(`value`)",
        (MetricsTable::Raw, SeriesAggregate::Sum) => "sum(`value`)",
        (MetricsTable::Raw, SeriesAggregate::Count) => "toFloat64(count())",
        (_, SeriesAggregate::Avg) => "sum(`value_sum`) / sum(`value_count`)",
        (_, SeriesAggregate::Min) => "min(`value_min`)",
        (_, SeriesAggregate::Max) => "max(`value_max`)",
        (_, SeriesAggregate::Sum) => "sum(`value_sum`)",
        (_, SeriesAggregate::Count) => "toFloat64(sum(`value_count`))",
    }
}


/// The table of the request's age (not its range) at its step; the step must be a multiple of the table resolution.
pub fn series_table(request: &SeriesRequest, now: u64, retention: &MetricsRetention) -> Result<MetricsTable, SeriesError> {
    let table = pick_table(retention, now.saturating_sub(request.from), request.step).map_err(|_source| SeriesError::NoTable)?;
    request
        .step
        .is_multiple_of(resolution_seconds(table))
        .then_some(table)
        .ok_or(SeriesError::StepNotAligned)
}


/// One parameterised query, buckets of `step` seconds from the first multiple of the step at or below `from`; the tenant is the scope's and every request text is a parameter.
pub fn series_sql(tenant: &TenantScope, request: &SeriesRequest, now: u64, retention: &MetricsRetention) -> Result<MetricQuery, SeriesError> {
    let table = series_table(request, now, retention)?;
    let (clauses, label_params) = label_clauses(&request.labels).map_err(|_source| SeriesError::BadRequest)?;
    let name = quoted(table_name(table));
    let time = quoted(time_column(table));
    let tenant_column = quoted(TENANT_COLUMN);
    let value = series_value(table, request.aggregate);
    let sql = format!(
        "SELECT toUnixTimestamp(toStartOfInterval({time}, toIntervalSecond({{step:UInt32}}))) AS `ts`, {value} AS `value`\nFROM {name}\nWHERE {tenant_column} = {{tenant:String}}\n    AND `metric` = {{metric:String}}\n    AND {time} >= toDateTime64({{from:UInt64}}, 3, 'UTC')\n    AND {time} <= toDateTime64({{to:UInt64}}, 3, 'UTC')\n{}GROUP BY `ts`\nORDER BY `ts` ASC\n",
        clauses.concat()
    );
    let aligned_from = request.from - request.from % request.step;
    let base = vec![
        ("tenant".to_owned(), tenant_of(tenant).to_owned()),
        ("metric".to_owned(), request.metric.clone()),
        ("from".to_owned(), aligned_from.to_string()),
        ("to".to_owned(), request.to.to_string()),
        ("step".to_owned(), request.step.to_string()),
    ];
    Ok(MetricQuery {
        sql,
        params: [base, label_params].concat(),
        table,
    })
}


/// The reader's own cost limits, pinned in the statement's `SETTINGS` clause.
pub fn series_limits() -> Vec<(&'static str, String)> {
    vec![
        ("max_result_bytes", MAX_RESULT_BYTES.to_string()),
        ("max_execution_time", MAX_EXECUTION_SECONDS.to_string()),
        ("max_rows_to_read", MAX_ROWS_TO_READ.to_string()),
        ("max_bytes_to_read", MAX_BYTES_TO_READ.to_string()),
    ]
}


/// The fixed class of a fetch failure; the server text and the cause are never kept.
pub fn read_error(error: FetchError) -> SeriesError {
    match error {
        FetchError::ReaderProfileChanged(_) => SeriesError::ProfileChanged,
        FetchError::Failed(InsertClass::Timeout | InsertClass::Unavailable) | FetchError::Body(_) => SeriesError::Unavailable,
        _ => SeriesError::Refused,
    }
}


/// An error reply: a read bound by exception code, anything else by class.
pub fn failure_of(code: Option<u32>, class: InsertClass) -> SeriesError {
    if code.is_some_and(|found| BOUND_CODES.contains(&found)) {
        SeriesError::BoundReached
    } else {
        read_error(FetchError::Failed(class))
    }
}


/// Why a bucket has no finite value: the aggregate overflowed upwards or downwards, or is not a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonFiniteKind {
    PositiveOverflow,
    NegativeOverflow,
    Undefined,
}


/// A bucket whose aggregate is not finite: named, never read as zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonFiniteBucket {
    pub ts: u64,
    pub kind: NonFiniteKind,
}


/// What one read returns: the finite buckets and the named non-finite ones.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SeriesData {
    pub points: Vec<Point>,
    pub non_finite: Vec<NonFiniteBucket>,
}


/// ClickHouse's exact TSV tokens for a non-finite Float64, measured live (T992B2, ClickHouse 26.8: `inf`, `-inf`, `nan`; `-nan` never printed).
pub const TOKEN_POSITIVE_OVERFLOW: &str = "inf";


pub const TOKEN_NEGATIVE_OVERFLOW: &str = "-inf";


pub const TOKEN_UNDEFINED: &str = "nan";


pub fn non_finite_kind(token: &str) -> Option<NonFiniteKind> {
    match token {
        TOKEN_POSITIVE_OVERFLOW => Some(NonFiniteKind::PositiveOverflow),
        TOKEN_NEGATIVE_OVERFLOW => Some(NonFiniteKind::NegativeOverflow),
        TOKEN_UNDEFINED => Some(NonFiniteKind::Undefined),
        _ => None,
    }
}


/// One line: a finite point, or a bucket whose value is exactly a non-finite token; anything else is malformed.
pub fn bucket_of_line(line: &str) -> Result<Result<Point, NonFiniteBucket>, SeriesError> {
    match line
        .split_once('\t')
        .and_then(|(timestamp, value)| non_finite_kind(value).map(|kind| (timestamp, kind)))
    {
        Some((timestamp, kind)) => timestamp
            .parse::<u64>()
            .map(|ts| Err(NonFiniteBucket { ts, kind }))
            .map_err(|_fault| SeriesError::Malformed),
        None => parse_line(line).map(Ok).map_err(|_fault| SeriesError::Malformed),
    }
}


/// The body through `MAX_BODY_BYTES + 1` bytes; more than `MAX_POINTS` lines is a bound, a non-finite token is named, any other line that is not `u64 TAB finite f64` is malformed.
pub fn read_series_body<Source: Read>(reader: Source) -> Result<SeriesData, SeriesError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_BODY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_source| SeriesError::Unavailable)?;
    (bytes.len() as u64 <= MAX_BODY_BYTES).then_some(()).ok_or(SeriesError::Malformed)?;
    let text = std::str::from_utf8(&bytes).map_err(|_source| SeriesError::Malformed)?;
    if text.lines().count() > MAX_POINTS {
        Err(SeriesError::BoundReached)
    } else {
        let buckets = text.lines().map(bucket_of_line).collect::<Result<Vec<_>, _>>()?;
        let points = buckets.iter().filter_map(|bucket| bucket.as_ref().ok().copied()).collect();
        let non_finite = buckets.iter().filter_map(|bucket| bucket.as_ref().err().copied()).collect();
        Ok(SeriesData { points, non_finite })
    }
}


/// The settings check, then the query with its pins, under `remaining` measured by `elapsed`.
pub fn read_series_timed(
    agent: &ureq::Agent,
    settings: &FetchSettings,
    password: &str,
    query: &MetricQuery,
    remaining: Duration,
    elapsed: &ElapsedFn,
) -> Result<SeriesData, SeriesError> {
    check_profile(agent, settings, password, left_of(remaining, elapsed).map_err(read_error)?).map_err(read_error)?;
    let pins = pin_clause(&series_limits(), MAX_RESULT_ROWS);
    let statement = format!("{}{pins}{FORMAT_SUFFIX}", query.sql.trim_end());
    let left = left_of(remaining, elapsed).map_err(read_error)?;
    let response = send_statement(agent, settings, password, &statement, &query.params, left).map_err(read_error)?;
    let code = exception_code(response.headers());
    match classify_reply(response.status(), code) {
        Some(class) => Err(failure_of(code, class)),
        None => read_series_body(response.into_body().into_reader()),
    }
}


/// One settings snapshot: validated, the agent and the password read afresh, the smaller of `METRICS_READ_TIMEOUT` and `timeout_ms` as the one deadline.
pub fn fetch_series(settings: &FetchSettings, query: &MetricQuery) -> Result<SeriesData, SeriesError> {
    validate_fetch_settings(settings).map_err(|_source| SeriesError::Setup)?;
    let agent = agent_for(settings).map_err(|_source| SeriesError::Setup)?;
    let password = read_key(settings).map_err(|_source| SeriesError::Setup)?;
    let started = Instant::now();
    let deadline = METRICS_READ_TIMEOUT.min(Duration::from_millis(settings.timeout_ms));
    read_series_timed(&agent, settings, &password, query, deadline, &|| started.elapsed())
}
