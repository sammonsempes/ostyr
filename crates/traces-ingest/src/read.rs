use crate::decode::to_hex;
use crate::model::TRACE_ID_BYTES;
use crate::read_model::{
    Row, TraceError, TraceReply, TraceSpan, BOUND_CODES, CUT_MARKER, CUT_SUFFIX, MAX_ROW_BYTES, MAX_SPAN_ATTRIBUTES, MAX_TEXT_CHARS,
    MAX_TRACE_BODY_BYTES, MAX_TRACE_SPANS, SPAN_HEX_CHARS, TRACE_HEX_CHARS,
};
use crate::settings::MAX_RETENTION_SECONDS_CEILING;
use crate::types::{ElapsedFn, TraceId};
use core_clickhouse::client::{post_statement, Posted, Statement};
use core_config::load::load_file;
use core_pg::password::{read_limited, read_password};
use core_pg::scope::{tenant_of, TenantScope};
use serde::Deserialize;
use siem_ingest::clickhouse::{new_agent, MAX_CA_BYTES};
use siem_ingest::error::InsertClass;
use siem_ingest::reader_profile::{changed_statement, is_database_name, pin_clause, profile_refused, read_changed_bytes, url_settings, violations};
use siem_ingest::settings::{check_url, is_loopback_http};
use siem_schema::traces::TRACES_TABLE;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use thiserror::Error;
use ureq::Agent;


pub const DEFAULT_READ_TIMEOUT_MS: u64 = 10_000;


pub const MAX_READ_TIMEOUT_MS: u64 = 300_000;


pub const MAX_USER_BYTES: usize = 128;


pub const MAX_EXECUTION_SECONDS: u64 = 8;


/// A trace over this many rows to read is a named bound, never a cut result.
pub const MAX_ROWS_TO_READ: u64 = 1_000_000;


pub const MAX_BYTES_TO_READ: u64 = 1_000_000_000;


pub const FORMAT_SUFFIX: &str = " FORMAT JSONEachRow";


pub const PARAM_PREFIX: &str = "param_";


pub const READ_DEADLINE: Duration = Duration::from_secs(30);


/// Read afresh at every use; the password is only a path here.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadSettings {
    pub url: String,
    pub user: String,
    pub password_file: PathBuf,
    pub ca_file: Option<PathBuf>,
    #[serde(default = "default_read_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub database: Option<String>,
}


pub fn default_read_timeout_ms() -> u64 {
    DEFAULT_READ_TIMEOUT_MS
}


/// The statement and its parameters: the tenant is the scope's, and every value is a parameter, never text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceQuery {
    pub sql: String,
    pub params: Vec<(String, String)>,
}


/// The server-side cut of one text column: the first characters and the omitted byte count.
pub fn cut_pair(expression: &str, text_alias: &str, cut_alias: &str) -> String {
    format!(
        "leftUTF8({expression}, {MAX_TEXT_CHARS}) AS `{text_alias}`, toUInt32(length({expression}) - length(leftUTF8({expression}, {MAX_TEXT_CHARS}))) AS `{cut_alias}`"
    )
}


/// One side of the attribute map, sliced to `MAX_SPAN_ATTRIBUTES` and each element cut by characters.
pub fn attribute_side(function: &str, text_alias: &str, cut_alias: &str) -> String {
    let slice = format!("arraySlice({function}(`attributes`), 1, {MAX_SPAN_ATTRIBUTES})");
    format!(
        "arrayMap(x -> leftUTF8(x, {MAX_TEXT_CHARS}), {slice}) AS `{text_alias}`, arrayMap(x -> toUInt32(length(x) - length(leftUTF8(x, {MAX_TEXT_CHARS}))), {slice}) AS `{cut_alias}`"
    )
}


pub fn select_list() -> String {
    [
        "lower(hex(`trace_id`)) AS `trace`".to_owned(),
        "lower(hex(`span_id`)) AS `span`".to_owned(),
        "lower(hex(`parent_span_id`)) AS `parent`".to_owned(),
        cut_pair("`service_name`", "service", "service_cut"),
        cut_pair("`name`", "span_name", "span_name_cut"),
        cut_pair("`kind`", "kind_text", "kind_cut"),
        cut_pair("`status_code`", "status", "status_cut"),
        cut_pair("`status_message`", "message", "message_cut"),
        "toString(toUnixTimestamp64Nano(`start`)) AS `start_nanos`".to_owned(),
        "toString(`duration_nanos`) AS `duration`".to_owned(),
        "`event_count` AS `events`".to_owned(),
        "`link_count` AS `links`".to_owned(),
        attribute_side("mapKeys", "attr_keys", "attr_keys_cut"),
        attribute_side("mapValues", "attr_values", "attr_values_cut"),
        "toUInt32(length(`attributes`)) AS `attr_total`".to_owned(),
    ]
    .join(",\n    ")
}


/// The one statement: tenant, trace id and the retention floor are parameters; the cut is on the server and one extra row detects a truncated trace.
pub fn trace_sql(tenant: &TenantScope, trace: &TraceId, now_seconds: u64, retention_seconds: u64) -> Result<TraceQuery, TraceError> {
    (1..=MAX_RETENTION_SECONDS_CEILING)
        .contains(&retention_seconds)
        .then_some(())
        .ok_or(TraceError::Setup)?;
    let since = now_seconds.checked_sub(retention_seconds).ok_or(TraceError::Setup)?;
    let limit = MAX_TRACE_SPANS + 1;
    let sql = format!(
        "SELECT\n    {}\nFROM `{TRACES_TABLE}`\nWHERE `tenant` = {{tenant:String}}\n    AND `trace_id` = toFixedString(unhex({{trace:String}}), {})\n    AND `start` >= toDateTime64({{since:UInt64}}, 0, 'UTC')\nORDER BY `start`, `span_id`\nLIMIT {limit}\n",
        select_list(),
        TRACE_ID_BYTES
    );
    Ok(TraceQuery {
        sql,
        params: vec![
            ("tenant".to_owned(), tenant_of(tenant).to_owned()),
            ("trace".to_owned(), to_hex(trace)),
            ("since".to_owned(), since.to_string()),
        ],
    })
}


/// The reader's own cost limits, pinned in the statement's `SETTINGS` clause.
pub fn trace_limits() -> Vec<(&'static str, String)> {
    vec![
        ("max_result_bytes", MAX_TRACE_BODY_BYTES.to_string()),
        ("max_execution_time", MAX_EXECUTION_SECONDS.to_string()),
        ("max_rows_to_read", MAX_ROWS_TO_READ.to_string()),
        ("max_bytes_to_read", MAX_BYTES_TO_READ.to_string()),
    ]
}


/// The whole statement text: the query, the pins and the format.
pub fn full_statement(query: &TraceQuery) -> String {
    let pins = pin_clause(&trace_limits(), MAX_TRACE_SPANS as u64 + 1);
    format!("{}{pins}{FORMAT_SUFFIX}", query.sql.trim_end())
}


/// A text with its server-side cut shown: the marker names the omitted byte count.
pub fn shown(text: String, omitted: u32) -> String {
    if omitted == 0 {
        text
    } else {
        format!("{text}{CUT_MARKER}{omitted}{CUT_SUFFIX}")
    }
}


/// Lower-case hex of exactly `length` characters.
pub fn is_hex_id(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// Why a line is skipped: a fixed name, counted, never the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RowFault {
    #[error("the row is longer than the row cap")]
    TooLong,
    #[error("the row is not the expected JSON")]
    Json,
    #[error("the row does not have the expected shape")]
    Shape,
}


/// The attribute lists must pair up and stay within the cap, else the row is refused alone.
pub fn attributes_of(row: &Row) -> Result<Vec<(String, String)>, RowFault> {
    let sizes = [
        row.attr_keys.len(),
        row.attr_values.len(),
        row.attr_keys_cut.len(),
        row.attr_values_cut.len(),
    ];
    let first = sizes.first().copied().unwrap_or(0);
    (first <= MAX_SPAN_ATTRIBUTES && sizes.iter().all(|size| *size == first))
        .then_some(())
        .ok_or(RowFault::Shape)?;
    Ok(row
        .attr_keys
        .iter()
        .zip(&row.attr_keys_cut)
        .zip(row.attr_values.iter().zip(&row.attr_values_cut))
        .map(|((key, key_cut), (value, value_cut))| (shown(key.clone(), *key_cut), shown(value.clone(), *value_cut)))
        .collect())
}


/// One validated line: ids hex of the right length, times plain integers.
pub fn span_of(row: Row) -> Result<TraceSpan, RowFault> {
    let ids_ok = is_hex_id(&row.trace, TRACE_HEX_CHARS) && is_hex_id(&row.span, SPAN_HEX_CHARS) && is_hex_id(&row.parent, SPAN_HEX_CHARS);
    let start_nanos = row.start_nanos.parse::<u64>().map_err(|_source| RowFault::Shape)?;
    let duration_nanos = row.duration.parse::<u64>().map_err(|_source| RowFault::Shape)?;
    let attributes = attributes_of(&row)?;
    ids_ok.then_some(()).ok_or(RowFault::Shape)?;
    Ok(TraceSpan {
        trace_id: row.trace,
        span_id: row.span,
        parent_span_id: row.parent,
        service_name: shown(row.service, row.service_cut),
        name: shown(row.span_name, row.span_name_cut),
        kind: shown(row.kind_text, row.kind_cut),
        start_nanos,
        duration_nanos,
        status_code: shown(row.status, row.status_cut),
        status_message: shown(row.message, row.message_cut),
        attributes_omitted: row.attr_total.saturating_sub(u32::try_from(attributes.len()).unwrap_or(u32::MAX)),
        attributes,
        event_count: row.events,
        link_count: row.links,
    })
}


/// One line of the reply: over the row cap or not JSON of the exact shape is a fault of that row alone.
pub fn parse_line(line: &[u8]) -> Result<TraceSpan, RowFault> {
    (line.len() <= MAX_ROW_BYTES).then_some(()).ok_or(RowFault::TooLong)?;
    let row = serde_json::from_slice::<Row>(line).map_err(|_source| RowFault::Json)?;
    span_of(row)
}


/// The non-empty lines of a body, at most `MAX_TRACE_SPANS + 1` of them: the extra one only sets `truncated`.
pub fn body_lines(bytes: &[u8]) -> Vec<&[u8]> {
    bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .take(MAX_TRACE_SPANS + 1)
        .collect()
}


/// The lines of a reply: at most `MAX_TRACE_SPANS` are parsed, one more line only sets `truncated`; a row that does not decode is skipped and counted.
pub fn decode_body(bytes: &[u8]) -> TraceReply {
    let lines = body_lines(bytes);
    let parsed: Vec<Result<TraceSpan, RowFault>> = lines.iter().take(MAX_TRACE_SPANS).map(|line| parse_line(line)).collect();
    let skipped = parsed.iter().filter(|outcome| outcome.is_err()).count() as u64;
    TraceReply {
        spans: parsed.into_iter().filter_map(Result::ok).collect(),
        truncated: lines.len() > MAX_TRACE_SPANS,
        skipped,
    }
}


/// The body through `MAX_TRACE_BODY_BYTES + 1` bytes; a longer body is a named bound, never a cut.
pub fn read_trace_body(reader: &mut dyn Read) -> Result<TraceReply, TraceError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_TRACE_BODY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_source| TraceError::Unavailable)?;
    (bytes.len() as u64 <= MAX_TRACE_BODY_BYTES)
        .then_some(())
        .ok_or(TraceError::BoundReached)?;
    Ok(decode_body(&bytes))
}


/// The class of a refused or failed request, with no server text.
pub fn class_error(class: InsertClass) -> TraceError {
    match class {
        InsertClass::Timeout | InsertClass::Unavailable => TraceError::Unavailable,
        _ => TraceError::Refused,
    }
}


/// An error reply: a read bound by exception code, anything else by class.
pub fn failure_of(code: Option<u32>, class: InsertClass) -> TraceError {
    if code.is_some_and(|found| BOUND_CODES.contains(&found)) {
        TraceError::BoundReached
    } else {
        class_error(class)
    }
}


/// URL by siem-ingest's rule, user and timeout bounded, database a plain identifier.
pub fn validate_read_settings(settings: &ReadSettings) -> Result<(), TraceError> {
    let user_ok =
        !settings.user.is_empty() && settings.user.len() <= MAX_USER_BYTES && settings.user.chars().all(|character| character.is_ascii_graphic());
    let timeout_ok = settings.timeout_ms > 0 && settings.timeout_ms <= MAX_READ_TIMEOUT_MS;
    let database_ok = settings.database.as_deref().is_none_or(is_database_name);
    (check_url(&settings.url).is_ok() && user_ok && timeout_ok && database_ok)
        .then_some(())
        .ok_or(TraceError::Setup)
}


/// Strict YAML through core-config, then validated.
pub fn load_read_settings(path: &Path) -> Result<ReadSettings, TraceError> {
    let settings = load_file::<ReadSettings>(path).map_err(|_source| TraceError::Setup)?;
    validate_read_settings(&settings)?;
    Ok(settings)
}


/// The time left of `remaining` after `elapsed`; a spent budget sends nothing.
pub fn left_of(remaining: Duration, elapsed: &ElapsedFn) -> Result<Duration, TraceError> {
    let left = remaining.saturating_sub(elapsed());
    (!left.is_zero()).then_some(left).ok_or(TraceError::Unavailable)
}


/// One POST: the URL settings, the query's parameters and the statement as body; only a transport failure is an error here.
pub fn send_statement(
    agent: &Agent,
    settings: &ReadSettings,
    password: &str,
    statement: &str,
    params: &[(String, String)],
    remaining: Duration,
) -> Result<Posted, TraceError> {
    let owned: Vec<(String, String)> = url_settings(settings.database.as_deref())
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .chain(params.iter().map(|(name, value)| (format!("{PARAM_PREFIX}{name}"), value.clone())))
        .collect();
    let borrowed: Vec<(&str, &str)> = owned.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let request = Statement {
        agent,
        url: &settings.url,
        params: &borrowed,
        user: &settings.user,
        key: password,
        timeout: remaining,
    };
    post_statement(&request, statement.as_bytes().to_vec()).map_err(class_error)
}


/// The settings check: a changed setting outside the pins, a pinned name missing or a refusal the profile caused is `ProfileChanged`, before the query is sent.
pub fn check_profile(agent: &Agent, settings: &ReadSettings, password: &str, remaining: Duration) -> Result<(), TraceError> {
    let posted = send_statement(agent, settings, password, &changed_statement(), &[], remaining)?;
    match posted.class {
        Some(_) if profile_refused(posted.code) => Err(TraceError::ProfileChanged),
        Some(class) => Err(class_error(class)),
        None => {
            let bytes = read_changed_bytes(posted.response.into_body().into_reader()).map_err(|_source| TraceError::Unavailable)?;
            (violations(&bytes, &[], settings.database.as_deref()) == 0)
                .then_some(())
                .ok_or(TraceError::ProfileChanged)
        }
    }
}


/// The settings check, then the query with its pins, both under `remaining` measured by `elapsed`.
pub fn read_trace_timed(
    agent: &Agent,
    settings: &ReadSettings,
    password: &str,
    query: &TraceQuery,
    remaining: Duration,
    elapsed: &ElapsedFn,
) -> Result<TraceReply, TraceError> {
    check_profile(agent, settings, password, left_of(remaining, elapsed)?)?;
    let left = left_of(remaining, elapsed)?;
    let posted = send_statement(agent, settings, password, &full_statement(query), &query.params, left)?;
    match posted.class {
        Some(class) => Err(failure_of(posted.code, class)),
        None => read_trace_body(&mut posted.response.into_body().into_reader()),
    }
}


/// One settings snapshot: validated, the agent and the password read afresh, the smaller of `deadline` and `timeout_ms` as the one deadline.
pub fn fetch_trace(settings: &ReadSettings, query: &TraceQuery, deadline: Duration) -> Result<TraceReply, TraceError> {
    validate_read_settings(settings)?;
    let pem = settings
        .ca_file
        .as_deref()
        .map(|path| read_limited(path, MAX_CA_BYTES).map_err(|_source| TraceError::Setup))
        .transpose()?;
    let agent = new_agent(pem.as_deref().map(Vec::as_slice), !is_loopback_http(&settings.url)).map_err(|_source| TraceError::Setup)?;
    let secret = read_password(&settings.password_file).map_err(|_source| TraceError::Setup)?;
    let password = std::str::from_utf8(&secret).map_err(|_source| TraceError::Setup)?;
    let started = Instant::now();
    read_trace_timed(
        &agent,
        settings,
        password,
        query,
        deadline.min(Duration::from_millis(settings.timeout_ms)),
        &|| started.elapsed(),
    )
}
