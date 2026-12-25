use crate::query::{MetricQuery, SetQuery};
use crate::types::{ElapsedFn, Point, SetSeries};
use core_config::error::ConfigError;
use core_config::load::load_file;
use core_pg::error::PgError;
use core_pg::password::{read_limited, read_password};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::Deserialize;
use siem_ingest::clickhouse::{classify_reply, classify_transport, exception_code, new_agent, KEY_HEADER, USER_HEADER};
use siem_ingest::error::{InsertClass, InsertError, SettingsError as UrlError};
use siem_ingest::reader_profile::{
    changed_statement, is_database_name, pin_clause, profile_refused, read_changed_bytes, url_settings, violations, MAX_DATABASE_BYTES,
};
use siem_ingest::settings::{check_url, is_loopback_http};
use std::borrow::Cow;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::str::Utf8Error;
use std::time::{Duration, Instant};
use thiserror::Error;
use tracing::warn;
use ureq::http::Response;
use ureq::{Agent, Body};
use zeroize::Zeroizing;


pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;


pub const MAX_TIMEOUT_MS: u64 = 300_000;


pub const MAX_USER_BYTES: usize = 128;


pub const MAX_CA_BYTES: u64 = 65_536;


pub const MAX_FETCH_BYTES: u64 = 8_388_608;


pub const MAX_FETCH_POINTS: usize = 100_000;


pub const FORMAT_SUFFIX: &str = " FORMAT TabSeparated";


pub const PARAM_PREFIX: &str = "param_";


/// Longest request URL: the `http` crate refuses a longer one and `ureq` panics on that refusal.
pub const MAX_REQUEST_URL_BYTES: usize = 65_534;


/// What a URL query keeps as it is (RFC 3986 "unreserved"); every other byte takes three.
pub const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');


/// The `?` or `&` before a pair and the `=` inside it.
pub const PAIR_MARKS: usize = 2;


/// Lines refused in a reply, by kind; the whole fetch fails when any is non-zero and no line content is kept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LineFaults {
    pub columns: usize,
    pub timestamp: usize,
    pub value: usize,
    pub non_finite: usize,
    pub label: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineFault {
    Columns,
    Timestamp,
    Value,
    NonFinite,
    Label,
}


/// Read afresh at every use; the password is only a path here.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchSettings {
    pub url: String,
    pub user: String,
    pub password_file: PathBuf,
    pub ca_file: Option<PathBuf>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub database: Option<String>,
}


pub fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}


/// Every text is fixed: the server's message, a row, a value, the SQL and the URL never reach an error.
#[derive(Debug, Error)]
pub enum FetchError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("url refused")]
    Url(#[from] UrlError),
    #[error("user must be 1 to {MAX_USER_BYTES} printable ASCII characters")]
    User,
    #[error("timeout_ms must be within 1..={MAX_TIMEOUT_MS}")]
    Timeout,
    #[error("database must be a plain identifier of at most {MAX_DATABASE_BYTES} bytes")]
    Database,
    #[error("the ClickHouse password file could not be used")]
    Password(#[source] PgError),
    #[error("the ClickHouse password is not valid UTF-8")]
    PasswordEncoding(#[source] Utf8Error),
    #[error("the ClickHouse CA file could not be used")]
    CaFile(#[source] PgError),
    #[error(transparent)]
    Agent(#[from] InsertError),
    #[error("reader_profile_changed: {0} setting(s) outside the allowed list")]
    ReaderProfileChanged(usize),
    #[error("fetch refused: {}", class_text(*.0))]
    Failed(InsertClass),
    #[error("the reply body could not be read")]
    Body(#[source] io::Error),
    #[error("the reply is larger than {MAX_FETCH_BYTES} bytes")]
    TooLarge,
    #[error("the reply holds more than {MAX_FETCH_POINTS} rows")]
    TooManyPoints,
    #[error(
        "the reply is malformed: {} wrong column count, {} bad timestamp, {} bad value, {} non-finite value, {} bad label",
        .0.columns, .0.timestamp, .0.value, .0.non_finite, .0.label
    )]
    Malformed(LineFaults),
    #[error("the request URL is {0} bytes, at most {MAX_REQUEST_URL_BYTES} allowed, no query was sent")]
    UrlTooLong(usize),
    #[error("the service is stopping, no query was sent")]
    Stopped,
}


/// Fixed text per class: the server's message never reaches a log.
pub fn class_text(class: InsertClass) -> &'static str {
    match class {
        InsertClass::ParseError => "the server could not parse the query",
        InsertClass::Unavailable | InsertClass::TooManyParts => "the server is unavailable",
        InsertClass::Timeout => "the deadline passed",
        InsertClass::Unauthorized => "the server refused the credentials",
        InsertClass::Rejected => "the server rejected the query",
    }
}


/// ClickHouse escaped-TSV form of an HTTP parameter value: backslash, tab, newline, carriage return and NUL; nothing else changes.
pub fn escape_param(value: &str) -> String {
    value.chars().fold(String::with_capacity(value.len()), |mut escaped, character| {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\t' => escaped.push_str("\\t"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\0' => escaped.push_str("\\0"),
            other => escaped.push(other),
        }
        escaped
    })
}


/// A name and a value as the request URL writes them.
pub fn url_pair(name: &str, value: &str) -> (String, String) {
    let encoded = |text: &str| utf8_percent_encode(text, QUERY_ENCODE_SET).to_string();
    (encoded(name), encoded(value))
}


/// A query parameter as the request URL writes it: ClickHouse's own escape first, then the URL's.
pub fn param_pair(name: &str, value: &str) -> (String, String) {
    url_pair(&format!("{PARAM_PREFIX}{name}"), &escape_param(value))
}


/// The bytes the pairs take in the request URL, their marks included.
pub fn pairs_bytes(pairs: &[(String, String)]) -> usize {
    pairs.iter().map(|(name, value)| name.len() + value.len() + PAIR_MARKS).sum()
}


/// URL by siem-ingest's rule (https, or http on loopback), user and timeout bounded, database a plain identifier.
pub fn validate_fetch_settings(settings: &FetchSettings) -> Result<(), FetchError> {
    check_url(&settings.url)?;
    let user_ok =
        !settings.user.is_empty() && settings.user.len() <= MAX_USER_BYTES && settings.user.chars().all(|character| character.is_ascii_graphic());
    if !user_ok {
        Err(FetchError::User)
    } else if settings.timeout_ms == 0 || settings.timeout_ms > MAX_TIMEOUT_MS {
        Err(FetchError::Timeout)
    } else if settings.database.as_deref().is_some_and(|name| !is_database_name(name)) {
        Err(FetchError::Database)
    } else {
        Ok(())
    }
}


/// Strict YAML through core-config, then validated.
pub fn load_fetch_settings(path: &Path) -> Result<FetchSettings, FetchError> {
    let settings = load_file::<FetchSettings>(path)?;
    validate_fetch_settings(&settings)?;
    Ok(settings)
}


/// The CA is read through a checked handle at every call, so a swapped file applies from the next fetch.
pub fn agent_for(settings: &FetchSettings) -> Result<Agent, FetchError> {
    validate_fetch_settings(settings)?;
    let pem = settings
        .ca_file
        .as_deref()
        .map(|path| read_limited(path, MAX_CA_BYTES).map_err(FetchError::CaFile))
        .transpose()?;
    Ok(new_agent(pem.as_deref().map(Vec::as_slice), !is_loopback_http(&settings.url))?)
}


/// The password through core-pg's checked reader, held in `Zeroizing`.
pub fn read_key(settings: &FetchSettings) -> Result<Zeroizing<String>, FetchError> {
    let bytes = read_password(&settings.password_file).map_err(FetchError::Password)?;
    Ok(Zeroizing::new(
        std::str::from_utf8(&bytes).map_err(FetchError::PasswordEncoding)?.to_owned(),
    ))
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


/// One line: a finite point, or a bucket whose value is exactly a non-finite token; any other fault is named by kind.
pub fn parse_bucket(line: &str) -> Result<Result<Point, NonFiniteBucket>, LineFault> {
    match line
        .split_once('\t')
        .and_then(|(timestamp, value)| non_finite_kind(value).map(|kind| (timestamp, kind)))
    {
        Some((timestamp, kind)) => timestamp
            .parse::<u64>()
            .map(|ts| Err(NonFiniteBucket { ts, kind }))
            .map_err(|_fault| LineFault::Timestamp),
        None => parse_line(line).map(Ok),
    }
}


/// One line is `ts<TAB>value`: an unsigned timestamp and a finite float.
pub fn parse_line(line: &str) -> Result<Point, LineFault> {
    let mut columns = line.split('\t');
    match (columns.next(), columns.next(), columns.next()) {
        (Some(timestamp), Some(value), None) => {
            let seconds = timestamp.parse::<u64>().map_err(|_| LineFault::Timestamp)?;
            let number = value.parse::<f64>().map_err(|_| LineFault::Value)?;
            if number.is_finite() {
                Ok((seconds, number))
            } else {
                Err(LineFault::NonFinite)
            }
        }
        _ => Err(LineFault::Columns),
    }
}


pub fn count_fault(faults: LineFaults, fault: LineFault) -> LineFaults {
    match fault {
        LineFault::Columns => LineFaults {
            columns: faults.columns + 1,
            ..faults
        },
        LineFault::Timestamp => LineFaults {
            timestamp: faults.timestamp + 1,
            ..faults
        },
        LineFault::Value => LineFaults {
            value: faults.value + 1,
            ..faults
        },
        LineFault::NonFinite => LineFaults {
            non_finite: faults.non_finite + 1,
            ..faults
        },
        LineFault::Label => LineFaults {
            label: faults.label + 1,
            ..faults
        },
    }
}


/// The first `label_columns` columns are label texts as `encodeURLComponent` writes them; the rest is the bucket.
pub fn split_labels(line: &str, label_columns: usize) -> Result<(Vec<String>, &str), LineFault> {
    let mut columns = line.splitn(label_columns + 1, '\t');
    let labels = columns
        .by_ref()
        .take(label_columns)
        .map(|text| {
            percent_decode_str(text)
                .decode_utf8()
                .map(Cow::into_owned)
                .map_err(|_fault| LineFault::Label)
        })
        .collect::<Result<Vec<String>, LineFault>>()?;
    columns.next().map(|rest| (labels, rest)).ok_or(LineFault::Columns)
}


/// One line of a reply added to the series of its labels.
pub fn add_line(data: &mut SetSeries, line: &str, label_columns: usize) -> Result<(), LineFault> {
    let (labels, rest) = split_labels(line, label_columns)?;
    let parsed = parse_bucket(rest)?;
    let series = data.entry(labels).or_default();
    match parsed {
        Ok(point) => series.points.push(point),
        Err(bucket) => series.non_finite.push(bucket),
    }
    Ok(())
}


/// Past `MAX_FETCH_POINTS` rows the fetch fails; a malformed line fails it whole, a non-finite token is a named bucket.
pub fn parse_sets(text: &str, label_columns: usize) -> Result<SetSeries, FetchError> {
    if text.lines().count() > MAX_FETCH_POINTS {
        Err(FetchError::TooManyPoints)
    } else {
        let mut data = SetSeries::new();
        let faults = text
            .lines()
            .filter_map(|line| add_line(&mut data, line, label_columns).err())
            .fold(LineFaults::default(), count_fault);
        if faults == LineFaults::default() {
            Ok(data)
        } else {
            Err(FetchError::Malformed(faults))
        }
    }
}


/// The one series of a reply without label columns; no row is an empty series.
pub fn only_series(data: SetSeries) -> SeriesData {
    data.into_values().next().unwrap_or(SeriesData::from(Vec::new()))
}


pub fn parse_points(text: &str) -> Result<SeriesData, FetchError> {
    parse_sets(text, 0).map(only_series)
}


/// At most `MAX_FETCH_BYTES + 1` bytes are ever buffered; a longer body is refused, never cut.
pub fn read_sets<Source: Read>(reader: Source, label_columns: usize) -> Result<SetSeries, FetchError> {
    let mut bytes = Vec::new();
    reader.take(MAX_FETCH_BYTES + 1).read_to_end(&mut bytes).map_err(FetchError::Body)?;
    if bytes.len() as u64 > MAX_FETCH_BYTES {
        Err(FetchError::TooLarge)
    } else {
        parse_sets(&String::from_utf8_lossy(&bytes), label_columns)
    }
}


pub fn read_points<Source: Read>(reader: Source) -> Result<SeriesData, FetchError> {
    read_sets(reader, 0).map(only_series)
}


/// The time left of `remaining` after `elapsed`; a spent budget sends nothing.
pub fn left_of(remaining: Duration, elapsed: &ElapsedFn) -> Result<Duration, FetchError> {
    let left = remaining.saturating_sub(elapsed());
    if left.is_zero() {
        Err(FetchError::Failed(InsertClass::Timeout))
    } else {
        Ok(left)
    }
}


/// One POST: the two URL settings, the query's own params (escaped), the statement as body; a URL over `MAX_REQUEST_URL_BYTES` is refused before `ureq` gets it, else only a transport failure is an error here.
pub fn send_statement(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    statement: &str,
    params: &[(String, String)],
    remaining: Duration,
) -> Result<Response<Body>, FetchError> {
    let pinned = url_settings(settings.database.as_deref());
    let pairs: Vec<(String, String)> = pinned
        .iter()
        .map(|(name, value)| url_pair(name, value))
        .chain(params.iter().map(|(name, value)| param_pair(name, value)))
        .collect();
    let url_bytes = settings.url.len() + pairs_bytes(&pairs);
    (url_bytes <= MAX_REQUEST_URL_BYTES)
        .then_some(())
        .ok_or(FetchError::UrlTooLong(url_bytes))?;
    agent
        .post(&settings.url)
        .query_pairs_raw(pairs)
        .header(USER_HEADER, &settings.user)
        .header(KEY_HEADER, password)
        .config()
        .timeout_global(Some(remaining))
        .http_status_as_error(false)
        .build()
        .send(statement)
        .map_err(|error| FetchError::Failed(classify_transport(&error)))
}


/// The settings check: a changed setting outside the pins, a pinned name missing or a refusal the profile caused is `ReaderProfileChanged`, before the query is sent.
pub fn check_profile(agent: &Agent, settings: &FetchSettings, password: &str, remaining: Duration) -> Result<(), FetchError> {
    let response = send_statement(agent, settings, password, &changed_statement(), &[], remaining)?;
    let code = exception_code(response.headers());
    match classify_reply(response.status(), code) {
        Some(_) if profile_refused(code) => Err(FetchError::ReaderProfileChanged(1)),
        Some(class) => Err(FetchError::Failed(class)),
        None => {
            let bytes = read_changed_bytes(response.into_body().into_reader()).map_err(FetchError::Body)?;
            let found = violations(&bytes, &[], settings.database.as_deref());
            if found > 0 {
                Err(FetchError::ReaderProfileChanged(found))
            } else {
                Ok(())
            }
        }
    }
}


/// The settings check, then the query with its pins in its own `SETTINGS` clause, both under `remaining` measured by `elapsed`. The server's own message is never read.
pub fn request_sets_timed(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    (query, label_columns): (&MetricQuery, usize),
    remaining: Duration,
    elapsed: &ElapsedFn,
) -> Result<SetSeries, FetchError> {
    check_profile(agent, settings, password, left_of(remaining, elapsed)?)?;
    let pins = pin_clause(&[], MAX_FETCH_POINTS as u64 + 1);
    let statement = format!("{}{pins}{FORMAT_SUFFIX}", query.sql.trim_end());
    let response = send_statement(agent, settings, password, &statement, &query.params, left_of(remaining, elapsed)?)?;
    match classify_reply(response.status(), exception_code(response.headers())) {
        Some(class) => Err(FetchError::Failed(class)),
        None => read_sets(response.into_body().into_reader(), label_columns),
    }
}


pub fn request_points_timed(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    query: &MetricQuery,
    remaining: Duration,
    elapsed: &ElapsedFn,
) -> Result<SeriesData, FetchError> {
    request_sets_timed(agent, settings, password, (query, 0), remaining, elapsed).map(only_series)
}


pub fn request_points(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    query: &MetricQuery,
    remaining: Duration,
) -> Result<SeriesData, FetchError> {
    let started = Instant::now();
    request_points_timed(agent, settings, password, query, remaining, &|| started.elapsed())
}


/// A failure is logged with its fixed text, the outcome passed on unchanged.
pub fn logged<Reply>(outcome: Result<Reply, FetchError>) -> Result<Reply, FetchError> {
    if let Err(error) = &outcome {
        let text = error.to_string();
        warn!("metric fetch failed: {text}");
    }
    outcome
}


/// The query's own params, escaped and unchanged, so its `tenant` parameter is the only tenant filter.
pub fn fetch_points(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    query: &MetricQuery,
    remaining: Duration,
) -> Result<SeriesData, FetchError> {
    logged(request_points(agent, settings, password, query, remaining))
}


/// Like `fetch_points`, for a query over label sets.
pub fn fetch_sets(agent: &Agent, settings: &FetchSettings, password: &str, asked: &SetQuery, remaining: Duration) -> Result<SetSeries, FetchError> {
    let started = Instant::now();
    let rows = (&asked.query, asked.label_columns);
    logged(request_sets_timed(agent, settings, password, rows, remaining, &|| started.elapsed()))
}


impl From<Vec<Point>> for SeriesData {
    fn from(points: Vec<Point>) -> Self {
        SeriesData {
            points,
            non_finite: Vec::new(),
        }
    }
}
