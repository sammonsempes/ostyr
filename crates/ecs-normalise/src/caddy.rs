//! Caddy JSON access log lines (the WAF's filtered access logger) mapped to ECS web events. No header map and no query is ever read.

use crate::convert::Outcome;
use crate::error::CaddyError;
use crate::suricata::{clean, with_labels};
use crate::types::Label;
use core_export::ecs::{
    blank_event, EcsEvent, EndpointFields, EventFields, HttpBodyFields, HttpFields, HttpRequestFields, HttpResponseFields, UrlFields,
};
use serde::Deserialize;
use serde_json::from_str;
use serde_json::value::RawValue;
use std::net::IpAddr;
use time::{OffsetDateTime, UtcOffset};
use tracing::warn;


pub const MODULE: &str = "caddy";


pub const DATASET: &str = "caddy.access";


pub const ACCESS_LOGGER_FULL: &str = "http.log.access.ostyr";


pub const OTHER_LOGGER: &str = "caddy:other_logger";


pub const BAD_LABEL_PREFIX: &str = "caddy_bad_";


pub const MAX_METHOD_CHARS: usize = 16;


pub const MIN_STATUS: u64 = 100;


pub const MAX_STATUS: u64 = 599;


pub const FIRST_FAILURE_STATUS: u64 = 400;


pub const MIN_UNIX_SECONDS: f64 = 0.0;


pub const MAX_UNIX_SECONDS: f64 = 253_402_300_799.0;


pub const NANOS_PER_SECOND_FLOAT: f64 = 1_000_000_000.0;


pub const NANOS_PER_SECOND: i128 = 1_000_000_000;


/// The fields of a Caddy access line the mapping reads; every other key, at every depth, is skipped by serde without being built.
#[derive(Debug, Deserialize)]
pub struct CaddyLine {
    pub logger: Option<Box<RawValue>>,
    pub ts: Option<Box<RawValue>>,
    pub status: Option<Box<RawValue>>,
    pub size: Option<Box<RawValue>>,
    pub request: Option<Box<RawValue>>,
}


/// The `request` object: the headers are not declared, so they are never read.
#[derive(Debug, Default, Deserialize)]
pub struct CaddyRequest {
    pub remote_ip: Option<Box<RawValue>>,
    pub client_ip: Option<Box<RawValue>>,
    pub proto: Option<Box<RawValue>>,
    pub method: Option<Box<RawValue>>,
    pub host: Option<Box<RawValue>>,
    pub uri: Option<Box<RawValue>>,
}


/// The `request` object: a JSON object only (a positional array would also satisfy a derived struct), else `BadField("request")`.
pub fn request_of(raw: &RawValue) -> Result<CaddyRequest, CaddyError> {
    Some(raw.get())
        .filter(|found| found.starts_with('{'))
        .map(from_str::<CaddyRequest>)
        .ok_or(CaddyError::BadField("request"))?
        .map_err(|_| CaddyError::BadField("request"))
}


/// A text field read from its raw JSON: `null` and an absent key are `None`, any other type names the field.
pub fn text(name: &'static str, raw: Option<&RawValue>) -> Result<Option<String>, CaddyError> {
    raw.map_or(Ok(None), |found| {
        from_str::<Option<String>>(found.get()).map_err(|_| CaddyError::BadField(name))
    })
}


/// A label for a value the mapping dropped: cleaned and cut, never raw.
pub fn bad_label(name: &str, value: &str) -> Label {
    let shown = clean(value);
    warn!(name, "a value out of range is kept as a label");
    (format!("{BAD_LABEL_PREFIX}{name}"), shown)
}


/// A peer number read from its raw JSON text: a value that is not an unsigned integer becomes a `caddy_bad_<name>` label.
pub fn number(name: &str, raw: Option<&RawValue>) -> (Option<u64>, Option<Label>) {
    let parsed = raw
        .filter(|found| found.get() != "null")
        .map(|found| found.get().parse::<u64>().map_err(|_| found));
    match parsed {
        None => (None, None),
        Some(Ok(value)) => (Some(value), None),
        Some(Err(found)) => (None, Some(bad_label(name, found.get()))),
    }
}


/// The `ts` seconds as a UTC time: the whole seconds must lie in 0 to 9999-12-31T23:59:59 before any cast.
pub fn time_from_seconds(seconds: f64) -> Result<OffsetDateTime, CaddyError> {
    let whole = seconds.floor();
    let fraction = ((seconds - whole) * NANOS_PER_SECOND_FLOAT) as i128;
    let in_range = (MIN_UNIX_SECONDS..=MAX_UNIX_SECONDS).contains(&whole);
    let stamp = in_range
        .then_some(whole as i64)
        .and_then(|secs| i128::from(secs).checked_mul(NANOS_PER_SECOND))
        .and_then(|total| total.checked_add(fraction))
        .and_then(|nanos| OffsetDateTime::from_unix_timestamp_nanos(nanos).ok())
        .and_then(|moment| moment.checked_to_offset(UtcOffset::UTC));
    stamp.ok_or(CaddyError::Time)
}


/// The event time from the raw `ts`: absent is `MissingField`, a text or object is `BadField`, an unusable number is `Time`.
pub fn event_time(raw: Option<&RawValue>) -> Result<OffsetDateTime, CaddyError> {
    let found = raw.ok_or(CaddyError::MissingField("ts"))?;
    let seconds: f64 = found.get().parse().map_err(|_| CaddyError::BadField("ts"))?;
    time_from_seconds(seconds)
}


/// The host without its port (a bracketed IPv6 literal keeps its brackets and loses everything after them).
pub fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        host.find(']').and_then(|end| host.get(..=end)).unwrap_or(host)
    } else if host.matches(':').count() == 1 {
        host.split_once(':').map_or(host, |(name, _port)| name)
    } else {
        host
    }
}


/// `url.domain`: port stripped, ASCII lowercase, cleaned and cut.
pub fn host_domain(host: &str) -> Option<String> {
    Some(strip_port(host))
        .filter(|name| !name.is_empty())
        .map(|name| clean(&name.to_ascii_lowercase()))
}


/// The path of a request target, cut at the first `?`.
pub fn path_of(uri: &str) -> &str {
    uri.split_once('?').map_or(uri, |(path, _query)| path)
}


/// A method of at most `MAX_METHOD_CHARS` ASCII letters, digits, `-` or `_`; anything else is the label `caddy_bad_method`.
pub fn method_of(method: Option<&str>) -> (Option<String>, Option<Label>) {
    let wellformed = |found: &str| {
        !found.is_empty()
            && found.chars().count() <= MAX_METHOD_CHARS
            && found
                .chars()
                .all(|symbol| symbol.is_ascii_alphanumeric() || symbol == '-' || symbol == '_')
    };
    match method {
        None => (None, None),
        Some(found) if wellformed(found) => (Some(found.to_string()), None),
        Some(found) => (None, Some(bad_label("method", found))),
    }
}


/// A client address: an `IpAddr` (never zoned), printed canonical; text that is not one becomes a `caddy_bad_<name>` label.
pub fn address_of(name: &str, found: Option<&str>) -> (Option<IpAddr>, Option<Label>) {
    match found.map(|text| text.parse::<IpAddr>().map_err(|_| text)) {
        None => (None, None),
        Some(Ok(address)) => (Some(address.to_canonical()), None),
        Some(Err(text)) => (None, Some(bad_label(name, text))),
    }
}


/// The status in 100 to 599, else the label `caddy_bad_status` and no status.
pub fn status_of(raw: Option<&RawValue>) -> (Option<u64>, Option<Label>) {
    let (value, bad) = number("status", raw);
    match value {
        Some(code) if (MIN_STATUS..=MAX_STATUS).contains(&code) => (Some(code), None),
        Some(code) => (None, Some(bad_label("status", &code.to_string()))),
        None => (None, bad),
    }
}


/// The ECS access event of one line of the access logger.
pub fn access_event(line: &CaddyLine) -> Result<EcsEvent, CaddyError> {
    let moment = event_time(line.ts.as_deref())?;
    let request = line.request.as_deref().map_or(Ok(CaddyRequest::default()), request_of)?;
    let remote = text("request.remote_ip", request.remote_ip.as_deref())?;
    let client = text("request.client_ip", request.client_ip.as_deref())?;
    let proto = text("request.proto", request.proto.as_deref())?;
    let method = text("request.method", request.method.as_deref())?;
    let host = text("request.host", request.host.as_deref())?;
    let uri = text("request.uri", request.uri.as_deref())?;
    let (client_address, bad_client) = address_of("client_ip", client.as_deref());
    let (remote_address, bad_remote) = address_of("remote_ip", remote.as_deref());
    let (verb, bad_method) = method_of(method.as_deref());
    let (status, bad_status) = status_of(line.status.as_deref());
    let (size, bad_size) = number("size", line.size.as_deref());
    let path = uri.as_deref().map(|target| clean(path_of(target))).filter(|found| !found.is_empty());
    let event = EcsEvent {
        event: EventFields {
            kind: Some("event".to_string()),
            category: vec!["web".to_string()],
            types: vec!["access".to_string()],
            action: verb.clone(),
            outcome: status.map(|code| if code < FIRST_FAILURE_STATUS { "success" } else { "failure" }.to_string()),
            dataset: Some(DATASET.to_string()),
            module: Some(MODULE.to_string()),
            ..EventFields::default()
        },
        source: Some(EndpointFields {
            ip: client_address.or(remote_address).map(|address| address.to_string()),
            ..EndpointFields::default()
        })
        .filter(|found| *found != EndpointFields::default()),
        url: Some(UrlFields {
            domain: host.as_deref().and_then(host_domain),
            path: path.clone(),
            original: path,
        })
        .filter(|found| *found != UrlFields::default()),
        http: Some(HttpFields {
            version: proto.as_deref().map(clean).filter(|found| !found.is_empty()),
            request: Some(HttpRequestFields { method: verb }).filter(|found| *found != HttpRequestFields::default()),
            response: Some(HttpResponseFields {
                status_code: status,
                body: Some(HttpBodyFields { bytes: size }).filter(|found| *found != HttpBodyFields::default()),
            })
            .filter(|found| *found != HttpResponseFields::default()),
        })
        .filter(|found| *found != HttpFields::default()),
        ..blank_event(moment)
    };
    Ok(with_labels(event, [bad_client, bad_remote, bad_method, bad_status, bad_size]))
}


/// Category, line and column of a serde error, never its text.
pub fn json_error(error: serde_json::Error) -> CaddyError {
    CaddyError::Json {
        category: error.classify(),
        line: error.line(),
        column: error.column(),
    }
}


/// Maps one Caddy line: an access line is an event, a line of another logger is `Unknown("caddy:other_logger")`.
pub fn parse_caddy(input: &str) -> Result<Outcome, CaddyError> {
    let line: CaddyLine = Some(input)
        .filter(|found| found.trim_start().starts_with('{'))
        .ok_or(CaddyError::NotObject)
        .and_then(|found| from_str(found).map_err(json_error))?;
    let logger = text("logger", line.logger.as_deref())?;
    match logger.as_deref() {
        Some(ACCESS_LOGGER_FULL) => access_event(&line).map(|event| Outcome::Event(Box::new(event))),
        _ => Ok(Outcome::Unknown(OTHER_LOGGER.to_string())),
    }
}
