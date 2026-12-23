use crate::canary_model::{
    CanaryCounts, CanaryLine, CanaryLogLine, CanaryRecord, FieldSource, ServiceRow, ShapeScan, CANARY_MAX_CONTAINERS, CANARY_MAX_DEPTH,
    CANARY_MAX_ELEMENTS, CANARY_MAX_LINE_BYTES, HIT_LOGTYPES, OWN_LOGTYPES, SERVICE_ROWS, UNKNOWN_ROW, VNC_PASSWORD_UNKNOWN,
};
use crate::canary_visible::{visible_bytes, MAX_VISIBLE_CHARS};
use crate::error::CanaryLineError;
use crate::event_model::COLLECTOR_MODULE;
use core_export::collector_line::{
    check_collector_line, CollectorKind, CANARY_CREDENTIAL_LABEL, CANARY_DETAIL_LABEL, CANARY_HIT_ACTION, CANARY_HIT_DATASET, CANARY_LOGTYPE_LABEL,
    CANARY_REPEATS_LABEL, CANARY_SERVICE_LABEL, CANARY_SUMMARY_ACTION, CANARY_SUMMARY_DATASET, CANARY_SUMMARY_LABELS, CANARY_USERNAME_LABEL,
};
use core_export::ecs::{blank_event, to_json, EcsEvent, EndpointFields, EventFields};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use time::OffsetDateTime;


const REDIS_AUTH: &str = "AUTH";


/// The scan after one byte; what a string holds is never structure.
pub fn scan_byte(state: ShapeScan, byte: u8) -> ShapeScan {
    match (state.in_string, state.escaped, byte) {
        (_, true, _) => ShapeScan { escaped: false, ..state },
        (true, false, b'\\') => ShapeScan { escaped: true, ..state },
        (in_string, false, b'"') => ShapeScan {
            in_string: !in_string,
            ..state
        },
        (false, false, b'{' | b'[') => ShapeScan {
            depth: state.depth + 1,
            containers: state.containers + 1,
            ..state
        },
        (false, false, b'}' | b']') => ShapeScan {
            depth: state.depth.saturating_sub(1),
            ..state
        },
        (false, false, b',') => ShapeScan {
            elements: state.elements + 1,
            ..state
        },
        _ => state,
    }
}


/// Refuses a line nested too deep or holding too many containers or elements, at the first byte over a limit and before any parse.
pub fn check_shape(line: &str) -> Result<(), CanaryLineError> {
    line.bytes()
        .try_fold(ShapeScan::default(), |state, byte| {
            Some(scan_byte(state, byte))
                .filter(|next| next.depth <= CANARY_MAX_DEPTH && next.containers <= CANARY_MAX_CONTAINERS && next.elements <= CANARY_MAX_ELEMENTS)
        })
        .map(|_| ())
        .ok_or(CanaryLineError::Shape)
}


/// The text of a `logdata` value: a string as decoded, null as nothing, any other value as its JSON.
pub fn value_text(value: &Value) -> Option<Cow<'_, str>> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(Cow::Borrowed(text)),
        other => Some(Cow::Owned(other.to_string())),
    }
}


fn text_at<'a>(logdata: &'a BTreeMap<String, Value>, key: &str) -> Option<Cow<'a, str>> {
    logdata.get(key).and_then(value_text)
}


fn redis_text(logdata: &BTreeMap<String, Value>, wants_auth: bool) -> Option<Cow<'_, str>> {
    text_at(logdata, "CMD")
        .filter(|command| command.eq_ignore_ascii_case(REDIS_AUTH) == wants_auth)
        .and_then(|command| {
            let arguments = text_at(logdata, "ARGS");
            match (wants_auth, arguments) {
                (true, secret) => secret,
                (false, Some(rest)) => Some(Cow::Owned(format!("{command} {rest}"))),
                (false, None) => Some(command),
            }
        })
}


/// One label value of a service, in its visible form, when the line carries it.
pub fn field_text(source: FieldSource, logdata: &BTreeMap<String, Value>) -> Option<String> {
    let text = match source {
        FieldSource::Absent => None,
        FieldSource::Key(key) => text_at(logdata, key),
        FieldSource::FirstOf(key) => logdata
            .get(key)
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(value_text),
        FieldSource::RedisAuth => redis_text(logdata, true),
        FieldSource::RedisCommand => redis_text(logdata, false),
        FieldSource::VncPassword => text_at(logdata, "VNC Password")
            .filter(|password| password != VNC_PASSWORD_UNKNOWN)
            .or_else(|| text_at(logdata, "VNC Client Response")),
    };
    text.map(|value| visible_bytes(value.as_bytes(), MAX_VISIBLE_CHARS))
}


pub fn service_row(logtype: u32) -> ServiceRow {
    SERVICE_ROWS
        .iter()
        .find(|row| (row.first_logtype..=row.last_logtype).contains(&logtype))
        .copied()
        .unwrap_or(UNKNOWN_ROW)
}


fn checked_logtype(logtype: i64) -> Result<u32, CanaryLineError> {
    Some(logtype)
        .filter(|value| HIT_LOGTYPES.contains(value))
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(CanaryLineError::BadLogtype)
}


fn checked_port(port: i64) -> Result<u16, CanaryLineError> {
    u16::try_from(port).ok().filter(|value| *value > 0).ok_or(CanaryLineError::BadPort)
}


fn checked_source(src_host: &str) -> Result<IpAddr, CanaryLineError> {
    src_host
        .parse::<IpAddr>()
        .map(|address| address.to_canonical())
        .map_err(|_| CanaryLineError::BadAddress)
}


/// The record of a hit line: canonical source, checked ports and logtype, only the `logdata` keys its service names.
pub fn canary_record(line: &CanaryLogLine) -> Result<CanaryRecord, CanaryLineError> {
    let logtype = checked_logtype(line.logtype)?;
    let source = checked_source(&line.src_host)?;
    let source_port = checked_port(line.src_port)?;
    let destination_port = checked_port(line.dst_port)?;
    let row = service_row(logtype);
    Ok(CanaryRecord {
        source,
        source_port,
        destination_port,
        logtype,
        service: row.service,
        username: field_text(row.username, &line.logdata),
        credential: field_text(row.credential, &line.logdata),
        detail: field_text(row.detail, &line.logdata),
    })
}


/// One OpenCanary log line: a hit, a line OpenCanary wrote about itself, or a refusal that holds no byte of the line.
pub fn parse_canary_line(line: &str) -> Result<CanaryLine, CanaryLineError> {
    if line.len() > CANARY_MAX_LINE_BYTES {
        Err(CanaryLineError::Oversize)
    } else {
        check_shape(line)?;
        let parsed = serde_json::from_str::<CanaryLogLine>(line).map_err(|error| CanaryLineError::NotJson(error.classify()))?;
        if OWN_LOGTYPES.contains(&parsed.logtype) || parsed.src_host.is_empty() {
            Ok(CanaryLine::NotAHit)
        } else {
            canary_record(&parsed).map(CanaryLine::Hit)
        }
    }
}


fn canary_fields(dataset: &str, action: &str, event_type: &str) -> EventFields {
    EventFields {
        kind: Some("event".to_owned()),
        module: Some(COLLECTOR_MODULE.to_owned()),
        dataset: Some(dataset.to_owned()),
        category: vec!["network".to_owned()],
        types: vec![event_type.to_owned()],
        action: Some(action.to_owned()),
        ..EventFields::default()
    }
}


fn checked_line(event: &EcsEvent) -> Result<String, CanaryLineError> {
    let line = to_json(event).map_err(|_| CanaryLineError::Encode)?;
    check_collector_line(CollectorKind::Canary, line.as_bytes())?;
    Ok(line)
}


/// The outbox line of one hit; `address` is the canary's own published address and `repeats` the lines folded since the last event.
pub fn hit_event_line(record: &CanaryRecord, address: Ipv4Addr, repeats: u64, now: OffsetDateTime) -> Result<String, CanaryLineError> {
    let required = [
        (CANARY_SERVICE_LABEL, record.service.to_owned()),
        (CANARY_LOGTYPE_LABEL, record.logtype.to_string()),
        (CANARY_REPEATS_LABEL, repeats.to_string()),
    ];
    let free = [
        (CANARY_USERNAME_LABEL, &record.username),
        (CANARY_CREDENTIAL_LABEL, &record.credential),
        (CANARY_DETAIL_LABEL, &record.detail),
    ];
    checked_line(&EcsEvent {
        event: canary_fields(CANARY_HIT_DATASET, CANARY_HIT_ACTION, "connection"),
        source: Some(EndpointFields {
            ip: Some(record.source.to_string()),
            port: Some(record.source_port),
            ..EndpointFields::default()
        }),
        destination: Some(EndpointFields {
            ip: Some(address.to_string()),
            port: Some(record.destination_port),
            ..EndpointFields::default()
        }),
        labels: required
            .into_iter()
            .chain(free.into_iter().filter_map(|(key, value)| value.clone().map(|text| (key, text))))
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
        ..blank_event(now)
    })
}


/// The outbox line of one summary window: what was folded, refused, too long, capped or never read.
pub fn summary_event_line(counts: CanaryCounts, address: Ipv4Addr, now: OffsetDateTime) -> Result<String, CanaryLineError> {
    let values = [counts.suppressed, counts.skipped, counts.oversize, counts.capped, counts.missed];
    checked_line(&EcsEvent {
        event: canary_fields(CANARY_SUMMARY_DATASET, CANARY_SUMMARY_ACTION, "info"),
        destination: Some(EndpointFields {
            ip: Some(address.to_string()),
            ..EndpointFields::default()
        }),
        labels: CANARY_SUMMARY_LABELS
            .iter()
            .zip(values)
            .map(|(key, value)| ((*key).to_owned(), value.to_string()))
            .collect(),
        ..blank_event(now)
    })
}
