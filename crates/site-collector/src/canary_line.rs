use crate::canary_model::{
    CanaryCounts, CanaryLine, CanaryLogLine, CanaryRecord, FieldSource, RedisParts, ServiceRow, ShapeScan, CANARY_MAX_CONTAINERS, CANARY_MAX_DEPTH,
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


const REDIS_AUTH_START: &str = "AUTH ";


const REDIS_HELLO_START: &str = "HELLO ";


const REDIS_CONFIG_SET_START: &str = "CONFIG SET ";


const REDIS_REQUIREPASS: &str = "requirepass";


const REDIS_SETNAME: &str = "SETNAME ";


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


/// The text up to and including the first `word` (a whole word, ASCII case ignored) and what follows its space; `None` when nothing follows.
fn split_after_word<'a>(text: &'a str, word: &str) -> Option<(&'a str, &'a str)> {
    text.split_inclusive(' ')
        .scan(0usize, |end, part| {
            *end += part.len();
            Some((*end, part))
        })
        .find(|(_, part)| part.strip_suffix(' ').is_some_and(|name| name.eq_ignore_ascii_case(word)))
        .and_then(|(end, _)| text.split_at_checked(end))
        .map(|(head, rest)| (head.trim_end(), rest))
}


fn starts_with_command(text: &str, command: &str) -> bool {
    text.get(..command.len()).is_some_and(|start| start.eq_ignore_ascii_case(command))
}


/// What follows the user of a `HELLO`: the password, then the `SETNAME <name>` that ends the command when there is one.
fn split_client_name(rest: &str) -> (&str, Option<&str>) {
    rest.rmatch_indices(' ')
        .nth(1)
        .and_then(|(space, _)| Some((rest.get(..space)?, rest.get(space + 1..)?)))
        .filter(|(_, client)| starts_with_command(client, REDIS_SETNAME))
        .map_or((rest, None), |(secret, client)| (secret, Some(client)))
}


/// The parts of a Redis command line, `<command> <arguments>` joined by spaces as OpenCanary logs them.
pub fn redis_parts(text: &str) -> RedisParts<'_> {
    if text.eq_ignore_ascii_case(REDIS_AUTH) {
        RedisParts::default()
    } else if starts_with_command(text, REDIS_AUTH_START) {
        RedisParts {
            secret: text.get(REDIS_AUTH_START.len()..),
            ..RedisParts::default()
        }
    } else if starts_with_command(text, REDIS_HELLO_START) {
        split_after_word(text, REDIS_AUTH).map_or(whole_command(text), |(command, rest)| {
            let (user, login) = rest.split_once(' ').map_or((rest, None), |(user, login)| (user, Some(login)));
            let (secret, client) = login
                .map(split_client_name)
                .map_or((None, None), |(secret, client)| (Some(secret), client));
            RedisParts {
                user: Some(user),
                secret,
                command: Some(command),
                client,
            }
        })
    } else if starts_with_command(text, REDIS_CONFIG_SET_START) {
        split_after_word(text, REDIS_REQUIREPASS).map_or(whole_command(text), |(command, secret)| RedisParts {
            secret: Some(secret),
            command: Some(command),
            ..RedisParts::default()
        })
    } else {
        whole_command(text)
    }
}


fn whole_command(text: &str) -> RedisParts<'_> {
    RedisParts {
        command: Some(text),
        ..RedisParts::default()
    }
}


fn redis_line(logdata: &BTreeMap<String, Value>) -> Option<String> {
    text_at(logdata, "CMD").map(|command| match text_at(logdata, "ARGS") {
        Some(arguments) => format!("{command} {arguments}"),
        None => command.into_owned(),
    })
}


fn redis_text<'a>(logdata: &BTreeMap<String, Value>, pick: fn(RedisParts) -> Option<String>) -> Option<Cow<'a, str>> {
    redis_line(logdata).and_then(|line| pick(redis_parts(&line))).map(Cow::Owned)
}


fn redis_detail(parts: RedisParts) -> Option<String> {
    parts.command.map(|command| match parts.client {
        Some(client) => format!("{command} {client}"),
        None => command.to_owned(),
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
        FieldSource::RedisUser => redis_text(logdata, |parts| parts.user.map(str::to_owned)),
        FieldSource::RedisSecret => redis_text(logdata, |parts| parts.secret.map(str::to_owned)),
        FieldSource::RedisCommand => redis_text(logdata, redis_detail),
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
