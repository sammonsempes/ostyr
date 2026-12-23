//! The line contract between a site collector and the agent that drains its outbox as untrusted input.

use crate::types::LabelMap;
use core_config::rfc3339::{parse_rfc3339, Rfc3339Refusals};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use thiserror::Error;
use time::OffsetDateTime;


pub const MAX_COLLECTOR_LINE_BYTES: usize = 65_536;


pub const MAX_COLLECTOR_LABELS: usize = 128;


pub const MAX_COLLECTOR_ARRAY_ITEMS: usize = 8;


pub const MAX_COLLECTOR_DEPTH: usize = 4;


pub const MAX_LABEL_KEY_BYTES: usize = 64;


pub const RESERVED_PRODUCER_LABEL: &str = "ostyr_producer";


pub const SYSLOG_DATASET_PREFIX: &str = "syslog.";


pub const NETFLOW_DATASET: &str = "collector.netflow";


pub const SNMP_TRAP_DATASET: &str = "collector.snmp_trap";


pub const FACILITY_NAMES: &[&str] = &[
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0",
    "local1", "local2", "local3", "local4", "local5", "local6", "local7",
];


pub const EVENT_KIND: &str = "event";


pub const SYSLOG_MODULE: &str = "syslog";


pub const COLLECTOR_MODULE: &str = "collector";


pub const NETFLOW_CATEGORY: &str = "network";


pub const NETFLOW_TYPE: &str = "connection";


pub const KEA_DATASET: &str = "kea.lease";


pub const KEA_MODULE: &str = "kea";


pub const KEA_TYPE: &str = "info";


pub const REDFISH_HEALTH_DATASET: &str = "collector.redfish_health";


const QUOTE: char = '"';


const BACKSLASH: char = '\\';


const OPEN_OBJECT: char = '{';


const CLOSE_OBJECT: char = '}';


const OPEN_ARRAY: char = '[';


const CLOSE_ARRAY: char = ']';


const COMMA: char = ',';


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectorKind {
    Syslog,
    Netflow,
    SnmpTrap,
    KeaLease,
    RedfishHealth,
}


/// A refused line: fixed text, positions and counts only, never a byte of the line or of a serde message.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CollectorLineError {
    #[error("the line exceeds the collector line limit")]
    TooLong,
    #[error("the line is not valid UTF-8 (valid up to byte {valid_up_to})")]
    NotUtf8 { valid_up_to: usize },
    #[error("the line nests deeper than the collector limit")]
    TooDeep,
    #[error("an object of the line holds more entries than the collector limit")]
    TooManyLabels,
    #[error("an array of the line holds more items than the collector limit")]
    TooManyItems,
    #[error("an object of the line repeats a key")]
    DuplicateKey,
    #[error("an object key of the line holds an escape")]
    KeyEscape,
    #[error("the line is not a collector event ({category}, line {line}, column {column})")]
    Shape { category: &'static str, line: usize, column: usize },
    #[error("the event dataset is not one this collector kind may emit")]
    DatasetNotAllowed,
    #[error("the line carries a field or value this collector kind never emits")]
    FieldNotAllowed,
    #[error("a label key is not 1 to 64 characters of a-z, 0-9 and underscore")]
    LabelKey,
    #[error("the line carries the label the agent reserves for its own producer stamp")]
    ReservedLabel,
}


/// A time read through the checked parser: a UTC year outside 0 to 9999 is refused with fixed text.
pub fn read_time<'de, Source: Deserializer<'de>>(deserializer: Source) -> Result<OffsetDateTime, Source::Error> {
    let text = String::deserialize(deserializer)?;
    parse_rfc3339(&text, &Rfc3339Refusals::default()).map_err(|_| Source::Error::custom("time"))
}


pub fn read_optional_time<'de, Source: Deserializer<'de>>(deserializer: Source) -> Result<Option<OffsetDateTime>, Source::Error> {
    Option::<String>::deserialize(deserializer)?
        .map(|text| parse_rfc3339(&text, &Rfc3339Refusals::default()).map_err(|_| Source::Error::custom("time")))
        .transpose()
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorEcs {
    pub version: String,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorEventFields {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub category: Vec<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "read_optional_time"
    )]
    pub start: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "read_optional_time"
    )]
    pub end: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "read_optional_time"
    )]
    pub ingested: Option<OffsetDateTime>,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorHost {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<String>,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorEndpoint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorNetwork {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}


/// The only fields the three collector producers emit; `agent`, `process`, `file`, `user`, `rule`, `sysmon` and `ostyr` are absent by type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorEvent {
    #[serde(rename = "@timestamp", serialize_with = "time::serde::rfc3339::serialize", deserialize_with = "read_time")]
    pub timestamp: OffsetDateTime,
    pub ecs: CollectorEcs,
    pub event: CollectorEventFields,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<CollectorHost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<CollectorEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<CollectorEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<CollectorNetwork>,
    #[serde(default, skip_serializing_if = "LabelMap::is_empty")]
    pub labels: LabelMap,
}


#[derive(Debug)]
pub struct Frame {
    pub is_object: bool,
    pub separators: usize,
    pub expecting_key: bool,
    pub keys: BTreeSet<String>,
}


#[derive(Debug, Default)]
pub struct Scan {
    pub stack: Vec<Frame>,
    pub in_string: bool,
    pub escaped: bool,
    pub has_escape: bool,
    pub current: String,
}


/// Closes a string; in key position the key must hold no escape and must not repeat.
pub fn end_string(mut state: Scan) -> Result<Scan, CollectorLineError> {
    let has_escape = state.has_escape;
    let content = std::mem::take(&mut state.current);
    let verdict = state.stack.last_mut().filter(|frame| frame.expecting_key).map(|frame| {
        frame.expecting_key = false;
        if has_escape {
            Err(CollectorLineError::KeyEscape)
        } else if frame.keys.insert(content) {
            Ok(())
        } else {
            Err(CollectorLineError::DuplicateKey)
        }
    });
    verdict.transpose()?;
    Ok(state)
}


pub fn string_step(mut state: Scan, character: char) -> Result<Scan, CollectorLineError> {
    if state.escaped {
        state.escaped = false;
        state.current.push(character);
        Ok(state)
    } else if character == BACKSLASH {
        state.escaped = true;
        state.has_escape = true;
        Ok(state)
    } else if character == QUOTE {
        state.in_string = false;
        end_string(state)
    } else {
        state.current.push(character);
        Ok(state)
    }
}


pub fn open_container(mut state: Scan, is_object: bool) -> Result<Scan, CollectorLineError> {
    if state.stack.len() >= MAX_COLLECTOR_DEPTH {
        Err(CollectorLineError::TooDeep)
    } else {
        state.stack.push(Frame {
            is_object,
            separators: 0,
            expecting_key: is_object,
            keys: BTreeSet::new(),
        });
        Ok(state)
    }
}


/// A comma inside a container is one more entry: counted before the entry is parsed.
pub fn separate(mut state: Scan) -> Result<Scan, CollectorLineError> {
    let verdict = state.stack.last_mut().map(|frame| {
        frame.separators = frame.separators.saturating_add(1);
        frame.expecting_key = frame.is_object;
        if frame.is_object && frame.separators >= MAX_COLLECTOR_LABELS {
            Err(CollectorLineError::TooManyLabels)
        } else if !frame.is_object && frame.separators >= MAX_COLLECTOR_ARRAY_ITEMS {
            Err(CollectorLineError::TooManyItems)
        } else {
            Ok(())
        }
    });
    verdict.transpose()?;
    Ok(state)
}


pub fn structure_step(mut state: Scan, character: char) -> Result<Scan, CollectorLineError> {
    match character {
        QUOTE => {
            state.in_string = true;
            state.has_escape = false;
            state.current.clear();
            Ok(state)
        }
        OPEN_OBJECT => open_container(state, true),
        OPEN_ARRAY => open_container(state, false),
        CLOSE_OBJECT | CLOSE_ARRAY => {
            state.stack.pop();
            Ok(state)
        }
        COMMA => separate(state),
        _ => Ok(state),
    }
}


/// Counts depth, entries per object, items per array and repeated keys in one pass without building a value; a JSON error is left to the typed decode.
pub fn scan_shape(text: &str) -> Result<(), CollectorLineError> {
    text.chars()
        .try_fold(Scan::default(), |state, character| {
            if state.in_string {
                string_step(state, character)
            } else {
                structure_step(state, character)
            }
        })
        .map(|_| ())
}


pub fn category_name(category: serde_json::error::Category) -> &'static str {
    match category {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "data",
        serde_json::error::Category::Eof => "eof",
    }
}


/// A serde error reduced to its category, line and column: the message quotes the line.
pub fn shape_error(error: &serde_json::Error) -> CollectorLineError {
    CollectorLineError::Shape {
        category: category_name(error.classify()),
        line: error.line(),
        column: error.column(),
    }
}


pub fn dataset_allowed(kind: CollectorKind, dataset: &str) -> bool {
    match kind {
        CollectorKind::Syslog => dataset
            .strip_prefix(SYSLOG_DATASET_PREFIX)
            .is_some_and(|facility| FACILITY_NAMES.contains(&facility)),
        CollectorKind::Netflow => dataset == NETFLOW_DATASET,
        CollectorKind::SnmpTrap => dataset == SNMP_TRAP_DATASET,
        CollectorKind::KeaLease => dataset == KEA_DATASET,
        CollectorKind::RedfishHealth => dataset == REDFISH_HEALTH_DATASET,
    }
}


pub fn only_ip(endpoint: &CollectorEndpoint) -> CollectorEndpoint {
    CollectorEndpoint {
        ip: endpoint.ip.clone(),
        port: None,
        bytes: None,
        packets: None,
        mac: None,
    }
}


pub fn without_hostname(host: &CollectorHost) -> CollectorHost {
    CollectorHost {
        name: host.name.clone(),
        hostname: None,
        ip: host.ip.clone(),
    }
}


pub fn only_host_ip(host: &CollectorHost) -> CollectorHost {
    CollectorHost {
        name: None,
        hostname: None,
        ip: host.ip.clone(),
    }
}


/// True when `ip` is empty or exactly one address in the canonical text a collector writes (an IPv4-mapped IPv6 address is the IPv4 text).
pub fn host_ip_canonical(ip: &[String]) -> bool {
    match ip {
        [] => true,
        [text] => text.parse::<IpAddr>().is_ok_and(|parsed| parsed.to_canonical().to_string() == *text),
        _ => false,
    }
}


pub fn without_mac(endpoint: &CollectorEndpoint) -> CollectorEndpoint {
    CollectorEndpoint {
        mac: None,
        ..endpoint.clone()
    }
}


pub fn kea_source(endpoint: &CollectorEndpoint) -> CollectorEndpoint {
    CollectorEndpoint {
        mac: endpoint.mac.clone(),
        ..only_ip(endpoint)
    }
}


/// The event rebuilt from only the fields the kind's producer emits, with the constant values the producer writes: equal to the input or refused.
pub fn kind_skeleton(kind: CollectorKind, event: &CollectorEvent) -> CollectorEvent {
    let fields = &event.event;
    let base = CollectorEvent {
        timestamp: event.timestamp,
        ecs: event.ecs.clone(),
        event: CollectorEventFields {
            kind: Some(EVENT_KIND.to_owned()),
            dataset: fields.dataset.clone(),
            ..CollectorEventFields::default()
        },
        message: None,
        host: None,
        source: None,
        destination: None,
        network: None,
        labels: event.labels.clone(),
    };
    match kind {
        CollectorKind::Syslog => CollectorEvent {
            event: CollectorEventFields {
                module: Some(SYSLOG_MODULE.to_owned()),
                severity: fields.severity,
                ingested: fields.ingested,
                ..base.event.clone()
            },
            message: event.message.clone(),
            host: event.host.as_ref().map(without_hostname),
            ..base
        },
        CollectorKind::Netflow => CollectorEvent {
            event: CollectorEventFields {
                module: Some(COLLECTOR_MODULE.to_owned()),
                category: vec![NETFLOW_CATEGORY.to_owned()],
                types: vec![NETFLOW_TYPE.to_owned()],
                start: fields.start,
                end: fields.end,
                ..base.event.clone()
            },
            host: event.host.as_ref().map(only_host_ip),
            source: event.source.as_ref().map(without_mac),
            destination: event.destination.as_ref().map(|endpoint| CollectorEndpoint {
                bytes: None,
                packets: None,
                mac: None,
                ..endpoint.clone()
            }),
            network: event.network.clone(),
            ..base
        },
        CollectorKind::SnmpTrap => CollectorEvent {
            event: CollectorEventFields {
                module: Some(COLLECTOR_MODULE.to_owned()),
                code: fields.code.clone(),
                ..base.event.clone()
            },
            host: event.host.as_ref().map(only_host_ip),
            source: event.source.as_ref().map(only_ip),
            ..base
        },
        CollectorKind::KeaLease => CollectorEvent {
            event: CollectorEventFields {
                module: Some(KEA_MODULE.to_owned()),
                action: fields.action.clone(),
                category: vec![NETFLOW_CATEGORY.to_owned()],
                types: vec![KEA_TYPE.to_owned()],
                start: fields.start,
                end: fields.end,
                ..base.event.clone()
            },
            host: event.host.as_ref().map(|host| CollectorHost {
                name: None,
                hostname: host.hostname.clone(),
                ip: Vec::new(),
            }),
            source: event.source.as_ref().map(kea_source),
            ..base
        },
        CollectorKind::RedfishHealth => CollectorEvent {
            event: CollectorEventFields {
                module: Some(COLLECTOR_MODULE.to_owned()),
                ..base.event.clone()
            },
            ..base
        },
    }
}


/// Label key grammar `[a-z0-9_]{1,64}`, and never the agent's own producer label.
pub fn label_fault(key: &str) -> Option<CollectorLineError> {
    if key == RESERVED_PRODUCER_LABEL {
        Some(CollectorLineError::ReservedLabel)
    } else if key.is_empty() || key.len() > MAX_LABEL_KEY_BYTES || !key.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_')) {
        Some(CollectorLineError::LabelKey)
    } else {
        None
    }
}


/// One outbox line of a collector kind, refused or decoded: size, UTF-8, shape counts, typed decode, dataset, label keys, in that order.
pub fn check_collector_line(kind: CollectorKind, bytes: &[u8]) -> Result<CollectorEvent, CollectorLineError> {
    (bytes.len() <= MAX_COLLECTOR_LINE_BYTES)
        .then_some(())
        .ok_or(CollectorLineError::TooLong)?;
    let text = std::str::from_utf8(bytes).map_err(|error| CollectorLineError::NotUtf8 {
        valid_up_to: error.valid_up_to(),
    })?;
    scan_shape(text)?;
    let event: CollectorEvent = serde_json::from_str(text).map_err(|error| shape_error(&error))?;
    event
        .event
        .dataset
        .as_deref()
        .is_some_and(|dataset| dataset_allowed(kind, dataset))
        .then_some(())
        .ok_or(CollectorLineError::DatasetNotAllowed)?;
    (kind_skeleton(kind, &event) == event && event.host.as_ref().is_none_or(|host| host_ip_canonical(&host.ip)))
        .then_some(())
        .ok_or(CollectorLineError::FieldNotAllowed)?;
    event.labels.keys().find_map(|key| label_fault(key)).map_or(Ok(event), Err)
}
