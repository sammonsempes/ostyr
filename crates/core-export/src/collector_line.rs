//! The line contract between a site collector and the agent that drains its outbox as untrusted input.

use crate::types::LabelMap;
use core_config::rfc3339::{parse_rfc3339, Rfc3339Refusals};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use thiserror::Error;
use time::OffsetDateTime;
use visible_text::{is_invisible, is_wide_space};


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


pub const CANARY_HIT_DATASET: &str = "collector.canary_hit";


pub const CANARY_SUMMARY_DATASET: &str = "collector.canary_summary";


pub const CANARY_HIT_ACTION: &str = "canary_hit";


pub const CANARY_SUMMARY_ACTION: &str = "canary_summary";


pub const CANARY_SERVICE_LABEL: &str = "canary_service";


pub const CANARY_LOGTYPE_LABEL: &str = "canary_logtype";


pub const CANARY_REPEATS_LABEL: &str = "canary_repeats";


pub const CANARY_HIT_REQUIRED_LABELS: [&str; 3] = [CANARY_SERVICE_LABEL, CANARY_LOGTYPE_LABEL, CANARY_REPEATS_LABEL];


pub const CANARY_USERNAME_LABEL: &str = "canary_username";


pub const CANARY_CREDENTIAL_LABEL: &str = "canary_credential";


pub const CANARY_DETAIL_LABEL: &str = "canary_detail";


pub const CANARY_SUMMARY_LABELS: [&str; 5] = ["canary_suppressed", "canary_skipped", "canary_oversize", "canary_capped", "canary_missed"];


pub const CANARY_SERVICES: [&str; 11] = ["ssh", "telnet", "http", "mysql", "mssql", "redis", "git", "snmp", "rdp", "vnc", "other"];


pub const CANARY_VALUE_MAX_CHARS: usize = 128;


pub const CANARY_LOGTYPE_MAX_DIGITS: usize = 6;


pub const LOGIN_CATEGORY: &str = "authentication";


pub const LOGIN_TYPE: &str = "info";


/// The words of `ecs-normalise` `sshd.rs`, repeated here because that crate depends on this one; a test of `site-collector` compares them.
pub const LOGIN_ACTIONS: [&str; 3] = ["ssh_login_password", "ssh_login_key", "ssh_login_other"];


pub const LOGIN_SUCCESS: &str = "success";


pub const LOGIN_OUTCOMES: [&str; 2] = [LOGIN_SUCCESS, "failure"];


/// A name cut at 256 characters by its producer, then the mark `[cut, N chars]`.
pub const LOGIN_USER_MAX_CHARS: usize = 280;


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
    Canary,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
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


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorUser {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}


/// The only fields the collector producers emit; `agent`, `process`, `file`, `rule`, `sysmon` and `ostyr` are absent by type.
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
    pub user: Option<CollectorUser>,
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
        CollectorKind::Canary => dataset == CANARY_HIT_DATASET || dataset == CANARY_SUMMARY_DATASET,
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


pub fn only_ip_port(endpoint: &CollectorEndpoint) -> CollectorEndpoint {
    CollectorEndpoint {
        port: endpoint.port,
        ..only_ip(endpoint)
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


/// True when `text` is an address in the canonical text a collector writes (an IPv4-mapped IPv6 address is the IPv4 text).
pub fn ip_canonical(text: &str) -> bool {
    text.parse::<IpAddr>().is_ok_and(|parsed| parsed.to_canonical().to_string() == text)
}


/// True when `ip` is empty or exactly one canonical address.
pub fn host_ip_canonical(ip: &[String]) -> bool {
    match ip {
        [] => true,
        [text] => ip_canonical(text),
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


pub fn is_canary_hit(event: &CollectorEvent) -> bool {
    event.event.dataset.as_deref() == Some(CANARY_HIT_DATASET)
}


/// The canary arm of `kind_skeleton`: a hit keeps both endpoints with their ports, a summary the canary's own address alone.
pub fn canary_skeleton(event: &CollectorEvent, base: CollectorEvent) -> CollectorEvent {
    let fields = CollectorEventFields {
        module: Some(COLLECTOR_MODULE.to_owned()),
        category: vec![NETFLOW_CATEGORY.to_owned()],
        ..base.event.clone()
    };
    if is_canary_hit(event) {
        CollectorEvent {
            event: CollectorEventFields {
                action: Some(CANARY_HIT_ACTION.to_owned()),
                types: vec![NETFLOW_TYPE.to_owned()],
                ..fields
            },
            source: event.source.as_ref().map(only_ip_port),
            destination: event.destination.as_ref().map(only_ip_port),
            ..base
        }
    } else {
        CollectorEvent {
            event: CollectorEventFields {
                action: Some(CANARY_SUMMARY_ACTION.to_owned()),
                types: vec![KEA_TYPE.to_owned()],
                ..fields
            },
            destination: event.destination.as_ref().map(only_ip),
            ..base
        }
    }
}


/// The syslog arm of `kind_skeleton`: a line that states a category is a login and keeps the login fields, any other line keeps none of them.
pub fn syslog_skeleton(event: &CollectorEvent, base: CollectorEvent) -> CollectorEvent {
    let fields = &event.event;
    let plain = CollectorEvent {
        event: CollectorEventFields {
            module: Some(SYSLOG_MODULE.to_owned()),
            severity: fields.severity,
            ingested: fields.ingested,
            ..base.event.clone()
        },
        message: event.message.clone(),
        host: event.host.as_ref().map(without_hostname),
        ..base
    };
    if fields.category.is_empty() {
        plain
    } else {
        CollectorEvent {
            event: CollectorEventFields {
                category: vec![LOGIN_CATEGORY.to_owned()],
                types: vec![LOGIN_TYPE.to_owned()],
                action: fields.action.clone(),
                outcome: fields.outcome.clone(),
                ..plain.event.clone()
            },
            source: event.source.as_ref().map(only_ip_port),
            user: event.user.clone(),
            ..plain
        }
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
        user: None,
        source: None,
        destination: None,
        network: None,
        labels: event.labels.clone(),
    };
    match kind {
        CollectorKind::Syslog => syslog_skeleton(event, base),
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
        CollectorKind::Canary => canary_skeleton(event, base),
    }
}


pub fn has_ip(endpoint: Option<&CollectorEndpoint>) -> bool {
    endpoint.and_then(|found| found.ip.as_deref()).is_some_and(ip_canonical)
}


pub fn has_port(endpoint: Option<&CollectorEndpoint>) -> bool {
    endpoint.and_then(|found| found.port).is_some_and(|port| port != 0)
}


/// Presence and form of the canary's addresses and ports, which the skeleton comparison leaves open.
pub fn canary_endpoints_valid(event: &CollectorEvent) -> bool {
    let source = event.source.as_ref();
    let destination = event.destination.as_ref();
    has_ip(destination) && (!is_canary_hit(event) || (has_ip(source) && has_port(source) && has_port(destination)))
}


/// 1 to 280 characters as the producer cleans them: nothing invisible, no space but U+0020 and none at the end.
pub fn login_user_valid(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= LOGIN_USER_MAX_CHARS
        && !name.ends_with(' ')
        && !name.chars().any(|character| is_invisible(character) || is_wide_space(character))
}


/// The values of a syslog line that states a login, which the skeleton comparison leaves open; a line without a category holds none.
pub fn login_valid(event: &CollectorEvent) -> bool {
    let fields = &event.event;
    let outcome = fields.outcome.as_deref();
    let source = event.source.as_ref();
    let user = event.user.as_ref();
    fields.category.is_empty()
        || (fields.action.as_deref().is_some_and(|action| LOGIN_ACTIONS.contains(&action))
            && outcome.is_some_and(|word| LOGIN_OUTCOMES.contains(&word))
            && (source.is_none() || has_ip(source))
            && source.is_none_or(|endpoint| endpoint.port != Some(0))
            && (user.is_none() || outcome == Some(LOGIN_SUCCESS))
            && user.is_none_or(|found| found.name.as_deref().is_some_and(login_user_valid)))
}


/// Presence and form of the values the skeleton comparison leaves open, for the kinds that need it.
pub fn kind_values_valid(kind: CollectorKind, event: &CollectorEvent) -> bool {
    match kind {
        CollectorKind::Syslog => login_valid(event),
        CollectorKind::Canary => canary_endpoints_valid(event),
        CollectorKind::Netflow | CollectorKind::SnmpTrap | CollectorKind::KeaLease | CollectorKind::RedfishHealth => true,
    }
}


/// A `u64` in decimal with no sign and no leading zero.
pub fn count_canonical(text: &str) -> bool {
    text.parse::<u64>().is_ok_and(|parsed| parsed.to_string() == text)
}


pub fn printable_value(text: &str) -> bool {
    text.len() <= CANARY_VALUE_MAX_CHARS && text.bytes().all(|byte| (b' '..=b'~').contains(&byte))
}


pub fn canary_hit_label_valid(key: &str, value: &str) -> bool {
    match key {
        CANARY_SERVICE_LABEL => CANARY_SERVICES.contains(&value),
        CANARY_LOGTYPE_LABEL => value.len() <= CANARY_LOGTYPE_MAX_DIGITS && count_canonical(value),
        CANARY_REPEATS_LABEL => count_canonical(value),
        CANARY_USERNAME_LABEL | CANARY_CREDENTIAL_LABEL | CANARY_DETAIL_LABEL => printable_value(value),
        _ => false,
    }
}


/// A hit holds its required labels and only known ones; a summary holds exactly its five counters.
pub fn canary_labels_valid(event: &CollectorEvent) -> bool {
    let labels = &event.labels;
    if is_canary_hit(event) {
        CANARY_HIT_REQUIRED_LABELS.iter().all(|key| labels.contains_key(*key)) && labels.iter().all(|(key, value)| canary_hit_label_valid(key, value))
    } else {
        labels.len() == CANARY_SUMMARY_LABELS.len()
            && CANARY_SUMMARY_LABELS
                .iter()
                .all(|key| labels.get(*key).is_some_and(|value| count_canonical(value)))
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


/// One outbox line of a collector kind, checked in order: size, UTF-8, shape counts, typed decode, dataset, fields, values, label keys, canary labels.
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
    kind_values_valid(kind, &event).then_some(()).ok_or(CollectorLineError::FieldNotAllowed)?;
    event.labels.keys().find_map(|key| label_fault(key)).map_or(Ok(()), Err)?;
    (kind != CollectorKind::Canary || canary_labels_valid(&event))
        .then_some(event)
        .ok_or(CollectorLineError::FieldNotAllowed)
}
