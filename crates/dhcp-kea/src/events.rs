//! One `kea.lease` event from the bus as hostile input: every check that decides whether it may write a tenant's history.

use crate::history::valid_source;
use crate::row::{
    normalise_mac, valid_hostname, Converted, DATASET, HOSTNAME_RAW_LABEL, MODULE, STATE_DECLINED, STATE_DEFAULT, STATE_EXPIRED_RECLAIMED,
};
use crate::sources::{agent_holds, Allowlist};
use crate::types::LeaseKey;
use core_export::collector_line::{
    check_collector_line, scan_shape, CollectorEvent, CollectorKind, MAX_COLLECTOR_LINE_BYTES, RESERVED_PRODUCER_LABEL,
};
use core_export::ecs::{blank_event, EcsEvent, EndpointFields, EventFields, HostFields};
use core_export::types::LabelMap;
use ecs_normalise::suricata::clean;
use serde_json::{Map, Value};
use siem_ingest::identity::{agent_from_ids, MAX_AGENT_ID_BYTES};
use siem_ingest::model::Delivery;
use siem_ingest::tenant::{tenant_from_subject, EVENTS_SUBJECT_PREFIX};
use std::net::IpAddr;
use std::str::FromStr;
use thiserror::Error;


/// What the event gateway adds to a collector line: the `tenant` field and the producer label.
pub const EVENT_ENVELOPE_BYTES: usize = 1_024;


pub const MAX_EVENT_PAYLOAD_BYTES: usize = MAX_COLLECTOR_LINE_BYTES + EVENT_ENVELOPE_BYTES;


/// A start this far after the stream's stored time is a forged clock.
pub const MAX_CLOCK_SKEW_SECONDS: u64 = 300;


pub const NANOS_PER_SECOND: u64 = 1_000_000_000;


pub const PRODUCER: &str = "site-collector/kea";


pub const TENANT_FIELD: &str = "tenant";


pub const LABELS_FIELD: &str = "labels";


pub const MAX_TENANT_BYTES: usize = 64;


pub const MAX_MAC_CHARS: usize = 17;


pub const MAX_STATE_DIGITS: usize = 10;


pub const SUBNET_LABEL: &str = "subnet_id";


pub const DUID_LABEL: &str = "duid";


pub const ACTION_STATE_PREFIX: &str = "lease-state-";


/// Why one event was refused; the text of each is fixed and is the name counted per round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Error)]
pub enum Refusal {
    #[error("subject")]
    Subject,
    #[error("identity")]
    Identity,
    #[error("payload_size")]
    PayloadSize,
    #[error("not_utf8")]
    NotUtf8,
    #[error("shape")]
    Shape,
    #[error("not_object")]
    NotObject,
    #[error("other_producer")]
    OtherProducer,
    #[error("unlisted")]
    Unlisted,
    #[error("tenant_field")]
    TenantField,
    #[error("line")]
    Line,
    #[error("missing_field")]
    Missing,
    #[error("action")]
    Action,
    #[error("bad_address")]
    BadAddress,
    #[error("bad_mac")]
    BadMac,
    #[error("bad_hostname")]
    BadHostname,
    #[error("labels")]
    Labels,
    #[error("bad_time")]
    BadTime,
    #[error("future_start")]
    FutureStart,
    #[error("no_stored_time")]
    NoStoredTime,
    #[error("outside_prefix")]
    OutsidePrefix,
    #[error("store_refused")]
    StoreRefused,
}


/// A refused event and the agent its message id named, when the id was readable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub refusal: Refusal,
    pub agent: Option<String>,
}


/// The subject's tenant must be the process's, and the single message id names the agent of a source the history store accepts.
pub fn identity_of<'a>(tenant: &str, delivery: &'a Delivery) -> Result<&'a str, Refusal> {
    let subject_tenant = tenant_from_subject(&delivery.subject, EVENTS_SUBJECT_PREFIX, MAX_TENANT_BYTES).map_err(|_refused| Refusal::Subject)?;
    let agent = agent_from_ids(&delivery.message_ids, tenant, MAX_AGENT_ID_BYTES).map_err(|_refused| Refusal::Identity)?;
    if subject_tenant == tenant && valid_source(agent) {
        Ok(agent)
    } else {
        Err(Refusal::Subject)
    }
}


/// Size first, then UTF-8 and the shape counts of the whole text, then a decode to a plain map.
pub fn decode_payload(payload: &[u8]) -> Result<Map<String, Value>, Refusal> {
    if payload.len() > MAX_EVENT_PAYLOAD_BYTES {
        Err(Refusal::PayloadSize)
    } else {
        let text = std::str::from_utf8(payload).map_err(|_refused| Refusal::NotUtf8)?;
        scan_shape(text).map_err(|_refused| Refusal::Shape)?;
        serde_json::from_str::<Map<String, Value>>(text).map_err(|_refused| Refusal::NotObject)
    }
}


/// True when the event carries the Kea collector's producer label: other producers' events share the stream and are not an attack.
pub fn is_kea_producer(fields: &Map<String, Value>) -> bool {
    fields
        .get(LABELS_FIELD)
        .and_then(Value::as_object)
        .and_then(|labels| labels.get(RESERVED_PRODUCER_LABEL))
        .and_then(Value::as_str)
        .is_some_and(|producer| producer == PRODUCER)
}


/// The collector's own line again: the gateway's `tenant` (which must be the process's) and the agent's producer label removed.
pub fn collector_bytes(mut fields: Map<String, Value>, tenant: &str) -> Result<Vec<u8>, Refusal> {
    match fields.remove(TENANT_FIELD) {
        Some(Value::String(found)) if found == tenant => {
            fields
                .get_mut(LABELS_FIELD)
                .and_then(Value::as_object_mut)
                .into_iter()
                .for_each(|labels| drop(labels.remove(RESERVED_PRODUCER_LABEL)));
            Ok(Value::Object(fields).to_string().into_bytes())
        }
        _ => Err(Refusal::TenantField),
    }
}


/// The state Kea's memfile would hold for an action, or none for an action the collector never writes.
pub fn state_of(action: &str) -> Option<u32> {
    match action {
        "lease-assigned" | "lease-released" => Some(STATE_DEFAULT),
        "lease-declined" => Some(STATE_DECLINED),
        "lease-expired-reclaimed" => Some(STATE_EXPIRED_RECLAIMED),
        other => other
            .strip_prefix(ACTION_STATE_PREFIX)
            .filter(|digits| (1..=MAX_STATE_DIGITS).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| u32::from_str(digits).ok()),
    }
}


pub fn lease_key(times: (i64, i64), address: &str, mac: Option<&str>, state: u32) -> LeaseKey {
    (times.0, times.1, address.to_owned(), mac.unwrap_or("").to_owned(), state)
}


/// The key of an event as the file mode builds it: the start and end seconds, the address, the MAC or nothing, the state of the action.
pub fn key_of_event(event: &EcsEvent) -> Option<LeaseKey> {
    let source = event.source.as_ref()?;
    let state = event.event.action.as_deref().and_then(state_of)?;
    let address = source.ip.as_deref()?;
    let start = event.event.start?.unix_timestamp();
    let end = event.event.end?.unix_timestamp();
    Some(lease_key((start, end), address, source.mac.as_deref(), state))
}


pub fn mac_of(text: &str) -> Result<String, Refusal> {
    (text.len() <= MAX_MAC_CHARS)
        .then(|| normalise_mac(text))
        .flatten()
        .ok_or(Refusal::BadMac)
}


/// Exactly `subnet_id` (a decimal `u32`), and optionally `duid` and the raw hostname, each cleaned and cut.
pub fn lease_labels(labels: &LabelMap) -> Result<LabelMap, Refusal> {
    let subnet = labels
        .get(SUBNET_LABEL)
        .and_then(|text| u32::from_str(text).ok().filter(|number| number.to_string() == *text))
        .ok_or(Refusal::Labels)?;
    let known = labels
        .keys()
        .all(|key| matches!(key.as_str(), SUBNET_LABEL | DUID_LABEL | HOSTNAME_RAW_LABEL));
    if known {
        Ok(labels
            .iter()
            .map(|(key, value)| (key.clone(), if key == SUBNET_LABEL { subnet.to_string() } else { clean(value) }))
            .collect())
    } else {
        Err(Refusal::Labels)
    }
}


/// The lease the checked collector event stands for; `stored_seconds` is the stream's stored time in Unix seconds.
pub fn lease_of(event: CollectorEvent, stored_seconds: u64) -> Result<Converted, Refusal> {
    let action = event.event.action.as_deref().ok_or(Refusal::Missing)?;
    let state = state_of(action).ok_or(Refusal::Action)?;
    let (start_time, end_time) = event.event.start.zip(event.event.end).ok_or(Refusal::Missing)?;
    let (source, host) = event.source.as_ref().zip(event.host.as_ref()).ok_or(Refusal::Missing)?;
    let address = source
        .ip
        .as_deref()
        .and_then(|text| IpAddr::from_str(text).ok())
        .filter(|found| found.to_canonical() == *found)
        .ok_or(Refusal::BadAddress)?;
    let mac = source.mac.as_deref().map(mac_of).transpose()?;
    let hostname = host
        .hostname
        .as_deref()
        .map(|text| valid_hostname(text).ok_or(Refusal::BadHostname))
        .transpose()?;
    let labels = lease_labels(&event.labels)?;
    let (start, end) = (start_time.unix_timestamp(), end_time.unix_timestamp());
    if start < 0 || start > end {
        Err(Refusal::BadTime)
    } else if start.unsigned_abs() > stored_seconds.saturating_add(MAX_CLOCK_SKEW_SECONDS) {
        Err(Refusal::FutureStart)
    } else {
        let key = lease_key((start, end), &address.to_string(), mac.as_deref(), state);
        let ecs = EcsEvent {
            event: EventFields {
                kind: Some("event".to_owned()),
                category: vec!["network".to_owned()],
                types: vec!["info".to_owned()],
                action: Some(action.to_owned()),
                dataset: Some(DATASET.to_owned()),
                module: Some(MODULE.to_owned()),
                start: Some(start_time),
                end: Some(end_time),
                ..EventFields::default()
            },
            host: hostname.map(|name| HostFields {
                hostname: Some(name),
                ..HostFields::default()
            }),
            source: Some(EndpointFields {
                ip: Some(address.to_string()),
                mac,
                ..EndpointFields::default()
            }),
            labels,
            ..blank_event(start_time)
        };
        Ok(Converted {
            event: ecs,
            key,
            cltt: start,
        })
    }
}


/// The address of a lease must be inside a prefix of the agent that sent it.
pub fn check_prefix(list: &Allowlist, agent: &str, lease: &Converted) -> Result<(), Refusal> {
    let address = lease
        .event
        .source
        .as_ref()
        .and_then(|source| source.ip.as_deref())
        .and_then(|text| IpAddr::from_str(text).ok());
    match address.and_then(|found| agent_holds(list, agent, found)) {
        Some(true) => Ok(()),
        Some(false) => Err(Refusal::OutsidePrefix),
        None => Err(Refusal::Unlisted),
    }
}


/// Every check of one delivery in order; the agent is the one the gateway wrote in the message id, never a payload field.
pub fn check_delivery(tenant: &str, list: &Allowlist, delivery: &Delivery) -> Result<(String, Converted), Rejected> {
    let agent = identity_of(tenant, delivery).map_err(|refusal| Rejected { refusal, agent: None })?;
    let named = |refusal| Rejected {
        refusal,
        agent: Some(agent.to_owned()),
    };
    let fields = decode_payload(&delivery.payload).map_err(named)?;
    if !is_kea_producer(&fields) {
        Err(named(Refusal::OtherProducer))
    } else if !list.agents.contains_key(agent) {
        Err(named(Refusal::Unlisted))
    } else {
        let bytes = collector_bytes(fields, tenant).map_err(named)?;
        let event = check_collector_line(CollectorKind::KeaLease, &bytes).map_err(|_refused| named(Refusal::Line))?;
        let stored = delivery.stored_nanos.ok_or_else(|| named(Refusal::NoStoredTime))?;
        let lease = lease_of(event, stored / NANOS_PER_SECOND).map_err(named)?;
        check_prefix(list, agent, &lease).map_err(named)?;
        Ok((agent.to_owned(), lease))
    }
}
