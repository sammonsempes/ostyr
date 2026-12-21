//! One line of Docker's `json-file` log driver mapped to an ECS container event. The line holds no container identity: the caller passes it.

use crate::convert::Outcome;
use crate::error::DockerFault;
use crate::journald::{clean_message, field_of, is_hex, present, Field};
use crate::suricata::{clean_identity, non_empty};
use core_export::ecs::{blank_event, ContainerFields, EcsEvent, EventFields, ServiceFields};
use serde::Deserialize;
use serde_json::from_str;
use serde_json::value::RawValue;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};


pub const MODULE: &str = "docker";


pub const DATASET: &str = "docker.log";


pub const MAX_DOCKER_LINE_BYTES: usize = 65_536;


pub const CONTAINER_ID_CHARS: usize = 64;


pub const STREAMS: [&str; 2] = ["stdout", "stderr"];


pub const FIRST_YEAR: i32 = 0;


pub const LAST_YEAR: i32 = 9_999;


/// Who wrote the line, from the caller's own validated knowledge of the container (never from the line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerIdentity {
    pub container_id: String,
    pub container_name: Option<String>,
    pub service_name: Option<String>,
    pub runtime: &'static str,
}


/// The keys the mapping reads; `attrs` and every other key are skipped without being built, and a repeated key is refused.
#[derive(Debug, Deserialize)]
pub struct DockerLine {
    #[serde(default, deserialize_with = "present")]
    pub log: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "present")]
    pub stream: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "present")]
    pub time: Option<Box<RawValue>>,
}


/// A repeated declared key is told apart by serde's own wording, never copied.
pub fn json_fault(error: serde_json::Error) -> DockerFault {
    if error.to_string().contains("duplicate field") {
        DockerFault::DuplicateKey
    } else {
        DockerFault::BadJson
    }
}


/// The declared keys of one line: a JSON object only (a positional array would also satisfy a derived struct).
pub fn read_line(text: &str) -> Result<DockerLine, DockerFault> {
    Some(text)
        .filter(|found| found.trim_start().starts_with('{'))
        .ok_or(DockerFault::BadJson)
        .and_then(|found| from_str(found).map_err(json_fault))
}


/// The event time: `time` as an RFC 3339 string, in UTC years 0 to 9999.
pub fn event_time(raw: Option<&RawValue>) -> Result<OffsetDateTime, DockerFault> {
    match field_of(raw) {
        Field::Text(found) => OffsetDateTime::parse(&found, &Rfc3339)
            .ok()
            .and_then(|moment| moment.checked_to_offset(UtcOffset::UTC))
            .filter(|moment| (FIRST_YEAR..=LAST_YEAR).contains(&moment.year()))
            .ok_or(DockerFault::BadTime),
        Field::Absent | Field::Bad(_) => Err(DockerFault::BadTime),
    }
}


/// `stdout` or `stderr`, exactly.
pub fn stream_of(raw: Option<&RawValue>) -> Result<&'static str, DockerFault> {
    match field_of(raw) {
        Field::Text(found) => STREAMS.iter().find(|known| **known == found).copied().ok_or(DockerFault::BadStream),
        Field::Absent | Field::Bad(_) => Err(DockerFault::BadStream),
    }
}


/// The text of `log` with one trailing line feed removed, cleaned and cut like a journal message.
pub fn message_of(raw: Option<&RawValue>) -> Result<String, DockerFault> {
    match field_of(raw) {
        Field::Text(found) => Ok(clean_message(found.strip_suffix('\n').unwrap_or(&found))),
        Field::Absent | Field::Bad(_) => Err(DockerFault::MissingLog),
    }
}


pub fn docker_event_of(line: &DockerLine, identity: &DockerIdentity) -> Result<EcsEvent, DockerFault> {
    let moment = event_time(line.time.as_deref())?;
    let action = stream_of(line.stream.as_deref())?;
    let message = message_of(line.log.as_deref())?;
    Ok(EcsEvent {
        event: EventFields {
            kind: Some("event".to_string()),
            category: vec!["host".to_string()],
            types: vec!["info".to_string()],
            action: Some(action.to_string()),
            dataset: Some(DATASET.to_string()),
            module: Some(MODULE.to_string()),
            ..EventFields::default()
        },
        message: Some(message),
        container: non_empty(ContainerFields {
            id: Some(identity.container_id.clone()),
            name: identity.container_name.as_deref().map(clean_identity).filter(|found| !found.is_empty()),
            runtime: Some(identity.runtime.to_string()),
        }),
        service: non_empty(ServiceFields {
            name: identity.service_name.as_deref().map(clean_identity).filter(|found| !found.is_empty()),
        }),
        ..blank_event(moment)
    })
}


/// Maps one `json-file` record of the container `identity`; a partial record (no trailing line feed) is an event like any other.
pub fn docker_event(line: &str, identity: &DockerIdentity) -> Result<Outcome, DockerFault> {
    Some(line)
        .filter(|found| found.len() <= MAX_DOCKER_LINE_BYTES)
        .ok_or(DockerFault::TooLong)
        .and_then(|_| {
            Some(identity)
                .filter(|who| is_hex(&who.container_id, CONTAINER_ID_CHARS))
                .ok_or(DockerFault::BadContainerId)
        })
        .and_then(|_| read_line(line))
        .and_then(|parsed| docker_event_of(&parsed, identity))
        .map(|event| Outcome::Event(Box::new(event)))
}
