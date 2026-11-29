use crate::host::MAX_HOST_EVENT_BYTES;
use crate::types::RawField;
use cmdb::error::CmdbError;
use cmdb::model::{AssetKind, IdentityKey, Observation};
use cmdb::reconcile::check_observation;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::fmt::{Display, Formatter, Result as FmtResult};
use thiserror::Error;
use time::error::{ComponentRange, Format};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


pub const AGENT_SOURCE: &str = "agent";


pub const KEY_PREFIX: &str = "agent:";


pub const MAX_ASSET_ID_BYTES: usize = 267;


pub const CMDB_WRITE_INTERVAL_SECONDS: u64 = 3_600;


pub const MAX_TRACKED_AGENTS: usize = 50_000;


pub const MAX_QUEUED_PER_TENANT: usize = 16;


pub const MAX_FIELD_BYTES: usize = 64;


pub const NO_REFUSAL: &str = "none";


pub const HOST_NAME: &str = "host.name";


pub const OS_TYPE: &str = "host.os.type";


pub const OS_PLATFORM: &str = "host.os.platform";


pub const OS_NAME: &str = "host.os.name";


pub const OS_VERSION: &str = "host.os.version";


pub const AGENT_ID: &str = "agent.id";


pub const LAST_SEEN: &str = "agent.last_seen";


pub const IDENTITY_REFUSED: &str = "agent.identity_refused";


pub const ONLY_OS_TYPE: &str = "linux";


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldRefusal {
    Event,
    Absent,
    NotText,
    Grammar,
}


impl Display for FieldRefusal {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str(match self {
            Self::Event => "event",
            Self::Absent => "absent",
            Self::NotText => "not_text",
            Self::Grammar => "grammar",
        })
    }
}


#[derive(Debug, Default, PartialEq, Eq)]
pub struct Descriptive {
    pub values: BTreeMap<&'static str, String>,
    pub refused: BTreeMap<&'static str, FieldRefusal>,
}


#[derive(Debug, Error)]
pub enum AgentAssetRefusal {
    #[error("asset id over {MAX_ASSET_ID_BYTES} bytes")]
    KeyTooLong,
    #[error("last_seen out of range")]
    LastSeenRange(#[source] ComponentRange),
    #[error("last_seen not writable")]
    LastSeenFormat(#[source] Format),
    #[error("observation refused")]
    Observation(#[source] CmdbError),
}


impl From<ComponentRange> for AgentAssetRefusal {
    fn from(source: ComponentRange) -> Self {
        Self::LastSeenRange(source)
    }
}


impl From<Format> for AgentAssetRefusal {
    fn from(source: Format) -> Self {
        Self::LastSeenFormat(source)
    }
}


impl From<CmdbError> for AgentAssetRefusal {
    fn from(source: CmdbError) -> Self {
        Self::Observation(source)
    }
}


#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Admit,
    TooSoon,
    TenantQueueFull,
    RateTableFull,
}


#[derive(Debug, Default)]
pub struct RateState {
    pub last: BTreeMap<(String, String), u64>,
}


#[derive(Deserialize)]
pub struct EventHost {
    pub host: Option<HostPart>,
}


#[derive(Deserialize)]
pub struct HostPart {
    pub name: RawField,
    pub os: Option<OsPart>,
}


#[derive(Deserialize)]
pub struct OsPart {
    pub r#type: RawField,
    pub platform: RawField,
    pub name: RawField,
    pub version: RawField,
}


pub fn is_host_name(text: &str) -> bool {
    text.len() <= MAX_FIELD_BYTES
        && !text.is_empty()
        && !text.starts_with(['-', '.'])
        && text.chars().all(|found| found.is_ascii_alphanumeric() || found == '.' || found == '-')
}


pub fn is_os_type(text: &str) -> bool {
    text == ONLY_OS_TYPE
}


pub fn is_os_platform(text: &str) -> bool {
    text.len() <= MAX_FIELD_BYTES
        && !text.is_empty()
        && text
            .chars()
            .all(|found| found.is_ascii_lowercase() || found.is_ascii_digit() || matches!(found, '.' | '_' | '-'))
}


pub fn is_os_version(text: &str) -> bool {
    text.len() <= MAX_FIELD_BYTES
        && !text.is_empty()
        && text
            .chars()
            .all(|found| found.is_ascii_alphanumeric() || matches!(found, '.' | '_' | '~' | '-'))
}


pub fn is_os_name(text: &str) -> bool {
    text.len() <= MAX_FIELD_BYTES
        && !text.is_empty()
        && !text.starts_with(' ')
        && !text.ends_with(' ')
        && !text.contains("  ")
        && text.chars().all(|found| (' '..='~').contains(&found))
}


pub fn check_field(raw: Option<&RawValue>, grammar: fn(&str) -> bool) -> Result<String, FieldRefusal> {
    let text = raw
        .ok_or(FieldRefusal::Absent)
        .and_then(|value| serde_json::from_str::<String>(value.get()).map_err(|_| FieldRefusal::NotText))?;
    grammar(&text).then_some(text).ok_or(FieldRefusal::Grammar)
}


pub fn refuse_everything() -> Descriptive {
    Descriptive {
        values: BTreeMap::new(),
        refused: [HOST_NAME, OS_NAME, OS_PLATFORM, OS_TYPE, OS_VERSION]
            .into_iter()
            .map(|name| (name, FieldRefusal::Event))
            .collect(),
    }
}


pub fn describe(host: Option<&HostPart>) -> Descriptive {
    let os = host.and_then(|part| part.os.as_ref());
    let checked = [
        (HOST_NAME, check_field(host.and_then(|part| part.name.as_deref()), is_host_name)),
        (OS_TYPE, check_field(os.and_then(|part| part.r#type.as_deref()), is_os_type)),
        (OS_PLATFORM, check_field(os.and_then(|part| part.platform.as_deref()), is_os_platform)),
        (OS_NAME, check_field(os.and_then(|part| part.name.as_deref()), is_os_name)),
        (OS_VERSION, check_field(os.and_then(|part| part.version.as_deref()), is_os_version)),
    ];
    let mut found = Descriptive::default();
    checked.into_iter().for_each(|(name, result)| match result {
        Ok(value) => {
            found.values.insert(name, value);
        }
        Err(refusal) => {
            found.refused.insert(name, refusal);
        }
    });
    found
}


/// The five descriptive values of a host event, read by a separate pass of nested `host.name` and `host.os.*` only; a refusal never carries a value.
pub fn descriptive_of(event: &[u8]) -> Descriptive {
    let parsed = Some(event)
        .filter(|bytes| bytes.len() <= MAX_HOST_EVENT_BYTES)
        .and_then(|bytes| serde_json::from_slice::<EventHost>(bytes).ok());
    parsed.map_or_else(refuse_everything, |found| describe(found.host.as_ref()))
}


/// RFC 3339 of the stream stored time in nanoseconds, never the payload `@timestamp`.
pub fn last_seen_text(stored_nanos: i128) -> Result<String, AgentAssetRefusal> {
    let moment = OffsetDateTime::from_unix_timestamp_nanos(stored_nanos)?;
    Ok(moment.format(&Rfc3339)?)
}


pub fn refused_text(descriptive: &Descriptive) -> String {
    let names: Vec<&str> = descriptive.refused.keys().copied().collect();
    Some(names.join(","))
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| NO_REFUSAL.to_owned())
}


/// The one observation of an agent: key `agent:<id>` from the message id, never the payload; it passes `cmdb::reconcile::check_observation`.
pub fn agent_observation(agent_id: &str, descriptive: &Descriptive, stored_nanos: i128) -> Result<Observation, AgentAssetRefusal> {
    let key = format!("{KEY_PREFIX}{agent_id}");
    (format!("name:{key}").len() <= MAX_ASSET_ID_BYTES)
        .then_some(())
        .ok_or(AgentAssetRefusal::KeyTooLong)?;
    let mut attributes: BTreeMap<String, String> = descriptive
        .values
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.clone()))
        .collect();
    attributes.insert(AGENT_ID.to_owned(), agent_id.to_owned());
    attributes.insert(LAST_SEEN.to_owned(), last_seen_text(stored_nanos)?);
    attributes.insert(IDENTITY_REFUSED.to_owned(), refused_text(descriptive));
    let observation = Observation {
        source: AGENT_SOURCE.to_owned(),
        kind: AssetKind::Server,
        keys: BTreeMap::from([(IdentityKey::Name, key)]),
        attributes,
    };
    check_observation(&observation)?;
    Ok(observation)
}


pub fn is_recent(state: &RateState, slot: &(String, String), now_secs: u64) -> bool {
    state
        .last
        .get(slot)
        .is_some_and(|taken| now_secs.saturating_sub(*taken) < CMDB_WRITE_INTERVAL_SECONDS)
}


pub fn is_full_for(state: &RateState, slot: &(String, String)) -> bool {
    state.last.len() >= MAX_TRACKED_AGENTS && !state.last.contains_key(slot)
}


/// One queued attempt per tenant and agent per interval; a slot is taken only when `Admit` is returned, and a full table first drops the expired entries.
pub fn admit_write(state: &mut RateState, tenant: &str, agent: &str, now_secs: u64, queued_for_tenant: usize) -> Admission {
    let slot = (tenant.to_owned(), agent.to_owned());
    if is_recent(state, &slot, now_secs) {
        Admission::TooSoon
    } else if queued_for_tenant >= MAX_QUEUED_PER_TENANT {
        Admission::TenantQueueFull
    } else {
        if is_full_for(state, &slot) {
            state
                .last
                .retain(|_, taken| now_secs.saturating_sub(*taken) < CMDB_WRITE_INTERVAL_SECONDS);
        }
        if is_full_for(state, &slot) {
            Admission::RateTableFull
        } else {
            state.last.insert(slot, now_secs);
            Admission::Admit
        }
    }
}


/// Gives a slot back when the bounded queue refuses the job after `Admit`: a job refused for a cap is not recorded.
pub fn release_slot(state: &mut RateState, tenant: &str, agent: &str) -> bool {
    state.last.remove(&(tenant.to_owned(), agent.to_owned())).is_some()
}
