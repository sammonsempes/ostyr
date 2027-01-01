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


pub const WINDOWS_OS_TYPE: &str = "windows";


pub const OS_TYPES: [&str; 2] = ["linux", WINDOWS_OS_TYPE];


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
    RateShareFull,
    RateTableFull,
}


#[derive(Debug, Default)]
pub struct RateState {
    pub last: BTreeMap<(String, String), u64>,
    pub per_tenant: BTreeMap<String, usize>,
    pub next_expiry: u64,
    pub retain_runs: u64,
}


#[derive(Debug, PartialEq, Eq)]
pub struct RateStanding {
    pub count: usize,
    pub share: usize,
    pub tenants: usize,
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
    OS_TYPES.contains(&text)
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


/// A workstation is an accepted `host.os.type` of `windows`; anything else, a refused or absent type included, is a server.
pub fn asset_kind(descriptive: &Descriptive) -> AssetKind {
    descriptive
        .values
        .get(OS_TYPE)
        .filter(|found| found.as_str() == WINDOWS_OS_TYPE)
        .map_or(AssetKind::Server, |_| AssetKind::Workstation)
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
        kind: asset_kind(descriptive),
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


pub fn rate_standing(state: &RateState, tenant: &str) -> RateStanding {
    let count = state.per_tenant.get(tenant).copied().unwrap_or(0);
    RateStanding {
        count,
        share: MAX_TRACKED_AGENTS / (state.per_tenant.len() + 1),
        tenants: state.per_tenant.len(),
    }
}


pub fn is_over_share(state: &RateState, tenant: &str) -> bool {
    let standing = rate_standing(state, tenant);
    standing.count >= standing.share
}


pub fn is_table_full(state: &RateState) -> bool {
    state.last.len() >= MAX_TRACKED_AGENTS
}


/// Drops the expired entries and recomputes the tenant counts and the next expiry in the same pass.
pub fn purge_expired(state: &mut RateState, now_secs: u64) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut oldest = u64::MAX;
    state.last.retain(|(tenant, _), taken| {
        let live = now_secs.saturating_sub(*taken) < CMDB_WRITE_INTERVAL_SECONDS;
        if live {
            oldest = oldest.min(*taken);
            match counts.get_mut(tenant.as_str()) {
                Some(count) => *count += 1,
                None => {
                    counts.insert(tenant.clone(), 1);
                }
            }
        }
        live
    });
    state.per_tenant = counts;
    state.next_expiry = if oldest == u64::MAX {
        0
    } else {
        oldest.saturating_add(CMDB_WRITE_INTERVAL_SECONDS)
    };
    state.retain_runs += 1;
}


pub fn take_slot(state: &mut RateState, slot: (String, String), now_secs: u64) {
    let expiry = now_secs.saturating_add(CMDB_WRITE_INTERVAL_SECONDS);
    state.next_expiry = if state.last.is_empty() { expiry } else { state.next_expiry.min(expiry) };
    if state.last.insert(slot.clone(), now_secs).is_none() {
        *state.per_tenant.entry(slot.0).or_insert(0) += 1;
    }
}


/// A new slot over its tenant share or into a full table first drops the expired entries, at most once until the next expiry.
pub fn refusal_for_new_slot(state: &mut RateState, tenant: &str, now_secs: u64) -> Option<Admission> {
    if (is_over_share(state, tenant) || is_table_full(state)) && now_secs >= state.next_expiry {
        purge_expired(state, now_secs);
    }
    if is_over_share(state, tenant) {
        Some(Admission::RateShareFull)
    } else if is_table_full(state) {
        Some(Admission::RateTableFull)
    } else {
        None
    }
}


/// One queued attempt per tenant and agent per interval; a slot is taken only when `Admit` is returned.
pub fn admit_write(state: &mut RateState, tenant: &str, agent: &str, now_secs: u64, queued_for_tenant: usize) -> Admission {
    let slot = (tenant.to_owned(), agent.to_owned());
    if is_recent(state, &slot, now_secs) {
        Admission::TooSoon
    } else if queued_for_tenant >= MAX_QUEUED_PER_TENANT {
        Admission::TenantQueueFull
    } else {
        refusal_for_new_slot(state, tenant, now_secs).unwrap_or_else(|| {
            take_slot(state, slot, now_secs);
            Admission::Admit
        })
    }
}


/// Gives a slot back when the bounded queue refuses the job after `Admit`: a job refused for a cap is not recorded.
pub fn release_slot(state: &mut RateState, tenant: &str, agent: &str) -> bool {
    let removed = state.last.remove(&(tenant.to_owned(), agent.to_owned())).is_some();
    if removed {
        let left = state.per_tenant.get(tenant).copied().unwrap_or(1).saturating_sub(1);
        if left == 0 {
            state.per_tenant.remove(tenant);
        } else {
            state.per_tenant.insert(tenant.to_owned(), left);
        }
    }
    removed
}


/// Shortens a slot a transient failure wasted to the connect backoff, never removes it, and only while it still holds the job's own `taken_secs`.
pub fn shorten_slot(state: &mut RateState, (tenant, agent): (&str, &str), taken_secs: u64, backoff_secs: u64) -> bool {
    let shortened = taken_secs.saturating_add(backoff_secs).saturating_sub(CMDB_WRITE_INTERVAL_SECONDS);
    let expiry = shortened.saturating_add(CMDB_WRITE_INTERVAL_SECONDS);
    let next_expiry = state.next_expiry;
    let changed = state
        .last
        .get_mut(&(tenant.to_owned(), agent.to_owned()))
        .filter(|taken| **taken == taken_secs)
        .map(|taken| *taken = shortened)
        .is_some();
    if changed {
        state.next_expiry = next_expiry.min(expiry);
    }
    changed
}
