use crate::model::{DropReason, HostMount, Limits};
use crate::types::{Dropped, Labels, SeriesKey, TenantCap};
use std::collections::{BTreeMap, BTreeSet};
use tracing::warn;


pub const ENTRY_OVERHEAD_BYTES: usize = 64;


/// One hour: a cap that stays reached is told again, never more often.
pub const WARN_INTERVAL_NANOS: u64 = 3_600_000_000_000;


pub const TENANT_CAPS: [DropReason; 4] = [
    DropReason::SeriesCap,
    DropReason::LabelKeyCap,
    DropReason::LabelValueCap,
    DropReason::StateBytesCap,
];


pub const NO_LABEL: &str = "none";


/// The mount names one machine has stored, and when its cap was last told.
#[derive(Debug, Default)]
pub struct HostCardinality {
    pub mounts: BTreeSet<String>,
    pub warned_nanos: Option<u64>,
}


#[derive(Debug, Default)]
pub struct TenantCardinality {
    pub series: BTreeSet<SeriesKey>,
    pub values: BTreeMap<String, BTreeSet<String>>,
    pub hosts: BTreeMap<String, HostCardinality>,
    pub warned: BTreeMap<TenantCap, u64>,
    pub bytes: usize,
}


#[derive(Debug, Default)]
pub struct CardinalityState {
    pub tenants: BTreeMap<String, TenantCardinality>,
}


pub fn value_cap_hit(tenant: &TenantCardinality, key: &str, value: &str, limits: &Limits) -> bool {
    let known = tenant.values.get(key);
    let present = known.is_some_and(|values| values.contains(value));
    let count = known.map_or(0, BTreeSet::len);
    !present && count >= limits.max_values_per_label
}


/// A name the machine already has always passes; any other is refused once the machine holds `max_mounts_per_host` of them.
pub fn mount_cap_hit(state: &CardinalityState, tenant: &str, mount: &HostMount, limits: &Limits) -> bool {
    let known = state.tenants.get(tenant).and_then(|entry| entry.hosts.get(mount.agent_id));
    let present = known.is_some_and(|host| host.mounts.contains(mount.name));
    let count = known.map_or(0, |host| host.mounts.len());
    !present && count >= limits.max_mounts_per_host
}


pub fn new_key_count(tenant: &TenantCardinality, labels: &Labels) -> usize {
    labels.iter().filter(|(label, _)| !tenant.values.contains_key(label)).count()
}


pub fn text_cost(text: &str) -> usize {
    text.len().saturating_add(ENTRY_OVERHEAD_BYTES)
}


/// Bytes the mount name would add to its machine's set: 0 when known, and the agent id once.
pub fn mount_cost(tenant: &TenantCardinality, mount: &HostMount) -> usize {
    match tenant.hosts.get(mount.agent_id) {
        Some(host) if host.mounts.contains(mount.name) => 0,
        Some(_) => text_cost(mount.name),
        None => text_cost(mount.name).saturating_add(text_cost(mount.agent_id)),
    }
}


/// Bytes the series would add: its own key, every label key and value not stored yet, and the mount name in its machine's set.
pub fn series_cost(tenant: &TenantCardinality, key: &SeriesKey, mount: Option<&HostMount>) -> usize {
    let (name, labels) = key;
    let own = labels
        .iter()
        .map(|(label, value)| text_cost(label).saturating_add(text_cost(value)))
        .fold(text_cost(name), usize::saturating_add);
    let fresh = labels
        .iter()
        .map(|(label, value)| {
            let known = tenant.values.get(label);
            let key_cost = if known.is_some() { 0 } else { text_cost(label) };
            let value_cost = if known.is_some_and(|values| values.contains(value)) {
                0
            } else {
                text_cost(value)
            };
            key_cost.saturating_add(value_cost)
        })
        .fold(0, usize::saturating_add);
    let counted = mount.map_or(0, |held| mount_cost(tenant, held));
    own.saturating_add(fresh).saturating_add(counted)
}


/// Bytes admitting `(name, labels)` would add to the tenant's state: 0 for a known series, else `series_cost`.
pub fn new_series_cost(state: &CardinalityState, tenant: &str, (name, labels): (&str, &Labels), mount: Option<&HostMount>) -> usize {
    let key = (name.to_string(), labels.clone());
    match state.tenants.get(tenant) {
        Some(entry) if entry.series.contains(&key) => 0,
        Some(entry) => series_cost(entry, &key, mount),
        None => series_cost(&TenantCardinality::default(), &key, mount),
    }
}


/// The mount name enters its machine's set only here, once every cap has passed: a refused series leaves nothing.
pub fn admit_series(
    state: &mut CardinalityState,
    tenant: &str,
    (name, labels): (&str, &Labels),
    mount: Option<&HostMount>,
    limits: &Limits,
) -> Result<(), DropReason> {
    let entry = state.tenants.entry(tenant.to_string()).or_default();
    let key = (name.to_string(), labels.clone());
    let cost = series_cost(entry, &key, mount);
    if entry.series.contains(&key) {
        Ok(())
    } else if entry.series.len() >= limits.max_series_per_tenant {
        Err(DropReason::SeriesCap)
    } else if entry.values.len().saturating_add(new_key_count(entry, labels)) > limits.max_label_keys_per_tenant {
        Err(DropReason::LabelKeyCap)
    } else if labels.iter().any(|(label, value)| value_cap_hit(entry, label, value, limits)) {
        Err(DropReason::LabelValueCap)
    } else if entry.bytes.saturating_add(cost) > limits.max_state_bytes_per_tenant {
        Err(DropReason::StateBytesCap)
    } else {
        labels.iter().for_each(|(label, value)| {
            entry.values.entry(label.clone()).or_default().insert(value.clone());
        });
        mount.iter().for_each(|held| {
            entry
                .hosts
                .entry(held.agent_id.to_string())
                .or_default()
                .mounts
                .insert(held.name.to_string());
        });
        entry.series.insert(key);
        entry.bytes = entry.bytes.saturating_add(cost);
        Ok(())
    }
}


/// Measured both ways, so a wall clock set back cannot keep a warning silent for longer than the interval.
pub fn warn_due(last: Option<u64>, now_nanos: u64) -> bool {
    last.is_none_or(|told| now_nanos.abs_diff(told) >= WARN_INTERVAL_NANOS)
}


/// Whether the cap of this machine is to be told now; a yes is remembered.
pub fn host_warn_due(state: &mut CardinalityState, tenant: &str, agent_id: &str, now_nanos: u64) -> bool {
    let host = state.tenants.get_mut(tenant).and_then(|entry| entry.hosts.get_mut(agent_id));
    host.is_some_and(|held| {
        let due = warn_due(held.warned_nanos, now_nanos);
        if due {
            held.warned_nanos = Some(now_nanos);
        }
        due
    })
}


/// The tenant caps among the drops that are to be told now, each remembered by itself; `label` is where a value cap was reached.
pub fn due_tenant_caps(state: &mut CardinalityState, tenant: &str, dropped: &Dropped, label: Option<&'static str>, now_nanos: u64) -> Vec<TenantCap> {
    let warned = state.tenants.get_mut(tenant).map(|entry| &mut entry.warned);
    warned.map_or_else(Vec::new, |told| {
        let due: Vec<TenantCap> = TENANT_CAPS
            .iter()
            .filter(|reason| dropped.contains_key(reason))
            .map(|reason| (*reason, label.filter(|_| *reason == DropReason::LabelValueCap)))
            .filter(|cap| warn_due(told.get(cap).copied(), now_nanos))
            .collect();
        told.extend(due.iter().map(|cap| (*cap, now_nanos)));
        due
    })
}


pub fn log_tenant_caps(tenant: &str, caps: &[TenantCap]) {
    caps.iter().for_each(|(reason, reached_on)| {
        let cap = reason.to_string();
        let label = reached_on.unwrap_or(NO_LABEL);
        warn!(tenant, cap, label, "tenant metrics cap reached, new series refused until the restart");
    });
}
