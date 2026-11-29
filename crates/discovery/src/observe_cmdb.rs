use crate::error::DiscoveryError;
use crate::model::{
    Candidate, Lease, LeaseHints, ObserveCounters, ObserveLimits, ServiceRef, MILLIS_PER_SECOND, NANOS_PER_MILLI, OBSERVATION_SOURCE,
};
use crate::types::Matched;
use cmdb::error::CmdbError;
use cmdb::model::{Asset, IdentityKey, Observation};
use cmdb::reconcile::{canonical_mac, canonical_observation, check_observation};
use cmdb::types::{KeyMap, ObservedMap};
use std::collections::BTreeMap;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tracing::warn;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hint {
    Valid,
    Expired,
    Released,
    Early,
}


pub const PROTOCOL_TCP: u8 = 6;


pub const PROTOCOL_UDP: u8 = 17;


pub const PROTOCOL_SCTP: u8 = 132;


pub fn service_text(service: &ServiceRef) -> String {
    let name = match service.protocol {
        PROTOCOL_TCP => "tcp".to_string(),
        PROTOCOL_UDP => "udp".to_string(),
        PROTOCOL_SCTP => "sctp".to_string(),
        other => other.to_string(),
    };
    format!("{}/{name}", service.port)
}


pub fn rfc3339_of(millis: i64) -> Result<String, DiscoveryError> {
    Ok(OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * NANOS_PER_MILLI)?.format(&Rfc3339)?)
}


fn attributes_of(candidate: &Candidate, lease: &Lease) -> Result<ObservedMap, DiscoveryError> {
    let services: Vec<String> = candidate.services.iter().map(service_text).collect();
    let omitted = (candidate.services_omitted > 0).then(|| ("discovery.services_omitted".to_string(), candidate.services_omitted.to_string()));
    let hostname = lease.hostname.as_ref().map(|name| ("discovery.hostname".to_string(), name.clone()));
    let listed = (!services.is_empty()).then(|| ("discovery.services".to_string(), services.join(",")));
    let always = [
        ("discovery.ip".to_string(), candidate.address.to_string()),
        ("discovery.last_seen".to_string(), rfc3339_of(candidate.last_seen_ms)?),
    ];
    Ok(always.into_iter().chain(listed).chain(omitted).chain(hostname).collect())
}


/// The observation of one candidate for the asset its lease MAC names: the key is the MAC only, never the hostname.
pub fn observation_of(candidate: &Candidate, lease: &Lease, asset: &Asset) -> Result<Observation, DiscoveryError> {
    let seen = Observation {
        source: OBSERVATION_SOURCE.to_string(),
        kind: asset.kind,
        keys: KeyMap::from([(IdentityKey::Mac, lease.mac.clone())]),
        attributes: attributes_of(candidate, lease)?,
    };
    let observation = canonical_observation(&seen)?;
    check_observation(&observation)?;
    Ok(observation)
}


/// A lease explains a flow only while it is not released and the candidate lies within `tenancy_start * 1000` to `expires * 1000` milliseconds, both ends included.
pub fn hint_state(lease: &Lease, candidate: &Candidate) -> Hint {
    if lease.released {
        Hint::Released
    } else if candidate.last_seen_ms > lease.expires.saturating_mul(MILLIS_PER_SECOND) {
        Hint::Expired
    } else if candidate.first_seen_ms < lease.tenancy_start.saturating_mul(MILLIS_PER_SECOND) {
        Hint::Early
    } else {
        Hint::Valid
    }
}


fn step(found: &mut Vec<Observation>, counters: &mut ObserveCounters, candidate: &Candidate, matched: Matched<'_>, cap: usize) {
    let state = matched.map(|(lease, _)| hint_state(lease, candidate));
    match (matched, state) {
        (Some(_), Some(Hint::Released)) => counters.released += 1,
        (Some(_), Some(Hint::Expired)) => counters.expired += 1,
        (Some(_), Some(Hint::Early)) => counters.before_lease += 1,
        (Some((_, None)), _) | (None, _) => counters.unmatched += 1,
        (Some(_), _) if found.len() >= cap => counters.beyond_cap += 1,
        (Some((lease, Some(asset))), _) => match observation_of(candidate, lease, asset) {
            Ok(observation) => {
                counters.observed += 1;
                found.push(observation);
            }
            Err(error) => {
                let reason = error.to_string();
                warn!("a discovery observation was refused: {reason}");
                counters.rejected += 1;
            }
        },
    }
}


/// The asset of each MAC key of `inventory`, by canonical MAC; the first asset holding a MAC wins, as `cmdb::reconcile::find_asset` does; a stored MAC that is not canonicalisable can match nothing and is skipped with a warning.
pub fn asset_by_mac(inventory: &[Asset]) -> BTreeMap<String, &Asset> {
    inventory
        .iter()
        .rev()
        .filter_map(|asset| {
            asset.keys.get(&IdentityKey::Mac).and_then(|mac| {
                canonical_mac(mac)
                    .inspect_err(|error| warn!("an asset MAC cannot match a lease: {error}"))
                    .ok()
                    .map(|canonical| (canonical, asset))
            })
        })
        .collect()
}


/// The asset keyed by the lease MAC; a lease with no MAC (a release or decline) matches none, a MAC that is not canonicalisable is an error.
pub fn asset_of_lease<'a>(by_mac: &BTreeMap<String, &'a Asset>, lease: &Lease) -> Result<Option<&'a Asset>, CmdbError> {
    if lease.mac.is_empty() {
        Ok(None)
    } else {
        canonical_mac(&lease.mac).map(|mac| by_mac.get(&mac).copied())
    }
}


pub fn reject_lease(counters: &mut ObserveCounters, error: &CmdbError) {
    warn!("a lease MAC was refused: {error}");
    counters.rejected += 1;
}


/// Observations for candidates whose lease MAC keys an asset of `inventory`; hints of another tenant are refused (`wrong_tenant`).
pub fn observations(
    tenant: &str,
    candidates: &[Candidate],
    hints: &LeaseHints,
    inventory: &[Asset],
    limits: &ObserveLimits,
) -> (Vec<Observation>, ObserveCounters) {
    let by_mac = asset_by_mac(inventory);
    let mut found = Vec::new();
    let mut counters = ObserveCounters::default();
    let same_tenant = hints.tenant == tenant;
    candidates.iter().for_each(|candidate| {
        let matched = hints
            .leases
            .get(&candidate.address)
            .map(|lease| asset_of_lease(&by_mac, lease).map(|asset| (lease, asset)))
            .transpose();
        match (same_tenant, matched) {
            (false, _) => counters.wrong_tenant += 1,
            (true, Err(error)) => reject_lease(&mut counters, &error),
            (true, Ok(found_lease)) => step(&mut found, &mut counters, candidate, found_lease, limits.max_observations),
        }
    });
    (found, counters)
}
