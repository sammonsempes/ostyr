use crate::limits::{ENROL_PENDING_MAX, ENROL_PENDING_PER_TENANT, ENROL_STARTS_PER_SOURCE};
use crate::store::Claim;
use core_api::middleware::rate_key;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};


/// Which cap refused a ceremony slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Source,
    Tenant,
    Global,
}


/// Which limit refused a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    Source,
    Database,
}


/// What a started ceremony keeps for its finish: the claim, the Zitadel passkey id, the challenge and the settings snapshot it started under.
#[derive(Debug)]
pub struct Ceremony {
    pub ceremony_id: String,
    pub claim: Claim,
    pub passkey_id: String,
    pub challenge: String,
    pub rp_id: String,
    pub rp_origin: String,
    pub organisation_id: String,
}


/// One pending ceremony.
#[derive(Debug)]
pub struct Entry {
    pub id: u64,
    pub source: IpAddr,
    pub tenant: String,
    pub expires: Instant,
    pub ceremony: Option<Ceremony>,
}


/// Refusals so far, per cap.
#[derive(Debug, Default)]
pub struct RefusedCounts {
    pub source: u64,
    pub tenant: u64,
    pub global: u64,
}


#[derive(Debug, Default)]
pub struct RegistryState {
    pub entries: Vec<Entry>,
    pub next_id: u64,
    pub refused: RefusedCounts,
}


/// The pending ceremonies, shared by the handlers.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    pub state: Arc<Mutex<RegistryState>>,
}


/// A slot reserved before the claim: released on drop unless confirmed.
#[derive(Debug)]
pub struct Reservation {
    pub state: Arc<Mutex<RegistryState>>,
    pub id: u64,
    pub kept: bool,
}


impl Drop for Reservation {
    fn drop(&mut self) {
        let release = !self.kept;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.entries.retain(|entry| !(release && entry.id == self.id));
    }
}


#[derive(Debug, Default)]
pub struct AdmissionState {
    pub in_flight: HashSet<IpAddr>,
    pub refused_source: u64,
    pub refused_database: u64,
}


/// The claim admission: one claim in flight per source and `ENROL_DB_PERMITS` in all.
#[derive(Debug, Clone)]
pub struct Admission {
    pub state: Arc<Mutex<AdmissionState>>,
    pub permits: Arc<Semaphore>,
}


/// Held while a claim statement runs: frees the source and the permit on drop.
#[derive(Debug)]
pub struct ClaimSlot {
    pub state: Arc<Mutex<AdmissionState>>,
    pub source: IpAddr,
    pub permit: OwnedSemaphorePermit,
}


impl Drop for ClaimSlot {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight.remove(&self.source);
    }
}


pub fn new_admission(permits: usize) -> Admission {
    Admission {
        state: Arc::new(Mutex::new(AdmissionState::default())),
        permits: Arc::new(Semaphore::new(permits)),
    }
}


/// True for the counts at which a refusal is warned: 1, 2, 4, 8 and so on.
pub fn warn_due(count: u64) -> bool {
    count.is_power_of_two()
}


fn count_refusal(counter: &mut u64, which: &str) {
    *counter = counter.saturating_add(1);
    let total = *counter;
    if warn_due(total) {
        tracing::warn!(total, which, "enrolment limit refused");
    }
}


fn refusal_of(state: &RegistryState, source: IpAddr, tenant: &str) -> Option<Refusal> {
    let of_source = state.entries.iter().filter(|entry| entry.source == source).count();
    let of_tenant = state.entries.iter().filter(|entry| entry.tenant == tenant).count();
    if of_source >= ENROL_STARTS_PER_SOURCE {
        Some(Refusal::Source)
    } else if of_tenant >= ENROL_PENDING_PER_TENANT {
        Some(Refusal::Tenant)
    } else if state.entries.len() >= ENROL_PENDING_MAX {
        Some(Refusal::Global)
    } else {
        None
    }
}


/// Reserves a ceremony slot under the lock: expired entries are pruned first, then the caps are checked, then the slot is taken.
pub fn reserve(registry: &Registry, now: Instant, source: IpAddr, tenant: &str, hold: Duration) -> Result<Reservation, Refusal> {
    let folded = rate_key(source);
    let mut state = registry.state.lock().unwrap_or_else(PoisonError::into_inner);
    state.entries.retain(|entry| entry.expires > now);
    let refusal = refusal_of(&state, folded, tenant);
    let id = state.next_id;
    match refusal {
        Some(Refusal::Source) => count_refusal(&mut state.refused.source, "source"),
        Some(Refusal::Tenant) => count_refusal(&mut state.refused.tenant, "tenant"),
        Some(Refusal::Global) => count_refusal(&mut state.refused.global, "global"),
        None => {
            state.next_id = id.wrapping_add(1);
            state.entries.push(Entry {
                id,
                source: folded,
                tenant: tenant.to_owned(),
                expires: now + hold,
                ceremony: None,
            });
        }
    }
    refusal.map_or_else(
        || {
            Ok(Reservation {
                state: Arc::clone(&registry.state),
                id,
                kept: false,
            })
        },
        Err,
    )
}


/// Stores the started ceremony in the reserved entry (a no-op when the entry was pruned: the finish then finds nothing).
pub fn attach(reservation: &Reservation, ceremony: Ceremony) {
    let mut state = reservation.state.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(entry) = state.entries.iter_mut().find(|entry| entry.id == reservation.id) {
        entry.ceremony = Some(ceremony);
    }
}


/// Keeps the slot after the claim succeeded: it lives until the finish removes it or it expires.
pub fn confirm(mut reservation: Reservation) -> u64 {
    reservation.kept = true;
    reservation.id
}


/// Takes a confirmed ceremony out of the registry; false when it was pruned or never existed.
pub fn remove(registry: &Registry, id: u64) -> bool {
    let mut state = registry.state.lock().unwrap_or_else(PoisonError::into_inner);
    let before = state.entries.len();
    state.entries.retain(|entry| entry.id != id);
    state.entries.len() < before
}


/// Pending ceremonies not yet expired at `now`.
pub fn pending(registry: &Registry, now: Instant) -> usize {
    let state = registry.state.lock().unwrap_or_else(PoisonError::into_inner);
    state.entries.iter().filter(|entry| entry.expires > now).count()
}


/// Admits one claim: the source must have none in flight, and a database permit must be free. Both are try-only.
pub fn admit_claim(admission: &Admission, source: IpAddr) -> Result<ClaimSlot, Busy> {
    let folded = rate_key(source);
    let mut state = admission.state.lock().unwrap_or_else(PoisonError::into_inner);
    let fresh = state.in_flight.insert(folded);
    let outcome = if fresh {
        admission.permits.clone().try_acquire_owned().map_err(|_| Busy::Database)
    } else {
        Err(Busy::Source)
    };
    match outcome {
        Ok(permit) => Ok(ClaimSlot {
            state: Arc::clone(&admission.state),
            source: folded,
            permit,
        }),
        Err(Busy::Source) => {
            count_refusal(&mut state.refused_source, "claim source");
            Err(Busy::Source)
        }
        Err(Busy::Database) => {
            state.in_flight.remove(&folded);
            count_refusal(&mut state.refused_database, "claim database");
            Err(Busy::Database)
        }
    }
}
