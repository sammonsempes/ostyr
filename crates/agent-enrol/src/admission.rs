//! The claim admission, copied from `passkey-enrol` (the two services stay independent): one claim in flight per folded source and a global permit count.

use core_api::middleware::rate_key;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};


/// Which limit refused a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    Source,
    Database,
}


#[derive(Debug, Default)]
pub struct AdmissionState {
    pub in_flight: HashSet<IpAddr>,
    pub refused_source: u64,
    pub refused_database: u64,
}


/// One claim in flight per folded source and `permits` in all.
#[derive(Debug, Clone)]
pub struct Admission {
    pub state: Arc<Mutex<AdmissionState>>,
    pub permits: Arc<Semaphore>,
}


/// Held while a claim runs: frees the source and the permit on drop.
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


pub fn count_refusal(counter: &mut u64, which: &str) {
    *counter = counter.saturating_add(1);
    let total = *counter;
    if warn_due(total) {
        tracing::warn!(total, which, "enrolment limit refused");
    }
}


/// Admits one claim: the folded source must have none in flight and a permit must be free; both are try-only.
pub fn admit_claim(admission: &Admission, source: IpAddr) -> Result<ClaimSlot, Busy> {
    let folded = rate_key(source);
    let mut state = admission.state.lock().unwrap_or_else(PoisonError::into_inner);
    let fresh = state.in_flight.insert(folded);
    let outcome = if fresh {
        admission.permits.clone().try_acquire_owned().map_err(|_refused| Busy::Database)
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
