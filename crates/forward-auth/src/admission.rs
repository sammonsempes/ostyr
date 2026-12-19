//! Try-only caps on concurrent verify requests (per folded source and in all) and the deny counters warned at powers of two.

use crate::limits::VERIFY_PER_SOURCE;
use crate::types::Counts;
use core_api::middleware::rate_key;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};


pub const WORD_BUSY_SOURCE: &str = "busy_source";


pub const WORD_BUSY_GLOBAL: &str = "busy_global";


/// Which cap refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    Source,
    Global,
}


/// At most `per_source` requests in flight per folded source and `permits` in all.
#[derive(Debug)]
pub struct Admission {
    pub sources: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub permits: Arc<Semaphore>,
    pub per_source: usize,
}


/// Held while a request runs: frees its source count and its permit on drop.
#[derive(Debug)]
pub struct Slot {
    pub sources: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub source: IpAddr,
    pub permit: OwnedSemaphorePermit,
}


impl Drop for Slot {
    fn drop(&mut self) {
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let left = sources.get(&self.source).copied().unwrap_or(0).saturating_sub(1);
        if left == 0 {
            sources.remove(&self.source);
        } else {
            sources.insert(self.source, left);
        }
    }
}


pub fn new_admission(permits: usize, per_source: usize) -> Admission {
    Admission {
        sources: Arc::new(Mutex::new(HashMap::new())),
        permits: Arc::new(Semaphore::new(permits)),
        per_source,
    }
}


pub fn default_admission(permits: usize) -> Admission {
    new_admission(permits, VERIFY_PER_SOURCE)
}


/// Admits one request: the folded source must be under its cap and a permit must be free; both are try-only.
pub fn admit(admission: &Admission, source: IpAddr) -> Result<Slot, Busy> {
    let folded = rate_key(source);
    let mut sources = admission.sources.lock().unwrap_or_else(PoisonError::into_inner);
    let held = sources.get(&folded).copied().unwrap_or(0);
    if held >= admission.per_source {
        Err(Busy::Source)
    } else {
        let permit = admission.permits.clone().try_acquire_owned().map_err(|_refused| Busy::Global)?;
        sources.insert(folded, held.saturating_add(1));
        Ok(Slot {
            sources: Arc::clone(&admission.sources),
            source: folded,
            permit,
        })
    }
}


/// True for the counts at which a word is warned: 1, 2, 4, 8 and so on.
pub fn warn_due(count: u64) -> bool {
    count.is_power_of_two()
}


/// Adds one to the word's counter, warns when the total is a power of two, and returns the total.
pub fn note_word(counts: &Counts, word: &'static str) -> u64 {
    let mut guard = counts.lock().unwrap_or_else(PoisonError::into_inner);
    let slot = guard.entry(word).or_insert(0);
    *slot = slot.saturating_add(1);
    let total = *slot;
    drop(guard);
    if warn_due(total) {
        tracing::warn!(total, word, "forward-auth answer counted");
    }
    total
}
