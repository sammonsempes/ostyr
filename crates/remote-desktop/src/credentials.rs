use crate::claim_model::MAX_STORED_PAIRS;
use crate::claim_model::{Credentials, Pair, Refusal};
use crate::gate_model::PAIR_SECONDS;
use crate::register::MAX_LIVE_DESKTOPS_PER_TENANT;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};


pub fn new_credentials() -> Credentials {
    Credentials {
        pairs: Mutex::new(HashMap::new()),
    }
}


pub fn lock_pairs(store: &Credentials) -> MutexGuard<'_, HashMap<(String, String), Pair>> {
    store.pairs.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The moment an unread pair is wiped: the token's expiry plus the pairing window.
pub fn wipe_at(token_expires_at: u64) -> u64 {
    token_expires_at.saturating_add(PAIR_SECONDS)
}


/// Wipes what is past its deadline and returns how many pairs went.
pub fn prune(store: &Credentials, now: u64) -> usize {
    let mut pairs = lock_pairs(store);
    let before = pairs.len();
    pairs.retain(|_key, pair| pair.wipe_at > now);
    before - pairs.len()
}


/// Stores one pair after pruning; the store refuses past its own cap and past the register's live cap of the tenant.
pub fn put(store: &Credentials, tenant: &str, session_id: &str, pair: Pair, now: u64) -> Result<(), Refusal> {
    prune(store, now);
    let mut pairs = lock_pairs(store);
    let tenant_pairs = pairs.keys().filter(|(owner, _session)| owner == tenant).count();
    let tenant_cap = usize::try_from(MAX_LIVE_DESKTOPS_PER_TENANT).unwrap_or(usize::MAX);
    if pairs.len() >= MAX_STORED_PAIRS || tenant_pairs >= tenant_cap {
        Err(Refusal::Full)
    } else {
        pairs.insert((tenant.to_owned(), session_id.to_owned()), pair);
        Ok(())
    }
}


/// Removes and returns the pair under the guard that read it: the second call finds nothing.
pub fn take_once(store: &Credentials, tenant: &str, session_id: &str) -> Option<Pair> {
    lock_pairs(store).remove(&(tenant.to_owned(), session_id.to_owned()))
}


pub fn stored_count(store: &Credentials) -> usize {
    lock_pairs(store).len()
}
