use crate::claim_model::{
    ReadySecret, Refusal, SecretStore, SecretTables, TakeError, MAX_PENDING_PER_TENANT, MAX_PENDING_SECRETS, SECRET_TTL_SECONDS,
};
use crate::types::SecretKey;
use agent_command::shell_claim::ShellSecret;
use std::sync::{MutexGuard, PoisonError};


pub fn held(store: &SecretStore) -> MutexGuard<'_, SecretTables> {
    store.tables.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn key_of(tenant: &str, session_id: &str) -> SecretKey {
    (tenant.to_owned(), session_id.to_owned())
}


/// Every slot and secret, the reserved ones included.
pub fn pending_count(store: &SecretStore) -> usize {
    let tables = held(store);
    tables.reserved.len() + tables.ready.len()
}


/// The slots and secrets of one tenant.
pub fn pending_of_tenant(tables: &SecretTables, tenant: &str) -> usize {
    tables
        .reserved
        .keys()
        .chain(tables.ready.keys())
        .filter(|(owner, _session)| owner == tenant)
        .count()
}


/// Reserves a slot under the lock before the register is touched: an expired slot or secret is dropped (wiped) first, a full store or a session already held is refused.
pub fn reserve_secret(store: &SecretStore, tenant: &str, session_id: &str, now: u64) -> Result<(), Refusal> {
    let mut tables = held(store);
    tables.reserved.retain(|_key, expires_at| *expires_at > now);
    tables.ready.retain(|_key, ready| ready.expires_at > now);
    let key = key_of(tenant, session_id);
    if tables.reserved.contains_key(&key) || tables.ready.contains_key(&key) {
        Err(Refusal::AlreadyClaimed)
    } else if tables.reserved.len() + tables.ready.len() >= MAX_PENDING_SECRETS || pending_of_tenant(&tables, tenant) >= MAX_PENDING_PER_TENANT {
        Err(Refusal::Full)
    } else {
        tables.reserved.insert(key, now.saturating_add(SECRET_TTL_SECONDS));
        Ok(())
    }
}


/// Gives a slot back when the claim failed before a secret was kept.
pub fn release_secret(store: &SecretStore, tenant: &str, session_id: &str) {
    held(store).reserved.remove(&key_of(tenant, session_id));
}


/// Turns the reserved slot into a ready secret, expiring `SECRET_TTL_SECONDS` after `now`.
pub fn keep_secret(store: &SecretStore, tenant: &str, session_id: &str, secret: ShellSecret, now: u64) {
    let mut tables = held(store);
    let key = key_of(tenant, session_id);
    tables.reserved.remove(&key);
    tables.ready.insert(
        key,
        ReadySecret {
            secret,
            expires_at: now.saturating_add(SECRET_TTL_SECONDS),
        },
    );
}


/// The bridge's one read: the secret leaves the store whether or not it is still valid, so it is never offered twice.
pub fn take_secret(store: &SecretStore, tenant: &str, session_id: &str, now: u64) -> Result<ShellSecret, TakeError> {
    let ready = held(store).ready.remove(&key_of(tenant, session_id)).ok_or(TakeError::Missing)?;
    if ready.expires_at > now {
        Ok(ready.secret)
    } else {
        Err(TakeError::Expired)
    }
}
