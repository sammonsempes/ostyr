use crate::attach_ticket_model::{
    Binding, Entry, Reserved, Slot, TableState, TicketLimits, TicketTable, MAX_PRUNE_PER_CALL, TICKET_BYTES, TICKET_CHARS,
};
use crate::error::TicketError;
use crate::types::{RandomFn, Seconds, TicketDigest};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use std::sync::{MutexGuard, PoisonError};


pub fn new_table(limits: TicketLimits, random: RandomFn) -> TicketTable {
    TicketTable {
        state: std::sync::Mutex::new(TableState::default()),
        limits,
        random,
    }
}


pub fn os_random(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    getrandom::fill(bytes)
}


/// The production table: default bounds, the OS random source.
pub fn production_table() -> TicketTable {
    new_table(TicketLimits::default(), os_random)
}


pub fn locked(table: &TicketTable) -> MutexGuard<'_, TableState> {
    table.state.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn digest_of_bytes(bytes: &[u8]) -> TicketDigest {
    Sha256::digest(bytes).into()
}


/// Exactly 43 base64url characters that decode, with no stray trailing bits, to 32 bytes: one text per ticket; the digest is of the bytes.
pub fn ticket_digest(ticket: &str) -> Option<TicketDigest> {
    (ticket.len() == TICKET_CHARS)
        .then(|| BASE64URL_NOPAD.decode(ticket.as_bytes()).ok())
        .flatten()
        .filter(|bytes| bytes.len() == TICKET_BYTES)
        .map(|bytes| digest_of_bytes(&bytes))
}


/// Drops at most `MAX_PRUNE_PER_CALL` entries whose time has come, oldest first, so one call does bounded work.
pub fn prune(state: &mut TableState, now: Seconds) {
    let expired: Vec<(Seconds, TicketDigest)> = state
        .by_expiry
        .iter()
        .take_while(|(expires_at, _)| *expires_at <= now)
        .take(MAX_PRUNE_PER_CALL)
        .copied()
        .collect();
    expired.iter().for_each(|entry| {
        state.by_expiry.remove(entry);
        state.entries.remove(&entry.1);
    });
}


pub fn held_by(state: &TableState, tenant: &str, subject: &str) -> usize {
    state
        .entries
        .values()
        .filter(|entry| entry.binding.tenant == tenant && entry.binding.subject == subject)
        .count()
}


/// The slot is taken before any order goes out, so a full table refuses first; the ticket text is drawn from the OS source and is not live yet.
pub fn ticket_reserve(table: &TicketTable, binding: &Binding, now: Seconds) -> Result<Reserved, TicketError> {
    let mut bytes: [u8; TICKET_BYTES] = [0; TICKET_BYTES];
    (table.random)(&mut bytes).map_err(TicketError::Random)?;
    let digest = digest_of_bytes(&bytes);
    let ticket = BASE64URL_NOPAD.encode(&bytes);
    let expires_at = now.saturating_add(table.limits.reserve_seconds);
    let mut state = locked(table);
    prune(&mut state, now);
    let full = state.entries.len() >= table.limits.max_live || held_by(&state, &binding.tenant, &binding.subject) >= table.limits.max_per_subject;
    (!full).then_some(()).ok_or(TicketError::Busy)?;
    state.entries.insert(
        digest,
        Entry {
            binding: binding.clone(),
            slot: Slot::Reserved,
            expires_at,
        },
    );
    state.by_expiry.insert((expires_at, digest));
    Ok(Reserved { ticket, digest })
}


/// The order is out: the slot becomes redeemable for the ticket's lifetime counted from now.
pub fn ticket_fill(table: &TicketTable, digest: &TicketDigest, now: Seconds) -> Result<(), TicketError> {
    let mut state = locked(table);
    prune(&mut state, now);
    let expires_at = now.saturating_add(table.limits.ttl_seconds);
    let previous = state
        .entries
        .get_mut(digest)
        .map(|entry| {
            entry.slot = Slot::Live;
            std::mem::replace(&mut entry.expires_at, expires_at)
        })
        .ok_or(TicketError::Gone)?;
    state.by_expiry.remove(&(previous, *digest));
    state.by_expiry.insert((expires_at, *digest));
    Ok(())
}


/// A slot of a failed open goes back at once.
pub fn ticket_release(table: &TicketTable, digest: &TicketDigest) {
    let mut state = locked(table);
    if let Some(entry) = state.entries.remove(digest) {
        state.by_expiry.remove(&(entry.expires_at, *digest));
    }
}


/// Single use under the lock: the entry is removed first, so any refusal after it has burnt the ticket; every refusal is one fixed word.
pub fn ticket_redeem(table: &TicketTable, ticket: &str, principal: Option<(&str, &str)>, now: Seconds) -> Result<Binding, TicketError> {
    let digest = ticket_digest(ticket).ok_or(TicketError::Refused)?;
    let mut state = locked(table);
    prune(&mut state, now);
    let entry = state.entries.remove(&digest).ok_or(TicketError::Refused)?;
    state.by_expiry.remove(&(entry.expires_at, digest));
    drop(state);
    let usable = entry.slot == Slot::Live && entry.expires_at > now;
    let bound = principal.is_some_and(|(tenant, subject)| tenant == entry.binding.tenant && subject == entry.binding.subject);
    (usable && bound).then_some(entry.binding).ok_or(TicketError::Refused)
}


pub fn ticket_count(table: &TicketTable) -> usize {
    locked(table).entries.len()
}
