//! The caps of the terminal bridges, counted from their creation to their end under one lock; the session key doubles as the per-session lock.
#![cfg(unix)]


use remote_shell::frames_model::AgentItem;
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::mpsc::Receiver;
use tokio::sync::OwnedSemaphorePermit;


/// Live bridges of one subject (a user of a tenant).
pub const MAX_SESSIONS_PER_SUBJECT: usize = 2;


/// Live bridges of one tenant.
pub const MAX_SESSIONS_PER_TENANT: usize = 8;


/// Live bridges of the process: the gateway's `MAX_SHELL_SESSIONS`.
pub const MAX_SHELL_SESSIONS: usize = 64;


/// The three bounds; the default is production, a test passes small ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapLimits {
    pub per_subject: usize,
    pub per_tenant: usize,
    pub global: usize,
}


impl Default for CapLimits {
    fn default() -> Self {
        CapLimits {
            per_subject: MAX_SESSIONS_PER_SUBJECT,
            per_tenant: MAX_SESSIONS_PER_TENANT,
            global: MAX_SHELL_SESSIONS,
        }
    }
}


/// What one live bridge is counted under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveKey {
    pub tenant: String,
    pub subject: String,
    pub session: String,
}


/// No browser has joined yet: the abandon timer may still close the bridge.
pub const STATE_WAITING: u8 = 0;


/// A browser took the bridge.
pub const STATE_JOINED: u8 = 1;


/// The bridge is closing for lack of a browser: nothing may join it.
pub const STATE_CLOSING: u8 = 2;


/// One agent item with the byte room it holds: the room comes back when the consumer drops this, so after the record and the forward.
pub struct QueuedItem {
    pub item: AgentItem,
    pub room: Option<OwnedSemaphorePermit>,
}


/// One live bridge: its key, the agent items a joining browser takes once, and the one atomic state both sides move with a compare and swap.
pub struct LiveEntry {
    pub key: LiveKey,
    pub items: Option<Receiver<QueuedItem>>,
    pub state: Arc<AtomicU8>,
}


/// The live bridges under their one lock: caps, session lock and registry are the same table.
pub struct CapTable {
    pub limits: CapLimits,
    pub live: Mutex<Vec<LiveEntry>>,
}


/// Why a browser could not join a bridge; a word for the route's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinRefusal {
    Unknown,
    Taken,
    Closing,
}


impl fmt::Display for JoinRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            JoinRefusal::Unknown => "no_bridge",
            JoinRefusal::Taken => "already_joined",
            JoinRefusal::Closing => "bridge_closing",
        })
    }
}


impl std::error::Error for JoinRefusal {}


/// The word a refusal carries to the route's log; the open route maps it to its fixed failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapRefusal {
    SessionBusy,
    SubjectFull,
    TenantFull,
    GlobalFull,
}


impl fmt::Display for CapRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            CapRefusal::SessionBusy => "session_busy",
            CapRefusal::SubjectFull => "subject_full",
            CapRefusal::TenantFull => "tenant_full",
            CapRefusal::GlobalFull => "global_full",
        })
    }
}


impl std::error::Error for CapRefusal {}


/// One counted bridge: dropping it frees its slots, wherever the bridge ends (task end, abort, a failed start).
pub struct Reservation {
    pub state: Arc<AtomicU8>,
    table: Arc<CapTable>,
    key: LiveKey,
}


pub fn new_table(limits: CapLimits) -> Arc<CapTable> {
    Arc::new(CapTable {
        limits,
        live: Mutex::new(Vec::new()),
    })
}


pub fn held(table: &CapTable) -> MutexGuard<'_, Vec<LiveEntry>> {
    table.live.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn live_count(table: &CapTable) -> usize {
    held(table).len()
}


pub fn refusal_of(live: &[LiveEntry], key: &LiveKey, limits: &CapLimits) -> Option<CapRefusal> {
    if live
        .iter()
        .any(|other| other.key.tenant == key.tenant && other.key.session == key.session)
    {
        Some(CapRefusal::SessionBusy)
    } else if live
        .iter()
        .filter(|other| other.key.tenant == key.tenant && other.key.subject == key.subject)
        .count()
        >= limits.per_subject
    {
        Some(CapRefusal::SubjectFull)
    } else if live.iter().filter(|other| other.key.tenant == key.tenant).count() >= limits.per_tenant {
        Some(CapRefusal::TenantFull)
    } else if live.len() >= limits.global {
        Some(CapRefusal::GlobalFull)
    } else {
        None
    }
}


/// Checks every cap and the session lock and takes the slot in one critical section.
pub fn reserve(table: &Arc<CapTable>, key: LiveKey, items: Receiver<QueuedItem>) -> Result<Reservation, CapRefusal> {
    let mut live = held(table);
    match refusal_of(&live, &key, &table.limits) {
        Some(refusal) => Err(refusal),
        None => {
            let state = Arc::new(AtomicU8::new(STATE_WAITING));
            live.push(LiveEntry {
                key: key.clone(),
                items: Some(items),
                state: Arc::clone(&state),
            });
            Ok(Reservation {
                state,
                table: Arc::clone(table),
                key,
            })
        }
    }
}


impl Drop for Reservation {
    fn drop(&mut self) {
        held(&self.table).retain(|other| other.key != self.key);
    }
}


/// A browser takes the bridge once, under the table lock: the receiver of its agent items, or the word of the refusal.
pub fn join(table: &CapTable, tenant: &str, session: &str) -> Result<Receiver<QueuedItem>, JoinRefusal> {
    let mut live = held(table);
    let entry = live
        .iter_mut()
        .find(|entry| entry.key.tenant == tenant && entry.key.session == session)
        .ok_or(JoinRefusal::Unknown)?;
    match entry
        .state
        .compare_exchange(STATE_WAITING, STATE_JOINED, Ordering::SeqCst, Ordering::SeqCst)
    {
        Ok(_waiting) => entry.items.take().ok_or(JoinRefusal::Taken),
        Err(STATE_CLOSING) => Err(JoinRefusal::Closing),
        Err(_joined) => Err(JoinRefusal::Taken),
    }
}
