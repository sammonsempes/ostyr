use crate::types::{RandomFn, Seconds, TicketDigest};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;


pub const TICKET_SECONDS: Seconds = 30;


/// A slot reserved for an open that never filled it (a dropped request) is pruned after this long.
pub const RESERVE_SECONDS: Seconds = 60;


pub const MAX_LIVE_TICKETS: usize = 256;


pub const MAX_TICKETS_PER_SUBJECT: usize = 2;


pub const MAX_PRUNE_PER_CALL: usize = 64;


pub const TICKET_BYTES: usize = 32;


/// 32 bytes in unpadded base64url.
pub const TICKET_CHARS: usize = 43;


/// The bounds of one table; the default is production, a test passes small ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketLimits {
    pub ttl_seconds: Seconds,
    pub reserve_seconds: Seconds,
    pub max_live: usize,
    pub max_per_subject: usize,
}


impl Default for TicketLimits {
    fn default() -> Self {
        TicketLimits {
            ttl_seconds: TICKET_SECONDS,
            reserve_seconds: RESERVE_SECONDS,
            max_live: MAX_LIVE_TICKETS,
            max_per_subject: MAX_TICKETS_PER_SUBJECT,
        }
    }
}


/// What a ticket is bound to: redeeming checks all three against the redeemer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub tenant: String,
    pub subject: String,
    pub session_id: String,
}


/// A reserved slot counts against the caps but redeems as nothing until it is filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Reserved,
    Live,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub binding: Binding,
    pub slot: Slot,
    pub expires_at: Seconds,
}


/// Digests only: no ticket text is ever held.
#[derive(Debug, Default)]
pub struct TableState {
    pub entries: BTreeMap<TicketDigest, Entry>,
    pub by_expiry: BTreeSet<(Seconds, TicketDigest)>,
}


/// The table of one process; an `Arc` of it is handed to the route, never a global. A restart empties it.
#[derive(Debug)]
pub struct TicketTable {
    pub state: Mutex<TableState>,
    pub limits: TicketLimits,
    pub random: RandomFn,
}


/// The ticket text exists here and in the answer only; there is deliberately no `Debug`.
pub struct Reserved {
    pub ticket: String,
    pub digest: TicketDigest,
}
