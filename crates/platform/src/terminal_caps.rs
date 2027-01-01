//! The caps of the terminal bridges, counted from their creation to their end under one lock; and the table of the client sources.
#![cfg(unix)]


use crate::serve::PLATFORM_STOPPING;
use crate::terminal_bridge::ITEMS_CAPACITY;
use crate::terminal_socket::INPUT_ITEMS;
use crate::terminal_wire::ClientItem;
use crate::types::TerminalClock;
use core_api::middleware::rate_key;
use remote_shell::frames_model::AgentItem;
use remote_shell::session::CloseReason;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit};
use tokio::time::timeout;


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


/// No browser has joined yet.
pub const STATE_WAITING: u8 = 0;


/// A browser took the bridge, but no recorder owns its row yet: the abandon timer may still close it.
pub const STATE_JOINED: u8 = 1;


/// The bridge is closing and its task closes the row: nothing may join or record it.
pub const STATE_CLOSING: u8 = 2;


/// The recorder owns the row: the bridge never closes it.
pub const STATE_RECORDED: u8 = 3;


/// One agent item with the byte room it holds: the room comes back when the consumer drops this, so after the record and the forward.
pub struct QueuedItem {
    pub item: AgentItem,
    pub room: Option<OwnedSemaphorePermit>,
}


/// The frame session's halves of one session; the two ends have their own channels, so a full queue never loses a reason.
pub struct AgentSide {
    pub items: Sender<QueuedItem>,
    pub input: Receiver<ClientItem>,
    pub agent_end: oneshot::Receiver<CloseReason>,
    pub client_end: oneshot::Sender<CloseReason>,
}


/// The halves a joining browser takes: `agent_end` ends the agent's side, `client_end` tells why the agent's side ended.
pub struct ClientSide {
    pub items: Receiver<QueuedItem>,
    pub input: Sender<ClientItem>,
    pub agent_end: oneshot::Sender<CloseReason>,
    pub client_end: oneshot::Receiver<CloseReason>,
}


/// What the recorder takes from the signed order and from the bridge: the longest duration signed, and the one clock of the session.
#[derive(Clone)]
pub struct SessionTerms {
    pub max_seconds: u64,
    pub clock: Arc<TerminalClock>,
}


/// All one recorder needs of its session, given once: the header, the limits and the row close are built from it, and the slot is held until both sides are gone.
pub struct Joined {
    pub tenant: String,
    pub session: String,
    pub requester: String,
    pub max_seconds: u64,
    pub clock: Arc<TerminalClock>,
    pub state: Arc<AtomicU8>,
    pub items: Receiver<QueuedItem>,
    pub input: Sender<ClientItem>,
    pub agent_end: oneshot::Sender<CloseReason>,
    pub client_end: oneshot::Receiver<CloseReason>,
    pub reservation: Arc<Reservation>,
}


/// One live bridge: its key, the halves a joining browser takes once, and the one atomic state every side moves with a compare and swap.
pub struct LiveEntry {
    pub key: LiveKey,
    pub terms: SessionTerms,
    pub client: Option<ClientSide>,
    pub state: Arc<AtomicU8>,
    pub reservation: Weak<Reservation>,
}


/// What the one lock of the table covers: the live bridges, and whether the platform is stopping.
#[derive(Default)]
pub struct LiveSet {
    pub entries: Vec<LiveEntry>,
    pub stopping: bool,
}


/// The live bridges under their one lock: caps, session lock and registry are the same table. `stop` wakes every bridge, `count` follows the entries for the drain.
pub struct CapTable {
    pub limits: CapLimits,
    pub live: Mutex<LiveSet>,
    pub stop: watch::Sender<bool>,
    pub count: watch::Sender<usize>,
}


/// The longest wait for the sessions still live when the platform stops: a hung disk, a blocked publish and a silent register in a row take 56 s.
pub const TERMINAL_DRAIN_SECONDS: u64 = 75;


/// Why a browser could not join a bridge; a word for the route's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinRefusal {
    Unknown,
    Taken,
    Closing,
    Stopping,
}


impl fmt::Display for JoinRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            JoinRefusal::Unknown => "no_bridge",
            JoinRefusal::Taken => "already_joined",
            JoinRefusal::Closing => "bridge_closing",
            JoinRefusal::Stopping => PLATFORM_STOPPING,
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
    Stopping,
}


impl fmt::Display for CapRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            CapRefusal::SessionBusy => "session_busy",
            CapRefusal::SubjectFull => "subject_full",
            CapRefusal::TenantFull => "tenant_full",
            CapRefusal::GlobalFull => "global_full",
            CapRefusal::Stopping => PLATFORM_STOPPING,
        })
    }
}


impl std::error::Error for CapRefusal {}


/// One counted bridge, shared by its task and its recorder: the last one to drop it frees its slots, wherever the bridge ends (task end, abort, a failed start).
pub struct Reservation {
    pub state: Arc<AtomicU8>,
    table: Arc<CapTable>,
    key: LiveKey,
}


pub fn new_table(limits: CapLimits) -> Arc<CapTable> {
    Arc::new(CapTable {
        limits,
        live: Mutex::new(LiveSet::default()),
        stop: watch::Sender::new(false),
        count: watch::Sender::new(0),
    })
}


pub fn held(table: &CapTable) -> MutexGuard<'_, LiveSet> {
    table.live.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn live_count(table: &CapTable) -> usize {
    held(table).entries.len()
}


/// Closes the table for good and wakes every bridge; the sessions still live, or none when it was closed before.
pub fn stop_table(table: &CapTable) -> Option<usize> {
    let mut live = held(table);
    let first = !live.stopping;
    live.stopping = true;
    table.stop.send_replace(true);
    first.then_some(live.entries.len())
}


pub fn is_stopping(table: &CapTable) -> bool {
    held(table).stopping
}


/// The sessions of one tenant that live in this process, whatever their state.
pub fn live_sessions(table: &CapTable, tenant: &str) -> BTreeSet<String> {
    held(table)
        .entries
        .iter()
        .filter(|entry| entry.key.tenant == tenant)
        .map(|entry| entry.key.session.clone())
        .collect()
}


/// Waits until every reservation is gone, woken by their drops, at most `TERMINAL_DRAIN_SECONDS`; the sessions left.
pub async fn drain_table(table: &CapTable) -> usize {
    let mut count = table.count.subscribe();
    let emptied = timeout(Duration::from_secs(TERMINAL_DRAIN_SECONDS), count.wait_for(|live| *live == 0))
        .await
        .is_ok();
    if emptied {
        0
    } else {
        live_count(table)
    }
}


/// Ends once the platform was asked to stop, before the call too; a table that is gone counts as stopped.
pub async fn asked_to_stop(stop: &mut watch::Receiver<bool>) {
    if stop.wait_for(|stopping| *stopping).await.is_err() {
        tracing::debug!("the table of the terminals is gone");
    }
}


pub fn refusal_of(set: &LiveSet, key: &LiveKey, limits: &CapLimits) -> Option<CapRefusal> {
    let live = &set.entries;
    if set.stopping {
        Some(CapRefusal::Stopping)
    } else if live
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


/// Both sides of one session, with the production bounds.
pub fn session_sides() -> (AgentSide, ClientSide) {
    let (items, item_receiver) = channel(ITEMS_CAPACITY);
    let (input, input_receiver) = channel(INPUT_ITEMS);
    let (agent_end, agent_end_receiver) = oneshot::channel();
    let (client_end, client_end_receiver) = oneshot::channel();
    let agent = AgentSide {
        items,
        input: input_receiver,
        agent_end: agent_end_receiver,
        client_end,
    };
    let client = ClientSide {
        items: item_receiver,
        input,
        agent_end,
        client_end: client_end_receiver,
    };
    (agent, client)
}


/// Checks every cap and the session lock and takes the slot in one critical section.
pub fn reserve(table: &Arc<CapTable>, key: LiveKey, terms: SessionTerms, client: ClientSide) -> Result<Arc<Reservation>, CapRefusal> {
    let mut live = held(table);
    match refusal_of(&live, &key, &table.limits) {
        Some(refusal) => Err(refusal),
        None => {
            let state = Arc::new(AtomicU8::new(STATE_WAITING));
            let reservation = Arc::new(Reservation {
                state: Arc::clone(&state),
                table: Arc::clone(table),
                key: key.clone(),
            });
            live.entries.push(LiveEntry {
                key,
                terms,
                client: Some(client),
                state,
                reservation: Arc::downgrade(&reservation),
            });
            table.count.send_replace(live.entries.len());
            Ok(reservation)
        }
    }
}


impl Drop for Reservation {
    fn drop(&mut self) {
        let mut live = held(&self.table);
        live.entries.retain(|other| other.key != self.key);
        self.table.count.send_replace(live.entries.len());
    }
}


/// A browser takes the bridge once, under the table lock. The slot is upgraded last: a refusal after it would drop it, and lock the table twice.
pub fn join(table: &CapTable, tenant: &str, session: &str) -> Result<Joined, JoinRefusal> {
    let mut live = held(table);
    let wanted = if live.stopping {
        Err(JoinRefusal::Stopping)
    } else {
        live.entries
            .iter_mut()
            .find(|entry| entry.key.tenant == tenant && entry.key.session == session)
            .ok_or(JoinRefusal::Unknown)
    };
    let entry = wanted?;
    match entry
        .state
        .compare_exchange(STATE_WAITING, STATE_JOINED, Ordering::SeqCst, Ordering::SeqCst)
    {
        Ok(_waiting) => {
            let client = entry.client.take().ok_or(JoinRefusal::Taken)?;
            let reservation = entry.reservation.upgrade().ok_or(JoinRefusal::Unknown)?;
            Ok(Joined {
                tenant: entry.key.tenant.clone(),
                session: entry.key.session.clone(),
                requester: entry.key.subject.clone(),
                max_seconds: entry.terms.max_seconds,
                clock: Arc::clone(&entry.terms.clock),
                state: Arc::clone(&entry.state),
                items: client.items,
                input: client.input,
                agent_end: client.agent_end,
                client_end: client.client_end,
                reservation,
            })
        }
        Err(STATE_CLOSING) => Err(JoinRefusal::Closing),
        Err(_joined_or_recorded) => Err(JoinRefusal::Taken),
    }
}


/// The recorder's first act, from joined only. False: the bridge is closing its row itself, so the recorder touches nothing and ends the socket.
pub fn start_recording(state: &AtomicU8) -> bool {
    state
        .compare_exchange(STATE_JOINED, STATE_RECORDED, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}


/// The bridge's one move to closing, from waiting else from joined; refused with the state that stands in its way.
pub fn close_unrecorded(state: &AtomicU8) -> Result<u8, u8> {
    state
        .compare_exchange(STATE_WAITING, STATE_CLOSING, Ordering::SeqCst, Ordering::SeqCst)
        .or_else(|_not_waiting| state.compare_exchange(STATE_JOINED, STATE_CLOSING, Ordering::SeqCst, Ordering::SeqCst))
}


/// Attempts of one source in one window, valid or not.
pub const TERMINAL_ATTEMPTS_PER_MINUTE: u32 = 20;


pub const ATTEMPT_WINDOW: Duration = Duration::from_secs(60);


/// Terminal sockets one source holds at once.
pub const TERMINAL_SOCKETS_PER_SOURCE: usize = 8;


/// What one source did in its window and holds now; the time is monotonic, so a wall clock that steps back locks nobody out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceEntry {
    pub started: Instant,
    pub attempts: u32,
    pub sockets: usize,
}


/// The sources of the terminal route under their one lock, keyed by `rate_key`.
#[derive(Debug, Default)]
pub struct SourceTable {
    pub sources: Mutex<BTreeMap<IpAddr, SourceEntry>>,
}


/// Why a source is refused; the word is for the log, the client reads `busy` for the first two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SourceRefusal {
    #[error("attempts_full")]
    Attempts,
    #[error("sockets_full")]
    Sockets,
    #[error("sources_full")]
    Table,
}


/// One socket of a source, freed by its drop: it moves with the socket and lives until the pump returns.
pub struct SourcePermit {
    table: Arc<SourceTable>,
    key: IpAddr,
}


pub fn held_sources(table: &SourceTable) -> MutexGuard<'_, BTreeMap<IpAddr, SourceEntry>> {
    table.sources.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn window_running(entry: &SourceEntry, now: Instant) -> bool {
    now.saturating_duration_since(entry.started) < ATTEMPT_WINDOW
}


/// Counts one attempt, then takes one socket; an attempt refused for its sockets is counted too.
pub fn take_socket(entry: &mut SourceEntry, now: Instant) -> Result<(), SourceRefusal> {
    if !window_running(entry, now) {
        entry.started = now;
        entry.attempts = 0;
    }
    if entry.attempts >= TERMINAL_ATTEMPTS_PER_MINUTE {
        Err(SourceRefusal::Attempts)
    } else {
        entry.attempts += 1;
        if entry.sockets >= TERMINAL_SOCKETS_PER_SOURCE {
            Err(SourceRefusal::Sockets)
        } else {
            entry.sockets += 1;
            Ok(())
        }
    }
}


/// Rate, then live cap, under one lock; `source` is what core-api's `edge` resolved. In a full table, expired entries without a socket leave first.
pub fn admit_terminal(table: &Arc<SourceTable>, max_sources: usize, source: IpAddr, now: Instant) -> Result<SourcePermit, SourceRefusal> {
    let key = rate_key(source);
    let mut sources = held_sources(table);
    let known = sources.contains_key(&key);
    if !known && sources.len() >= max_sources {
        sources.retain(|_, entry| entry.sockets > 0 || window_running(entry, now));
    }
    if known || sources.len() < max_sources {
        let entry = sources.entry(key).or_insert(SourceEntry {
            started: now,
            attempts: 0,
            sockets: 0,
        });
        take_socket(entry, now).map(|()| SourcePermit {
            table: Arc::clone(table),
            key,
        })
    } else {
        Err(SourceRefusal::Table)
    }
}


impl Drop for SourcePermit {
    fn drop(&mut self) {
        if let Some(entry) = held_sources(&self.table).get_mut(&self.key) {
            entry.sockets = entry.sockets.saturating_sub(1);
        }
    }
}
