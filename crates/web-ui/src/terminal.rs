//! What the browser terminal keeps on the server: its public origin, the single-use handles that stand for a ticket of the platform, the caps of the relays.

use crate::error::{HandleRefusal, RelayRefusal};
use crate::meanings::audit_refused;
use crate::model::WebState;
use crate::types::{HandleTable, Random, SharedHandles, SharedRelays};
use core_api::middleware::rate_key;
use core_api::passkey::{forbidden_line, HTTPS_SCHEME};
use core_auth::random::random_array;
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_bytes_capped};
use core_config::reload::ReloadContext;
use core_config::strict::refuse;
use core_config::types::SharedAuditFn;
use data_encoding::HEXLOWER;
use secrecy::SecretString;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, PoisonError};
use tracing::{error, info, warn};
use url::Url;


/// The file is one short line.
pub const ORIGIN_FILE_MAX_BYTES: u64 = 1_024;


pub const HANDLE_BYTES: usize = 16;


/// Five seconds less than the platform's ticket, and counted from before the ticket exists.
pub const HANDLE_SECONDS: u64 = 25;


pub const HANDLES_PER_SESSION: usize = 2;


pub const HANDLES_MAX: usize = 64;


pub const RELAYS_MAX: usize = 64;


pub const RELAYS_PER_SOURCE: usize = 8;


pub const RELAYS_PER_SESSION: usize = 2;


/// The page that asks for a terminal, an address of `NAV`.
pub const TERMINAL_PATH: &str = "/terminal";


pub const TERMINAL_ON: &str = "the terminal is on";


pub const TERMINAL_OFF: &str = "the terminal is off: the setting public_origin_file gives no origin";


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginDocument {
    pub public_origin: String,
}


/// The checked origin and the digest of the bytes it was parsed from; no origin, the terminal is off.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedOrigin {
    pub origin: Option<String>,
    pub sha256: String,
}


/// The answer of the platform that a handle stands for.
#[derive(Debug)]
pub struct Opening {
    pub ticket: SecretString,
    pub session_id: String,
}


/// One place of the store: a reservation until `opening` is there.
pub struct HandleEntry {
    pub session_key: String,
    pub dies_at: u64,
    pub opening: Option<Opening>,
}


/// A reserved place; dropped before it is filled, it gives the place back.
pub struct HandleGuard {
    pub handles: SharedHandles,
    pub handle: String,
}


/// Who holds one relay: the folded source and the web session.
#[derive(Clone, PartialEq, Eq)]
pub struct RelaySeat {
    pub source: IpAddr,
    pub session_key: String,
}


#[derive(Default)]
pub struct RelayCaps {
    pub seats: Vec<RelaySeat>,
    pub refused: BTreeMap<RelayRefusal, u64>,
}


/// One running relay; its drop frees the place in the three caps at once.
pub struct RelayPermit {
    pub relays: SharedRelays,
    pub seat: RelaySeat,
}


/// The text is the origin exactly as a browser sends it: whatever the parser repairs is refused.
pub fn check_origin(text: &str) -> Result<(), &'static str> {
    let url = Url::parse(text).map_err(|_| "public_origin is not a URL")?;
    if url.scheme() != HTTPS_SCHEME {
        Err("public_origin must use https")
    } else if url.port() == Some(0) {
        Err("public_origin must not use port 0")
    } else if url.origin().ascii_serialization() != text {
        Err("public_origin must be https://<host>[:<port>] as a browser sends it")
    } else {
        Ok(())
    }
}


/// The bytes read once are the bytes parsed and digested; no error holds a text of the file.
pub fn load_origin(path: &Path) -> Result<LoadedOrigin, ConfigError> {
    let file = path.display().to_string();
    let bytes = read_bytes_capped(path, ORIGIN_FILE_MAX_BYTES)?;
    forbidden_line(&bytes).map_or(Ok(()), |line| {
        Err(refuse(&file, format!("line {line} holds a character that is not allowed")))
    })?;
    let document: OriginDocument = parse_document(&String::from_utf8_lossy(&bytes), &file)?;
    check_origin(&document.public_origin).map_err(|reason| refuse(&file, reason.to_owned()))?;
    Ok(LoadedOrigin {
        origin: Some(document.public_origin),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
    })
}


/// The origin of this load: none without a path; when the file is refused, the one before, or none at the start (`before` is `None`).
pub fn next_origin(path: Option<&Path>, before: Option<&LoadedOrigin>, audit: &SharedAuditFn, context: &ReloadContext) -> LoadedOrigin {
    path.map_or_else(LoadedOrigin::default, |file| {
        load_origin(file).unwrap_or_else(|refusal| {
            let reason = refusal.to_string();
            if before.is_some() {
                warn!("the public origin is refused, the one before is kept: {reason}");
            } else {
                error!("the public origin is refused, the terminal stays off: {reason}");
            }
            audit_refused(file, reason, audit, context);
            before.map_or_else(LoadedOrigin::default, LoadedOrigin::clone)
        })
    })
}


pub fn terminal_on(state: &WebState) -> bool {
    state.public_origin.load().is_some()
}


pub fn terminal_words(state: &WebState) -> &'static str {
    if terminal_on(state) {
        TERMINAL_ON
    } else {
        TERMINAL_OFF
    }
}


pub fn tell_terminal(state: &WebState) {
    let words = terminal_words(state);
    info!("{words}");
}


pub fn handle_refusal(table: &HandleTable, session_key: &str) -> Option<HandleRefusal> {
    if table.values().filter(|entry| entry.session_key == session_key).count() >= HANDLES_PER_SESSION {
        Some(HandleRefusal::PerSession)
    } else if table.len() >= HANDLES_MAX {
        Some(HandleRefusal::Full)
    } else {
        None
    }
}


/// Takes a place before the platform is asked to open a shell; the handle dies `HANDLE_SECONDS` after this `now`.
pub fn reserve(handles: &SharedHandles, random: Random, session_key: &str, now: u64) -> Result<HandleGuard, HandleRefusal> {
    let handle = HEXLOWER.encode(&random_array::<HANDLE_BYTES>(random)?);
    let mut table = handles.lock().unwrap_or_else(PoisonError::into_inner);
    table.retain(|_, entry| now < entry.dies_at);
    let refusal = handle_refusal(&table, session_key);
    if refusal.is_none() {
        table.insert(
            handle.clone(),
            HandleEntry {
                session_key: session_key.to_owned(),
                dies_at: now.saturating_add(HANDLE_SECONDS),
                opening: None,
            },
        );
    }
    drop(table);
    match refusal {
        None => Ok(HandleGuard {
            handles: Arc::clone(handles),
            handle,
        }),
        Some(bound) => {
            warn!("no place for a terminal handle: {bound}");
            Err(bound)
        }
    }
}


/// Gives a reservation its ticket; one that is gone or dead takes nothing and the ticket is wiped.
pub fn fill_entry(table: &mut HandleTable, handle: &str, opening: Opening, now: u64) -> Result<(), HandleRefusal> {
    let entry = table
        .get_mut(handle)
        .filter(|reserved| now < reserved.dies_at)
        .ok_or(HandleRefusal::Gone)?;
    entry.opening = Some(opening);
    Ok(())
}


/// The 32 hexadecimal digits the browser gets in place of the ticket.
pub fn fill(guard: HandleGuard, ticket: SecretString, session_id: String, now: u64) -> Result<String, HandleRefusal> {
    let opening = Opening { ticket, session_id };
    let filled = fill_entry(
        &mut guard.handles.lock().unwrap_or_else(PoisonError::into_inner),
        &guard.handle,
        opening,
        now,
    );
    filled.map(|()| guard.handle.clone())
}


impl Drop for HandleGuard {
    fn drop(&mut self) {
        let mut table = self.handles.lock().unwrap_or_else(PoisonError::into_inner);
        if table.get(&self.handle).is_some_and(|entry| entry.opening.is_none()) {
            table.remove(&self.handle);
        }
    }
}


/// Every refusal is the same `None`; the handle of another session stays for its owner, a dead one is removed.
pub fn take_entry(table: &mut HandleTable, handle: &str, session_key: &str, now: u64) -> Option<Opening> {
    let dead = table.get(handle).is_some_and(|entry| now >= entry.dies_at);
    let ready = table
        .get(handle)
        .is_some_and(|entry| entry.session_key == session_key && entry.opening.is_some());
    if dead {
        table.remove(handle);
        None
    } else if ready {
        table.remove(handle).and_then(|entry| entry.opening)
    } else {
        None
    }
}


/// Spends a handle: found, compared and removed under one lock.
pub fn take(handles: &SharedHandles, handle: &str, session_key: &str, now: u64) -> Option<Opening> {
    take_entry(&mut handles.lock().unwrap_or_else(PoisonError::into_inner), handle, session_key, now)
}


/// Drops the handles of every web session that `alive` does not know.
pub fn keep_handles(handles: &SharedHandles, alive: &dyn Fn(&str) -> bool) {
    handles
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|_, entry| alive(&entry.session_key));
}


pub fn relay_refusal(caps: &RelayCaps, seat: &RelaySeat) -> Option<RelayRefusal> {
    if caps.seats.iter().filter(|held| held.session_key == seat.session_key).count() >= RELAYS_PER_SESSION {
        Some(RelayRefusal::PerSession)
    } else if caps.seats.iter().filter(|held| held.source == seat.source).count() >= RELAYS_PER_SOURCE {
        Some(RelayRefusal::PerSource)
    } else if caps.seats.len() >= RELAYS_MAX {
        Some(RelayRefusal::Full)
    } else {
        None
    }
}


/// Counts one refusal of this bound; the first and each power of two are told.
pub fn count_relay_refusal(caps: &mut RelayCaps, bound: RelayRefusal) -> u64 {
    let count = caps.refused.entry(bound).or_insert(0);
    *count = count.saturating_add(1);
    *count
}


/// Checks and takes one place in the three caps under one lock; `source` is the resolved one, an IPv6 /64 is one source.
pub fn admit_relay(relays: &SharedRelays, source: IpAddr, session_key: &str) -> Result<RelayPermit, RelayRefusal> {
    let seat = RelaySeat {
        source: rate_key(source),
        session_key: session_key.to_owned(),
    };
    let mut caps = relays.lock().unwrap_or_else(PoisonError::into_inner);
    let refused = relay_refusal(&caps, &seat).map(|bound| (bound, count_relay_refusal(&mut caps, bound)));
    if refused.is_none() {
        caps.seats.push(seat.clone());
    }
    drop(caps);
    match refused {
        None => Ok(RelayPermit {
            relays: Arc::clone(relays),
            seat,
        }),
        Some((bound, count)) => {
            if count.is_power_of_two() {
                warn!("no place for a terminal relay: {bound}, {count} refused");
            }
            Err(bound)
        }
    }
}


impl Drop for RelayPermit {
    fn drop(&mut self) {
        let mut caps = self.relays.lock().unwrap_or_else(PoisonError::into_inner);
        let place = caps.seats.iter().position(|held| *held == self.seat);
        place.into_iter().for_each(|index| {
            caps.seats.swap_remove(index);
        });
    }
}
