//! Retro cursors: per (tenant, rule source fingerprint) the next second to read and the current step, in one file saved atomically.

use crate::error::CursorError;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};


pub const CURSOR_FILE: &str = "retro-cursors.json";


pub const CURSOR_VERSION: u32 = 1;


pub const MAX_CURSOR_BYTES: u64 = 16_777_216;


/// Where one rule stands for one tenant: `next` is the first epoch second not yet settled, `step` the current window length in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorEntry {
    pub tenant: String,
    pub fingerprint: String,
    pub next: i64,
    pub step: i64,
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetroCursors {
    pub entries: Vec<CursorEntry>,
}


#[derive(Debug, Serialize)]
pub struct CursorView<'a> {
    pub version: u32,
    pub cursors: &'a RetroCursors,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorDocument {
    pub version: u32,
    pub cursors: RetroCursors,
}


pub fn find_entry<'a>(cursors: &'a RetroCursors, tenant: &str, fingerprint: &str) -> Option<&'a CursorEntry> {
    cursors
        .entries
        .iter()
        .find(|entry| entry.tenant == tenant && entry.fingerprint == fingerprint)
}


/// The cursors with this entry replacing any entry of the same tenant and fingerprint, in a stable order.
pub fn upsert_entry(cursors: &RetroCursors, entry: CursorEntry) -> RetroCursors {
    let mut entries: Vec<CursorEntry> = cursors
        .entries
        .iter()
        .filter(|held| held.tenant != entry.tenant || held.fingerprint != entry.fingerprint)
        .cloned()
        .collect();
    entries.push(entry);
    entries.sort_by(|left, right| (&left.tenant, &left.fingerprint).cmp(&(&right.tenant, &right.fingerprint)));
    RetroCursors { entries }
}


/// Keeps the entries whose (tenant, fingerprint) is still live, so the file never outgrows tenants x retro rules.
pub fn prune_cursors(cursors: &RetroCursors, live: &[(String, String)]) -> RetroCursors {
    RetroCursors {
        entries: cursors
            .entries
            .iter()
            .filter(|entry| {
                live.iter()
                    .any(|(tenant, fingerprint)| *tenant == entry.tenant && *fingerprint == entry.fingerprint)
            })
            .cloned()
            .collect(),
    }
}


/// The file never holds more entries than tenants x retro rules; a bigger one is refused at load, never trusted.
pub fn check_entry_count(cursors: &RetroCursors, max_entries: usize) -> Result<(), CursorError> {
    if cursors.entries.len() > max_entries {
        Err(CursorError::TooManyEntries(max_entries))
    } else {
        Ok(())
    }
}


/// One JSON document, flushed.
pub fn write_cursors(output: &mut dyn Write, cursors: &RetroCursors) -> Result<(), CursorError> {
    serde_json::to_writer(
        &mut *output,
        &CursorView {
            version: CURSOR_VERSION,
            cursors,
        },
    )
    .map_err(|error| CursorError::Write(io::Error::from(error)))?;
    output.flush().map_err(CursorError::Write)
}


/// The bytes of a document, at most `MAX_CURSOR_BYTES`; another version, a cut or an unknown field is an error, never an empty state.
pub fn parse_cursors(file: &mut dyn Read) -> Result<RetroCursors, CursorError> {
    let mut bytes = Vec::new();
    file.take(MAX_CURSOR_BYTES + 1).read_to_end(&mut bytes).map_err(CursorError::Read)?;
    if bytes.len() as u64 > MAX_CURSOR_BYTES {
        Err(CursorError::TooLarge(MAX_CURSOR_BYTES))
    } else {
        let document: CursorDocument = serde_json::from_slice(&bytes).map_err(|_| CursorError::Corrupt)?;
        if document.version == CURSOR_VERSION {
            Ok(document.cursors)
        } else {
            Err(CursorError::Version(document.version))
        }
    }
}


/// Keeps the entries of the configured tenants, so the file never keeps a tenant the service no longer serves.
pub fn prune_tenants(cursors: &RetroCursors, tenants: &[String]) -> RetroCursors {
    RetroCursors {
        entries: cursors.entries.iter().filter(|entry| tenants.contains(&entry.tenant)).cloned().collect(),
    }
}
