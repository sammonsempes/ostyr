use crate::error::SourceError;
use crate::types::DedupKey;
use core_export::ecs::{to_json, EcsEvent};
use core_export::error::ExportError;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use time::OffsetDateTime;


/// Distinct keys kept per pass; a candidate seen after the table is full is spooled as it is and counted.
pub const MAX_DEDUP_KEYS: usize = 4_096;


/// Upper bound of the text a collapsed group adds to its line: `,"ostyr":{"dedup":{"count":4294967295,"last_seen":"<RFC 3339>"}}` with room for the longest time text.
pub const DEDUP_SUFFIX_MAX_BYTES: usize = 128;


const CANDIDATE_CATEGORIES: [&str; 2] = ["file", "network"];


/// The first event of a group: its place in the pass lines, how many events it stands for and the latest time among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DedupGroup {
    pub index: usize,
    pub count: u32,
    pub last_seen: OffsetDateTime,
}


/// The groups of one pass and the candidates refused because the table was full; dropped with the pass.
#[derive(Debug, Default)]
pub struct DedupTable {
    pub groups: HashMap<DedupKey, DedupGroup>,
    pub full: u64,
}


/// What the table made of one candidate: folded into a group (with the group's new count), first of its kind, or not tracked because the table is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Collapsed(u32),
    New,
    Full,
}


#[derive(Serialize)]
struct Suffix {
    ostyr: OstyrFields,
}


#[derive(Serialize)]
struct OstyrFields {
    dedup: DedupFields,
}


#[derive(Serialize)]
struct DedupFields {
    count: u32,
    #[serde(with = "time::serde::rfc3339")]
    last_seen: OffsetDateTime,
}


/// Only a file or network event of the mapped kprobes folds; process events and `agent.*` records never do. `json_len` is the event's serialised size.
pub fn is_candidate(event: &EcsEvent, json_len: usize, line_limit: usize) -> bool {
    let wanted = event
        .event
        .category
        .iter()
        .any(|category| CANDIDATE_CATEGORIES.contains(&category.as_str()));
    wanted && json_len + DEDUP_SUFFIX_MAX_BYTES <= line_limit
}


/// The key: SHA-256 of the whole serialisation with the time at the epoch, so only the time may differ.
pub fn event_key(event: &EcsEvent) -> Result<DedupKey, SourceError> {
    let timeless = EcsEvent {
        timestamp: OffsetDateTime::UNIX_EPOCH,
        ..event.clone()
    };
    Ok(Sha256::digest(to_json(&timeless)?.as_bytes()).into())
}


/// Folds the event into its group when the key is known (count saturates, the latest time is kept); an unknown key is `New` while the table has room.
pub fn observe(table: &mut DedupTable, key: &DedupKey, seen: OffsetDateTime) -> Verdict {
    if let Some(group) = table.groups.get_mut(key) {
        group.count = group.count.saturating_add(1);
        group.last_seen = group.last_seen.max(seen);
        Verdict::Collapsed(group.count)
    } else if table.groups.len() >= MAX_DEDUP_KEYS {
        table.full += 1;
        Verdict::Full
    } else {
        Verdict::New
    }
}


/// Starts a group for the line just pushed at `index`.
pub fn register(table: &mut DedupTable, key: DedupKey, index: usize, seen: OffsetDateTime) {
    table.groups.insert(
        key,
        DedupGroup {
            index,
            count: 1,
            last_seen: seen,
        },
    );
}


/// The line with the typed `ostyr.dedup` object added as its last field.
pub fn with_suffix(mut line: String, group: &DedupGroup) -> Result<String, SourceError> {
    let suffix = Suffix {
        ostyr: OstyrFields {
            dedup: DedupFields {
                count: group.count,
                last_seen: group.last_seen,
            },
        },
    };
    let text = serde_json::to_string(&suffix).map_err(ExportError::from)?;
    line.pop();
    line.push_str(&text.replacen('{', ",", 1));
    Ok(line)
}


/// Rewrites, in place, the first line of every group that stands for more than one event.
pub fn apply(lines: Vec<String>, table: &DedupTable) -> Result<Vec<String>, SourceError> {
    let folded: HashMap<usize, &DedupGroup> = table
        .groups
        .values()
        .filter(|group| group.count > 1)
        .map(|group| (group.index, group))
        .collect();
    lines
        .into_iter()
        .enumerate()
        .map(|(index, line)| match folded.get(&index) {
            Some(group) => with_suffix(line, group),
            None => Ok(line),
        })
        .collect()
}
