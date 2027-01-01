//! What the repairs of a cut log share: when a cut end may be repaired, the name of its copy and the records that tell it.

use crate::error::AuditError;
use crate::log::seal_checked;
use crate::model::{Actor, ActorKind, NewEntry, Outcome, Record};
use crate::tenant::AUDIT_TENANT;
use crate::types::ParameterMap;
use crate::verify::{check_line, Scan};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use time::OffsetDateTime;


pub const MAX_TORN_FILES: usize = 8;


pub const TORN_ACTION: &str = "audit.torn_tail";


pub const COMPLETED_ACTION: &str = "audit.tail_completed";


pub const REPAIR_ACTOR: &str = "core-audit";


pub const REPAIR_REQUEST: &str = "open";


/// A completed line was written, but its writer died or was told that the write failed.
pub const COMPLETED_NOTE: &str = "kept, although its caller was never told that it was written";


pub const RECORD_START: &[u8] = b"{\"timestamp\":\"";


pub const DIGEST_CHARS_IN_NAME: usize = 16;


pub fn write_whole(mut file: &File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)
}


/// Without a verified record before it, the rest must begin like a record: any other file is left alone.
pub fn begins_like_a_record(rest: &[u8]) -> bool {
    rest.starts_with(RECORD_START) || RECORD_START.starts_with(rest)
}


/// The record the rest holds when only its line feed is missing and the ended line keeps within `max_line`.
pub fn whole_record(found: &Scan, max_line: usize) -> Option<Record> {
    let ended = [found.rest.as_slice(), b"\n"].concat();
    if ended.len() > max_line {
        None
    } else {
        check_line(&ended, &found.head).ok()
    }
}


pub fn repair_entry(leaf: &OsStr, action: &str, outcome: Outcome, parameters: ParameterMap) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: REPAIR_ACTOR.to_owned(),
        },
        tenant: AUDIT_TENANT.to_owned(),
        module: REPAIR_ACTOR.to_owned(),
        action: action.to_owned(),
        target: leaf.to_string_lossy().into_owned(),
        outcome,
        request_id: REPAIR_REQUEST.to_owned(),
        justification: None,
        parameters,
    }
}


/// The record, and its stored line, of a kept line that lacked its line feed.
pub fn completed_record(leaf: &OsStr, kept: &Record) -> Result<(Record, String), AuditError> {
    let parameters = [("record".to_owned(), kept.hash.clone()), ("note".to_owned(), COMPLETED_NOTE.to_owned())];
    seal_checked(repair_entry(leaf, COMPLETED_ACTION, Outcome::Success, parameters.into()), &kept.hash)
}


/// A cut end: the name of its copy, and the record, with its stored line, that tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutEnd {
    pub name: OsString,
    pub record: Record,
    pub line: String,
}


pub fn cut_end(leaf: &OsStr, offset: u64, found: &Scan) -> Result<CutEnd, AuditError> {
    let digest = format!("{:x}", Sha256::digest(&found.rest));
    let name = copy_name(leaf, offset, &digest);
    let parameters = [
        ("bytes".to_owned(), found.rest.len().to_string()),
        ("sha256".to_owned(), digest),
        ("file".to_owned(), name.to_string_lossy().into_owned()),
    ];
    seal_checked(repair_entry(leaf, TORN_ACTION, Outcome::Failure, parameters.into()), &found.head).map(|(record, line)| CutEnd {
        name,
        record,
        line,
    })
}


/// `<log>.torn-<offset>-<16 hex of the digest>`: the same cut end always gets the same name.
pub fn copy_name(leaf: &OsStr, offset: u64, digest: &str) -> OsString {
    let mut name = torn_prefix(leaf);
    name.push(format!("{offset}-{digest:.DIGEST_CHARS_IN_NAME$}"));
    name
}


pub fn torn_prefix(leaf: &OsStr) -> OsString {
    let mut prefix = leaf.to_os_string();
    prefix.push(".torn-");
    prefix
}


pub fn log_cut_back_failure(error: &io::Error) {
    let reason = error.to_string();
    tracing::warn!(reason, "audit repair not undone");
}


/// A cut that answered an error may have taken effect: the copy is then the only one of the cut end.
pub fn log_kept_copy(error: &AuditError) {
    let reason = error.to_string();
    tracing::warn!(reason, "copy kept after a failed cut");
}
