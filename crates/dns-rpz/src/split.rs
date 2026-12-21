//! The split-horizon zone: the owner's domain answered from a Git file inside the LAN, rendered as Unbound local data.

use crate::atomic::write_zone_atomic;
use crate::blocklist::sinkhole_hosts;
use crate::error::ReloadError;
use crate::limits::{
    BROADCAST_ADDRESS, COMMAND_COUNT, DEFAULT_SPLIT_TTL, MAX_SPLIT_BYTES, MAX_SPLIT_RECORDS, MAX_SPLIT_TTL, METADATA_ADDRESSES, MIN_SPLIT_TTL,
    MIN_ZONE_LABELS, RESERVED_SUFFIXES, ROUND_FAILED_AUDIT_ACTION, SPLIT_COMMENT_BYTE, SPLIT_DATAS_COMMAND, SPLIT_INVALID_TEXT, SPLIT_LIST_KEY,
    SPLIT_READBACK_COMMAND, SPLIT_RELOAD_AUDIT_ACTION, SPLIT_SHADOW_AUDIT_ACTION, SPLIT_SHADOW_KEY, SPLIT_ZONES_COMMAND, SPLIT_ZONES_REMOVE_COMMAND,
    SPLIT_ZONE_TYPE, STAGE_SPLIT,
};
use crate::model::{CommandStatus, ReloadVerdict, Reloader, SplitOutcome, SplitSession};
use crate::name::{is_under, normalise_name};
use crate::policy::Policy;
use crate::types::{Counts, InputRunnerFn, ListedRecord, Triggers};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::reload::{fresh_request_id, ReloadContext, ORIGIN_KEY};
use core_config::strict::{refuse_features, refuse_forbidden_bytes, Rules};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use time::OffsetDateTime;
use tracing::{error, info, warn};


pub const KIND_A: &str = "A";


pub const KIND_AAAA: &str = "AAAA";


pub const KIND_CNAME: &str = "CNAME";


pub const SPLIT_RULES: Rules<'static> = Rules {
    list_key: SPLIT_LIST_KEY,
    invalid_text: SPLIT_INVALID_TEXT,
    allow_flow: false,
    show_line: false,
};


/// The record types the file may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub enum RecordKind {
    #[serde(rename = "a")]
    Ipv4,
    #[serde(rename = "aaaa")]
    Ipv6,
    #[serde(rename = "cname")]
    Cname,
}


/// One record of the file: a name in the zone, a type and its value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: RecordKind,
    pub value: String,
}


pub fn default_ttl() -> u32 {
    DEFAULT_SPLIT_TTL
}


/// The Git file: one zone, its record TTL and its records.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitFile {
    pub zone: String,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    #[serde(default)]
    pub records: Vec<SplitRecord>,
}


/// Pass 1 mirror of the file: the records as `IgnoredAny`, which holds nothing, so they are counted before any is built.
#[derive(Debug, Deserialize)]
pub struct CountFile {
    #[serde(default)]
    pub records: Vec<IgnoredAny>,
}


/// One Unbound control command and the standard input it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitCommand {
    pub subcommand: &'static str,
    pub input: String,
}


/// What a published round says: the record count, what was skipped and the digest of the include file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SplitSummary {
    pub records: u64,
    pub skipped: Counts,
    pub sha256: String,
}


/// Why the split file was refused; every text is fixed, never a byte of the file.
#[derive(Debug, Error)]
pub enum SplitError {
    #[error("the split file cannot be opened: {0:?}")]
    Open(io::ErrorKind),
    #[error("the split file is not a regular file")]
    NotRegular,
    #[error("the split file cannot be read")]
    Unreadable,
    #[error("the split file is larger than {MAX_SPLIT_BYTES} bytes")]
    TooLarge,
    #[error("the split file is not UTF-8")]
    NotUtf8,
    #[error("the split file holds a byte outside printable ASCII, or a `#`")]
    Bytes,
    #[error("the split file uses a YAML tag, anchor, alias, merge key, escape, block scalar or flow collection")]
    Features,
    #[error("the split file is not valid at line {line}, column {column}")]
    Syntax { line: u64, column: u64 },
    #[error("the split file holds more than {MAX_SPLIT_RECORDS} records")]
    TooManyRecords,
    #[error("the split file is refused: {0}")]
    Invalid(&'static str),
}


/// Opens without following a link and without blocking, so a replaced path or a FIFO is refused before any read.
#[cfg(unix)]
pub fn open_nofollow(path: &Path) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32)
        .open(path)
}


#[cfg(not(unix))]
pub fn open_nofollow(path: &Path) -> io::Result<File> {
    File::open(path)
}


/// At most `MAX_SPLIT_BYTES` of UTF-8 text; one more byte is refused.
pub fn read_split_text(reader: &mut dyn Read) -> Result<String, SplitError> {
    core_config::parse::read_text_capped(reader, STAGE_SPLIT, MAX_SPLIT_BYTES).map_err(|failure| match failure {
        ConfigError::TooLarge { .. } => SplitError::TooLarge,
        ConfigError::NotUtf8 { .. } => SplitError::NotUtf8,
        _ => SplitError::Unreadable,
    })
}


/// The line and column of a parse error, `(0, 0)` for any other error.
pub fn position(failure: &ConfigError) -> (u64, u64) {
    match failure {
        ConfigError::Parse { line, column, .. } => (*line, *column),
        _ => (0, 0),
    }
}


pub fn syntax_error(failure: ConfigError) -> SplitError {
    let (line, column) = position(&failure);
    SplitError::Syntax { line, column }
}


/// Pass 1: more than `MAX_SPLIT_RECORDS` entries refuse the file before any record is built.
pub fn count_records(text: &str, file: &str) -> Result<(), SplitError> {
    let counted: CountFile = parse_document(text, file).map_err(syntax_error)?;
    if counted.records.len() > MAX_SPLIT_RECORDS {
        Err(SplitError::TooManyRecords)
    } else {
        Ok(())
    }
}


/// The text checks in order: printable ASCII and no `#`, then no YAML feature the Git diff would hide.
pub fn check_text(text: &str, file: &str) -> Result<(), SplitError> {
    refuse_forbidden_bytes(text, file).map_err(|_refused| SplitError::Bytes)?;
    if text.contains(SPLIT_COMMENT_BYTE) {
        Err(SplitError::Bytes)
    } else {
        refuse_features(text, file, SPLIT_RULES).map_err(|_refused| SplitError::Features)
    }
}


/// Opens, reads and parses the file through one handle: no link followed, a regular file only, the bytes checked are the bytes parsed.
pub fn read_split_file(path: &Path) -> Result<SplitFile, SplitError> {
    let file = path.display().to_string();
    let mut handle = open_nofollow(path).map_err(|failure| SplitError::Open(failure.kind()))?;
    if handle.metadata().is_ok_and(|metadata| metadata.is_file()) {
        let text = read_split_text(&mut handle)?;
        check_text(&text, &file)?;
        count_records(&text, &file)?;
        parse_document(&text, &file).map_err(syntax_error)
    } else {
        Err(SplitError::NotRegular)
    }
}


/// The name is already in canonical form: strict IDNA gives back the same bytes (it also refuses a name over the 253-byte DNS limit).
pub fn check_name(name: &str, reason: &'static str) -> Result<(), SplitError> {
    match normalise_name(name) {
        Ok(canonical) if canonical == name => Ok(()),
        _ => Err(SplitError::Invalid(reason)),
    }
}


/// The zone is a canonical name of two labels or more, outside the reserved names and clear of the RPZ zone and its sinkhole hosts.
pub fn check_zone(zone: &str, policy: &Policy) -> Result<(), SplitError> {
    check_name(zone, "zone is not a canonical name")?;
    if zone.split('.').count() < MIN_ZONE_LABELS {
        Err(SplitError::Invalid("zone is a single label"))
    } else if RESERVED_SUFFIXES.iter().any(|reserved| is_under(zone, reserved)) {
        Err(SplitError::Invalid("zone is a reserved name"))
    } else if is_under(zone, &policy.zone) || is_under(&policy.zone, zone) {
        Err(SplitError::Invalid("zone overlaps the RPZ zone"))
    } else if sinkhole_hosts(policy).iter().any(|host| is_under(host, zone)) {
        Err(SplitError::Invalid("zone holds a sinkhole host"))
    } else {
        Ok(())
    }
}


pub fn check_ttl(ttl: u32) -> Result<(), SplitError> {
    if (MIN_SPLIT_TTL..=MAX_SPLIT_TTL).contains(&ttl) {
        Ok(())
    } else {
        Err(SplitError::Invalid("ttl out of range"))
    }
}


/// Unspecified, loopback, multicast, broadcast and the cloud metadata address are never an answer for a home name.
pub fn refused_v4(address: Ipv4Addr) -> bool {
    address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address.to_string() == BROADCAST_ADDRESS
        || METADATA_ADDRESSES.contains(&address.to_string().as_str())
}


/// The same rules, and an IPv4-mapped address is judged as the IPv4 address it carries.
pub fn refused_v6(address: Ipv6Addr) -> bool {
    address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || METADATA_ADDRESSES.contains(&address.to_string().as_str())
        || address.to_ipv4_mapped().is_some_and(refused_v4)
}


pub fn check_v4(value: &str) -> Result<String, SplitError> {
    match value.parse::<Ipv4Addr>() {
        Ok(address) if !refused_v4(address) => Ok(address.to_string()),
        _ => Err(SplitError::Invalid("address not allowed")),
    }
}


pub fn check_v6(value: &str) -> Result<String, SplitError> {
    match value.parse::<Ipv6Addr>() {
        Ok(address) if !refused_v6(address) => Ok(address.to_string()),
        _ => Err(SplitError::Invalid("address not allowed")),
    }
}


/// A CNAME is never at the apex and points to a canonical name inside the zone.
pub fn check_target(record: &SplitRecord, zone: &str) -> Result<String, SplitError> {
    check_name(&record.value, "CNAME target is not a canonical name")?;
    if record.name == zone {
        Err(SplitError::Invalid("CNAME at the apex"))
    } else if is_under(&record.value, zone) {
        Ok(record.value.clone())
    } else {
        Err(SplitError::Invalid("CNAME target outside the zone"))
    }
}


/// The record with its value in canonical form, or the reason it is refused.
pub fn check_record(record: &SplitRecord, zone: &str) -> Result<SplitRecord, SplitError> {
    check_name(&record.name, "record name is not a canonical name")?;
    if is_under(&record.name, zone) {
        let value = match record.kind {
            RecordKind::Ipv4 => check_v4(&record.value),
            RecordKind::Ipv6 => check_v6(&record.value),
            RecordKind::Cname => check_target(record, zone),
        }?;
        Ok(SplitRecord { value, ..record.clone() })
    } else {
        Err(SplitError::Invalid("record outside the zone"))
    }
}


/// No exact duplicate, and a name with a CNAME holds nothing else.
pub fn check_unique(records: &[SplitRecord]) -> Result<(), SplitError> {
    let distinct: BTreeSet<&SplitRecord> = records.iter().collect();
    let mut kinds: BTreeMap<&str, Vec<RecordKind>> = BTreeMap::new();
    records
        .iter()
        .for_each(|record| kinds.entry(record.name.as_str()).or_default().push(record.kind));
    if distinct.len() != records.len() {
        Err(SplitError::Invalid("duplicate record"))
    } else if kinds.values().any(|held| held.len() > 1 && held.contains(&RecordKind::Cname)) {
        Err(SplitError::Invalid("CNAME next to another record"))
    } else {
        Ok(())
    }
}


/// Every CNAME points to a name that is not itself a CNAME and that holds an A or AAAA record; a self-alias, a loop and a chain are all refused.
pub fn check_links(records: &[SplitRecord]) -> Result<(), SplitError> {
    let cnames: BTreeSet<&str> = records
        .iter()
        .filter(|record| record.kind == RecordKind::Cname)
        .map(|record| record.name.as_str())
        .collect();
    let addressed: BTreeSet<&str> = records
        .iter()
        .filter(|record| record.kind != RecordKind::Cname)
        .map(|record| record.name.as_str())
        .collect();
    let mut targets = records
        .iter()
        .filter(|record| record.kind == RecordKind::Cname)
        .map(|record| record.value.as_str());
    if targets.any(|target| cnames.contains(target)) {
        Err(SplitError::Invalid("CNAME target is itself a CNAME"))
    } else if records
        .iter()
        .any(|record| record.kind == RecordKind::Cname && !addressed.contains(record.value.as_str()))
    {
        Err(SplitError::Invalid("CNAME target has no address record"))
    } else {
        Ok(())
    }
}


/// The file judged whole: the zone, the TTL, every record, uniqueness and CNAME links; the records come back canonical and sorted by name then type.
pub fn validate_split(file: &SplitFile, policy: &Policy) -> Result<SplitFile, SplitError> {
    check_zone(&file.zone, policy)?;
    check_ttl(file.ttl)?;
    let mut records = file
        .records
        .iter()
        .map(|record| check_record(record, &file.zone))
        .collect::<Result<Vec<SplitRecord>, SplitError>>()?;
    check_unique(&records)?;
    check_links(&records)?;
    records.sort();
    Ok(SplitFile { records, ..file.clone() })
}


/// The labels above `name`: `a.b.c` gives `b.c` and `c`.
pub fn ancestors(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('.').filter_map(|(dot, _)| name.get(dot + 1..))
}


/// The name is a published trigger, or lies under a trigger that covers its subdomains.
pub fn is_shadowed(name: &str, triggers: &Triggers) -> bool {
    triggers.contains_key(name) || ancestors(name).any(|ancestor| triggers.get(ancestor).is_some_and(|wildcard| *wildcard))
}


/// Drops the records whose name the RPZ zone publishes, and every CNAME that points to a dropped name; returns what is kept and how many went.
pub fn apply_shadow(records: Vec<SplitRecord>, triggers: &Triggers) -> (Vec<SplitRecord>, u64) {
    let shadowed: BTreeSet<String> = records
        .iter()
        .filter(|record| is_shadowed(&record.name, triggers))
        .map(|record| record.name.clone())
        .collect();
    let total = records.len();
    let kept: Vec<SplitRecord> = records
        .into_iter()
        .filter(|record| !shadowed.contains(&record.name) && !(record.kind == RecordKind::Cname && shadowed.contains(&record.value)))
        .collect();
    let skipped = (total - kept.len()) as u64;
    (kept, skipped)
}


/// The addresses of each name, as records.
pub fn addresses_by_name(records: &[SplitRecord]) -> BTreeMap<&str, Vec<&SplitRecord>> {
    let mut held: BTreeMap<&str, Vec<&SplitRecord>> = BTreeMap::new();
    records
        .iter()
        .filter(|record| record.kind != RecordKind::Cname)
        .for_each(|record| held.entry(record.name.as_str()).or_default().push(record));
    held
}


/// The number of records `flatten` would build, refused above `cap`; counted from the per-target address counts before anything is built.
pub fn count_flattened(records: &[SplitRecord], cap: usize) -> Result<usize, SplitError> {
    let held = addresses_by_name(records);
    let total: usize = records
        .iter()
        .map(|record| match record.kind {
            RecordKind::Cname => held.get(record.value.as_str()).map_or(0, Vec::len),
            RecordKind::Ipv4 | RecordKind::Ipv6 => 1,
        })
        .sum();
    if total <= cap {
        Ok(total)
    } else {
        Err(SplitError::Invalid("too many records once aliases are expanded"))
    }
}


/// Each CNAME `alias -> target` becomes one record per address of the target under the alias name; the CNAME itself is dropped.
pub fn flatten(records: &[SplitRecord]) -> Vec<SplitRecord> {
    let held = addresses_by_name(records);
    let mut flat: Vec<SplitRecord> = records
        .iter()
        .flat_map(|record| match record.kind {
            RecordKind::Cname => held
                .get(record.value.as_str())
                .into_iter()
                .flatten()
                .map(|address| SplitRecord {
                    name: record.name.clone(),
                    kind: address.kind,
                    value: address.value.clone(),
                })
                .collect::<Vec<SplitRecord>>(),
            RecordKind::Ipv4 | RecordKind::Ipv6 => vec![record.clone()],
        })
        .collect();
    flat.sort();
    flat
}


/// Skips the shadowed names with their aliases, bounds the expanded count by `cap`, then flattens what is kept; returns the records and the skipped count.
pub fn shadow_and_flatten(records: Vec<SplitRecord>, triggers: &Triggers, cap: usize) -> Result<(Vec<SplitRecord>, u64), SplitError> {
    let (kept, skipped) = apply_shadow(records, triggers);
    count_flattened(&kept, cap).map(|_count| (flatten(&kept), skipped))
}


pub fn kind_word(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Ipv4 => KIND_A,
        RecordKind::Ipv6 => KIND_AAAA,
        RecordKind::Cname => KIND_CNAME,
    }
}


/// The record data as Unbound lists it: addresses in their canonical text, names lowercase without the trailing dot.
pub fn normal_rdata(kind: &str, rdata: &str) -> String {
    match kind {
        KIND_A => rdata
            .parse::<Ipv4Addr>()
            .map_or_else(|_unparsed| rdata.to_owned(), |address| address.to_string()),
        KIND_AAAA => rdata
            .parse::<Ipv6Addr>()
            .map_or_else(|_unparsed| rdata.to_owned(), |address| address.to_string()),
        _ => rdata.trim_end_matches('.').to_ascii_lowercase(),
    }
}


/// The data of a record as written in a resource record: a CNAME target ends in a dot.
pub fn rdata_of(record: &SplitRecord) -> String {
    match record.kind {
        RecordKind::Cname => format!("{}.", record.value),
        RecordKind::Ipv4 | RecordKind::Ipv6 => record.value.clone(),
    }
}


/// One record as an Unbound `local-data` resource record.
pub fn record_line(record: &SplitRecord, ttl: u32) -> String {
    format!("{}. {ttl} IN {} {}", record.name, kind_word(record.kind), rdata_of(record))
}


/// The file Unbound reads at start (`include:`): the transparent zone, then one `local-data` line per record.
pub fn render_include(zone: &str, lines: &[String]) -> String {
    let data: String = lines.iter().map(|line| format!("local-data: \"{line}\"\n")).collect();
    format!("local-zone: \"{zone}.\" {SPLIT_ZONE_TYPE}\n{data}")
}


/// The three commands that replace the zone in a running Unbound without touching its cache: remove, add, fill.
pub fn render_commands(zone: &str, lines: &[String]) -> [SplitCommand; COMMAND_COUNT] {
    [
        SplitCommand {
            subcommand: SPLIT_ZONES_REMOVE_COMMAND,
            input: format!("{zone}.\n"),
        },
        SplitCommand {
            subcommand: SPLIT_ZONES_COMMAND,
            input: format!("{zone}. {SPLIT_ZONE_TYPE}\n"),
        },
        SplitCommand {
            subcommand: SPLIT_DATAS_COMMAND,
            input: lines.iter().map(|line| format!("{line}\n")).collect(),
        },
    ]
}


/// What the file must make Unbound serve: name, type and data of each record.
pub fn expected_records(records: &[SplitRecord]) -> BTreeSet<ListedRecord> {
    records
        .iter()
        .map(|record| {
            let kind = kind_word(record.kind);
            (record.name.clone(), kind.to_owned(), normal_rdata(kind, &rdata_of(record)))
        })
        .collect()
}


/// The records `list_local_data` shows under the zone: `<name>. <ttl> IN <type> <data>`; other zones and malformed lines are not counted.
pub fn listed_records(listing: &str, zone: &str) -> BTreeSet<ListedRecord> {
    listing
        .lines()
        .filter_map(|line| match line.split_whitespace().collect::<Vec<&str>>().as_slice() {
            [name, _ttl, _class, kind, rdata] => {
                let owner = name.trim_end_matches('.').to_ascii_lowercase();
                is_under(&owner, zone).then(|| (owner, (*kind).to_owned(), normal_rdata(kind, rdata)))
            }
            _ => None,
        })
        .collect()
}


/// Runs each command with its input; the first failure ends the run.
pub fn apply_commands(policy: &Policy, runner: &InputRunnerFn, commands: &[SplitCommand]) -> Result<(), ReloadError> {
    let unbound = &policy.unbound;
    commands.iter().try_for_each(|command| {
        let arguments = [command.subcommand.to_owned()];
        match runner(
            &unbound.command,
            &arguments,
            command.input.as_bytes(),
            Duration::from_secs(unbound.timeout_seconds),
        )? {
            CommandStatus::Success => Ok(()),
            CommandStatus::Failed(code) => Err(ReloadError::Failed(code)),
            CommandStatus::TimedOut => Err(ReloadError::TimedOut(unbound.timeout_seconds)),
        }
    })
}


/// What Unbound serves for the zone after the attempt, read back from `list_local_data`, never assumed from a command's status.
pub fn read_split_verdict(policy: &Policy, reloader: &Reloader, zone: &str, expected: &BTreeSet<ListedRecord>) -> (ReloadVerdict, String) {
    let unbound = &policy.unbound;
    let arguments = [SPLIT_READBACK_COMMAND.to_owned()];
    match (reloader.readback)(&unbound.command, &arguments, Duration::from_secs(unbound.timeout_seconds)) {
        Ok(listing) => {
            let served = listed_records(&listing, zone);
            if served == *expected {
                (ReloadVerdict::Applied, format!("Unbound serves the {} records", served.len()))
            } else {
                (
                    ReloadVerdict::Failed,
                    format!("Unbound serves {} records, not the {} expected", served.len(), expected.len()),
                )
            }
        }
        Err(failure) => (ReloadVerdict::Unknown, format!("the served records could not be read: {failure}")),
    }
}


pub fn split_entry(context: &ReloadContext, action: &str, target: &str, outcome: Outcome, parameters: Vec<(&str, String)>) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: context.actor_id.clone(),
        },
        tenant: context.tenant.clone(),
        module: context.module.clone(),
        action: action.to_owned(),
        target: target.to_owned(),
        outcome,
        request_id: fresh_request_id(),
        justification: None,
        parameters: parameters
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .chain([(ORIGIN_KEY.to_owned(), context.origin.clone())])
            .collect(),
    }
}


pub fn audit_split(reloader: &Reloader, entry: NewEntry) {
    if let Err(audit_error) = (reloader.audit)(entry) {
        error!(%audit_error, "cannot audit the split zone");
    }
}


/// A refused file or a failed write is audited by stage and fixed reason, and the previous include file stays.
pub fn fail_split(reloader: &Reloader, session: &SplitSession, reason: String) -> SplitOutcome {
    error!(reason, "split zone round failed, the previous zone stays");
    let target = session.source.display().to_string();
    let parameters = vec![("stage", STAGE_SPLIT.to_owned()), ("reason", reason)];
    audit_split(
        reloader,
        split_entry(reloader.context, ROUND_FAILED_AUDIT_ACTION, &target, Outcome::Failure, parameters),
    );
    SplitOutcome::Refused
}


/// The records skipped because the RPZ zone publishes their name: one warning and one audit entry with the count only.
pub fn report_shadowed(reloader: &Reloader, zone: &str, skipped: u64) {
    if skipped > 0 {
        warn!(skipped, "split records skipped, the RPZ zone publishes their name");
        let text = format!("{SPLIT_SHADOW_KEY}: {skipped}");
        audit_split(
            reloader,
            split_entry(
                reloader.context,
                SPLIT_SHADOW_AUDIT_ACTION,
                zone,
                Outcome::Failure,
                vec![("result", text)],
            ),
        );
    }
}


/// Writes the include file, replaces the zone in Unbound, reads it back, then logs and audits that outcome.
pub fn publish_split(
    policy: &Policy,
    reloader: &Reloader,
    session: &SplitSession,
    file: &SplitFile,
    skipped: u64,
) -> io::Result<(SplitOutcome, SplitSummary)> {
    let lines: Vec<String> = file.records.iter().map(|record| record_line(record, file.ttl)).collect();
    let include = render_include(&file.zone, &lines);
    let digest = format!("{:x}", Sha256::digest(include.as_bytes()));
    let summary = SplitSummary {
        records: file.records.len() as u64,
        skipped: Counts::from_iter((skipped > 0).then_some((SPLIT_SHADOW_KEY, skipped))),
        sha256: digest.clone(),
    };
    write_zone_atomic(session.output, include.as_bytes())?;
    let result = apply_commands(policy, session.runner, &render_commands(&file.zone, &lines));
    let command = result
        .as_ref()
        .map_or_else(|failure| failure.to_string(), |()| "the commands succeeded".to_owned());
    let (verdict, observed) = read_split_verdict(policy, reloader, &file.zone, &expected_records(&file.records));
    let count = file.records.len();
    let (outcome, text) = match verdict {
        ReloadVerdict::Applied => (Outcome::Success, format!("applied: {observed}; sha256 {digest}; {command}")),
        ReloadVerdict::Failed => (Outcome::Failure, format!("failed: {observed}; sha256 {digest}; {command}")),
        ReloadVerdict::Unknown => (Outcome::Failure, format!("unknown: {observed}; sha256 {digest}; {command}")),
    };
    match verdict {
        ReloadVerdict::Applied => info!(count, skipped, "split zone applied"),
        ReloadVerdict::Failed | ReloadVerdict::Unknown => error!(count, skipped, "split zone not confirmed, the new file is on disk"),
    }
    audit_split(
        reloader,
        split_entry(reloader.context, SPLIT_RELOAD_AUDIT_ACTION, &file.zone, outcome, vec![("result", text)]),
    );
    let outcome_kind = if verdict == ReloadVerdict::Applied {
        SplitOutcome::Published
    } else {
        SplitOutcome::ReloadFailed
    };
    Ok((outcome_kind, summary))
}


/// The split-horizon part of one round: read and judge the file, skip the names the RPZ zone publishes, publish the rest; a failure never touches the RPZ zone.
pub fn split_round(
    session: &SplitSession,
    policy: &Policy,
    triggers: &Triggers,
    reloader: &Reloader,
    report: &mut dyn Write,
) -> io::Result<SplitOutcome> {
    let judged = read_split_file(session.source)
        .and_then(|file| validate_split(&file, policy))
        .and_then(|file| shadow_and_flatten(file.records.clone(), triggers, MAX_SPLIT_RECORDS).map(|(records, skipped)| (file, records, skipped)));
    match judged {
        Ok((file, records, skipped)) => {
            report_shadowed(reloader, &file.zone, skipped);
            let published = SplitFile { records, ..file };
            match publish_split(policy, reloader, session, &published, skipped) {
                Ok((outcome, summary)) => {
                    serde_json::to_writer(&mut *report, &summary)?;
                    writeln!(report).map(|()| outcome)
                }
                Err(failure) => {
                    let reason = format!("cannot write the split zone file: {:?}", failure.kind());
                    writeln!(report, "failed split {reason}").map(|()| fail_split(reloader, session, reason))
                }
            }
        }
        Err(refusal) => writeln!(report, "failed split {refusal}").map(|()| fail_split(reloader, session, refusal.to_string())),
    }
}
