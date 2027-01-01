//! The operator's peer map: which agent and endpoint peer serve an asset of one tenant, and the device's consent rule.

use crate::claims::is_custom_peer;
use agent_command::desktop_claim::{valid_claim_agent, valid_claim_tenant};
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use core_config::trusted_file::{read_trusted_utf8, TrustedFileError};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_scope;
use remote_shell::agent_map::{first_duplicate, first_long_line, refuse_padding, MAX_AGENT_MAP_LINE_BYTES};
use remote_shell::grammar::valid_reference;
use serde::de::{Deserializer, Error, IgnoredAny, SeqAccess};
use serde::Deserialize;
use serde_path_to_error::{deserialize as deserialize_with_path, Path as FieldPath, Segment};
use serde_untagged::UntaggedEnumVisitor;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};


pub const MAX_PEER_ENTRIES: usize = 1_024;


pub const MAX_PEER_FILE_BYTES: u64 = 262_144;


pub const TOO_MANY_ENTRIES: &str = "too many peer entries";


pub const INVALID_FILE: &str = "the document is not a valid peer map";


pub const PEER_FILE: &str = "remote-desktop-peers";


pub const ENTRIES_KEY: &str = "entries";


pub const STATE_PREFIX: &str = "peers.";


pub const ROOT_PATH: &str = "the document";


pub const UNKNOWN_KEY: &str = "?";


pub const KNOWN_KEYS: [&str; 6] = ["tenant", ENTRIES_KEY, "asset", "agent_id", "peer", "consent"];


pub const PEER_RULES: Rules<'static> = Rules {
    list_key: ENTRIES_KEY,
    invalid_text: INVALID_FILE,
    allow_flow: false,
    show_line: false,
};


/// What the device itself says about being watched: `required` asks the person at the device, `not_required` is an unattended device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerConsent {
    Required,
    NotRequired,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerFile {
    pub tenant: String,
    pub entries: Vec<PeerRow>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRow {
    pub asset: String,
    pub agent_id: String,
    pub peer: String,
    pub consent: PeerConsent,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntry {
    pub asset: String,
    pub agent_id: String,
    pub peer: String,
    pub consent: PeerConsent,
}


/// A validated map: asset (byte-exact) to its entry, for one tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerMap {
    pub tenant: String,
    pub peers: BTreeMap<String, PeerEntry>,
}


/// Reads at most `MAX_PEER_ENTRIES + 1` entries as `IgnoredAny`, so the entry after the cap is never built, and refuses a longer sequence.
pub fn count_entries<'de, Source>(deserializer: Source) -> Result<Vec<IgnoredAny>, Source::Error>
where
    Source: Deserializer<'de>,
{
    UntaggedEnumVisitor::new()
        .expecting("a sequence of peer entries")
        .seq(|mut seq| {
            let items = std::iter::from_fn(|| seq.next_element::<IgnoredAny>().transpose())
                .take(MAX_PEER_ENTRIES.saturating_add(1))
                .collect::<Result<Vec<IgnoredAny>, _>>()?;
            (items.len() <= MAX_PEER_ENTRIES)
                .then_some(items)
                .ok_or_else(|| Error::custom(TOO_MANY_ENTRIES))
        })
        .deserialize(deserializer)
}


/// Pass 1 mirror of `PeerFile`: only the entry count.
#[derive(Debug, Deserialize)]
pub struct CountFile {
    #[serde(default, deserialize_with = "count_entries")]
    pub entries: Vec<IgnoredAny>,
}


/// Pass 1: counts the entries without building them; every error becomes fixed text, never the erased parser message.
pub fn count_peers(text: &str, file: &str) -> Result<(), ConfigError> {
    parse_document::<CountFile>(text, file).map(drop).map_err(|error| match error {
        ConfigError::Parse { message, .. } if message.starts_with(TOO_MANY_ENTRIES) => {
            refuse(file, format!("{ENTRIES_KEY}[{MAX_PEER_ENTRIES}]: {TOO_MANY_ENTRIES}"))
        }
        _ => refuse(file, INVALID_FILE.to_owned()),
    })
}


/// A path segment name as shown: a key of the format, never a key taken from the document.
pub fn known_key(key: &str) -> &'static str {
    KNOWN_KEYS.iter().find(|known| **known == key).copied().unwrap_or(UNKNOWN_KEY)
}


/// The field path of a typed failure, with indexes and format keys only.
pub fn describe_path(path: &FieldPath) -> String {
    let text = path.iter().fold(String::new(), |text, segment| match segment {
        Segment::Seq { index } => format!("{text}[{index}]"),
        other => format!("{text}.{}", known_key(&other.to_string())),
    });
    match text.trim_start_matches('.') {
        "" => ROOT_PATH.to_owned(),
        shown => shown.to_owned(),
    }
}


/// Typed pass with `no_schema`: a bare number, boolean or null-like value in a string field, an unknown or missing key, a bad consent: named by path only.
pub fn typed_pass(text: &str, file: &str) -> Result<PeerFile, ConfigError> {
    let options = serde_saphyr::options! { no_schema: true, with_snippet: false };
    let mut field_path = ROOT_PATH.to_owned();
    serde_saphyr::with_deserializer_from_str_with_options(text, options, |deserializer| {
        deserialize_with_path::<_, PeerFile>(deserializer).map_err(|error| {
            field_path = describe_path(error.path());
            error.into_inner()
        })
    })
    .map_err(|_| refuse(file, format!("{field_path} is not a valid peer map value")))
}


/// The first field of the entry outside its grammar.
pub fn bad_field(row: &PeerRow) -> Option<&'static str> {
    if !valid_reference(&row.asset) {
        Some("asset")
    } else if !valid_claim_agent(&row.agent_id) {
        Some("agent_id")
    } else if !is_custom_peer(&row.peer) {
        Some("peer")
    } else {
        None
    }
}


/// The first grammar failure, as the index and the field name (never the value).
pub fn first_bad_entry(rows: &[PeerRow]) -> Option<(usize, &'static str)> {
    rows.iter()
        .enumerate()
        .find_map(|(index, row)| bad_field(row).map(|field| (index, field)))
}


/// The first repeated asset, agent id or peer after ASCII case folding, as the field and both indexes.
pub fn first_repeat(rows: &[PeerRow]) -> Option<(&'static str, usize, usize)> {
    first_duplicate(rows.iter().map(|row| row.asset.as_str()))
        .map(|(first, second)| ("asset", first, second))
        .or_else(|| first_duplicate(rows.iter().map(|row| row.agent_id.as_str())).map(|(first, second)| ("agent_id", first, second)))
        .or_else(|| first_duplicate(rows.iter().map(|row| row.peer.as_str())).map(|(first, second)| ("peer", first, second)))
}


pub fn peer_entry(row: PeerRow) -> (String, PeerEntry) {
    let entry = PeerEntry {
        asset: row.asset.clone(),
        agent_id: row.agent_id,
        peer: row.peer,
        consent: row.consent,
    };
    (row.asset, entry)
}


/// Checks the tenant, the grammars and the uniqueness; every refusal names a field and an index, never a value.
pub fn validate_file(file: &str, parsed: PeerFile, tenant: &str) -> Result<PeerMap, ConfigError> {
    let grammar_ok = tenant_scope(&parsed.tenant).is_ok() && valid_claim_tenant(&parsed.tenant);
    if !grammar_ok {
        Err(refuse(file, "`tenant` is outside its grammar".to_owned()))
    } else if parsed.tenant != tenant {
        Err(refuse(file, "`tenant` is not the tenant of this engine".to_owned()))
    } else if let Some((index, field)) = first_bad_entry(&parsed.entries) {
        Err(refuse(file, format!("{ENTRIES_KEY}[{index}].{field} is outside its grammar")))
    } else if let Some((field, first, second)) = first_repeat(&parsed.entries) {
        Err(refuse(
            file,
            format!("{ENTRIES_KEY}[{second}].{field} repeats {ENTRIES_KEY}[{first}].{field}"),
        ))
    } else {
        Ok(PeerMap {
            tenant: parsed.tenant,
            peers: parsed.entries.into_iter().map(peer_entry).collect(),
        })
    }
}


/// The first line over the cap, as a refusal that names the line and never its content.
pub fn refuse_long_lines(text: &str, file: &str) -> Result<(), ConfigError> {
    first_long_line(text).map_or(Ok(()), |line| {
        Err(refuse(file, format!("line {line}: longer than {MAX_AGENT_MAP_LINE_BYTES} bytes")))
    })
}


/// Every pass over exactly these bytes: byte allowlist, line length, padding, YAML features, entry count, typed parse, validation.
pub fn parse_peer_text(text: &str, tenant: &str) -> Result<PeerMap, ConfigError> {
    refuse_forbidden_bytes(text, PEER_FILE)?;
    refuse_long_lines(text, PEER_FILE)?;
    refuse_padding(text, PEER_FILE)?;
    refuse_features(text, PEER_FILE, PEER_RULES)?;
    count_peers(text, PEER_FILE)?;
    let parsed = typed_pass(text, PEER_FILE)?;
    validate_file(PEER_FILE, parsed, tenant)
}


/// A fixed reason per category: never a path, an errno or a byte of the file.
pub fn read_reason(error: &TrustedFileError) -> String {
    match error {
        TrustedFileError::Directory(_) => "the directory is refused".to_owned(),
        TrustedFileError::Symlink => "the file is a symlink".to_owned(),
        TrustedFileError::NotRegular => "the file is not a regular file".to_owned(),
        TrustedFileError::Owner => "the file is not owned by root or the service user".to_owned(),
        TrustedFileError::Mode => "the file is writable by group or others".to_owned(),
        TrustedFileError::Links => "the file has more than one link".to_owned(),
        TrustedFileError::TooLarge => format!("the file is larger than {MAX_PEER_FILE_BYTES} bytes"),
        TrustedFileError::NotUtf8 { .. } => "the file is not valid UTF-8".to_owned(),
        TrustedFileError::Io(_) => "the file cannot be read".to_owned(),
    }
}


/// Reads through the trusted-file path and parses exactly the bytes read.
pub fn load_peer_map(path: &Path, tenant: &str) -> Result<PeerMap, ConfigError> {
    let text = read_trusted_utf8(path, MAX_PEER_FILE_BYTES).map_err(|error| refuse(PEER_FILE, read_reason(&error)))?;
    parse_peer_text(&text, tenant)
}


pub fn peer_loader(path: PathBuf, tenant: String) -> Box<LoaderFn<PeerMap>> {
    Box::new(move || load_peer_map(&path, &tenant))
}


/// The word the state and the audit show for a consent.
pub fn consent_word(consent: PeerConsent) -> &'static str {
    match consent {
        PeerConsent::Required => "required",
        PeerConsent::NotRequired => "not_required",
    }
}


/// One key per asset: `peers.<asset>` to `<agent_id> <peer> <consent>`, so a changed peer or consent is in the audited diff.
pub fn peer_state(map: &PeerMap) -> ConfigState {
    map.peers
        .iter()
        .map(|(asset, entry)| {
            (
                format!("{STATE_PREFIX}{asset}"),
                format!("{} {} {}", entry.agent_id, entry.peer, consent_word(entry.consent)),
            )
        })
        .collect()
}


/// A bad or missing first file is an error: the engine never starts with an empty map.
pub fn open_peer_engine(path: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> Result<ReloadEngine<PeerMap>, ConfigError> {
    open_engine(peer_loader(path, context.tenant.clone()), peer_state, Vec::new(), audit, context)
}


/// Byte-exact on tenant and asset; None for another tenant.
pub fn resolve_peer(snapshot: &PeerMap, tenant: &str, asset: &str) -> Option<PeerEntry> {
    (snapshot.tenant == tenant).then(|| snapshot.peers.get(asset)).flatten().cloned()
}
