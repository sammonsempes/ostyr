use crate::envelope::OwnLine;
use crate::install::hex_text;
use crate::policy_change::STATE_REFUSED;
use crate::settings::{alphabet_text, validate_settings, EntryCheck, Settings, NUMERIC_KEYS};
use crate::types::SpoolLine;
use core_audit::model::{NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_bytes_capped};
use core_config::reload::{reload_entry, ReloadContext};
use core_config::types::SharedAuditFn;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::fs::{remove_file, rename};
use std::io;
use std::iter::once;
use std::path::{Path, PathBuf};
use sys_windows::service_plan::executable_digest;


pub const POLICY_FILE: &str = "policy.yaml";


pub const POLICY_REFUSED_FILE: &str = "policy.yaml.refused";


pub const POLICY_NEW_FILE: &str = "policy.yaml.new";


pub const POLICY_PREV_FILE: &str = "policy.yaml.prev";


pub const MAX_POLICY_BYTES: u64 = 16_384;


pub const WORD_TOO_LARGE: &str = "too_large";


pub const WORD_CHARSET: &str = "charset";


pub const WORD_NOT_MAPPING: &str = "not_mapping";


pub const WORD_SECTION_NOT_ALLOWED: &str = "section_not_allowed";


pub const WORD_INVALID: &str = "invalid";


pub const WORD_STATE_UNREADABLE: &str = "state_unreadable";


pub const ABSENT_DIGEST: &str = "none";


pub const CHANNELS_KEY: &str = "channels";


pub const DOCUMENT_MARKER: &str = "---";


pub const TAG_NONE: u8 = 0;


pub const TAG_PRESENT: u8 = 1;


pub const TAG_REFUSED: u8 = 2;


pub const AUDIT_ACTION: &str = "policy.refused_at_start";


/// The overlay: `Settings` without `audit_file`, every key optional; a key present replaces the base value whole.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub channels: Option<Vec<String>>,
    pub poll_interval_seconds: Option<u64>,
    pub batch: Option<u32>,
    pub defender_interval_seconds: Option<u64>,
    pub updates_interval_seconds: Option<u64>,
    pub max_output_bytes: Option<usize>,
    pub deadline_seconds: Option<u64>,
    pub max_spool_bytes: Option<u64>,
}


/// The overlay's path: beside the settings file, never a setting.
pub fn policy_path(settings: &Path) -> PathBuf {
    settings.with_file_name(POLICY_FILE)
}


/// The settings alphabet, CRLF read as LF, and no document marker.
pub fn policy_text(bytes: &[u8]) -> Result<String, &'static str> {
    let text = alphabet_text(bytes, POLICY_FILE).map_err(|error| {
        tracing::debug!(%error, "policy overlay is outside the alphabet");
        WORD_CHARSET
    })?;
    if text.contains(DOCUMENT_MARKER) {
        Err(WORD_CHARSET)
    } else {
        Ok(text)
    }
}


pub const METRICS_INTERVAL_KEY: &str = "interval_seconds";


/// A mapping whose keys are all keys the overlay may set (`interval_seconds` is the `metrics` section's own key, never a top-level one): `audit_file` and any unknown key are refused.
pub fn check_sections(value: &Value) -> Result<(), &'static str> {
    let map = value.as_object().ok_or(WORD_NOT_MAPPING)?;
    if map
        .keys()
        .all(|key| key == CHANNELS_KEY || (key != METRICS_INTERVAL_KEY && NUMERIC_KEYS.contains(&key.as_str())))
    {
        Ok(())
    } else {
        Err(WORD_SECTION_NOT_ALLOWED)
    }
}


/// Charset before any parse, one parse into a `Value` (a duplicate key is `invalid`), the key check, then the typed parse.
pub fn parse_policy(bytes: &[u8]) -> Result<PolicyFile, &'static str> {
    let text = policy_text(bytes)?;
    let value: Value = parse_document(&text, POLICY_FILE).map_err(|error| {
        tracing::debug!(%error, "policy overlay does not parse");
        WORD_INVALID
    })?;
    check_sections(&value)?;
    serde_json::from_value(value).map_err(|error| {
        tracing::debug!(%error, "policy overlay has a key out of shape");
        WORD_INVALID
    })
}


/// Each key present replaces the base value; `audit_file` is never touched.
pub fn merge_policy(base: Settings, policy: PolicyFile) -> Settings {
    Settings {
        channels: policy.channels.unwrap_or(base.channels),
        poll_interval_seconds: policy.poll_interval_seconds.unwrap_or(base.poll_interval_seconds),
        batch: policy.batch.unwrap_or(base.batch),
        defender_interval_seconds: policy.defender_interval_seconds.unwrap_or(base.defender_interval_seconds),
        updates_interval_seconds: policy.updates_interval_seconds.unwrap_or(base.updates_interval_seconds),
        max_output_bytes: policy.max_output_bytes.unwrap_or(base.max_output_bytes),
        deadline_seconds: policy.deadline_seconds.unwrap_or(base.deadline_seconds),
        max_spool_bytes: policy.max_spool_bytes.unwrap_or(base.max_spool_bytes),
        ..base
    }
}


/// The base with the overlay of these bytes laid over it and validated as a whole; the digest is of the very bytes parsed.
pub fn apply_policy(base: Settings, bytes: &[u8]) -> Result<Settings, &'static str> {
    let merged = merge_policy(base, parse_policy(bytes)?);
    validate_settings(&merged).map_err(|error| {
        tracing::debug!(%error, "policy overlay makes the settings invalid");
        WORD_INVALID
    })?;
    Ok(Settings {
        policy_sha256: Some(hex_text(&executable_digest(bytes))),
        ..merged
    })
}


/// The overlay's bytes through the entries judge then one capped handle; `None` when there is no file.
pub fn read_policy(path: &Path, check: &EntryCheck) -> Result<Option<Vec<u8>>, &'static str> {
    (check.judge)(&[path.to_path_buf()]).map_err(|error| {
        tracing::warn!(%error, "policy overlay refused by the entries judge");
        WORD_STATE_UNREADABLE
    })?;
    match read_bytes_capped(path, MAX_POLICY_BYTES) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(ConfigError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(ConfigError::TooLarge { .. }) => Err(WORD_TOO_LARGE),
        Err(error) => {
            tracing::warn!(%error, "policy overlay refused by the reader");
            Err(WORD_STATE_UNREADABLE)
        }
    }
}


/// What the loader saw of both files, unambiguous: the settings length, the settings bytes, then a tag and the overlay bytes or the refusal word.
pub fn combined_fingerprint(settings: &[u8], overlay: &Result<Option<Vec<u8>>, &'static str>) -> Vec<u8> {
    let tail: Vec<u8> = match overlay {
        Ok(None) => vec![TAG_NONE],
        Ok(Some(bytes)) => once(TAG_PRESENT).chain(bytes.iter().copied()).collect(),
        Err(word) => once(TAG_REFUSED).chain(word.bytes()).collect(),
    };
    settings
        .len()
        .to_be_bytes()
        .into_iter()
        .chain(settings.iter().copied())
        .chain(tail)
        .collect()
}


/// The refusal a live reload reports: the closed word only, never any text of the file.
pub fn policy_refusal(word: &'static str) -> ConfigError {
    ConfigError::WatchedFile {
        file: POLICY_FILE.to_owned(),
        reason: word.to_owned(),
    }
}


/// Removes a stale file; one that is not there is fine, any other failure is logged.
pub fn reap(path: &Path) {
    match remove_file(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => tracing::warn!(%error, "stale policy file not removed"),
    }
}


/// At start under the lock: reaps the stale `.new` and `.prev`, and moves a refused overlay aside (an old `.refused` is replaced); never stops the agent.
pub fn housekeep(state_dir: &Path, refused: bool) {
    [POLICY_NEW_FILE, POLICY_PREV_FILE].iter().for_each(|name| reap(&state_dir.join(name)));
    if refused {
        if let Err(error) = rename(state_dir.join(POLICY_FILE), state_dir.join(POLICY_REFUSED_FILE)) {
            tracing::error!(%error, "refused policy overlay not moved aside");
        }
    }
}


/// The fields of a refusal at start; the word is the closed one.
pub fn refused_fields(word: &str) -> Map<String, Value> {
    Map::from_iter([("agent".to_owned(), json!({"policy": {"state": STATE_REFUSED, "reason": word}}))])
}


/// The audit record of a refusal at start.
pub fn refused_entry(context: &ReloadContext, word: &str) -> NewEntry {
    let base = reload_entry(context, Outcome::Failure, [("result", "denied".to_owned()), ("reason", word.to_owned())]);
    NewEntry {
        action: AUDIT_ACTION.to_owned(),
        target: POLICY_FILE.to_owned(),
        ..base
    }
}


/// Start-time handling of the overlay: housekeeping, then for a refusal one audit record and one spool line (each failure logged, never fatal).
pub fn policy_start(state_dir: &Path, refused: Option<&'static str>, context: &ReloadContext, audit: &SharedAuditFn, spool_line: SpoolLine<'_>) {
    housekeep(state_dir, refused.is_some());
    if let Some(word) = refused {
        tracing::warn!(word, "policy overlay refused at start, the settings file alone is used");
        if let Err(error) = audit(refused_entry(context, word)) {
            tracing::error!(%error, "refused policy overlay not audited");
        }
        if let Err(error) = spool_line(OwnLine::AgentPolicy, refused_fields(word)) {
            tracing::error!(%error, "refused policy overlay not spooled");
        }
    }
}
