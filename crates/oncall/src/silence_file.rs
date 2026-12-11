use crate::api::{FIRST_YEAR, LAST_YEAR};
use crate::error::OncallError;
use crate::limits::{
    MAX_FILE_BYTES, MAX_NAME_LEN, MAX_PATH_LEN, MAX_SILENCE_SECONDS, MAX_SILENCE_START_SECONDS, MAX_SILENCE_TENANTS, MAX_TEXT_LEN, MAX_VALUE_LEN,
    SILENCE_ANCHOR_LABELS, TENANT_WIDE_LABELS,
};
use crate::model::{MatchKind, Matcher, ParsedFile, Silence, SilenceFile, SilenceIndex, SilenceSnapshot, SilenceStart, TenantSilences};
use crate::silence_open::{identity_of_path, open_silence_file};
use crate::store::valid_text;
use crate::types::{FileIdentity, NowFn};
use crate::validate::{check_between, validate_silences};
use crate::window_file::{count_window_entries, split_windows};
use chrono::{DateTime, Datelike, Duration, Utc};
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_bytes_capped};
use core_config::reload::{current_config, open_engine, ReloadContext, ReloadEngine};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules, FIRST_PRINTABLE, LAST_PRINTABLE};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_scope;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;


pub const SILENCE_SECTION: &str = "oncall-silences";


pub const INDEX_SECTION: &str = "oncall-silence-index";


pub const INVALID_SYNTAX: &str = "the document is not valid YAML";


pub const PATH_AT_START: &str = "the silence file path is read at start only";


pub const SHARED_FILE: &str = "silence file shared with another index entry";


pub const BAD_PATH: &str = "the silence file path is not valid";


pub const INDEX_RULES: Rules<'static> = Rules {
    list_key: "tenants",
    invalid_text: INVALID_SYNTAX,
    allow_flow: false,
    show_line: false,
};


pub const SILENCE_RULES: Rules<'static> = Rules {
    list_key: "silences",
    invalid_text: INVALID_SYNTAX,
    allow_flow: true,
    show_line: false,
};


/// Absolute printable ASCII, no space, no empty, `.` or `..` component, no trailing `/`, at most `MAX_PATH_LEN` characters.
pub fn valid_path(path: &str) -> bool {
    let printable = path.bytes().all(|byte| (FIRST_PRINTABLE + 1..=LAST_PRINTABLE).contains(&byte));
    let bounded = (1..=MAX_PATH_LEN as usize).contains(&path.len());
    let clean = path
        .strip_prefix('/')
        .is_some_and(|rest| rest.split('/').all(|part| !part.is_empty() && part != "." && part != ".."));
    printable && bounded && clean
}


/// An index entry another instance may own: a tenant name in core-pg's grammar and a valid path.
pub fn valid_entry(tenant: &str, path: &str) -> bool {
    tenant_scope(tenant).is_ok() && valid_path(path)
}


pub fn check_ascii(field: &'static str, text: &str, max: u64) -> Result<(), OncallError> {
    if valid_text(text, max as usize) {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field })
    }
}


pub fn check_year(moment: DateTime<Utc>) -> Result<(), OncallError> {
    if (FIRST_YEAR..=LAST_YEAR).contains(&moment.year()) {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field: "silence year" })
    }
}


/// A label is `[A-Za-z0-9_.]`, an `equal` value printable ASCII (empty allowed), a regex printable ASCII.
pub fn check_matcher_text(matcher: &Matcher) -> Result<(), OncallError> {
    let label = matcher
        .label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.');
    let value = match matcher.kind {
        MatchKind::Equal => matcher.value.is_empty() || valid_text(&matcher.value, MAX_VALUE_LEN as usize),
        MatchKind::Regex => matcher.value.bytes().all(|byte| (FIRST_PRINTABLE..=LAST_PRINTABLE).contains(&byte)),
    };
    if label && value {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field: "silence matcher" })
    }
}


/// A matcher on a tenant-wide label is refused, and an anchor (an `equal` matcher with a value on an anchor label) is required.
pub fn check_anchored(silence: &Silence) -> Result<(), OncallError> {
    let wide = silence
        .matchers
        .iter()
        .any(|matcher| TENANT_WIDE_LABELS.iter().any(|label| matcher.label.eq_ignore_ascii_case(label)));
    let anchored = silence.matchers.iter().any(|matcher| {
        matches!(matcher.kind, MatchKind::Equal) && !matcher.value.is_empty() && SILENCE_ANCHOR_LABELS.contains(&matcher.label.as_str())
    });
    if wide {
        Err(OncallError::InvalidSetting {
            field: "silence tenant-wide label",
        })
    } else if anchored {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting { field: "silence anchor" })
    }
}


/// Shape rules of `validate_silence` done elsewhere; here ASCII text, years 0 to 9999, anchored, at most `MAX_SILENCE_SECONDS` long, starting at most `MAX_SILENCE_START_SECONDS` ahead.
pub fn validate_listed(silence: &Silence, now: DateTime<Utc>) -> Result<(), OncallError> {
    check_ascii("silence name", &silence.name, MAX_NAME_LEN)?;
    check_ascii("silence author", &silence.author, MAX_NAME_LEN)?;
    check_ascii("silence reason", &silence.reason, MAX_TEXT_LEN)?;
    check_year(silence.starts_at)?;
    check_year(silence.expires_at)?;
    silence.matchers.iter().try_for_each(check_matcher_text)?;
    check_anchored(silence)?;
    let horizon = now
        .checked_add_signed(Duration::seconds(MAX_SILENCE_START_SECONDS))
        .ok_or(OncallError::InvalidSetting { field: "silence start" })?;
    if silence.expires_at.signed_duration_since(silence.starts_at) > Duration::seconds(MAX_SILENCE_SECONDS) {
        Err(OncallError::InvalidSetting { field: "silence duration" })
    } else if silence.starts_at > horizon {
        Err(OncallError::InvalidSetting { field: "silence start" })
    } else {
        Ok(())
    }
}


/// The line and column of a parse error, `(0, 0)` for any other error.
pub fn position_of_error(error: &ConfigError) -> (u64, u64) {
    match error {
        ConfigError::Parse { line, column, .. } => (*line, *column),
        _ => (0, 0),
    }
}


/// The strict reader: forbidden bytes, then tags, anchors, aliases, merge keys, escapes and block scalars.
pub fn strict_scan(text: &str, label: &str, rules: Rules<'_>) -> Result<(), ConfigError> {
    refuse_forbidden_bytes(text, label)?;
    refuse_features(text, label, rules)
}


/// A typed parse whose every refusal is fixed text: the category, the line and the column, never document text.
pub fn parse_typed<Document: DeserializeOwned>(text: &str, label: &str) -> Result<Document, ConfigError> {
    parse_document(text, label).map_err(|error| {
        let (line, column) = position_of_error(&error);
        refuse(label, format!("the document is invalid at line {line}, column {column}"))
    })
}


pub fn parse_strict<Document: DeserializeOwned>(text: &str, label: &str, rules: Rules<'_>) -> Result<Document, ConfigError> {
    strict_scan(text, label, rules)?;
    parse_typed(text, label)
}


/// One tenant file: strict reader, the window count pass, typed parse, then the silence rules (whole file) and the window rules (each window alone).
pub fn parse_file(text: &str, label: &str, now: DateTime<Utc>) -> Result<ParsedFile, ConfigError> {
    strict_scan(text, label, SILENCE_RULES)?;
    count_window_entries(text, label)?;
    let parsed: SilenceFile = parse_typed(text, label)?;
    validate_silences(&parsed).map_err(|error| config_error(label, error))?;
    parsed
        .silences
        .iter()
        .try_for_each(|silence| validate_listed(silence, now))
        .map_err(|error| config_error(label, error))?;
    let (windows, refused_windows) = split_windows(parsed.windows, now);
    Ok(ParsedFile {
        silences: parsed.silences,
        windows,
        refused_windows,
    })
}


/// The silences of one file.
pub fn parse_silences(text: &str, label: &str, now: DateTime<Utc>) -> Result<Vec<Silence>, ConfigError> {
    parse_file(text, label, now).map(|parsed| parsed.silences)
}


/// The fixed reason of a refusal: no text of the file, so a regex or a name never reaches the log or the audit.
pub fn refusal_reason(error: &OncallError) -> String {
    match error {
        OncallError::OutOfBounds { what, .. } => format!("{what} is out of bounds"),
        OncallError::ExpiryRange { .. } => "a silence ends before it starts".to_owned(),
        OncallError::InvalidRegex { .. } => "a silence regex is invalid".to_owned(),
        OncallError::InvalidSetting { field } => format!("{field} is not valid"),
        OncallError::Config(_)
        | OncallError::FileTooLarge { .. }
        | OncallError::OverrideRange { .. }
        | OncallError::InvalidChannel { .. }
        | OncallError::HeaderInjection { .. } => "the file is refused".to_owned(),
    }
}


pub fn config_error(file: &str, error: OncallError) -> ConfigError {
    match error {
        OncallError::Config(config) => config,
        other => ConfigError::WatchedFile {
            file: file.to_owned(),
            reason: refusal_reason(&other),
        },
    }
}


/// The text of bytes read for `label`, with the SHA-256 (hex) of those very bytes.
pub fn decode(bytes: Vec<u8>, label: &str) -> Result<(String, String), ConfigError> {
    let version = format!("{:x}", Sha256::digest(&bytes));
    let text = String::from_utf8(bytes).map_err(|error| ConfigError::NotUtf8 {
        file: label.to_owned(),
        valid_up_to: error.utf8_error().valid_up_to(),
    })?;
    Ok((text, version))
}


/// At most `MAX_FILE_BYTES` from an open handle; one more byte is `TooLarge`.
pub fn read_handle(handle: &mut dyn Read, label: &str) -> Result<Vec<u8>, ConfigError> {
    let mut bytes = Vec::new();
    handle
        .take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ConfigError::Io {
            file: label.to_owned(),
            source,
        })?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        Err(ConfigError::TooLarge {
            file: label.to_owned(),
            max: MAX_FILE_BYTES,
        })
    } else {
        Ok(bytes)
    }
}


/// The index: strict reader on the bytes read once, at most `MAX_SILENCE_TENANTS` entries; an entry that breaks the grammar is checked per use, not here.
pub fn read_index(path: &Path) -> Result<SilenceIndex, ConfigError> {
    let (text, _version) = decode(read_bytes_capped(path, MAX_FILE_BYTES)?, INDEX_SECTION)?;
    let index: SilenceIndex = parse_strict(&text, INDEX_SECTION, INDEX_RULES)?;
    check_between("silence tenants", index.tenants.len() as u64, 0, MAX_SILENCE_TENANTS).map_err(|error| config_error(INDEX_SECTION, error))?;
    Ok(index)
}


/// The paths of the other tenants' entries that pass the grammar; the others are skipped and counted in the process log only.
pub fn other_paths<'index>(index: &'index SilenceIndex, tenant: &str) -> Vec<&'index str> {
    let (valid, skipped): (Vec<_>, Vec<_>) = index
        .tenants
        .iter()
        .filter(|(name, _path)| name.as_str() != tenant)
        .partition(|(name, path)| valid_entry(name, path));
    let skipped_entries = skipped.len();
    if skipped_entries > 0 {
        tracing::warn!(skipped_entries, "silence index entries of other tenants skipped");
    }
    valid.into_iter().map(|(_name, path)| path.as_str()).collect()
}


/// The identities (`lstat`) of the given paths; one that cannot be read is skipped and counted in the process log only.
pub fn other_identities(others: &[&str]) -> Vec<FileIdentity> {
    let (found, failed): (Vec<_>, Vec<_>) = others.iter().map(|other| identity_of_path(Path::new(other))).partition(Result::is_ok);
    let unreadable = failed.len();
    if unreadable > 0 {
        tracing::warn!(unreadable, "silence index entries of other tenants could not be examined");
    }
    found.into_iter().flatten().collect()
}


/// The tenant's own file: opened once without following any link, judged on the handle, refused when another entry names the same file, then read, checked and digested from that handle.
pub fn load_tenant(path: &str, others: &[&str], now: DateTime<Utc>) -> Result<TenantSilences, ConfigError> {
    valid_path(path)
        .then_some(())
        .ok_or_else(|| refuse(SILENCE_SECTION, BAD_PATH.to_owned()))?;
    let (mut handle, identity) = open_silence_file(Path::new(path))?;
    other_identities(others)
        .iter()
        .all(|other| *other != identity)
        .then_some(())
        .ok_or_else(|| refuse(SILENCE_SECTION, SHARED_FILE.to_owned()))?;
    let (text, version) = decode(read_handle(&mut handle, SILENCE_SECTION)?, SILENCE_SECTION)?;
    let parsed = parse_file(&text, SILENCE_SECTION, now)?;
    Ok(TenantSilences {
        version,
        silences: parsed.silences,
        windows: parsed.windows,
        refused_windows: parsed.refused_windows,
    })
}


/// One read of the index at start: this tenant's path and the files to watch (the index and that file).
pub fn silence_start(index_path: &Path, tenant: &str) -> Result<SilenceStart, ConfigError> {
    let index = read_index(index_path)?;
    let path = index.tenants.get(tenant).cloned();
    let watch = std::iter::once(index_path.to_path_buf()).chain(path.iter().map(PathBuf::from)).collect();
    Ok(SilenceStart { path, watch })
}


/// The snapshot of `tenant` only: the index entry must be the one read at start, no other tenant's file is opened.
pub fn load_snapshot(index_path: &Path, tenant: &str, start_path: Option<&String>, now: DateTime<Utc>) -> Result<SilenceSnapshot, ConfigError> {
    let index = read_index(index_path)?;
    let current = index.tenants.get(tenant);
    (current == start_path)
        .then_some(())
        .ok_or_else(|| refuse(INDEX_SECTION, PATH_AT_START.to_owned()))?;
    let others = other_paths(&index, tenant);
    let silences = current.map(|path| load_tenant(path, &others, now)).transpose()?;
    Ok(SilenceSnapshot {
        tenant: Some(tenant.to_owned()),
        silences,
    })
}


/// The audit state of the reload: the counts and the version of this tenant's file only, and the index and fixed reason of each window skipped.
pub fn silence_state(snapshot: &SilenceSnapshot) -> ConfigState {
    let text = snapshot.silences.as_ref().map_or_else(
        || "no silence file".to_owned(),
        |loaded| {
            format!(
                "{} silences, {} windows, {} windows refused, version {}",
                loaded.silences.len(),
                loaded.windows.len(),
                loaded.refused_windows.len(),
                loaded.version
            )
        },
    );
    let refused: Vec<String> = snapshot
        .silences
        .iter()
        .flat_map(|loaded| loaded.refused_windows.iter())
        .map(|window| format!("{}: {}", window.index, window.reason))
        .collect();
    let state = ConfigState::from([("silences".to_owned(), text)]);
    if refused.is_empty() {
        state
    } else {
        state
            .into_iter()
            .chain([("windows refused".to_owned(), format!("[{}]", refused.join(", ")))])
            .collect()
    }
}


pub fn silence_loader(index_path: PathBuf, tenant: String, start_path: Option<String>, clock: NowFn) -> Box<LoaderFn<SilenceSnapshot>> {
    Box::new(move || load_snapshot(&index_path, &tenant, start_path.as_ref(), clock()))
}


/// Loads and validates the first snapshot and returns the files to watch; later changes go through `core_config::reload::reload`, which keeps the old snapshot when the new one is refused.
pub fn open_silence_engine(
    index_path: &Path,
    tenant: &str,
    clock: NowFn,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<(ReloadEngine<SilenceSnapshot>, Vec<PathBuf>), ConfigError> {
    let start = silence_start(index_path, tenant)?;
    let loader = silence_loader(index_path.to_path_buf(), tenant.to_owned(), start.path, clock);
    let engine = open_engine(loader, silence_state, Vec::new(), audit, context)?;
    Ok((engine, start.watch))
}


/// The engine of the running service: the clock is the system clock.
pub fn open_live_silences(
    index_path: &Path,
    tenant: &str,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<(ReloadEngine<SilenceSnapshot>, Vec<PathBuf>), ConfigError> {
    open_silence_engine(index_path, tenant, Utc::now, audit, context)
}


pub fn snapshot_of(engine: &ReloadEngine<SilenceSnapshot>) -> Arc<SilenceSnapshot> {
    current_config(engine)
}
