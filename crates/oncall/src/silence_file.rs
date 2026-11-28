use crate::api::{FIRST_YEAR, LAST_YEAR};
use crate::error::OncallError;
use crate::limits::{MAX_FILE_BYTES, MAX_NAME_LEN, MAX_PATH_LEN, MAX_SILENCE_START_SECONDS, MAX_SILENCE_TENANTS, MAX_TEXT_LEN};
use crate::model::{MatchKind, Silence, SilenceFile, SilenceIndex, SilenceSnapshot, TenantSilences};
use crate::silence::compile_regex;
use crate::store::valid_text;
use crate::types::NowFn;
use crate::validate::{check_between, validate_silences};
use chrono::{DateTime, Datelike, Duration, Utc};
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_bytes_capped};
use core_config::reload::{current_config, open_engine, ReloadContext, ReloadEngine};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::tenant_scope;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};


pub const SILENCE_SECTION: &str = "oncall-silences";


/// A regex matcher that matches every one of these values is a wildcard: a silence made only of wildcards would mute every alert.
pub const WILDCARD_PROBES: [&str; 5] = ["a", "Z", "0", "-", "."];


/// The index: one absolute path per tenant, distinct, at most `MAX_SILENCE_TENANTS` entries, tenant names in core-pg's grammar.
pub fn validate_index(index: &SilenceIndex) -> Result<(), OncallError> {
    check_between("silence tenants", index.tenants.len() as u64, 0, MAX_SILENCE_TENANTS)?;
    index.tenants.iter().try_for_each(|(tenant, path)| {
        tenant_scope(tenant).map_err(|_invalid| OncallError::InvalidSetting { field: "silence tenant" })?;
        check_between("silence path", path.chars().count() as u64, 1, MAX_PATH_LEN)?;
        if Path::new(path).is_absolute() {
            Ok(())
        } else {
            Err(OncallError::InvalidSetting { field: "silence path" })
        }
    })?;
    let distinct: BTreeSet<&String> = index.tenants.values().collect();
    if distinct.len() == index.tenants.len() {
        Ok(())
    } else {
        Err(OncallError::InvalidSetting {
            field: "silence path shared by tenants",
        })
    }
}


/// True when every matcher is a regex that matches all the probes (`.*`, `.+`, `(.*)`, `[\s\S]+`): the silence would mute every alert carrying the labels.
pub fn matches_everything(silence: &Silence) -> bool {
    silence.matchers.iter().all(|matcher| {
        matches!(matcher.kind, MatchKind::Regex)
            && compile_regex(&matcher.value).is_ok_and(|regex| WILDCARD_PROBES.iter().all(|probe| regex.is_match(probe)))
    })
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


/// A listed silence: the shape rules of `validate_silence`, ASCII text, years 0 to 9999, a start at most `MAX_SILENCE_START_SECONDS` ahead, not a wildcard.
pub fn validate_listed(silence: &Silence, now: DateTime<Utc>) -> Result<(), OncallError> {
    check_ascii("silence name", &silence.name, MAX_NAME_LEN)?;
    check_ascii("silence author", &silence.author, MAX_NAME_LEN)?;
    check_ascii("silence reason", &silence.reason, MAX_TEXT_LEN)?;
    check_year(silence.starts_at)?;
    check_year(silence.expires_at)?;
    let horizon = now
        .checked_add_signed(Duration::seconds(MAX_SILENCE_START_SECONDS))
        .ok_or(OncallError::InvalidSetting { field: "silence start" })?;
    if silence.starts_at > horizon {
        Err(OncallError::InvalidSetting { field: "silence start" })
    } else if matches_everything(silence) {
        Err(OncallError::InvalidSetting {
            field: "silence matches every alert",
        })
    } else {
        Ok(())
    }
}


pub fn parse_listed(text: &str, file: &str, now: DateTime<Utc>) -> Result<Vec<Silence>, OncallError> {
    let parsed: SilenceFile = parse_document(text, file)?;
    validate_silences(&parsed)?;
    parsed.silences.iter().try_for_each(|silence| validate_listed(silence, now))?;
    Ok(parsed.silences)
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


/// The text and the SHA-256 (hex) of the very bytes it was decoded from.
pub fn read_utf8(path: &Path) -> Result<(String, String), ConfigError> {
    let bytes = read_bytes_capped(path, MAX_FILE_BYTES)?;
    let version = format!("{:x}", Sha256::digest(&bytes));
    let text = String::from_utf8(bytes).map_err(|error| ConfigError::NotUtf8 {
        file: path.display().to_string(),
        valid_up_to: error.utf8_error().valid_up_to(),
    })?;
    Ok((text, version))
}


pub fn read_index(path: &Path) -> Result<SilenceIndex, ConfigError> {
    let file = path.display().to_string();
    let (text, _version) = read_utf8(path)?;
    let index: SilenceIndex = parse_document(&text, &file)?;
    validate_index(&index).map_err(|error| config_error(&file, error))?;
    Ok(index)
}


pub fn load_tenant(path: &str, now: DateTime<Utc>) -> Result<TenantSilences, ConfigError> {
    let (text, version) = read_utf8(Path::new(path))?;
    let silences = parse_listed(&text, path, now).map_err(|error| config_error(path, error))?;
    Ok(TenantSilences { version, silences })
}


pub fn load_snapshot(index_path: &Path, now: DateTime<Utc>) -> Result<SilenceSnapshot, ConfigError> {
    let index = read_index(index_path)?;
    let tenants = index
        .tenants
        .iter()
        .map(|(tenant, path)| load_tenant(path, now).map(|loaded| (tenant.clone(), loaded)))
        .collect::<Result<BTreeMap<_, _>, ConfigError>>()?;
    Ok(SilenceSnapshot { tenants })
}


/// The files to watch: the index and every silence file it names now.
pub fn watch_list(index_path: &Path) -> Result<Vec<PathBuf>, ConfigError> {
    let index = read_index(index_path)?;
    Ok(std::iter::once(index_path.to_path_buf())
        .chain(index.tenants.values().map(PathBuf::from))
        .collect())
}


pub fn silence_state(snapshot: &SilenceSnapshot) -> ConfigState {
    snapshot
        .tenants
        .iter()
        .map(|(tenant, loaded)| {
            (
                format!("silences.{tenant}"),
                format!("{} silences, version {}", loaded.silences.len(), loaded.version),
            )
        })
        .collect()
}


pub fn silence_loader(index_path: PathBuf, clock: NowFn) -> Box<LoaderFn<SilenceSnapshot>> {
    Box::new(move || load_snapshot(&index_path, clock()))
}


/// Loads and validates the first snapshot; later changes go through `core_config::reload::reload`, which keeps the old snapshot when the new one is refused.
pub fn open_silence_engine(
    index_path: &Path,
    clock: NowFn,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<SilenceSnapshot>, ConfigError> {
    open_engine(silence_loader(index_path.to_path_buf(), clock), silence_state, Vec::new(), audit, context)
}


/// The engine of the running service: the clock is the system clock.
pub fn open_live_silences(
    index_path: &Path,
    audit: Box<SharedAuditFn>,
    context: ReloadContext,
) -> Result<ReloadEngine<SilenceSnapshot>, ConfigError> {
    open_silence_engine(index_path, Utc::now, audit, context)
}


pub fn snapshot_of(engine: &ReloadEngine<SilenceSnapshot>) -> std::sync::Arc<SilenceSnapshot> {
    current_config(engine)
}
