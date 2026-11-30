use crate::config::{default_timeout_ms, ClickhouseConfig};
use crate::limits::{MAX_CONFIDENCE, MAX_TIMEOUT_MS, MAX_USER_BYTES};
use crate::model::{IocType, Tlp};
use crate::store::{ioc_table, quote_identifier, StoreError, STAGING_SUFFIX};
use serde::Deserialize;
use siem_ingest::error::SettingsError;
use siem_ingest::settings::check_url;
use std::path::PathBuf;
use thiserror::Error;


/// The export reader's own ClickHouse identity: start-only, never the loader's, and no tenant (the tenant comes from the identity snapshot).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportReader {
    pub url: String,
    pub user: String,
    pub password_file: PathBuf,
    pub ca_file: Option<PathBuf>,
    pub database: String,
    pub table: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}


/// What may leave: nothing above `max_tlp` (`red` is refused), below `min_confidence`, or outside `types` (`None` means every type).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedPolicy {
    #[serde(default)]
    pub max_tlp: Tlp,
    #[serde(default)]
    pub min_confidence: u8,
    #[serde(default)]
    pub types: Option<Vec<IocType>>,
}


/// The export file: the policy reloads live, the reader section is start-only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportFile {
    #[serde(default)]
    pub policy: ServedPolicy,
    pub clickhouse: ExportReader,
}


#[derive(Debug, Error)]
pub enum ExportConfigError {
    #[error("export policy: max_tlp red is never exported")]
    RedCeiling,
    #[error("export policy: minimum confidence above {MAX_CONFIDENCE}")]
    Confidence,
    #[error("export policy: an empty type list exports nothing, leave `types` out for every type")]
    EmptyTypes,
    #[error("export clickhouse.url refused")]
    Url(#[from] SettingsError),
    #[error("export clickhouse identifier refused")]
    Identifier(#[from] StoreError),
    #[error("export clickhouse.user must be 1 to {MAX_USER_BYTES} printable ASCII characters")]
    User,
    #[error("export clickhouse.timeout_ms must be within 1..={MAX_TIMEOUT_MS}")]
    Timeout,
    #[error("export clickhouse.table must not contain the staging marker")]
    StagingName,
    #[error("export clickhouse.user must differ from every loader user: the reader is never a writer")]
    ReaderIsLoader,
}


/// `max_tlp: red` is a typed refusal, never a clamp; the confidence and the type list are bounded.
pub fn validate_served_policy(policy: &ServedPolicy) -> Result<(), ExportConfigError> {
    if policy.max_tlp >= Tlp::Red {
        Err(ExportConfigError::RedCeiling)
    } else if policy.min_confidence > MAX_CONFIDENCE {
        Err(ExportConfigError::Confidence)
    } else if policy.types.as_ref().is_some_and(Vec::is_empty) {
        Err(ExportConfigError::EmptyTypes)
    } else {
        Ok(())
    }
}


/// URL by siem-ingest's rule, identifiers quoted by the store, user and timeout bounded, and the user none of the named loader users.
pub fn validate_export_reader(reader: &ExportReader, loader_users: &[&str]) -> Result<(), ExportConfigError> {
    check_url(&reader.url)?;
    quote_identifier(&reader.database)?;
    ioc_table(&reader.database, &reader.table)?;
    let user_ok = !reader.user.is_empty() && reader.user.len() <= MAX_USER_BYTES && reader.user.chars().all(|character| character.is_ascii_graphic());
    if reader.table.contains(STAGING_SUFFIX) {
        Err(ExportConfigError::StagingName)
    } else if !user_ok {
        Err(ExportConfigError::User)
    } else if reader.timeout_ms == 0 || reader.timeout_ms > MAX_TIMEOUT_MS {
        Err(ExportConfigError::Timeout)
    } else if loader_users.contains(&reader.user.as_str()) {
        Err(ExportConfigError::ReaderIsLoader)
    } else {
        Ok(())
    }
}


/// The policy then the reader, at the first load and at every reload.
pub fn validate_export_file(file: &ExportFile, loader_users: &[&str]) -> Result<(), ExportConfigError> {
    validate_served_policy(&file.policy)?;
    validate_export_reader(&file.clickhouse, loader_users)
}


/// The reader as the shared ClickHouse helpers take it: they use the URL, user, CA and deadline only.
pub fn as_clickhouse(reader: &ExportReader) -> ClickhouseConfig {
    ClickhouseConfig {
        url: reader.url.clone(),
        user: reader.user.clone(),
        password_file: reader.password_file.clone(),
        ca_file: reader.ca_file.clone(),
        database: reader.database.clone(),
        table: reader.table.clone(),
        dictionary: String::new(),
        dictionary_user: String::new(),
        dictionary_port: 0,
        timeout_ms: reader.timeout_ms,
        tenant: String::new(),
    }
}
