//! The table of the words of the alerts beside the settings: a refused one never stops the service and never hides an alert.

use alert_meanings::load::{parse_meanings, read_meanings};
use alert_meanings::model::Meanings;
use core_audit::model::Outcome;
use core_config::error::ConfigError;
use core_config::reload::{reload_entry, ReloadContext};
use core_config::types::SharedAuditFn;
use sha2::{Digest, Sha256};
use std::path::Path;
use tracing::{error, warn};


/// The checked table and the digest of the bytes it was parsed from: the path alone would hide a new content from the reload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedMeanings {
    pub table: Meanings,
    pub sha256: String,
}


pub fn load_table(path: &Path) -> Result<LoadedMeanings, ConfigError> {
    let text = read_meanings(path)?;
    let table = parse_meanings(&text, &path.display().to_string())?;
    Ok(LoadedMeanings {
        table,
        sha256: format!("{:x}", Sha256::digest(text.as_bytes())),
    })
}


/// One audit line names a file beside the settings that was refused.
pub fn audit_refused(path: &Path, reason: String, audit: &SharedAuditFn, context: &ReloadContext) {
    let about = ReloadContext {
        target: path.display().to_string(),
        ..context.clone()
    };
    if let Err(failure) = audit(reload_entry(
        &about,
        Outcome::Denied,
        [("result", "refused".to_owned()), ("reason", reason)],
    )) {
        error!("a refused file beside the settings could not be audited: {failure}");
    }
}


/// One warning and one audit line name the table that was refused.
pub fn tell_refused(path: &Path, refusal: &ConfigError, audit: &SharedAuditFn, context: &ReloadContext) {
    let reason = refusal.to_string();
    warn!("the table of the words is refused, the one before is kept: {reason}");
    audit_refused(path, reason, audit, context);
}


/// The table of this load: none without a path, the one before when the file is refused.
pub fn next_table(path: Option<&Path>, before: &LoadedMeanings, audit: &SharedAuditFn, context: &ReloadContext) -> LoadedMeanings {
    path.map_or_else(LoadedMeanings::default, |file| {
        load_table(file).unwrap_or_else(|refusal| {
            tell_refused(file, &refusal, audit, context);
            before.clone()
        })
    })
}
