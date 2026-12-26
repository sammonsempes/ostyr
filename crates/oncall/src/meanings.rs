//! The table of the words of the alerts beside the settings of the service: a refused one never stops the service nor holds back an alert.

use alert_meanings::load::{parse_meanings, read_meanings};
use alert_meanings::model::Meanings;
use core_audit::model::Outcome;
use core_config::error::ConfigError;
use core_config::reload::{reload_entry, ReloadContext, ReloadEngine};
use core_config::types::{SharedAuditFn, WatchGuard};
use core_config::watch::watch_files;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, warn};


/// The checked table and the digest of the bytes it was parsed from: the path alone would hide a new content from the reload. The default is no table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedMeanings {
    pub table: Meanings,
    pub sha256: String,
}


/// The watch of the folder of the table that the settings name now.
#[derive(Default)]
pub struct MeaningsWatch {
    pub path: Option<PathBuf>,
    pub guard: Option<WatchGuard>,
}


pub fn load_table(path: &Path) -> Result<LoadedMeanings, ConfigError> {
    let text = read_meanings(path)?;
    let table = parse_meanings(&text, &path.display().to_string())?;
    Ok(LoadedMeanings {
        table,
        sha256: format!("{:x}", Sha256::digest(text.as_bytes())),
    })
}


/// One warning and one audit line name the file that was refused.
pub fn tell_refused(path: &Path, refusal: &ConfigError, audit: &SharedAuditFn, context: &ReloadContext) {
    let reason = refusal.to_string();
    warn!("the table of the words is refused, the one before is kept: {reason}");
    let about = ReloadContext {
        target: path.display().to_string(),
        ..context.clone()
    };
    if let Err(failure) = audit(reload_entry(
        &about,
        Outcome::Denied,
        [("result", "refused".to_owned()), ("reason", reason)],
    )) {
        error!("the refused table of the words could not be audited: {failure}");
    }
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


/// Follows the path of the settings, which is live too; a folder that cannot be watched is a warning, and a signal still reads the table again.
pub fn follow_table<Config: Send + Sync + 'static>(
    engine: &Arc<ReloadEngine<Config>>,
    path: Option<&Path>,
    watch: &mut MeaningsWatch,
    debounce: Duration,
) {
    if watch.path.as_deref() != path {
        watch.guard = path.and_then(|file| {
            watch_files(Arc::clone(engine), &[file.to_path_buf()], debounce)
                .inspect_err(|failure| warn!("the table of the words cannot be watched: {failure}"))
                .ok()
        });
        watch.path = path.map(Path::to_path_buf);
    }
}
