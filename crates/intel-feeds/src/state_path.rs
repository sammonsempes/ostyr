//! The rules of `retro_state_file`: `write_end` renames over it, so it is never a file the service reads or writes, by its text nor by its identity.

use crate::config::FeedsFile;
use crate::heartbeat::guarded_of;
use crate::sample::bounded_text;
use crate::serve::ServiceSettings;
use core_config::heartbeat::{check_heartbeat_path, identity_of};
use core_config::types::FileIdentity;
use core_pg::settings::PgSettings;
use std::path::{Path, PathBuf};
use tracing::warn;


pub const UNREADABLE_STATE: &str = "cannot be inspected";


pub const SHARED_STATE: &str = "is the same file as another file of the service";


/// The files of the service beside its settings: the guarded ones, the heartbeat file and every feed path as the service opens it, joined on the directory of the feeds file.
pub fn state_others(settings: &ServiceSettings, settings_file: &Path, config: &FeedsFile) -> Vec<PathBuf> {
    let base = settings.feeds_file.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    let guarded = guarded_of(settings_file, &settings.audit_file, &settings.feeds_file, config);
    let feeds = config.feeds.iter().map(|feed| base.join(&feed.path));
    guarded.files.into_iter().chain(settings.heartbeat_file.clone()).chain(feeds).collect()
}


/// The files the PostgreSQL settings name.
pub fn pg_files(settings: &PgSettings) -> Vec<PathBuf> {
    [&settings.password_file, &settings.ca_file].map(PathBuf::from).to_vec()
}


/// Whether `other` is the file `own`; a file that cannot be inspected is logged and passed over, so a broken feed stays a failed feed.
pub fn is_same_file(other: &Path, own: FileIdentity) -> bool {
    match identity_of(other) {
        Ok(found) => found == Some(own),
        Err(error) => {
            let (file, reason) = (bounded_text(&other.display().to_string()), error.to_string());
            warn!(file, reason, "not compared with retro_state_file");
            false
        }
    }
}


/// The shared path rules, then the identity of an existing state file: a relative path, a `..`, a linked directory or a hard link hides nothing.
pub fn check_state_path(path: &Path, settings_file: &Path, others: &[PathBuf]) -> Result<(), &'static str> {
    let compared: Vec<&Path> = others.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(path, settings_file, &compared)?;
    let identity = identity_of(path).map_err(|_| UNREADABLE_STATE)?;
    let shared = identity.is_some_and(|own| std::iter::once(settings_file).chain(compared).any(|other| is_same_file(other, own)));
    if shared {
        Err(SHARED_STATE)
    } else {
        Ok(())
    }
}
