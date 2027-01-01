//! The last finished period end of every report, kept in one file replaced atomically.

use crate::error::StateError;
use crate::types::StateMap;
use core_config::error::ConfigError;
use core_config::load::load_file;
use std::io::{ErrorKind, Write};
use std::path::Path;
use tempfile::NamedTempFile;


/// A missing file is an empty state (first start); any other failure stops the start.
pub fn read_state(path: &Path) -> Result<StateMap, StateError> {
    match load_file::<StateMap>(path) {
        Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Ok(StateMap::new()),
        other => Ok(other?),
    }
}


/// Written to a temporary file in the same directory, synced, then renamed over the old state.
pub fn write_state(path: &Path, state: &StateMap) -> Result<(), StateError> {
    let directory = path.parent().ok_or(StateError::NoParent)?;
    let mut temporary = NamedTempFile::new_in(directory)?;
    temporary.write_all(&serde_json::to_vec(state)?)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|failure| failure.error)?;
    Ok(())
}
