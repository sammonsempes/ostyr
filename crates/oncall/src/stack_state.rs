//! The state file of the stack watch, on the tmpfs of the host: it lives as long as the uptime its times are in.

use crate::error::StackError;
use crate::limits::{MAX_ENDS, MAX_STATE_BYTES, MAX_STATE_RECORDS};
use crate::stack_model::StackState;
use crate::stack_settings::check_watch;
use core_config::parse::read_bytes_capped;
use std::fs::{remove_file, rename, OpenOptions};
use std::io::{ErrorKind, Result as IoResult, Write};
use std::path::{Path, PathBuf};
use tracing::warn;


#[cfg(unix)]
pub const STATE_MODE: u32 = 0o600;


pub fn load_state(path: &Path) -> Result<StackState, StackError> {
    let bytes = read_bytes_capped(path, MAX_STATE_BYTES)?;
    let state: StackState = serde_json::from_slice(&bytes).map_err(|_refused| StackError::State)?;
    state.accepted.iter().try_for_each(check_watch)?;
    if state.records.len() > MAX_STATE_RECORDS {
        Err(StackError::Records { max: MAX_STATE_RECORDS })
    } else if state.ends.len() > MAX_ENDS {
        Err(StackError::Ends { max: MAX_ENDS })
    } else {
        Ok(state)
    }
}


/// A new state when there is none, and with a warning when the file is refused: the clocks start again.
pub fn read_state(path: &Path) -> StackState {
    load_state(path).unwrap_or_else(|refused| {
        if !matches!(&refused, StackError::Read(source) if source.kind() == ErrorKind::NotFound) {
            warn!(%refused, "the state file is refused, every clock starts again");
        }
        StackState::default()
    })
}


pub fn new_state_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    PathBuf::from(name)
}


#[cfg(unix)]
pub fn private_options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.mode(STATE_MODE);
    options
}


#[cfg(not(unix))]
pub fn private_options() -> OpenOptions {
    OpenOptions::new()
}


pub fn remove_leftover(path: &Path) -> IoResult<()> {
    match remove_file(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        other => other,
    }
}


pub fn replace_state(path: &Path, state: &StackState) -> IoResult<()> {
    let bytes = serde_json::to_vec(state)?;
    let new = new_state_path(path);
    remove_leftover(&new)?;
    private_options().write(true).create_new(true).open(&new)?.write_all(&bytes)?;
    rename(&new, path)
}


pub fn store_state(path: &Path, state: &StackState) -> Result<(), StackError> {
    replace_state(path, state).map_err(StackError::Store)
}
