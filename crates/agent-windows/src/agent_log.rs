//! The service log: a capped `agent.log` in the judged state directory, one previous generation, one marker line at the cap.

use crate::serve::ServeError;
use crate::settings::{check_entries, EntryCheck};
use crate::types::{LogCloneFn, LogLengthFn};
use agent_channel::spool::suffixed;
use agent_channel::types::EntriesJudge;
use std::fs::{rename, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;


pub const AGENT_LOG: &str = "agent.log";


pub const PREVIOUS_SUFFIX: &str = ".1";


pub const MAX_LOG_BYTES: u64 = 8_388_608;


pub const CAP_MARKER: &str = "agent.log reached its size cap, logging stopped until the service restarts\n";


pub const LOG_FILE_COUNT: usize = 2;


/// The two ways the log writer reaches the file; tests inject failing ones.
#[derive(Clone, Copy)]
pub struct LogOps {
    pub length_of: LogLengthFn,
    pub clone_of: LogCloneFn,
}


pub fn file_length(file: &File) -> std::io::Result<u64> {
    file.metadata().map(|metadata| metadata.len())
}


pub fn clone_file(file: &File) -> std::io::Result<File> {
    file.try_clone()
}


pub const PRODUCTION_OPS: LogOps = LogOps {
    length_of: file_length,
    clone_of: clone_file,
};


pub fn agent_log_path(state_dir: &Path) -> PathBuf {
    state_dir.join(AGENT_LOG)
}


pub fn previous_log_path(state_dir: &Path) -> PathBuf {
    suffixed(&agent_log_path(state_dir), PREVIOUS_SUFFIX)
}


/// The log and its previous generation: both are entries the start judges.
pub fn log_paths(state_dir: &Path) -> [PathBuf; LOG_FILE_COUNT] {
    [agent_log_path(state_dir), previous_log_path(state_dir)]
}


pub fn open_append(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}


/// Opens the log for appending; a log at or over `cap` bytes is first renamed over the previous generation.
pub fn open_rotated(path: &Path, previous: &Path, cap: u64) -> std::io::Result<File> {
    let length = open_append(path)?.metadata()?.len();
    if length >= cap {
        rename(path, previous)?;
    }
    open_append(path)
}


/// A writer that fails every write: the formatter reports it, so a lost line is never silent.
pub fn failing_writer() -> Box<dyn Write> {
    Box::new(<&mut [u8]>::default())
}


pub fn discarding_writer() -> Box<dyn Write> {
    Box::new(std::io::sink())
}


/// At the cap: the first caller writes the marker line, every later event goes nowhere.
pub fn capped_writer(file: &File, marked: &AtomicBool, ops: LogOps) -> Box<dyn Write> {
    if marked.swap(true, Ordering::SeqCst) {
        discarding_writer()
    } else {
        (ops.clone_of)(file).map_or_else(
            |_| failing_writer(),
            |mut handle| {
                handle
                    .write_all(CAP_MARKER.as_bytes())
                    .map_or_else(|_| failing_writer(), |()| discarding_writer())
            },
        )
    }
}


pub fn file_writer(file: &File, ops: LogOps) -> Box<dyn Write> {
    (ops.clone_of)(file).map_or_else(|_| failing_writer(), |handle| Box::new(handle) as Box<dyn Write>)
}


/// The writer for one event: a handle on the file below `cap`, the marker once and then a sink at it.
pub fn log_writer(file: &File, cap: u64, marked: &AtomicBool, ops: LogOps) -> Box<dyn Write> {
    match (ops.length_of)(file) {
        Ok(length) if length < cap => file_writer(file, ops),
        Ok(_) => capped_writer(file, marked, ops),
        Err(_) => failing_writer(),
    }
}


/// Judges the two log entries, opens the log (rotating at `cap`) and installs it as the global `tracing` subscriber.
pub fn install_agent_log(state_dir: &Path, judge: EntriesJudge, cap: u64) -> Result<(), ServeError> {
    let check = EntryCheck {
        judge,
        paths: log_paths(state_dir).to_vec(),
    };
    check_entries(&check).map_err(|error| ServeError::LogRefused(Box::new(error)))?;
    let file =
        open_rotated(&agent_log_path(state_dir), &previous_log_path(state_dir), cap).map_err(|error| ServeError::LogRefused(Box::new(error)))?;
    let marked = Arc::new(AtomicBool::new(false));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || log_writer(&file, cap, &marked, PRODUCTION_OPS))
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber).map_err(|error| ServeError::LogRefused(Box::new(error)))
}
