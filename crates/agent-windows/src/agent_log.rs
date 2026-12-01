//! The service log: a capped `agent.log` in the judged state directory, one previous generation, one marker line at the cap.

use crate::serve::{JudgedDirectory, ServeError};
use crate::settings::{check_entries, EntryCheck};
use crate::types::{LogCloneFn, LogLengthFn, SharedGauge};
use agent_channel::spool::suffixed;
use agent_channel::types::EntriesJudge;
use std::fs::{rename, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;


pub const AGENT_LOG: &str = "agent.log";


pub const PREVIOUS_SUFFIX: &str = ".1";


pub const MAX_LOG_BYTES: u64 = 8_388_608;


pub const CAP_MARKER: &str = "agent.log reached its size cap, logging stopped until the service restarts\n";


pub const LOG_FILE_COUNT: usize = 2;


/// What the writer counts: whether the cap marker was taken, and how many events the log lost to a failed write (a service has no stderr to show them on).
#[derive(Debug, Default)]
pub struct LogGauge {
    pub marked: AtomicBool,
    pub lost: AtomicU64,
}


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


/// The log file as one event's writer: a failed write is counted, so a service whose stderr is null still shows it (a counter, never silent).
#[derive(Debug)]
pub struct CountedFile {
    pub file: File,
    pub gauge: SharedGauge,
}


impl Write for CountedFile {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.file.write(buffer);
        if written.is_err() {
            self.gauge.lost.fetch_add(1, Ordering::SeqCst);
        }
        written
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}


/// A writer that fails every write: the formatter reports it and the loss is counted, so a lost line is never silent.
pub fn failing_writer(gauge: &LogGauge) -> Box<dyn Write> {
    gauge.lost.fetch_add(1, Ordering::SeqCst);
    Box::new(<&mut [u8]>::default())
}


pub fn discarding_writer() -> Box<dyn Write> {
    Box::new(std::io::sink())
}


/// At the cap: the first caller writes the marker line (a failed marker is a counted loss), every later event goes nowhere.
pub fn capped_writer(file: &File, gauge: &SharedGauge, ops: LogOps) -> Box<dyn Write> {
    if gauge.marked.swap(true, Ordering::SeqCst) {
        discarding_writer()
    } else {
        (ops.clone_of)(file).map_or_else(
            |_| failing_writer(gauge),
            |mut handle| {
                handle
                    .write_all(CAP_MARKER.as_bytes())
                    .map_or_else(|_| failing_writer(gauge), |()| discarding_writer())
            },
        )
    }
}


pub fn file_writer(file: &File, gauge: &SharedGauge, ops: LogOps) -> Box<dyn Write> {
    (ops.clone_of)(file).map_or_else(
        |_| failing_writer(gauge),
        |handle| {
            Box::new(CountedFile {
                file: handle,
                gauge: Arc::clone(gauge),
            }) as Box<dyn Write>
        },
    )
}


/// The writer for one event: a handle on the file below `cap`, the marker once and then a sink at it.
pub fn log_writer(file: &File, cap: u64, gauge: &SharedGauge, ops: LogOps) -> Box<dyn Write> {
    match (ops.length_of)(file) {
        Ok(length) if length < cap => file_writer(file, gauge, ops),
        Ok(_) => capped_writer(file, gauge, ops),
        Err(_) => failing_writer(gauge),
    }
}


/// Judges the two log entries in the judged directory (an argument, so the log cannot precede its judgement), opens it and installs the subscriber.
pub fn install_agent_log(state: &JudgedDirectory, judge: EntriesJudge, cap: u64) -> Result<SharedGauge, ServeError> {
    let check = EntryCheck {
        judge,
        paths: log_paths(&state.path).to_vec(),
    };
    check_entries(&check).map_err(|error| ServeError::LogRefused(Box::new(error)))?;
    let file =
        open_rotated(&agent_log_path(&state.path), &previous_log_path(&state.path), cap).map_err(|error| ServeError::LogRefused(Box::new(error)))?;
    let gauge = SharedGauge::default();
    let writer_gauge = Arc::clone(&gauge);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || log_writer(&file, cap, &writer_gauge, PRODUCTION_OPS))
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .map(|()| gauge)
        .map_err(|error| ServeError::LogRefused(Box::new(error)))
}
