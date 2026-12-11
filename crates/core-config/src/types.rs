use crate::error::ConfigError;
use crate::plan::Change;
use crate::secret::SecretRef;
use core_audit::error::AuditError;
use core_audit::model::{NewEntry, Record};
use notify::RecommendedWatcher;
use notify_debouncer_full::{Debouncer, RecommendedCache};
use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsStr;
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, OnceLock};
use std::thread::{JoinHandle, ThreadId};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::oneshot::Receiver;


pub type SecretMap = BTreeMap<String, SecretRef>;


pub type SettingsMap = BTreeMap<String, String>;


pub type ConfigState = BTreeMap<String, String>;


pub type Plan = Vec<Change>;


/// Resolves when the process is told to stop; production waits for `SIGTERM` or `SIGINT`.
pub type InterruptWait = Pin<Box<dyn Future<Output = ()> + Send>>;


pub type BoxError = Box<dyn Error + Send + Sync>;


pub type ApplierFn<'a> = dyn FnMut(&Change) -> Result<(), BoxError> + 'a;


pub type ReaderFn<'a> = dyn FnMut() -> Result<ConfigState, BoxError> + 'a;


pub type AuditFn<'a> = dyn FnMut(NewEntry) -> Result<Record, AuditError> + 'a;


pub type LoaderFn<Config> = dyn Fn() -> Result<Config, ConfigError> + Send + Sync;


pub type StateFn<Config> = fn(&Config) -> ConfigState;


pub type SharedAuditFn = dyn Fn(NewEntry) -> Result<Record, AuditError> + Send + Sync;


pub type ValidateFn<Config> = dyn Fn(&Config) -> Result<(), BoxError> + Send + Sync;


pub type ApplySectionFn<Config> = dyn Fn(&Config) + Send + Sync;


pub type NameEqFn = fn(&OsStr, &OsStr) -> bool;


pub type PathCheckFn = fn(&Path) -> Result<(), crate::error::WatchError>;


/// The device and inode of a file.
#[cfg(unix)]
pub type FileIdentity = (u64, u64);


/// The metadata of an opened heartbeat handle, injected so that a failing inspection can be tested.
#[cfg(unix)]
pub type InspectFn = fn(&std::fs::File) -> std::io::Result<std::fs::Metadata>;


/// The unlink of a stale heartbeat below its held parent, injected so that a failing unlink can be tested.
#[cfg(unix)]
pub type UnlinkFn = fn(&std::os::fd::OwnedFd, &std::ffi::OsStr) -> rustix::io::Result<()>;


/// The body of the reload thread.
#[cfg(unix)]
pub type ReloadBody = Box<dyn FnOnce() + Send + 'static>;


/// The spawn of the reload thread, injected so that a refused spawn can be tested.
#[cfg(unix)]
pub type SpawnFn = fn(ReloadBody) -> std::io::Result<std::thread::JoinHandle<()>>;


/// The spawn of a named job thread, injected so that a refused spawn can be tested.
pub type JobSpawnFn = fn(&'static str, Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>>;


/// Reads the available parallelism, injected so that a failing read can be tested.
pub type ParallelismFn = fn() -> io::Result<std::num::NonZeroUsize>;


/// What the build thread sends: the runtime or the build error.
pub type BuildOutcome = io::Result<Runtime>;


/// Builds the multi-thread runtime with this many workers, injected so that a failing or panicking build can be tested.
pub type RuntimeBuildFn = fn(usize) -> BuildOutcome;


/// Waits for the build thread's answer for at most the deadline, injected so that a timeout can be tested.
pub type RuntimeWaitFn = fn(&std::sync::mpsc::Receiver<BuildOutcome>, Duration) -> Result<BuildOutcome, RecvTimeoutError>;


/// A stop that reports whether everything it stopped was joined.
pub type StopBody = Box<dyn FnOnce() -> bool + Send>;


/// Where the stop result comes from: already computed inline, or sent by the stop thread.
pub enum Handover {
    Inline(bool),
    Pending(Receiver<bool>),
}


/// A running file watch; dropping it only sets the stop flag and never blocks, `stop_watcher` is the call that joins the event thread.
pub struct WatchGuard {
    pub debouncer: Option<Debouncer<RecommendedWatcher, RecommendedCache>>,
    pub event_thread: Arc<OnceLock<ThreadId>>,
}


impl Drop for WatchGuard {
    fn drop(&mut self) {
        drop(self.debouncer.take());
    }
}
