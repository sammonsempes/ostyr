use crate::error::ConfigError;
use crate::plan::Change;
use crate::secret::SecretRef;
use core_audit::error::AuditError;
use core_audit::model::{NewEntry, Record};
use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsStr;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;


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
