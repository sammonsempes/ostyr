//! Type aliases.

use crate::error::StoreError;
use crate::model::{AssetFindings, TenantFindings, TenantMachines, UnmatchedReason};
use core_pg::scope::TenantScope;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;


pub type UnmatchedCounts = BTreeMap<UnmatchedReason, usize>;


pub type CursorSplit = for<'a> fn(&'a str) -> Result<Vec<&'a str>, StoreError>;


pub type ListFuture = Pin<Box<dyn Future<Output = Result<TenantFindings, StoreError>> + Send>>;


pub type AssetFuture = Pin<Box<dyn Future<Output = Result<AssetFindings, StoreError>> + Send>>;


pub type MachinesFuture = Pin<Box<dyn Future<Output = Result<TenantMachines, StoreError>> + Send>>;


pub type ListFn = Arc<dyn Fn(TenantScope, Option<Vec<String>>, usize) -> ListFuture + Send + Sync>;


pub type AssetFn = Arc<dyn Fn(TenantScope, String) -> AssetFuture + Send + Sync>;


pub type MachinesFn = Arc<dyn Fn(TenantScope) -> MachinesFuture + Send + Sync>;


/// Resolves when the process is told to stop; production waits for `SIGTERM` or `SIGINT`.
pub type InterruptWait = core_config::types::InterruptWait;


/// The sleep between two rounds.
pub type WaitFn<'a> = dyn Fn(std::time::Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> + 'a;


/// The wall clock in microseconds since the Unix epoch, one reading per round.
pub type NowFn<'a> = dyn Fn() -> u64 + 'a;


/// The one start read of the settings file; production passes `load_settings`.
pub type StartRead = fn(&std::path::Path) -> Result<crate::service::ServiceSettings, core_config::error::ConfigError>;


/// Ecosystem, package, record id and installed version: the stored key of a finding within one asset and the version its one row holds.
pub type FindingKey = (String, String, String, String);


/// The settings check of one round, given the reader's limit pairs.
pub type ProfileFn<'a> = dyn Fn(&[(&'static str, String)]) -> Result<(), crate::error::SourceError> + 'a;


/// One statement to the event store: the reply body, at most `Call.max_body_bytes` plus one byte.
pub type SendFn<'a> = dyn Fn(&crate::source::Call) -> Result<Vec<u8>, crate::error::SourceError> + 'a;


/// What the signal thread runs for each received signal.
pub type SignalHandler = Box<dyn Fn(std::os::raw::c_int) + Send>;


/// Per reason, how many devices it kept unscanned (or whose newest run it passed over) and the first of them.
pub type GapCounts = BTreeMap<String, (usize, String)>;


/// The stop flag of the service, read by a blocking read between two calls.
pub type StopProbe = tokio::sync::watch::Receiver<bool>;


/// One round's read of the ClickHouse inventory, run on a blocking task: the reader settings file, the tenant, the clock in seconds, the window of the summaries in seconds and the stop probe.
pub type InventoryRead = fn(std::path::PathBuf, String, i64, i64, StopProbe) -> Result<crate::source::Scan, crate::error::SourceError>;


/// Called after each asset the store accepted: touches the heartbeat when one is due.
pub type Pulse<'a> = dyn Fn() + 'a;


/// The archive as a stream: capped, hashed as it is delivered, buffered.
pub type FeedStream<'a> = std::io::BufReader<crate::model::Hashed<std::io::Take<&'a mut dyn std::io::Read>>>;


/// An entry's inflated bytes, the compressed bytes it occupied and the record that followed its data descriptor, if it had one.
pub type EntryContent = (Vec<u8>, u64, Option<[u8; crate::limits::MAGIC_BYTES]>);


/// What an OSV load was built from: the archive path and the feed settings.
pub type FeedKey = (std::path::PathBuf, crate::model::FeedSettings);


/// Whether an archive must be read again: its held set, its settings and the round's fleet.
pub type DueFn = fn(Option<&crate::service::ArchiveSet>, &crate::service::FeedSource, &crate::model::FleetNames) -> bool;


/// Package name to the ecosystems it is held under.
pub type NameIndex = BTreeMap<String, std::collections::BTreeSet<String>>;
