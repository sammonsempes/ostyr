use crate::error::HistoryError;
use crate::history::LookupResult;
use crate::row::Converted;
use crate::serve::KnownDevices;
use crate::sources::Allowlist;
use core_config::reload::ReloadEngine;
use core_pg::scope::TenantScope;
use siem_ingest::error::NatsError;
use siem_ingest::model::{SessionTarget, Wiring};
use siem_ingest::settings::IngestSettings;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;


pub type MalformedCounts = BTreeMap<String, u64>;


pub type LeaseKey = (i64, i64, String, String, u32);


pub type SeenLeases = BTreeSet<LeaseKey>;


pub type FileIdentity = (u64, u64);


pub type PauseFn = fn(Duration);


pub type Label = (String, String);


pub type LookupFuture = Pin<Box<dyn Future<Output = Result<LookupResult, HistoryError>> + Send>>;


pub type AtLookupFn = Arc<dyn Fn(TenantScope, String, i64) -> LookupFuture + Send + Sync>;


pub type MacLookupFn = Arc<dyn Fn(TenantScope, String, i64, i64) -> LookupFuture + Send + Sync>;


pub type InterruptWait = Pin<Box<dyn Future<Output = std::io::Result<()>>>>;


pub type WaitFn = fn(Duration) -> Pin<Box<dyn Future<Output = ()>>>;


pub type LeaseRef<'a> = (&'a str, &'a Converted);


/// Stops one reload source (a file watch or a signal thread) and answers whether it ended cleanly.
pub type Stopper = Box<dyn FnOnce() -> bool + Send>;


/// The spawn of a reload thread, injected so that a refusal can be tested.
#[cfg(unix)]
pub type ReloadSpawn = core_config::types::SpawnFn;


#[cfg(not(unix))]
pub type ReloadSpawn = ();


/// An address and the number of leading bits that make the network.
pub type Prefix = (std::net::IpAddr, u8);


/// Builds the bus link of the `nats` mode: production passes siem-ingest's lazily opened session, a test a stand-in.
pub type LinkFn = fn(Arc<ReloadEngine<IngestSettings>>, SessionTarget) -> Result<Wiring, NatsError>;


/// The tenant, its known devices, the allowlist snapshot the checks used and the clock (Unix seconds) of one commit.
pub type Commit<'a> = (&'a TenantScope, &'a KnownDevices, &'a Allowlist, i64);
