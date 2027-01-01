use crate::alerting::{Cause, Firing};
use crate::fetch::{FetchError, SeriesData};
use crate::hourly::{Failing, Told};
use crate::query::{MetricQuery, SetQuery};
use crate::quiet::Quiet;
use crate::round::RoundStates;
use crate::service::{Live, PassReport};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;


pub type Timestamp = u64;


pub type Point = (Timestamp, f64);


pub type BucketStats = BTreeMap<u64, crate::baseline::BucketStat>;


pub type Labels = BTreeMap<String, String>;


/// Values listed by label name, as `except` writes them.
pub type LabelValues = BTreeMap<String, Vec<String>>;


/// Why a rule does not watch some sets, by the labels of the alert that says it.
pub type NotWatched = BTreeMap<Labels, BTreeSet<Cause>>;


/// The last alert of each series, by the key of the series.
pub type ToldSeries = BTreeMap<String, Told>;


/// Alerts told in the last hour, by rule id and `host.id`.
pub type HostCounts = BTreeMap<(String, String), usize>;


/// Firings under the limits of the hour, each with the key of its series.
pub type SeriesFirings = Vec<(String, Firing)>;


/// The series asked of the store by their keys, each with its rule id and the latest start an alert of it may have.
pub type AskedSeries = BTreeMap<String, (String, Timestamp)>;


/// What each watched series says of its return, by key.
pub type QuietSeries = BTreeMap<String, Quiet>;


/// The rules that fail at every round, by id.
pub type Failures = BTreeMap<String, Failing>;


pub type QueryParams = Vec<(String, String)>;


pub type FetchResult = Result<SeriesData, FetchError>;


/// The data of each set of a rule with `for_each`, by the values of its labels in their order.
pub type SetSeries = BTreeMap<Vec<String>, SeriesData>;


pub type SetResult = Result<SetSeries, FetchError>;


/// Runs one query over label sets for a round; production wraps `fetch_sets`.
pub type SetFetchFn<'a> = &'a dyn Fn(&SetQuery) -> SetResult;


/// Runs one query for a round; production wraps `fetch_points`, tests answer from a script.
pub type FetchFn<'a> = &'a dyn Fn(&MetricQuery) -> FetchResult;


pub type ElapsedFn<'a> = dyn Fn() -> Duration + 'a;


/// The wall clock in seconds, one reading per round.
pub type NowFn<'a> = dyn Fn() -> Timestamp + 'a;


pub type PassFuture = Pin<Box<dyn Future<Output = PassReport>>>;


/// Runs one pass over every tenant for a snapshot at a reading of the clock.
pub type PassFn<'a> = dyn FnMut(Live, Timestamp) -> PassFuture + 'a;


/// The `round_seconds` a reload of the rules is checked against.
pub type PauseFn = dyn Fn() -> u64 + Send + Sync;


/// The sleep between two rounds.
pub type WaitFn<'a> = dyn Fn(Duration) -> Pin<Box<dyn Future<Output = ()>>> + 'a;


pub type LiveFn<'a> = dyn Fn() -> Live + 'a;


/// One `RoundStates` per tenant name, never shared between tenants.
pub type TenantStates = BTreeMap<String, RoundStates>;


/// The one start read of the settings file; production passes `load_settings`.
pub type StartRead = fn(&std::path::Path) -> Result<crate::service::ServiceSettings, core_config::error::ConfigError>;


pub type InterruptWait = Pin<Box<dyn Future<Output = io::Result<()>>>>;


/// Stops one reload source (the file watch or the signal thread) and waits for it to end.
pub type Stopper = Box<dyn FnOnce() + Send>;


/// The SIGHUP streams, one per reload engine, registered first in `main`.
#[cfg(unix)]
pub struct ReloadStreams {
    pub settings: signal_hook::iterator::Signals,
    pub rules: signal_hook::iterator::Signals,
}


#[cfg(not(unix))]
#[derive(Debug)]
pub struct ReloadStreams;


/// The thread spawn of the reload threads, injected so a test refuses it.
#[cfg(unix)]
pub type ReloadSpawn = core_config::types::SpawnFn;


#[cfg(not(unix))]
pub type ReloadSpawn = ();


/// What the reload threads start from: the SIGHUP streams and the spawn that runs their threads.
pub struct ReloadStart {
    pub streams: ReloadStreams,
    pub spawn: ReloadSpawn,
}


/// The pauses a wait double was asked for, shared with the test that reads them.
pub type Waits = Arc<Mutex<Vec<Duration>>>;
