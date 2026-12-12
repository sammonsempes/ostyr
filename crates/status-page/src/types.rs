use crate::error::{StateFault, StoreError};
use crate::model::{PageSettings, PageState, StateFetcher};
use crate::store_model::{IncidentRef, NewIncident, PublishedRead};
use arc_swap::ArcSwap;
use core_pg::scope::TenantScope;
use metric_alerts::fetch::SeriesData;
use metric_alerts::query::MetricQuery;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_stream::Stream;


pub type SharedSettings = Arc<ArcSwap<PageSettings>>;


/// Open connections per source key; an entry exists only while it holds one, so the table never outgrows `max_connections`.
pub type SourceConnections = Arc<Mutex<HashMap<IpAddr, usize>>>;


pub type SharedState = Arc<PageState>;


pub type BoxError = Box<dyn Error + Send + Sync>;


/// Reads the limiter clock in milliseconds; production passes `system_millis`.
pub type NowFn = dyn Fn() -> u64 + Send + Sync;


pub type IncomingConnections = Pin<Box<dyn Stream<Item = io::Result<TcpStream>> + Send>>;


pub type InterruptWait = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;


pub type SignalsFn = fn() -> io::Result<InterruptWait>;


/// Builds the multi-thread runtime of the service for a worker count; production passes the core-config checked helper.
pub type RuntimeFn = fn(usize) -> io::Result<tokio::runtime::Runtime>;


pub type ShutdownSignal = Pin<Box<dyn Future<Output = ()> + Send>>;


pub type ReadFuture = Pin<Box<dyn Future<Output = Result<PublishedRead, StoreError>> + Send>>;


/// Reads the published incidents of the tenant scope on the declared services it is given; production connects to PostgreSQL, tests answer from memory.
pub type IncidentReadFn = Box<dyn Fn(TenantScope, Vec<String>) -> ReadFuture + Send + Sync>;


/// One state query with the longest time it may take.
pub type StateFetch = Box<dyn Fn(&MetricQuery, Duration) -> Result<SeriesData, StateFault> + Send>;


/// Time spent since the round's reader started.
pub type RoundClock = Box<dyn Fn() -> Duration + Send>;


/// Opens the check store for one round (settings read afresh); production is `connect_checks`, tests answer from memory.
pub type StateConnectFn = Arc<dyn Fn() -> Result<StateFetcher, StateFault> + Send + Sync>;


pub type Row = Vec<crate::store_model::Cell>;


/// Samples (newest first) per (check, location).
pub type Series<'a> = BTreeMap<(&'a str, &'a str), Vec<(i64, bool)>>;


pub type WriteFuture = Pin<Box<dyn Future<Output = Result<IncidentRef, StoreError>> + Send>>;


pub type CreateFn = Arc<dyn Fn(TenantScope, NewIncident) -> WriteFuture + Send + Sync>;


/// Scope, incident with the version the caller read, `at`, message, internal note.
pub type UpdateFn = Arc<dyn Fn(TenantScope, IncidentRef, i64, String, String) -> WriteFuture + Send + Sync>;


pub type ResolveFn = Arc<dyn Fn(TenantScope, IncidentRef, i64) -> WriteFuture + Send + Sync>;


/// Epoch seconds now; production passes `backend::now_seconds`.
pub type ClockFn = fn() -> i64;


/// A refusal ready to send, boxed so that a `Result` carrying it stays small.
pub type Refused = Box<axum::response::Response>;
