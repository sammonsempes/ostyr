use crate::agent_writer::{CmdbJob, Held, WriteFailure, WriteReport};
use crate::cardinality::CardinalityState;
use crate::insert::{Batch, InsertError};
use crate::model::{DropReason, Limits, Outcome};
use crate::run::{RunError, RunReport};
use crate::settings::MetricsSettings;
use core_config::heartbeat::{HeartbeatState, Verdict};
use core_config::reload::ReloadEngine;
use core_pg::settings::PgSettings;
use prost::DecodeError;
use serde::de::IgnoredAny;
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::runtime::Runtime;


pub type LabelMap = BTreeMap<String, String>;


pub type ResourceLabels = Result<LabelMap, DropReason>;


pub type Labels = Vec<(String, String)>;


pub type SeriesKey = (String, Labels);


/// A tenant cap that was reached, with the label it was reached on when that label is ours to name.
pub type TenantCap = (DropReason, Option<&'static str>);


pub type Dropped = BTreeMap<DropReason, u64>;


pub type TenantMonth = (String, i32, u8);


pub type Groups = BTreeMap<TenantMonth, Vec<Vec<u8>>>;


pub type ElapsedFn<'a> = dyn Fn() -> Duration + 'a;


pub type LimitRow = (&'static str, u64, u64, u64);


/// One wire field: its tag and its payload when length-delimited; the length is validated against the buffer.
pub type WireField<'a> = Result<(u32, Option<&'a [u8]>), DecodeError>;


pub type RawField = Option<Box<RawValue>>;


pub type BuildFn<'a> = dyn Fn(&[u8], &str, &Limits, &mut CardinalityState) -> Outcome + 'a;


pub type RunFn<'a> = dyn Fn(&Path, &[u8], &str, &mut CardinalityState, u64, &ElapsedFn) -> Result<RunReport, RunError> + 'a;


pub type KeySet = BTreeMap<String, IgnoredAny>;


/// Counts by fixed name, never by payload text.
pub type Tally = BTreeMap<String, u64>;


/// Sends the batches for one cycle under one deadline and returns how many went out; a failure carries the count sent.
pub type StoreFn = dyn Fn(&MetricsSettings, &[Batch]) -> Result<usize, InsertError>;


/// The same send with a shorter life: the loop wraps the injected one in a closure that records the call.
pub type RecordedStoreFn<'a> = dyn Fn(&MetricsSettings, &[Batch]) -> Result<usize, InsertError> + 'a;


/// The same sender as a function pointer, for a thread that owns it.
pub type SendFn = fn(&MetricsSettings, &[Batch]) -> Result<usize, InsertError>;


pub type NowFn = dyn Fn() -> u64;


/// The monotonic milliseconds that pace the heartbeat and the wall time written on the file.
pub type BeatNowFn<'a> = dyn Fn() -> (u64, SystemTime) + 'a;


/// One touch of the heartbeat file, made only while the verdict is reached; a failure is folded into the returned state.
pub type TouchFn = fn(&Path, SystemTime, HeartbeatState, Verdict) -> HeartbeatState;


/// The last window accepted per series, by index into the spool's fixed series table.
pub type Windows = BTreeMap<usize, u64>;


/// Raised by SIGINT and SIGTERM, read by the loop between two cycles.
pub type StopFlag = Arc<AtomicBool>;


/// Whether the sender of the request is still admitted: asked before every batch is sent.
pub type AdmittedFn<'a> = dyn Fn() -> bool + 'a;


/// Seconds on a clock the caller injects, so a test pauses it.
pub type ClockFn = dyn Fn() -> u64 + Send + Sync;


/// One CMDB write on the worker thread: the runtime, the held connection, the settings snapshot and the job.
pub type WriteFn = dyn Fn(&Runtime, &mut Held, &PgSettings, &CmdbJob) -> Result<WriteReport, WriteFailure> + Send + Sync;


pub type CmdbEngine = ReloadEngine<Option<PgSettings>>;
