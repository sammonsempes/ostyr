use crate::model::{AckAction, Delivery, Document, Message};
use core_config::heartbeat::{HeartbeatState, RoundRecord, Verdict};
use core_config::types::BoxError;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;


pub type AckToken = u64;


pub type RuntimeFn = fn(usize) -> std::io::Result<tokio::runtime::Runtime>;


pub type ClockFn = dyn Fn() -> OffsetDateTime + Send + Sync;


pub type SinkFn = dyn Fn(&str, &[Document]) -> Result<(), BoxError> + Send + Sync;


pub type SleepFn = dyn Fn(Duration) + Send + Sync;


pub type FetchFn = dyn FnMut(usize) -> Result<Vec<Delivery>, BoxError> + Send;


pub type AckFn = dyn Fn(AckToken, AckAction) -> Result<(), BoxError> + Send + Sync;


pub type DeadLetterFn = dyn Fn(&str, &[u8], &str) -> Result<(), BoxError> + Send + Sync;


pub type StopFn = dyn Fn() -> bool;


/// Tells the bus that every message still held is being worked on, so it does not redeliver them yet.
pub type ProgressFn = dyn Fn() -> Result<(), BoxError> + Send + Sync;


pub type PendingMap = HashMap<AckToken, Message>;


/// The tenant and the agent id of the gateway's header, none when that header was refused.
pub type SenderKey = (String, Option<String>);


/// Rows given up in the current cycle, by sender.
pub type CutSenders = BTreeMap<SenderKey, usize>;


pub type Counts = Arc<Mutex<BTreeMap<String, usize>>>;


pub type ConnectionFields<'a> = (
    (&'a str, bool, Option<&'a Path>, Option<&'a Path>, Option<&'a str>, Option<&'a Path>),
    (&'a str, &'a str, u64, u64, u64, usize),
);


pub use core_clickhouse::types::Limits;


/// The calls the loop's two essential stores answered in the current round, shared with the wrappers of the fetch and the insert.
pub type SharedRecord = Arc<Mutex<RoundRecord>>;


/// The monotonic milliseconds and the wall clock of one boundary.
pub type BeatNowFn<'a> = dyn Fn() -> (u64, SystemTime) + 'a;


pub type TouchFn = fn(&Path, SystemTime, HeartbeatState, Verdict) -> HeartbeatState;
