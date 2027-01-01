use crate::model::CommandStatus;
use crate::policy::Policy;
use core_config::reload::ReloadEngine;
use std::collections::BTreeMap;
use std::io::{self, BufRead};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;


/// The reader and the byte length the source had when it was opened, when that is known.
pub type Opened = (Box<dyn BufRead>, Option<u64>);


pub type OpenFn<'a> = dyn Fn(OffsetDateTime) -> io::Result<Opened> + 'a;


/// Ends a command's process group; production passes `end_group`.
pub type GroupKillFn = fn(&mut std::process::Child) -> io::Result<()>;


pub type ClockFn<'a> = dyn Fn() -> OffsetDateTime + 'a;


/// The monotonic clock of a round's deadline; production passes `Instant::now`.
pub type MonotonicFn<'a> = dyn Fn() -> std::time::Instant + 'a;


pub type WaitFn<'a> = dyn Fn(Duration) -> bool + 'a;


pub type Counts = BTreeMap<&'static str, u64>;


pub type RunnerFn<'a> = dyn Fn(&str, &[String], Duration) -> io::Result<CommandStatus> + 'a;


pub type ConnectionOutcome = Result<Result<(), hyper::Error>, tokio::time::error::Elapsed>;


pub type PageResponse = hyper::Response<http_body_util::Full<bytes::Bytes>>;


pub type ReadbackFn<'a> = dyn Fn(&str, &[String], Duration) -> io::Result<String> + 'a;


/// Reads the engine's policy once per round; production passes `current_config`.
pub type SnapshotFn<'a> = dyn Fn(&ReloadEngine<Policy>) -> Arc<Policy> + 'a;


/// The production command runner, a function pointer so tests and production pass different ones.
pub type RunnerPtr = fn(&str, &[String], Duration) -> io::Result<CommandStatus>;


/// The production read-back of the served serial.
pub type ReadbackPtr = fn(&str, &[String], Duration) -> io::Result<String>;


/// The verified bytes of each blocklist by path, kept in memory so a list that fails its pin next round keeps its previous names.
pub type BlocklistMemory = BTreeMap<String, Vec<u8>>;


/// Opens a blocklist file; production passes `open_list`, a test counts the calls.
pub type OpenListFn<'a> = dyn Fn(&std::path::Path, &str) -> Result<std::fs::File, core_config::error::ConfigError> + 'a;


/// The runner of a control command that reads standard input: the command, its arguments, the input bytes and the deadline.
pub type InputRunnerFn<'a> = dyn Fn(&str, &[String], &[u8], Duration) -> io::Result<CommandStatus> + 'a;


/// The production input runner, a function pointer so tests and production pass different ones.
pub type InputRunnerPtr = fn(&str, &[String], &[u8], Duration) -> io::Result<CommandStatus>;


/// Every domain trigger the RPZ zone publishes, with whether it also covers its subdomains.
pub type Triggers = BTreeMap<String, bool>;


/// One resource record as compared with what Unbound lists: owner name, type and data.
pub type ListedRecord = (String, String, String);
