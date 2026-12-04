use crate::error::RunError;
use crate::model::{CursorState, RunEnd, RunRequest};
use core_export::ecs::EcsEvent;
use core_export::error::ExportError;


pub type Runner<'a> = &'a mut dyn FnMut(&RunRequest<'_>, &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError>;


pub type Sink<'a> = &'a mut dyn FnMut(&str) -> std::io::Result<()>;


pub type EncodeFn = fn(&EcsEvent) -> Result<String, ExportError>;


pub type Found<'a> = (&'a CursorState, u64, Option<&'a str>);


pub type Raw = Box<serde_json::value::RawValue>;


/// What a settings file looked like when a reload refused it: its bytes, or the text of the read error.
pub type Fingerprint = Result<Vec<u8>, String>;


/// The loader's record shared with the round loop.
pub type SharedObserved = std::sync::Arc<std::sync::Mutex<crate::settings::Observed>>;


/// The production runner or a test double, as a plain function pointer.
pub type RunFn = fn(&RunRequest<'_>, &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError>;


/// Seconds of a wait as a duration: seconds in production, zero in a test.
pub type Pace = fn(u64) -> std::time::Duration;


/// Resolves when the process is asked to stop.
pub type InterruptWait = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>>>>;


/// Lists a directory for the winget lookup: entries with their directory flag.
pub type ListFn = fn(&std::path::Path) -> std::io::Result<Vec<crate::winget_find::Entry>>;


/// The size of an open log file.
pub type LogLengthFn = fn(&std::fs::File) -> std::io::Result<u64>;


/// A second handle on an open log file.
pub type LogCloneFn = fn(&std::fs::File) -> std::io::Result<std::fs::File>;


/// The service log's counters, shared with the writer of every event.
pub type SharedGauge = std::sync::Arc<crate::agent_log::LogGauge>;


/// Installs the service log inside the judged state directory and returns its gauge.
pub type InstallLogFn = fn(&crate::serve::JudgedDirectory, agent_channel::types::EntriesJudge, u64) -> Result<SharedGauge, crate::serve::ServeError>;


/// Builds the runtime of a service run.
pub type BuildRuntimeFn = fn() -> std::io::Result<tokio::runtime::Runtime>;


/// Starts the stop bridge thread.
pub type SpawnBridgeFn = fn(crate::service::BridgeJob) -> std::io::Result<std::thread::JoinHandle<Option<crate::service::BridgeEnd>>>;


/// Opens a file and judges it on the handle that is returned.
pub type OpenFn = fn(&std::path::Path) -> Result<std::fs::File, sys_windows::types::DirAclError>;
