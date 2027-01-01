use crate::model::{Prepared, Session, WebState, Window};
use crate::terminal::{HandleEntry, RelayCaps};
use core_auth::types::RandomFn;
use reqwest::Upgraded;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio_tungstenite::WebSocketStream;


pub type ClockFn = Box<dyn Fn() -> u64 + Send + Sync>;


pub type WallFn = Box<dyn Fn() -> i64 + Send + Sync>;


pub type SessionTable = Mutex<BTreeMap<String, Session>>;


pub type AttemptTable = Mutex<BTreeMap<IpAddr, Window>>;


/// The handles of the terminal, by their 32 hexadecimal digits.
pub type HandleTable = BTreeMap<String, HandleEntry>;


pub type SharedHandles = Arc<Mutex<HandleTable>>;


pub type SharedRelays = Arc<Mutex<RelayCaps>>;


/// The terminal of the platform, seen from its client.
pub type PlatformSocket = WebSocketStream<Upgraded>;


pub type PendingRuntime = Arc<Mutex<Option<Prepared>>>;


pub type Random = RandomFn;


pub type Form = BTreeMap<String, String>;


pub type TextTable = [(&'static str, &'static str)];


/// A code of the platform and the key of its sentence.
pub type OrderCodes = [(&'static str, &'static str)];


pub type Refused = Box<axum::response::Response>;


pub type SharedWeb = Arc<WebState>;


/// Resolves when the process is asked to stop; production waits for SIGINT or SIGTERM, a test passes a ready value.
pub type InterruptWait = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;


/// Builds the service runtime with the given number of workers.
pub type RuntimeFn = fn(usize) -> io::Result<tokio::runtime::Runtime>;


/// Registers the stop signals inside the runtime and returns the wait; a refused registration is a start error.
pub type SignalsFn = fn() -> io::Result<InterruptWait>;
