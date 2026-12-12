use crate::gate_model::{Gate, Halves, Paired, Table};
use crate::model::{NONCE_LENGTH, SESSION_ID_LENGTH};
use futures_util::future::Shared;
use std::error::Error;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};


pub type BoxError = Box<dyn Error + Send + Sync>;


pub type SignerFn = dyn Fn(&[u8]) -> Result<Vec<u8>, BoxError> + Send + Sync;


pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


pub type Nonce = [u8; NONCE_LENGTH];


/// A signing key's `(not_before, not_after)` window in seconds.
pub type KeyWindow = (u64, u64);


pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;


pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;


pub type ConnectFuture = Pin<Box<dyn Future<Output = io::Result<Halves>> + Send>>;


pub type ConnectFn = Box<dyn Fn(SocketAddr) -> ConnectFuture + Send + Sync>;


pub type ShutdownSignal = Pin<Box<dyn Future<Output = ()> + Send>>;


pub type NowFn = fn() -> u64;


pub type KeepaliveFn = fn(&TcpStream) -> io::Result<()>;


/// Binds a non-blocking listener on the given address.
pub type BindFn = fn(SocketAddr) -> io::Result<std::net::TcpListener>;


pub type SharedStop = Shared<ShutdownSignal>;


pub type SessionId = [u8; SESSION_ID_LENGTH];


pub type PendingKey = (SessionId, String);


pub type PendingTable = Mutex<Table>;


/// What the second half hands the waiting one: the pair, or the fixed reason the table removed the waiting half.
pub type Delivery = Result<Paired, &'static str>;


/// The gate, set once it is built, so a reload hook built before it can reach it without a reference cycle.
pub type GateCell = Arc<OnceLock<Weak<Gate>>>;


/// Owns a live file watcher without naming its type; dropping it stops the watch.
pub type WatchHolder = Mutex<Option<Box<dyn Send>>>;


pub type ListenerFn = fn(std::net::TcpListener) -> io::Result<TcpListener>;


/// Builds the gate runtime with the given number of workers.
#[cfg(unix)]
pub type RuntimeFn = fn(usize) -> io::Result<tokio::runtime::Runtime>;
