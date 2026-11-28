use crate::gate_model::{Halves, PendingViewer};
use crate::model::NONCE_LENGTH;
use futures_util::future::Shared;
use std::collections::HashMap;
use std::error::Error;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;


pub type BoxError = Box<dyn Error + Send + Sync>;


pub type SignerFn = dyn Fn(&[u8]) -> Result<Vec<u8>, BoxError> + Send + Sync;


pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


pub type Nonce = [u8; NONCE_LENGTH];


pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;


pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;


pub type ConnectFuture = Pin<Box<dyn Future<Output = io::Result<Halves>> + Send>>;


pub type ConnectFn = Box<dyn Fn(SocketAddr) -> ConnectFuture + Send + Sync>;


pub type ShutdownSignal = Pin<Box<dyn Future<Output = ()> + Send>>;


pub type NowFn = fn() -> u64;


pub type KeepaliveFn = fn(&TcpStream) -> io::Result<()>;


pub type SharedStop = Shared<ShutdownSignal>;


pub type PendingTable = Mutex<HashMap<String, PendingViewer>>;
