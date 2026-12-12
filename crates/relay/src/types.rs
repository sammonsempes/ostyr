use crate::model::{Accepted, Halves};
use futures_util::future::Shared;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;


pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;


pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;


pub type AcceptFuture = Pin<Box<dyn Future<Output = io::Result<Accepted>> + Send>>;


pub type AcceptFn = Box<dyn Fn() -> AcceptFuture + Send + Sync>;


pub type ConnectFuture = Pin<Box<dyn Future<Output = io::Result<Halves>> + Send>>;


pub type ConnectFn = Box<dyn Fn(SocketAddr) -> ConnectFuture + Send + Sync>;


pub type ShutdownSignal = Pin<Box<dyn Future<Output = ()> + Send>>;


pub type SharedStop = Shared<ShutdownSignal>;


pub type NodelayFn = fn(&TcpStream) -> io::Result<()>;


pub type RuntimeBuildFn = fn(usize) -> io::Result<tokio::runtime::Runtime>;


/// Nanoseconds since the epoch on the wall clock; `None` when it reads before the epoch.
pub type WallFn = fn() -> Option<u64>;


/// Appends one window's lines to the spool directory, rotating the file at its byte cap.
pub type SpoolFn = fn(&Path, &[u8]) -> io::Result<()>;
