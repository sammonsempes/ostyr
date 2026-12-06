use crate::model::FileFacts;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime};


pub type ConnectFn = fn(&SocketAddr, Duration) -> io::Result<()>;


pub type StatFn = fn(&Path) -> io::Result<FileFacts>;


pub type NowFn = fn() -> SystemTime;
