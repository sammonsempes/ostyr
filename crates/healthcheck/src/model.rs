use std::fmt;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};
use thiserror::Error;


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Tcp { address: SocketAddr, deadline: Duration },
    FileAge { path: PathBuf, max_age: Duration },
}


#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("usage")]
pub struct UsageError;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFacts {
    pub is_file: bool,
    pub modified: Result<SystemTime, ErrorKind>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Refused,
    Timeout,
    Stale,
    Missing,
    NotRegular,
    Future,
    Usage,
    Failed(ErrorKind),
}


impl fmt::Display for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Ok => write!(formatter, "ok"),
            Outcome::Refused => write!(formatter, "refused"),
            Outcome::Timeout => write!(formatter, "timeout"),
            Outcome::Stale => write!(formatter, "stale"),
            Outcome::Missing => write!(formatter, "missing"),
            Outcome::NotRegular => write!(formatter, "not a regular file"),
            Outcome::Future => write!(formatter, "future"),
            Outcome::Usage => write!(formatter, "usage"),
            Outcome::Failed(kind) => write!(formatter, "failed {kind:?}"),
        }
    }
}
