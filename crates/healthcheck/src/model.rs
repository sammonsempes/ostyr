use rustls_pki_types::ServerName;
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
    Https(HttpsRequest),
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsRequest {
    pub address: SocketAddr,
    pub server_name: ServerName<'static>,
    pub ca_file: PathBuf,
    pub path: String,
    pub deadline: Duration,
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
    Ca,
    Tls,
    BadReply,
    Status(u16),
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
            Outcome::Ca => write!(formatter, "ca"),
            Outcome::Tls => write!(formatter, "tls"),
            Outcome::BadReply => write!(formatter, "bad reply"),
            Outcome::Status(code) => write!(formatter, "status {code:03}"),
            Outcome::Failed(kind) => write!(formatter, "failed {kind:?}"),
        }
    }
}
