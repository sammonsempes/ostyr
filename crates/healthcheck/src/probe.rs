use crate::limits::FUTURE_SKEW_SECONDS;
use crate::model::{FileFacts, Outcome};
use crate::types::{ConnectFn, NowFn, StatFn};
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, SystemTime};


/// Connects with a deadline and closes at once.
pub fn connect_real(address: &SocketAddr, deadline: Duration) -> io::Result<()> {
    TcpStream::connect_timeout(address, deadline).map(drop)
}


/// Reads the file type and mtime without following a symlink.
pub fn stat_real(path: &Path) -> io::Result<FileFacts> {
    let metadata = std::fs::symlink_metadata(path)?;
    Ok(FileFacts {
        is_file: metadata.file_type().is_file(),
        modified: metadata.modified().map_err(error_kind),
    })
}


/// Reduces an I/O error to its kind, the only part that may be printed.
pub fn error_kind(error: io::Error) -> ErrorKind {
    error.kind()
}


pub fn now_real() -> SystemTime {
    SystemTime::now()
}


pub fn check_tcp(address: &SocketAddr, deadline: Duration, connect: ConnectFn) -> Outcome {
    match connect(address, deadline) {
        Ok(()) => Outcome::Ok,
        Err(error) => classify_connect(error.kind()),
    }
}


pub fn classify_connect(kind: ErrorKind) -> Outcome {
    match kind {
        ErrorKind::ConnectionRefused => Outcome::Refused,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => Outcome::Timeout,
        other => Outcome::Failed(other),
    }
}


pub fn check_file_age(path: &Path, max_age: Duration, now: NowFn, stat: StatFn) -> Outcome {
    match stat(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Outcome::Missing,
        Err(error) => Outcome::Failed(error.kind()),
        Ok(facts) if !facts.is_file => Outcome::NotRegular,
        Ok(FileFacts { modified: Err(kind), .. }) => Outcome::Failed(kind),
        Ok(FileFacts { modified: Ok(modified), .. }) => classify_age(now(), modified, max_age),
    }
}


/// Age is `now - modified`: healthy up to `max_age`, a future mtime is healthy within the skew.
pub fn classify_age(now: SystemTime, modified: SystemTime, max_age: Duration) -> Outcome {
    match now.duration_since(modified) {
        Ok(age) if age <= max_age => Outcome::Ok,
        Ok(_) => Outcome::Stale,
        Err(ahead) if ahead.duration() <= Duration::from_secs(FUTURE_SKEW_SECONDS) => Outcome::Ok,
        Err(_) => Outcome::Future,
    }
}
