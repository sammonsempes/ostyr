#[cfg(target_os = "linux")]
use crate::model::CommandStatus;
use crate::model::SignalFeed;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::process::{Child, ExitStatus};
use std::time::Duration;


/// Runs the judged program (its handle and path) with separate arguments under a deadline; injected so tests never start Caddy.
#[cfg(target_os = "linux")]
pub type RunnerFn = fn(&OwnedFd, &Path, &[String], Duration) -> io::Result<CommandStatus>;


/// Waits for the child up to the deadline; injected so a test can make the wait itself fail.
pub type WaitFn = fn(&mut Child, Duration) -> io::Result<Option<ExitStatus>>;


/// Registers the process signals and returns their queue and stop flag; production queues SIGHUP, SIGINT and SIGTERM, tests feed their own.
pub type SignalSourceFn<'a> = dyn Fn() -> io::Result<SignalFeed> + 'a;


/// Device, inode and link count of the audit sink's own open file.
#[cfg(target_os = "linux")]
pub type AuditIdentity = (u64, u64, u64);


/// Reads the identity of the audit sink's writer handle, never of a path.
#[cfg(target_os = "linux")]
pub type AuditProbeFn = dyn Fn() -> io::Result<AuditIdentity> + Send + Sync;


/// What the signal thread runs before it queues a stop: the service sets it to the engine's `begin_stop`.
pub type StopAction = dyn Fn() + Send + Sync;


/// A route claim: listen port (none for the default one), host and path key.
pub type OwnerKey = (Option<u16>, String, String);


/// The clock the certificate dates are judged against, as Unix seconds; injected so a test never reads the real time.
pub type NowFn = fn() -> i64;


/// Asks the admin socket for the status of `GET /id/<id>` under a deadline; injected so a test never needs a Caddy.
#[cfg(target_os = "linux")]
pub type StatusFn = fn(&crate::admin::AdminDirectory, &str, Duration) -> io::Result<u16>;


/// Waits one recheck interval; true when it elapsed, false when the stop channel fired or closed.
pub type TickWaitFn = fn(&std::sync::mpsc::Receiver<()>, Duration) -> bool;


/// Device and inode of an open directory; injected so a test can give two paths one identity or make the read fail.
#[cfg(target_os = "linux")]
pub type DirectoryIdentityFn = fn(&OwnedFd) -> io::Result<(u64, u64)>;


/// Device and inode of the directory a path text names, read through the trusted opens; the flag is true for the audit file's parent.
#[cfg(target_os = "linux")]
pub type PathIdentityFn = fn(&Path, bool) -> io::Result<(u64, u64)>;
