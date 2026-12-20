use crate::model::{OrderCursor, ShellEntry};
use agent_channel::model::Identity;
#[cfg(unix)]
use rustix::io::Errno;
use std::collections::HashMap;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use tokio::runtime::Runtime;


/// The settings a NATS connection is built from: address, files and user, then the three timings.
pub type ConnectionFields<'a> = (
    (&'a str, bool, Option<&'a Path>, Option<&'a Path>, Option<&'a str>, Option<&'a Path>),
    (u64, u64, u64),
);


/// Builds the multi-thread runtime of the service for a worker count; production passes the core-config checked build.
pub type RuntimeFn = fn(usize) -> std::io::Result<Runtime>;


/// What one step of the walk of an orders subject gives: the payload to relay (`None` for a skipped message) and the cursor after it.
pub type OrderStep = Option<(Option<Vec<u8>>, OrderCursor)>;


/// Opens a digest name below the judged package directory; production passes `open_digest`, a test a double.
#[cfg(unix)]
pub type OpenAtFn = fn(&OwnedFd, &str) -> Result<OwnedFd, Errno>;


/// The shell sessions the gateway added to its gate, with their start deadline, kept after the agent took them so a replayed order adds nothing.
pub type SeenSessions = HashMap<(Identity, String), u64>;


/// The shell sessions the gateway pumps, by identity and session id, each with its attach mark.
pub type ShellRegistry = HashMap<(Identity, String), Arc<ShellEntry>>;
