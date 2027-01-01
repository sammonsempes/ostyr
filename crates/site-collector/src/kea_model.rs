use crate::agent_dir::AgentSpool;
use crate::types::{AppendFn, CursorWriteFn, DirHandle};
use dhcp_kea::follow::{Counts, FollowState};
use dhcp_kea::types::FileIdentity;
use serde::Deserialize;
use std::path::PathBuf;


pub const KEA_LINES_PER_POLL: usize = 1_000;


pub const OUTBOX_BATCH_BYTES: usize = 1_048_576;


pub const MAX_OUTBOX_BYTES: u64 = crate::forward_model::MAX_AGENT_SPOOL_BYTES;


pub const SINCE_MARGIN_SECONDS: i64 = 300;


pub const CURSOR_VERSION: &str = "v1";


pub const CURSOR_MAX_BYTES: u64 = 128;


pub const DIGEST_HEX_BYTES: usize = 64;


pub const HEAD_LINES: usize = 2;


pub const HEAD_READ_BYTES: u64 = 131_072;


pub const MAX_PENDING_EVENTS: usize = 10_000;


pub const MAX_STEPS_PER_ROUND: usize = 64;


pub const MAX_LEASE_FILES: usize = 2;


pub const MIN_INTERVAL_SECONDS: u64 = 1;


pub const MAX_INTERVAL_SECONDS: u64 = 3_600;


pub const MAX_ROUNDS: u64 = 100_000_000;


pub const SINCE_HELD_WARN_POLLS: u64 = 600;


pub const LOWEST_SINCE: i64 = 0;


pub const STOP_POLL_MILLIS: u64 = 250;


/// The settings of `ostyr-site-kea`: every field but `interval_seconds` is start-only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeaSettings {
    pub tenant: String,
    pub lease_files: Vec<String>,
    pub agent_spool_file: String,
    pub audit_file: String,
    pub state_dir: String,
    pub interval_seconds: u64,
}


/// The bounds of one follower, injected so tests use small ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeaLimits {
    pub lines_per_poll: usize,
    pub batch_bytes: usize,
    pub outbox_bytes: u64,
}


impl Default for KeaLimits {
    fn default() -> Self {
        Self {
            lines_per_poll: KEA_LINES_PER_POLL,
            batch_bytes: OUTBOX_BATCH_BYTES,
            outbox_bytes: MAX_OUTBOX_BYTES,
        }
    }
}


/// What is stored in a cursor file: the file actually read, how far, since when and a digest of its first rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorRecord {
    pub identity: FileIdentity,
    pub offset: u64,
    pub since: i64,
    pub digest: String,
}


/// Counts of one follower that the reader's `Counts` does not hold.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeaCounts {
    pub refused_contract: u64,
    pub outbox_pauses: u64,
    pub cursor_failures: u64,
    pub append_failures: u64,
    pub appended: u64,
    pub read_failures: u64,
    /// Polls that ended with the follower not caught up, so the stored `since` was held at its start value.
    pub since_held: u64,
}


/// One lease file followed: the reader state, the events not yet appended and the cursor not yet written.
#[derive(Debug)]
pub struct LeaseFollower {
    pub path: PathBuf,
    pub cursor_name: String,
    pub cursor_temporary: String,
    pub state: FollowState,
    pub counts: Counts,
    pub extra: KeaCounts,
    pub started: i64,
    pub pending: Vec<String>,
    pub awaiting: Option<CursorRecord>,
    pub written: Option<CursorRecord>,
    pub paused: bool,
    /// Consecutive polls that ended not caught up.
    pub held_polls: u64,
    pub held_warned: bool,
}


/// The followers of one process with the state directory handle and the judged outbox.
#[derive(Debug)]
pub struct KeaRuntime {
    pub followers: Vec<LeaseFollower>,
    pub state_dir: DirHandle,
    pub agent: AgentSpool,
}


/// The side effects of a step, injected as function pointers.
#[derive(Debug, Clone, Copy)]
pub struct KeaIo {
    pub append: AppendFn,
    pub write_cursor: CursorWriteFn,
}


/// How draining the pending events ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drain {
    Done,
    Full,
}
