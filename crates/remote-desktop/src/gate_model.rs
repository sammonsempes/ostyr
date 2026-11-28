use crate::model::{RelayClaims, Verifier, SESSION_ID_LENGTH};
use crate::types::{BoxRead, BoxWrite, ConnectFn, FillFn, KeepaliveFn, NowFn, PendingTable};
use core_config::types::SharedAuditFn;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;


pub const FIRST_FRAME_SECONDS: u64 = 5;


pub const PAIR_SECONDS: u64 = 30;


pub const CONNECT_SECONDS: u64 = 5;


pub const WRITE_SECONDS: u64 = 10;


/// RustDesk keeps a session alive with traffic well inside this; the real client period is unmeasured (T995C step 0 (h) is blocked).
pub const IDLE_SECONDS: u64 = 120;


pub const MAX_SESSION_SECONDS: u64 = 28_800;


pub const SUMMARY_SECONDS: u64 = 60;


pub const ACCEPT_ERROR_PAUSE_MILLIS: u64 = 100;


pub const MAX_HANDSHAKES: usize = 256;


pub const MAX_HANDSHAKES_PER_SOURCE: usize = 8;


pub const MAX_PENDING_VIEWERS: usize = 1_024;


pub const MAX_PENDING_PER_SOURCE: usize = 16;


pub const MAX_SESSIONS: usize = 512;


pub const MAX_SESSIONS_PER_SOURCE: usize = 16;


/// Distinct `(session, reason)` pairs audited per interval; the rest are counted in one overflow figure.
pub const MAX_AUDIT_KEYS: usize = 1_024;


pub const BUFFER_BYTES: usize = 8192;


pub const IPV6_HOST_BITS: u32 = 64;


pub const UPSTREAM_UUID_BYTES: usize = 16;


pub const MAX_SETTINGS_BYTES: u64 = 4096;


pub const MAX_RELAY_KEY_BYTES: u64 = 256;


pub const DEBOUNCE_MILLIS: u64 = 300;


pub const MODULE: &str = "remote_desktop.relay";


pub const SETTINGS_FILE_CLASS: &str = "settings file";


pub const ALLOWED_PUNCTUATION: &[u8] = b" \n._:[]-/";


pub const DEFAULT_CONN: i32 = 0;


pub const REASON_HANDSHAKE_TOTAL: &str = "handshake_total";


pub const REASON_HANDSHAKE_SOURCE: &str = "handshake_source";


pub const REASON_FIRST_FRAME_TIMEOUT: &str = "first_frame_timeout";


pub const REASON_FRAME_READ: &str = "frame_read";


pub const REASON_FRAME_HEADER: &str = "frame_header";


pub const REASON_FRAME_BODY: &str = "frame_body";


pub const REASON_CONN_TYPE: &str = "conn_type";


pub const REASON_BAD_PEER: &str = "bad_peer";


pub const REASON_PENDING_TOTAL: &str = "pending_total";


pub const REASON_PENDING_SOURCE: &str = "pending_source";


pub const REASON_SESSIONS_TOTAL: &str = "sessions_total";


pub const REASON_SESSIONS_SOURCE: &str = "sessions_source";


pub const REASON_SECOND_HALF: &str = "second_half";


pub const REASON_NO_PENDING_VIEWER: &str = "no_pending_viewer";


pub const REASON_PAIR_MISMATCH: &str = "pair_mismatch";


pub const REASON_PAIR_TIMEOUT: &str = "pair_timeout";


pub const REASON_UPSTREAM: &str = "upstream_failed";


pub const REASON_RANDOM: &str = "random_failed";


pub const REASON_ENCODE: &str = "encode_failed";


pub const REASON_KEEPALIVE: &str = "keepalive_failed";


pub const REASON_ACCEPT: &str = "accept_failed";


/// The two halves of one connection, boxed so tests can use in-memory streams.
pub struct Halves {
    pub read: BoxRead,
    pub write: BoxWrite,
}


/// Every bound of a gate; `Default` holds the production values, tests inject small ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub first_frame: Duration,
    pub pair: Duration,
    pub connect: Duration,
    pub write: Duration,
    pub idle: Duration,
    pub lifetime: Duration,
    pub summary: Duration,
    pub accept_pause: Duration,
    pub max_handshakes: usize,
    pub max_handshakes_per_source: usize,
    pub max_pending: usize,
    pub max_pending_per_source: usize,
    pub max_sessions: usize,
    pub max_sessions_per_source: usize,
    pub max_audit_keys: usize,
}


impl Default for Limits {
    fn default() -> Self {
        Self {
            first_frame: Duration::from_secs(FIRST_FRAME_SECONDS),
            pair: Duration::from_secs(PAIR_SECONDS),
            connect: Duration::from_secs(CONNECT_SECONDS),
            write: Duration::from_secs(WRITE_SECONDS),
            idle: Duration::from_secs(IDLE_SECONDS),
            lifetime: Duration::from_secs(MAX_SESSION_SECONDS),
            summary: Duration::from_secs(SUMMARY_SECONDS),
            accept_pause: Duration::from_millis(ACCEPT_ERROR_PAUSE_MILLIS),
            max_handshakes: MAX_HANDSHAKES,
            max_handshakes_per_source: MAX_HANDSHAKES_PER_SOURCE,
            max_pending: MAX_PENDING_VIEWERS,
            max_pending_per_source: MAX_PENDING_PER_SOURCE,
            max_sessions: MAX_SESSIONS,
            max_sessions_per_source: MAX_SESSIONS_PER_SOURCE,
            max_audit_keys: MAX_AUDIT_KEYS,
        }
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PoolRefusal {
    #[error("the total cap is reached")]
    Total,
    #[error("the per-source cap is reached")]
    Source,
}


#[derive(Debug, Default)]
pub struct PoolState {
    pub total: usize,
    pub sources: HashMap<IpAddr, usize>,
}


/// A counted pool with a total cap and a per-source cap (IPv4-mapped as IPv4, IPv6 per /64).
#[derive(Debug)]
pub struct Pool {
    pub state: Mutex<PoolState>,
    pub max_total: usize,
    pub max_source: usize,
}


/// One slot of a pool, released on drop.
#[derive(Debug)]
pub struct Permit {
    pub pool: Arc<Pool>,
    pub source: IpAddr,
}


/// What the device half hands to the viewer's task: its connection and its session slot.
pub struct Paired {
    pub device: Halves,
    pub permit: Permit,
}


/// A viewer half waiting for its device; `deliver` is dropped when the entry is removed unpaired.
pub struct PendingViewer {
    pub claims: RelayClaims,
    pub deliver: oneshot::Sender<Paired>,
}


/// A refusal: a fixed reason text, and the session id when the signature already held.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("refused: {reason}")]
pub struct Refusal {
    pub reason: String,
    pub session: Option<[u8; SESSION_ID_LENGTH]>,
}


/// Refusals of the current interval: counted per reason, and per `(session, reason)` for the audit.
#[derive(Debug, Default)]
pub struct RefusalBook {
    pub counts: BTreeMap<String, u64>,
    pub signed: BTreeMap<([u8; SESSION_ID_LENGTH], String), u64>,
    pub overflow: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    PeerClosed,
    ReadFailed,
    WriteFailed,
    WriteTimeout,
    Idle,
    Lifetime,
}


/// How a session ended and what it carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    pub end: End,
    pub bytes: u64,
}


/// The state of one gate process: one tenant, one upstream, injected clock, random source, connector and audit sink.
pub struct Gate {
    pub tenant: String,
    pub relay_key: String,
    pub upstream: SocketAddr,
    pub verifier: Verifier,
    pub limits: Limits,
    pub handshakes: Arc<Pool>,
    pub pending_pool: Arc<Pool>,
    pub sessions: Arc<Pool>,
    pub pending: PendingTable,
    pub book: Mutex<RefusalBook>,
    pub audit: Box<SharedAuditFn>,
    pub connect: ConnectFn,
    pub now: NowFn,
    pub fill: FillFn,
    pub keepalive: KeepaliveFn,
}
