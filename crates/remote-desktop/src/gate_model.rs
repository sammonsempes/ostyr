use crate::model::{RelayClaims, Role, Verifier};
use crate::types::{
    BoxRead, BoxWrite, ConnectFn, Delivery, FillFn, KeepaliveFn, NowFn, PendingKey, PendingTable, SessionId, TokenlessDelivery, TokenlessKey,
};
use core_config::heartbeat::{HeartbeatState, HEARTBEAT_PERIOD_SECONDS};
use core_config::reload::ReloadEngine;
use core_config::types::SharedAuditFn;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch, Notify};
use tokio::time::Instant;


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


pub const MAX_PENDING_HALVES: usize = 1_024;


pub const MAX_PENDING_PER_SOURCE: usize = 16;


/// Counts halves: 1 024 halves are 512 pairs.
pub const MAX_SESSIONS: usize = 1_024;


pub const MAX_SESSIONS_PER_SOURCE: usize = 16;


/// Distinct `(session, reason)` pairs audited per interval; the rest are counted in one overflow figure.
pub const MAX_AUDIT_KEYS: usize = 1_024;


/// How long a tokenless viewer half waits for the signed device half of its uuid and peer id (the stock client retries later with a new uuid).
pub const TOKENLESS_WAIT_SECONDS: u64 = 5;


pub const MAX_TOKENLESS_WAITING: usize = 256;


pub const MAX_TOKENLESS_PER_SOURCE: usize = 4;


pub const UUID_LENGTH: usize = 36;


pub const UUID_DASHES: [usize; 4] = [8, 13, 18, 23];


pub const BUFFER_BYTES: usize = 8192;


pub const IPV6_HOST_BITS: u32 = 64;


pub const UPSTREAM_UUID_BYTES: usize = 16;


pub const MAX_SETTINGS_BYTES: u64 = 4096;


pub const MAX_RELAY_KEY_BYTES: u64 = 256;


pub const DEBOUNCE_MILLIS: u64 = 300;


/// Why a relay key change is refused: hbbr reads its key only at start.
pub const RELAY_KEY_REFUSAL: &str = "the relay public key changed or moved: hbbs, hbbr and the gate restart together to rotate it";


/// Why a reload that points a key file at the heartbeat file is refused.
pub const HEARTBEAT_KEY_REFUSAL: &str = "a key file must differ from the heartbeat file";


pub const MODULE: &str = "remote_desktop.relay";


pub const SETTINGS_FILE_CLASS: &str = "settings file";


pub const ALLOWED_PUNCTUATION: &[u8] = b" \n._:[]-/";


pub const DEFAULT_CONN: i32 = 0;


pub const HALVES_PER_SESSION: usize = 2;


/// hbbr registers a relay request one frame at a time: two requests for one uuid that arrive within microseconds both register as new and the first leg is closed.
pub const UPSTREAM_SETTLE_MILLIS: u64 = 100;


/// The pause between the two upstream connects: hbbr registers the first request before the second arrives.
pub const UPSTREAM_GAP_MILLIS: u64 = 100;


/// Upstream attempts per pair (fresh gate uuid each) before the pair is refused as `upstream_registration_lost`.
pub const MAX_UPSTREAM_ATTEMPTS: usize = 3;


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


pub const REASON_SESSION_USED: &str = "session_used";


pub const REASON_KEY_CHANGED: &str = "key_changed";


pub const REASON_TENANT_CHANGED: &str = "tenant_changed";


pub const REASON_DEAD_FULL: &str = "dead_sessions_full";


pub const REASON_CANCELLED: &str = "session_cancelled";


pub const REASON_PAIR_MISMATCH: &str = "pair_mismatch";


pub const REASON_PAIR_TIMEOUT: &str = "pair_timeout";


pub const REASON_SESSION_ENDED: &str = "session_ended";


pub const REASON_UPSTREAM: &str = "upstream_failed";


pub const REASON_UPSTREAM_LOST: &str = "upstream_registration_lost";


pub const REASON_RANDOM: &str = "random_failed";


pub const REASON_ENCODE: &str = "encode_failed";


pub const REASON_KEEPALIVE: &str = "keepalive_failed";


pub const REASON_ACCEPT: &str = "accept_failed";


pub const REASON_TOKENLESS_DISABLED: &str = "tokenless_disabled";


pub const REASON_BAD_UUID: &str = "bad_uuid";


pub const REASON_TOKENLESS_FULL: &str = "tokenless_full";


pub const REASON_TOKENLESS_SOURCE: &str = "tokenless_source";


pub const REASON_TOKENLESS_TIMEOUT: &str = "tokenless_timeout";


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
    pub tokenless_wait: Duration,
    pub connect: Duration,
    pub write: Duration,
    pub upstream_gap: Duration,
    pub upstream_settle: Duration,
    pub idle: Duration,
    pub lifetime: Duration,
    pub summary: Duration,
    pub accept_pause: Duration,
    pub heartbeat_period: Duration,
    pub max_handshakes: usize,
    pub max_handshakes_per_source: usize,
    pub max_pending: usize,
    pub max_pending_per_source: usize,
    pub max_sessions: usize,
    pub max_sessions_per_source: usize,
    pub max_audit_keys: usize,
    pub max_tokenless: usize,
    pub max_tokenless_per_source: usize,
}


impl Default for Limits {
    fn default() -> Self {
        Self {
            first_frame: Duration::from_secs(FIRST_FRAME_SECONDS),
            pair: Duration::from_secs(PAIR_SECONDS),
            tokenless_wait: Duration::from_secs(TOKENLESS_WAIT_SECONDS),
            connect: Duration::from_secs(CONNECT_SECONDS),
            write: Duration::from_secs(WRITE_SECONDS),
            upstream_gap: Duration::from_millis(UPSTREAM_GAP_MILLIS),
            upstream_settle: Duration::from_millis(UPSTREAM_SETTLE_MILLIS),
            idle: Duration::from_secs(IDLE_SECONDS),
            lifetime: Duration::from_secs(MAX_SESSION_SECONDS),
            summary: Duration::from_secs(SUMMARY_SECONDS),
            accept_pause: Duration::from_millis(ACCEPT_ERROR_PAUSE_MILLIS),
            heartbeat_period: Duration::from_secs(HEARTBEAT_PERIOD_SECONDS),
            max_handshakes: MAX_HANDSHAKES,
            max_handshakes_per_source: MAX_HANDSHAKES_PER_SOURCE,
            max_pending: MAX_PENDING_HALVES,
            max_pending_per_source: MAX_PENDING_PER_SOURCE,
            max_sessions: MAX_SESSIONS,
            max_sessions_per_source: MAX_SESSIONS_PER_SOURCE,
            max_audit_keys: MAX_AUDIT_KEYS,
            max_tokenless: MAX_TOKENLESS_WAITING,
            max_tokenless_per_source: MAX_TOKENLESS_PER_SOURCE,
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


/// One admitted half: its connection, its session slot, its source and its verified claims.
pub struct Arrival {
    pub client: Halves,
    pub permit: Permit,
    pub source: IpAddr,
    pub claims: RelayClaims,
}


/// The settings one pair uses for both legs, taken under the table lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub upstream: SocketAddr,
    pub relay_key: String,
}


/// What the second half hands to the waiting half's task when the pair forms.
pub struct Paired {
    pub other: Arrival,
    pub snapshot: Snapshot,
    pub cancel: watch::Receiver<bool>,
    pub deadline: Deadline,
}


/// Both halves of a paired session, ordered by role; `claims` are the viewer's.
pub struct Pair {
    pub viewer: Halves,
    pub device: Halves,
    pub viewer_source: IpAddr,
    pub device_source: IpAddr,
    pub claims: RelayClaims,
    pub snapshot: Snapshot,
    pub deadline: Deadline,
    pub permits: [Permit; HALVES_PER_SESSION],
    pub tokenless: bool,
}


/// A half waiting for the other role under its `(session, uuid)` key; `deliver` is dropped when the entry is removed unpaired.
pub struct PendingHalf {
    pub role: Role,
    pub claims: RelayClaims,
    pub deliver: oneshot::Sender<Delivery>,
}


/// A viewer half that carried no token: its connection, its session slot and its source; it has no claims, session id, tenant or key id.
pub struct TokenlessArrival {
    pub client: Halves,
    pub permit: Permit,
    pub source: IpAddr,
}


/// What the arriving signed device half hands to the waiting tokenless viewer's task.
pub struct TokenlessPaired {
    pub device: Arrival,
    pub snapshot: Snapshot,
    pub cancel: watch::Receiver<bool>,
    pub deadline: Deadline,
}


/// What a tokenless viewer arriving at a waiting device half hands to that half's task.
pub struct TokenlessJoin {
    pub viewer: TokenlessArrival,
    pub snapshot: Snapshot,
    pub cancel: watch::Receiver<bool>,
    pub deadline: Deadline,
}


/// What a waiting signed half receives: the other signed half, or a tokenless viewer.
pub enum Joined {
    Signed(Paired),
    Tokenless(TokenlessJoin),
}


/// A tokenless viewer half waiting under its `(uuid, peer id)` key; the generation tells a stale expiry from the entry it was made for.
pub struct TokenlessWait {
    pub generation: u64,
    pub deliver: oneshot::Sender<TokenlessDelivery>,
}


/// A paired tokenless key: the session it opened, that session's tenant and the unix time the key stays dead to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadTokenless {
    pub session: SessionId,
    pub tenant: String,
    pub until: u64,
}


/// What the table decided for a tokenless viewer: it waits (and gets its resources back) or it met a waiting device half.
pub enum TokenlessAdmission {
    Waiting(oneshot::Receiver<TokenlessDelivery>, Box<TokenlessArrival>),
    Paired,
}


/// What the table decided for an arriving half: it waits (and gets its resources back) or it completed a pair.
pub enum Admission {
    Waiting(oneshot::Receiver<Delivery>, Box<Arrival>),
    Paired,
}


/// A paired session in flight: the cancel sender and the signing key ids of its two halves.
pub struct LiveSession {
    pub cancel: watch::Sender<bool>,
    pub key_ids: Vec<String>,
}


/// The pending halves, the dead sessions (with the unix time they stay dead to) and the cancel sender of every live session, all under one lock.
pub struct Table {
    pub tenant: String,
    pub pending: HashMap<PendingKey, PendingHalf>,
    pub dead: BTreeMap<SessionId, u64>,
    pub live: HashMap<SessionId, LiveSession>,
    pub tokenless: HashMap<TokenlessKey, TokenlessWait>,
    pub dead_tokenless: HashMap<TokenlessKey, DeadTokenless>,
    pub generation: u64,
}


/// A refusal: a fixed reason text, and the session id and tenant of the verified claims when the signature already held.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("refused: {reason}")]
pub struct Refusal {
    pub reason: String,
    pub session: Option<SessionId>,
    pub tenant: Option<String>,
}


/// Refusals of the current interval: counted per `(tenant, reason)`, and per `(tenant, session, reason)` for the audit.
#[derive(Debug, Default)]
pub struct RefusalBook {
    pub counts: BTreeMap<(String, String), u64>,
    pub signed: BTreeMap<(String, SessionId, String), u64>,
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
    SessionEnd,
    Cancelled,
}


/// When a paired session is cut, and which end that is: the signed session end or the outer `Limits.lifetime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    pub at: Instant,
    pub end: End,
}


/// How a session ended and what it carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    pub end: End,
    pub bytes: u64,
}


/// The state of one gate process: live settings (tenant, upstream), injected clock, random source, connector and audit sink.
pub struct Gate {
    pub live: Arc<ReloadEngine<GateSettings>>,
    pub relay_key: String,
    pub verifier: Verifier,
    pub limits: Limits,
    pub handshakes: Arc<Pool>,
    pub pending_pool: Arc<Pool>,
    pub sessions: Arc<Pool>,
    pub tokenless_pool: Arc<Pool>,
    pub pending: PendingTable,
    pub book: Mutex<RefusalBook>,
    pub audit: Box<SharedAuditFn>,
    pub connect: ConnectFn,
    pub now: NowFn,
    pub fill: FillFn,
    pub keepalive: KeepaliveFn,
    pub window: UpstreamWindow,
    pub heartbeat: Option<PathBuf>,
}


/// The settings file: every field reloads live except `relay_public_key_file`, whose change is refused (hbbr reads its key only at start).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateSettings {
    #[serde(deserialize_with = "deserialize_address")]
    pub listen: SocketAddr,
    #[serde(deserialize_with = "deserialize_address")]
    pub upstream: SocketAddr,
    pub tenant: String,
    pub keys_file: PathBuf,
    #[serde(default)]
    pub agent_keys_file: Option<PathBuf>,
    pub relay_public_key_file: PathBuf,
    #[serde(default)]
    pub allow_tokenless_viewer: bool,
}


/// A socket address, folded so an IPv4-mapped IPv6 address compares as IPv4; the error never repeats the text.
pub fn deserialize_address<'de, Source: Deserializer<'de>>(deserializer: Source) -> Result<SocketAddr, Source::Error> {
    let text = String::deserialize(deserializer)?;
    text.parse::<SocketAddr>()
        .map(|parsed| SocketAddr::new(parsed.ip().to_canonical(), parsed.port()))
        .map_err(|_error| Source::Error::custom("not a socket address"))
}


/// The listener a validated reload bound and staged; the accept loop takes it when notified.
#[derive(Default)]
pub struct ListenSwitch {
    pub staged: Mutex<Option<std::net::TcpListener>>,
    pub notify: Notify,
}


/// The upstream outcomes of the current heartbeat window: pairs whose legs were established and pairs that failed to reach hbbr.
#[derive(Debug, Default)]
pub struct UpstreamWindow {
    pub ok: AtomicU64,
    pub failed: AtomicU64,
}


/// One event of the merged accept and heartbeat stream.
pub enum Event {
    Accept(Option<io::Result<(TcpStream, SocketAddr)>>),
    Tick,
}


/// The last verdicts of the heartbeat (the upstream window and the gate's own readiness, both start true) and the touch state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Beating {
    pub reached: bool,
    pub ready: bool,
    pub state: HeartbeatState,
}


impl Default for Beating {
    fn default() -> Self {
        Self {
            reached: true,
            ready: true,
            state: HeartbeatState::default(),
        }
    }
}
