use crate::agent_dir::AgentSpool;
use crate::types::{AppendFn, CanaryCursorFn, DirHandle, Millis, NowFn, WallFn};
use ndr::model::{Cursor, Follower};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::ops::RangeInclusive;
use std::path::PathBuf;


/// The longest log line that is read; the follower and the parser share it.
pub const CANARY_MAX_LINE_BYTES: usize = 262_144;


pub const CANARY_MAX_DEPTH: usize = 4;


/// Objects and arrays one line may open.
pub const CANARY_MAX_CONTAINERS: usize = 32;


/// Commas one line may hold outside its strings: one SNMP datagram reaches 2 051 in OpenCanary 0.9.10.
pub const CANARY_MAX_ELEMENTS: usize = 4_096;


/// The boot, message and ping lines OpenCanary writes about itself.
pub const OWN_LOGTYPES: RangeInclusive<i64> = 1000..=1006;


pub const HIT_LOGTYPES: RangeInclusive<i64> = 1..=999_999;


/// What OpenCanary writes instead of a VNC password it could not find.
pub const VNC_PASSWORD_UNKNOWN: &str = "<Password was not in the common list>";


pub const OTHER_SERVICE: &str = "other";


/// Where one label of a service comes from in `logdata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldSource {
    Absent,
    Key(&'static str),
    FirstOf(&'static str),
    RedisUser,
    RedisSecret,
    RedisCommand,
    VncPassword,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceRow {
    pub first_logtype: u32,
    pub last_logtype: u32,
    pub service: &'static str,
    pub username: FieldSource,
    pub credential: FieldSource,
    pub detail: FieldSource,
}


pub const UNKNOWN_ROW: ServiceRow = ServiceRow {
    first_logtype: 0,
    last_logtype: 0,
    service: OTHER_SERVICE,
    username: FieldSource::Absent,
    credential: FieldSource::Absent,
    detail: FieldSource::Absent,
};


/// The logtypes of the ten modules; any other logtype is a hit of `UNKNOWN_ROW`.
pub const SERVICE_ROWS: [ServiceRow; 11] = [
    ServiceRow {
        first_logtype: 3000,
        last_logtype: 3003,
        service: "http",
        username: FieldSource::Key("USERNAME"),
        credential: FieldSource::Key("PASSWORD"),
        detail: FieldSource::Key("PATH"),
    },
    ServiceRow {
        first_logtype: 4000,
        last_logtype: 4002,
        service: "ssh",
        username: FieldSource::Key("USERNAME"),
        credential: FieldSource::Key("PASSWORD"),
        detail: FieldSource::Key("REMOTEVERSION"),
    },
    ServiceRow {
        first_logtype: 6001,
        last_logtype: 6002,
        service: "telnet",
        username: FieldSource::Key("USERNAME"),
        credential: FieldSource::Key("PASSWORD"),
        ..UNKNOWN_ROW
    },
    ServiceRow {
        first_logtype: 8001,
        last_logtype: 8001,
        service: "mysql",
        username: FieldSource::Key("USERNAME"),
        credential: FieldSource::Key("PASSWORD"),
        ..UNKNOWN_ROW
    },
    ServiceRow {
        first_logtype: 9001,
        last_logtype: 9002,
        service: "mssql",
        username: FieldSource::Key("UserName"),
        detail: FieldSource::Key("HostName"),
        ..UNKNOWN_ROW
    },
    ServiceRow {
        first_logtype: 9003,
        last_logtype: 9003,
        service: "mysql",
        username: FieldSource::Key("USERNAME"),
        credential: FieldSource::Key("PASSWORD"),
        ..UNKNOWN_ROW
    },
    ServiceRow {
        first_logtype: 12_001,
        last_logtype: 12_001,
        service: "vnc",
        credential: FieldSource::VncPassword,
        ..UNKNOWN_ROW
    },
    ServiceRow {
        first_logtype: 13_001,
        last_logtype: 13_001,
        service: "snmp",
        credential: FieldSource::Key("COMMUNITY_STRING"),
        detail: FieldSource::FirstOf("REQUESTS"),
        ..UNKNOWN_ROW
    },
    ServiceRow {
        first_logtype: 14_001,
        last_logtype: 14_001,
        service: "rdp",
        username: FieldSource::Key("USERNAME"),
        ..UNKNOWN_ROW
    },
    ServiceRow {
        first_logtype: 16_001,
        last_logtype: 16_001,
        service: "git",
        detail: FieldSource::Key("REPO"),
        ..UNKNOWN_ROW
    },
    ServiceRow {
        first_logtype: 17_001,
        last_logtype: 17_001,
        service: "redis",
        username: FieldSource::RedisUser,
        credential: FieldSource::RedisSecret,
        detail: FieldSource::RedisCommand,
    },
];


/// The labels one Redis command line fills; a part that is absent is `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedisParts<'a> {
    pub user: Option<&'a str>,
    pub secret: Option<&'a str>,
    pub command: Option<&'a str>,
    /// The `SETNAME <name>` written after the password of a `HELLO`.
    pub client: Option<&'a str>,
}


/// The only fields read from a log line; `dst_host` and `node_id` are the container's own words.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct CanaryLogLine {
    pub src_host: String,
    pub src_port: i64,
    pub dst_port: i64,
    pub logtype: i64,
    pub logdata: BTreeMap<String, Value>,
}


/// One hit, every peer text already in its visible form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryRecord {
    pub source: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub logtype: u32,
    pub service: &'static str,
    pub username: Option<String>,
    pub credential: Option<String>,
    pub detail: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryLine {
    Hit(CanaryRecord),
    NotAHit,
}


/// The five counters of one summary window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanaryCounts {
    pub suppressed: u64,
    pub skipped: u64,
    pub oversize: u64,
    pub capped: u64,
    pub missed: u64,
}


/// Where the pre-scan of one line stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShapeScan {
    pub depth: usize,
    pub containers: usize,
    pub elements: usize,
    pub in_string: bool,
    pub escaped: bool,
}


/// Services reached over UDP: the source of a datagram proves nothing, so their hits are folded by service.
pub const UDP_SERVICES: [&str; 1] = ["snmp"];


/// One key gives at most one event in this time.
pub const CANARY_DEDUPE_MS: Millis = 60_000;


/// The keys remembered at once; past it a new key is still an event.
pub const CANARY_MAX_SOURCES: usize = 4_096;


/// Hit events of one 60 s window: 60 windows of 15 stay under the 1 000 new alerts an hour one rule may raise.
pub const CANARY_MAX_EVENTS_PER_WINDOW: u64 = 15;


pub const CANARY_SUMMARY_MS: Millis = 60_000;


/// Lines of one tick, all in memory at once: 256 lines of 262 144 bytes are 64 MiB.
pub const CANARY_LINES_PER_TICK: usize = 256;


pub const MAX_TICKS_PER_ROUND: usize = 16;


/// The rotated files OpenCanary keeps beside its log: `.1` to `.3`.
pub const LOG_BACKUPS: usize = 3;


/// The settings of `ostyr-site-canary`: every field but `interval_seconds` is start-only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanarySettings {
    pub tenant: String,
    pub address: String,
    pub log_file: String,
    pub agent_spool_file: String,
    pub audit_file: String,
    pub state_dir: String,
    pub interval_seconds: u64,
}


/// Who a hit is folded with: the peer, or the service alone when the peer address proves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CanaryOrigin {
    Source(IpAddr),
    Service(&'static str),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanaryKey {
    pub origin: CanaryOrigin,
    pub credentials: bool,
}


/// When a key last gave an event, when it was last seen, and the lines folded since that event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyState {
    pub emitted_ms: Millis,
    pub seen_ms: Millis,
    pub repeats: u64,
}


/// The keys of the last window and the events the current one has used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DedupeTable {
    pub keys: BTreeMap<CanaryKey, KeyState>,
    pub window_ms: Millis,
    pub emitted: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    Emit { repeats: u64 },
    Fold,
    Capped,
}


/// Why the log gives no line; each change is one log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFault {
    Absent,
    Refused,
    Unreadable,
}


/// The follower of the log, or the cursor it will start from once the log can be opened.
#[derive(Debug, Default)]
pub struct LogReader {
    pub follower: Option<Follower>,
    pub saved: Option<Cursor>,
}


/// One read of the log: its lines, what was lost, the cursor after it, and whether more lines wait.
#[derive(Debug)]
pub struct LogRead {
    pub lines: Vec<String>,
    pub oversize: u64,
    pub missed: u64,
    pub skipping: bool,
    pub cursor: io::Result<Cursor>,
    pub more: bool,
}


/// The counters of the running summary window; a line that never ends counts once per window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SummaryWindow {
    pub started_ms: Option<Millis>,
    pub counts: CanaryCounts,
    pub skipping: bool,
}


/// Counts of the whole run, for the log only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanaryTotals {
    pub appended: u64,
    pub ignored: u64,
    pub refused_contract: u64,
    pub outbox_pauses: u64,
    pub append_failures: u64,
    pub cursor_failures: u64,
}


/// The reader, the dedupe table, the summary window and the lines not yet in the outbox.
#[derive(Debug)]
pub struct CanaryRuntime {
    pub log_file: PathBuf,
    pub address: Ipv4Addr,
    pub reader: LogReader,
    pub fault: Option<LogFault>,
    pub table: DedupeTable,
    pub window: SummaryWindow,
    pub pending: Vec<String>,
    pub awaiting: Option<Cursor>,
    pub written: Option<Cursor>,
    pub paused: bool,
    pub totals: CanaryTotals,
    pub state_dir: DirHandle,
    pub agent: AgentSpool,
}


/// The side effects and clocks of a round: `monotonic` drives the windows, `wall` stamps the events.
#[derive(Clone, Copy)]
pub struct CanaryIo<'a> {
    pub append: AppendFn,
    pub store_cursor: CanaryCursorFn,
    pub monotonic: &'a NowFn<'a>,
    pub wall: &'a WallFn<'a>,
}
