use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::RangeInclusive;


/// The longest log line that is read; the follower and the parser share it.
pub const CANARY_MAX_LINE_BYTES: usize = 262_144;


pub const CANARY_MAX_DEPTH: usize = 4;


/// Objects and arrays one line may open.
pub const CANARY_MAX_CONTAINERS: usize = 32;


/// Commas one line may hold outside its strings.
pub const CANARY_MAX_ELEMENTS: usize = 256;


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
    RedisAuth,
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
        credential: FieldSource::RedisAuth,
        detail: FieldSource::RedisCommand,
        ..UNKNOWN_ROW
    },
];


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
