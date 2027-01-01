use crate::types::{EncodeFn, Runner};
use ecs_normalise::types::SeenIds;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use time::OffsetDateTime;


pub const WEVTUTIL_PATH: &str = r"C:\Windows\System32\wevtutil.exe";


#[cfg(windows)]
pub const WORKING_DIRECTORY: &str = r"C:\Windows\System32";


#[cfg(not(windows))]
pub const WORKING_DIRECTORY: &str = "/";


pub const MAX_EVENTS_PER_POLL: u32 = 500;


pub const MAX_ITEM_BYTES: usize = 1_048_576;


pub const MAX_OUTPUT_BYTES: usize = 8_388_608;


pub const MAX_READ_ROUNDS: usize = MAX_OUTPUT_BYTES + 1;


pub const QUERY_DEADLINE_SECONDS: u64 = 30;


pub const MAX_SYSTEM_BYTES: usize = 4_096;


pub const MAX_CURSOR_BYTES: u64 = 128;


pub const MAX_TIME_BYTES: usize = 40;


pub const CHANNEL_NOT_FOUND_EXIT: i32 = 15007;


/// The cap of one `wevtutil gl` answer (755 bytes measured).
pub const CONFIG_OUTPUT_BYTES: usize = 65_536;


/// A state that rests on a deadline is told at this many polls in a row.
pub const DEADLINE_POLLS: u32 = 3;


/// A log with a cursor is called cleared at this many empty answers in a row.
pub const EMPTY_POLLS: u32 = 2;


pub const MAX_RECORD_ID: u64 = u64::MAX >> 1;


pub const MAX_ID_DIGITS: usize = 20;


pub const MAX_EVENT_ID_DIGITS: usize = 5;


pub const DATA_CUT_BYTES: usize = 8_000;


pub const ENTITY_LOOKBACK: usize = 12;


pub const READ_CHUNK_BYTES: usize = 65_536;


pub const CHANNEL_DEPTH: usize = 4;


pub const LOCK_ATTEMPTS: u32 = 3_000;


pub const HIGH_SURROGATE_FIRST: u16 = 0xD800;


pub const HIGH_SURROGATE_LAST: u16 = 0xDBFF;


pub const LOW_SURROGATE_FIRST: u16 = 0xDC00;


pub const LOW_SURROGATE_LAST: u16 = 0xDFFF;


pub const BYTE_ORDER_MARK: u16 = 0xFEFF;


pub const NONCHARACTER_FFFE: u16 = 0xFFFE;


pub const NONCHARACTER_FFFF: u16 = 0xFFFF;


pub const GUID_TEXT_BYTES: usize = 36;


pub const GUID_HYPHENS: [usize; 4] = [8, 13, 18, 23];


pub const TIME_SHAPE: &str = "DDDD-DD-DDTDD:DD:DD.DDDDDDDZ";


pub const MONTHS_PER_YEAR: u32 = 12;


pub const HOURS_PER_DAY: u32 = 24;


pub const MINUTES_PER_HOUR: u32 = 60;


pub const SECONDS_PER_MINUTE: u32 = 60;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Flag,
    Count,
    Text,
    Time,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spec {
    pub source: &'static str,
    pub name: &'static str,
    pub kind: Kind,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefenderRefusal {
    Unavailable,
    Malformed,
    Undecodable,
}


pub const FIRST_PRINTABLE_UNIT: u16 = 0x20;


pub const TAB_UNIT: u16 = 0x09;


pub const LINE_FEED_UNIT: u16 = 0x0A;


pub const CARRIAGE_RETURN_UNIT: u16 = 0x0D;


pub const REPLACEMENT: char = '\u{FFFD}';


pub const NEWEST_COUNT: u32 = 1;


pub const POLL_INTERVAL_SECONDS: u64 = 10;


pub const MAX_REPOLLS_PER_CYCLE: u32 = 4;


/// How often a child in flight looks at the stop flag.
pub const STOP_POLL_MILLIS: u64 = 250;


pub const REPLACED_LABEL: &str = "agent.utf16_replaced";


pub const UNKNOWN_SYSMON_DATASET: &str = "sysmon.unknown";


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Sysmon,
    Security,
    Defender,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Channel {
    pub key: &'static str,
    pub name: &'static str,
    pub cursor_file: &'static str,
    pub source: Source,
}


pub const SYSMON: Channel = Channel {
    key: "sysmon",
    name: "Microsoft-Windows-Sysmon/Operational",
    cursor_file: "sysmon.cursor",
    source: Source::Sysmon,
};


pub const SECURITY: Channel = Channel {
    key: "security",
    name: "Security",
    cursor_file: "security.cursor",
    source: Source::Security,
};


pub const DEFENDER_CHANNEL: Channel = Channel {
    key: "defender",
    name: "Microsoft-Windows-Windows Defender/Operational",
    cursor_file: "defender.cursor",
    source: Source::Defender,
};


pub const KNOWN_CHANNELS: [Channel; 3] = [SYSMON, SECURITY, DEFENDER_CHANNEL];


#[derive(Debug, Clone)]
pub struct RunRequest<'a> {
    pub program: &'a str,
    pub args: &'a [String],
    pub max_bytes: usize,
    pub deadline_seconds: u64,
    pub environment: Option<&'a [(&'a str, &'a str)]>,
    pub stop: Option<&'a AtomicBool>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEnd {
    Done,
    Capped,
    Deadline,
    Failed(Option<i32>),
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorState {
    Missing,
    Invalid,
    Recreated,
    /// The record of the cursor is gone and the oldest one is the next: everything read was erased.
    Cleared {
        record_id: u64,
        time: String,
        created: Option<String>,
    },
    Valid {
        record_id: u64,
        time: String,
        created: Option<String>,
    },
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapReason {
    Hole,
    CursorInvalid,
    CursorAhead,
    LogRecreated,
    LogCleared,
    Utf16,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Oversized,
    Malformed,
    Forged,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    Complete,
    Oversized,
    Nested,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub kind: ItemKind,
    pub text: String,
    pub size: usize,
    pub replaced: u32,
}


#[derive(Debug, Default)]
pub struct Splitter {
    pub inside: bool,
    pub item: String,
    pub size: usize,
    pub start_match: usize,
    pub end_match: usize,
    pub nested: bool,
    pub replaced: u32,
}


#[derive(Debug, Default)]
pub struct Utf16State {
    pub carry: Option<u8>,
    pub high: Option<u16>,
    pub started: bool,
    pub bad_order: bool,
}


#[derive(Debug, Default)]
pub struct Stream {
    pub decoder: Utf16State,
    pub splitter: Splitter,
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemInfo {
    pub record_id: Option<u64>,
    pub event_id: Option<u32>,
    pub time: Option<String>,
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PollTotals {
    pub spooled: u64,
    pub unknown: u64,
    pub malformed: u64,
    pub oversized: u64,
    pub holes: u64,
    pub forged: u64,
    pub utf16: u64,
    pub utf16_replaced: u64,
    pub cursor_ahead: u64,
    pub cursor_invalid: u64,
    pub channel_absent: u64,
    pub output_capped: u64,
    pub deadline: u64,
    pub batch_halved: u64,
    pub query_failed: u64,
    pub log_recreated: u64,
    pub log_cleared: u64,
    pub creation_unknown: u64,
    pub spool_full: u64,
    pub full_batches: u64,
}


/// Whether a channel can tell anything, as the platform is told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelHealth {
    Enabled,
    Disabled,
    Absent,
    Unreadable,
}


/// Why a channel is unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthReason {
    Exit(i32),
    NoAnswer,
    NotRun,
    Config,
}


/// One verdict on a channel; `late` when it rests on a deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthReading {
    pub health: ChannelHealth,
    pub reason: Option<HealthReason>,
    pub late: bool,
}


/// `reported` is the last state told, `last_newest` the newest id of the last poll that read one, `late_polls` and `empty_polls` those in a row, `cleared_told` a clear told once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelState {
    pub batch: u32,
    pub paused_polls: u32,
    pub reported: Option<ChannelHealth>,
    pub last_newest: Option<u64>,
    pub late_polls: u32,
    pub empty_polls: u32,
    pub cleared_told: bool,
}


impl Default for ChannelState {
    fn default() -> Self {
        Self {
            batch: MAX_EVENTS_PER_POLL,
            paused_polls: 0,
            reported: None,
            last_newest: None,
            late_polls: 0,
            empty_polls: 0,
            cleared_told: false,
        }
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drained {
    Eof,
    Capped,
    Deadline,
    Stopped,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Line(String),
    UnknownLine(String),
    Skipped,
    Refused(Refusal),
}


/// `Refused` is an exit code, `Late` the deadline, `Stopped` a run the service stop ended, `Failed` any other answer that names no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Newest {
    Id(u64),
    Empty,
    Absent,
    Refused(i32),
    Late,
    Stopped,
    Failed,
}


#[derive(Debug)]
pub struct First {
    pub end: RunEnd,
    pub info: Option<SystemInfo>,
    pub torn: bool,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Item(SystemInfo),
    Empty,
    Failed,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Intact,
    Recreated,
    Cleared,
    Failed,
}


#[derive(Debug)]
pub struct Plan {
    pub after: u64,
    pub cursor: Option<u64>,
    pub lines: Vec<String>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgedAt {
    pub first: Option<u64>,
    pub breaking: Option<u64>,
    pub count_only: bool,
}


#[derive(Debug)]
pub struct Pending {
    pub id: u64,
    pub replaced: u32,
    pub info: SystemInfo,
    pub size: usize,
    pub outcome: Outcome,
}


#[derive(Debug, Default)]
pub struct Batch {
    pub lead: Vec<String>,
    pub pending: Vec<Pending>,
    pub forged: Option<ForgedAt>,
    pub seen: u64,
    pub after: u64,
    pub newest: u64,
    pub limit: u32,
    pub cursor: Option<u64>,
    pub totals: PollTotals,
}


#[derive(Debug, Default)]
pub struct Settled {
    pub lines: Vec<String>,
    pub last: Option<(u64, String)>,
    pub refetch: bool,
}


#[derive(Clone, Copy)]
pub struct ItemContext<'a> {
    pub channel: &'a Channel,
    pub encode: EncodeFn,
    pub line_limit: usize,
}


pub struct PollEnv<'a> {
    pub run: Runner<'a>,
    pub encode: EncodeFn,
    pub program: &'a str,
    pub state_dir: &'a Path,
    pub spool: &'a Path,
    pub line_limit: usize,
    pub lock_attempts: u32,
    pub max_output_bytes: usize,
    pub deadline_seconds: u64,
    pub max_spool_bytes: u64,
    pub max_batch: u32,
    pub seen: &'a mut SeenIds,
    pub now: fn() -> OffsetDateTime,
}


pub const DESKTOP_SWITCH_NAME: &str = "desktop.yaml";


pub const MAX_SWITCH_BYTES: u64 = 32;


pub const SWITCH_ENABLED_BYTES: &[u8] = b"enabled: true\n";


pub const SWITCH_DISABLED_BYTES: &[u8] = b"enabled: false\n";


pub const WORD_NO_SESSION: &str = "no_session";


pub const WORD_AMBIGUOUS_SESSION: &str = "ambiguous_session";


pub const WORD_SESSION_UNREADABLE: &str = "session_unreadable";


pub const WORD_DISABLED: &str = "disabled";


pub const WORD_SWITCH_REFUSED: &str = "switch_refused";
