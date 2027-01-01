use crate::listen_model::ListenerKind;


pub const CURSOR_FILE: &str = "forward.cursor";


pub const CURSOR_TEMPORARY: &str = "forward.cursor.tmp";


pub const CURSOR_MAX_BYTES: u64 = 32;


pub const MAX_FORWARD_BATCH_RECORDS: usize = 1000;


pub const MAX_PASS_BATCHES: usize = 16;


pub const MAX_AGENT_SPOOL_BYTES: u64 = 64 * 1024 * 1024;


pub const MAX_FORWARD_MESSAGE_BYTES: usize = 1024;


pub const MAX_FORWARD_HOST_BYTES: usize = 253;


pub const MAX_RAW_HOST_BYTES: usize = 64;


pub const UNKNOWN_FACILITY: &str = "unknown";


pub const NANOS_PER_MILLI: i128 = 1_000_000;


pub const MODULE: &str = "syslog";


/// The app names under which OpenSSH writes its login lines.
pub const SSHD_APPS: [&str; 2] = ["sshd", "sshd-session"];


pub const FOLD_PREFIX: &str = "message repeated ";


pub const FOLD_OPEN: &str = " times: [";


pub const FOLD_CLOSE: char = ']';


pub const MAX_FOLD_DIGITS: usize = 4;


pub const FACILITY_NAMES: &[&str] = core_export::collector_line::FACILITY_NAMES;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardLimits {
    pub kind: ListenerKind,
    pub max_records: usize,
    pub agent_spool_max_bytes: u64,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForwardReport {
    pub forwarded: u64,
    pub skipped_unparsable: u64,
    pub skipped_unknown_version: u64,
    pub refused_full: u64,
    pub time_substituted: u64,
    pub unframed: u64,
    pub no_receipt: u64,
}


/// The event lines of one record and how many of its times were replaced by the forward time.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EventLines {
    pub lines: Vec<String>,
    pub time_substituted: u64,
    pub unframed: u64,
    pub no_receipt: u64,
}


pub const EPOCH_FILE: &str = "spool.epoch";


pub const EPOCH_TEMPORARY: &str = "spool.epoch.tmp";


pub const EPOCH_BYTES: usize = 16;
