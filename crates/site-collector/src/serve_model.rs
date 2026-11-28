use crate::listen_model::ListenerStats;
use crate::types::{AuditOpenFn, GateHookFn, HookFn};
use std::time::Duration;


pub const SEGMENT_BYTES: u64 = 1 << 20;


pub const TOTAL_BYTES: u64 = 1 << 24;


pub const FORWARD_INTERVAL_MS: u64 = 1000;


pub const EVENT_POLL: Duration = Duration::from_millis(250);


pub const DEBOUNCE_MILLIS: u64 = 300;


pub const MAX_EVENTS: u64 = u64::MAX;


pub const SECONDS_PER_YEAR: u64 = 31_556_952;


pub const FIRST_YEAR: i32 = 1970;


/// `ListenerStats` losses summed into `AdmissionDrops` and named in the per-pass warning.
pub const ADMISSION_LOSS_FIELDS: &[&str] = &[
    "dropped_rate",
    "dropped_table_full",
    "dropped_unknown",
    "dropped_parse",
    "dropped_too_long",
    "dropped_undeclared_rate",
    "flow_records_over_budget",
];


/// `ListenerStats` losses named by their own `error!` at the event.
pub const OWN_LOG_LOSS_FIELDS: &[&str] = &["spool_errors", "receive_errors"];


/// `ListenerStats` fields that count work done, not a loss.
pub const NON_LOSS_FIELDS: &[&str] = &["received", "accepted", "flows_accepted", "flow_records"];


pub const ACTOR_ID: &str = "site-collector";


pub const MODULE_NAME: &str = "site-collector";


pub const UDP_TABLE: &str = "/proc/net/udp";


pub const UDP6_TABLE: &str = "/proc/net/udp6";


pub const MAX_TABLE_BYTES: u64 = 1 << 24;


pub const INODE_COLUMN: usize = 9;


pub const DROPS_COLUMN: usize = 12;


pub const PROGRAM: &str = "ostyr-site-collector";


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceEvent {
    Idle,
    Reload,
    Stop,
}


pub struct Hooks<'a> {
    pub before_forward: &'a HookFn<'a>,
    pub draining: &'a HookFn<'a>,
    pub open_audit: &'a AuditOpenFn<'a>,
    pub drained: &'a GateHookFn<'a>,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpoolDrops {
    pub low: u64,
    pub high: u64,
    pub missing_segments: u64,
    pub unlink_failures: u64,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdmissionDrops {
    pub rate: u64,
    pub table_full: u64,
    pub unknown: u64,
    pub parse: u64,
    pub too_long: u64,
    pub undeclared_rate: u64,
    pub flow_records_over_budget: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketDrops {
    pub inode: u64,
    pub drops: u64,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KernelMark {
    #[default]
    Unavailable,
    Counted(SocketDrops),
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TickMarks {
    pub spool: SpoolDrops,
    pub stats: ListenerStats,
    pub kernel: KernelMark,
    pub kernel_total: u64,
}
