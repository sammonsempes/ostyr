use crate::listen_model::ListenerStats;
use crate::types::{AuditOpenFn, GateHookFn, HookFn, LossFn, Millis};
use core_config::heartbeat::HeartbeatState;
use std::fmt;
use std::time::Duration;


pub const SEGMENT_BYTES: u64 = 1 << 20;


pub const TOTAL_BYTES: u64 = 1 << 24;


pub const FORWARD_INTERVAL_MS: u64 = 1000;


pub const EVENT_POLL: Duration = Duration::from_millis(250);


pub const DEBOUNCE_MILLIS: u64 = 300;


pub const MAX_EVENTS: u64 = u64::MAX;


pub const SECONDS_PER_YEAR: u64 = 31_556_952;


pub const FIRST_YEAR: i32 = 1970;


/// The `ListenerStats` losses named in the per-pass warning: the one list `admission_drops` sums and the warning trigger reads.
pub const ADMISSION_LOSSES: &[(&str, LossFn)] = &[
    ("dropped_rate", |stats| stats.dropped_rate),
    ("dropped_table_full", |stats| stats.dropped_table_full),
    ("dropped_unknown", |stats| stats.dropped_unknown),
    ("dropped_parse", |stats| stats.dropped_parse),
    ("dropped_too_long", |stats| stats.dropped_too_long),
    ("dropped_undeclared_rate", |stats| stats.dropped_undeclared_rate),
    ("flow_records_over_budget", |stats| stats.flow_records_over_budget),
];


/// Datagrams read at most once the stop is requested: a queue is bounded by the receive buffer, a flood that keeps filling it is not waited for.
pub const MAX_DRAIN_READS: usize = 4096;


/// `ListenerStats` losses named by their own `error!` at the event.
pub const OWN_LOG_LOSS_FIELDS: &[&str] = &["spool_errors", "receive_errors"];


/// `ListenerStats` fields that count work done, not a loss.
pub const NON_LOSS_FIELDS: &[&str] = &["received", "accepted", "flows_accepted", "flow_records"];


pub const ACTOR_ID: &str = "site-collector";


pub const MODULE_NAME: &str = "site-collector";


pub const UDP_TABLE: &str = "/proc/net/udp";


pub const UDP6_TABLE: &str = "/proc/net/udp6";


pub const MAX_TABLE_BYTES: u64 = 1 << 24;


pub const MAX_TABLE_READS: usize = 3;


pub const INODE_COLUMN: usize = 9;


pub const DROPS_COLUMN: usize = 12;


pub const QUEUE_COLUMN: usize = 4;


pub const HEX_RADIX: u32 = 16;


pub const MILLIS_PER_SECOND: u64 = 1000;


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


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdmissionDrops {
    pub losses: Vec<(&'static str, u64)>,
}


impl fmt::Display for AdmissionDrops {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self
            .losses
            .iter()
            .map(|(name, count)| format!("{name}: {count}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.write_str(&text)
    }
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


#[derive(Debug, Clone, Default)]
pub struct TickMarks {
    pub spool: SpoolDrops,
    pub stats: ListenerStats,
    pub kernel: KernelMark,
    pub kernel_total: u64,
    pub health: Health,
}


/// Whether the last forward tick shows a collector that works; the class of a stop is a fixed word.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Health {
    #[default]
    Healthy,
    AgentSpoolFull,
    ForwardFailed,
    ReceiveFailed,
}


/// The heartbeat touches of the receive loop: the core state, the loop time of the last touch and the health of the last tick.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeartbeatTrack {
    pub state: HeartbeatState,
    pub last_touch: Option<Millis>,
    pub health: Health,
}
