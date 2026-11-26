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


pub const ACTOR_ID: &str = "site-collector";


pub const MODULE_NAME: &str = "site-collector";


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
