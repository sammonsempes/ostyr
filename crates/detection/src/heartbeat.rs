//! The liveness file of the service: touched from the bus loop's own cycle boundary, never from a timer thread.

use crate::types::{NowFn, TouchFn};
use core_config::heartbeat::{HeartbeatState, HEARTBEAT_PERIOD_SECONDS};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::{Instant, SystemTime};


pub const MILLIS_PER_SECOND: u64 = 1000;


/// The cadence of a touch while cycles complete, in milliseconds.
pub const HEARTBEAT_PERIOD_MS: u64 = HEARTBEAT_PERIOD_SECONDS * MILLIS_PER_SECOND;


/// What the loop carries between two cycles: the touch state, when it last touched and how often it was asked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pulse {
    pub state: HeartbeatState,
    pub last_ms: Option<u64>,
    pub calls: u64,
}


/// What one cycle boundary needs: the file (none means no heartbeat), the clock, the touch and whether the other essential loop still runs.
pub struct Beating {
    pub path: Option<PathBuf>,
    pub now: Box<NowFn>,
    pub touch: TouchFn,
    pub retro_ended: Option<Arc<AtomicBool>>,
}


/// False once the retro thread has ended: the service then reports unhealthy on purpose.
pub fn retro_alive(beating: &Beating) -> bool {
    beating.retro_ended.as_ref().is_none_or(|ended| !ended.load(Ordering::SeqCst))
}


static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);


pub fn real_now() -> (u64, SystemTime) {
    let elapsed = ORIGIN.elapsed();
    let millis = elapsed
        .as_secs()
        .saturating_mul(MILLIS_PER_SECOND)
        .saturating_add(u64::from(elapsed.subsec_millis()));
    (millis, SystemTime::now())
}


/// Due once a cycle has completed (the first call is the start of cycle one) and a period has passed since the last touch.
pub fn pulse_due(pulse: Pulse, now_ms: u64) -> bool {
    pulse.calls > 1 && pulse.last_ms.is_none_or(|last| now_ms.saturating_sub(last) >= HEARTBEAT_PERIOD_MS)
}


/// One cycle boundary: touches when due and the retro thread has not ended; a failed touch is logged on change and counted, never returned.
pub fn pulse_once(pulse: Pulse, beating: &Beating) -> Pulse {
    let counted = Pulse {
        calls: pulse.calls.saturating_add(1),
        ..pulse
    };
    let (now_ms, wall) = (beating.now)();
    match &beating.path {
        Some(path) if pulse_due(counted, now_ms) && retro_alive(beating) => Pulse {
            state: (beating.touch)(path, wall, counted.state),
            last_ms: Some(now_ms),
            ..counted
        },
        _ => counted,
    }
}
