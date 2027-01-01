//! The liveness file of the service: touched from the bus loop's own cycle boundary, never from a timer thread.

use crate::types::{NowFn, TouchFn, UnopenedTenants};
use core_config::heartbeat::{next_verdict, round_start, round_verdict, HeartbeatState, Verdict, VerdictState, HEARTBEAT_PERIOD_SECONDS};
use siem_ingest::types::SharedRecord;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, PoisonError};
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


/// What one cycle boundary needs: the file (none means no heartbeat), the clock, the touch, the round's record, whether the other essential loop still runs and the tenants whose saved state could not be opened.
pub struct Beating {
    pub path: Option<PathBuf>,
    pub now: Box<NowFn>,
    pub touch: TouchFn,
    pub record: SharedRecord,
    pub retro_ended: Option<Arc<AtomicBool>>,
    pub unopened: UnopenedTenants,
}


/// False once the retro thread has ended: the service then reports unhealthy on purpose.
pub fn retro_alive(beating: &Beating) -> bool {
    beating.retro_ended.as_ref().is_none_or(|ended| !ended.load(Ordering::SeqCst))
}


/// False while one tenant's saved state cannot be opened: no rule judges that tenant's events.
pub fn states_opened(beating: &Beating) -> bool {
    beating.unopened.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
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


/// One cycle boundary: touches when the verdict is `Reached`, a touch is due, the retro thread has not ended and every saved state opened; a failed touch is counted, never returned.
pub fn pulse_once(pulse: Pulse, beating: &Beating, verdict: Verdict) -> Pulse {
    let counted = Pulse {
        calls: pulse.calls.saturating_add(1),
        ..pulse
    };
    let (now_ms, wall) = (beating.now)();
    match &beating.path {
        Some(path) if verdict == Verdict::Reached && pulse_due(counted, now_ms) && retro_alive(beating) && states_opened(beating) => Pulse {
            state: (beating.touch)(path, wall, counted.state),
            last_ms: Some(now_ms),
            ..counted
        },
        _ => counted,
    }
}


/// The boundary of the loop: the finished round's record (reset for the next) gives the verdict, then the pulse.
pub fn boundary(pulse: Pulse, verdicts: VerdictState, beating: &Beating) -> (Pulse, VerdictState) {
    let round = std::mem::replace(&mut *beating.record.lock().unwrap_or_else(PoisonError::into_inner), round_start());
    let adopted = next_verdict(verdicts, round_verdict(&round, verdicts.verdict));
    (pulse_once(pulse, beating, adopted.verdict), adopted)
}
