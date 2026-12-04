use agent_channel::types::PauseFuture;
use agent_windows::session::{boxed_cycles, SessionConfig};
use std::time::Duration;


pub const MANY_CYCLES: u64 = 1_000_000;


/// A pause that never ends: the channel session of a test stops after its first failed run and stays idle.
pub fn never_pause(_delay: Duration) -> PauseFuture {
    Box::pin(std::future::pending())
}


pub fn idle_session() -> SessionConfig {
    SessionConfig {
        pause: never_pause,
        max_cycles: MANY_CYCLES,
        cycles: boxed_cycles,
    }
}
