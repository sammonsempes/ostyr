use crate::harness::TEST_VERSION;
use agent_channel::agent_app::AgentFile;
use agent_channel::gate::EventGate;
use agent_channel::model::Executors;
use agent_channel::session::{EventLane, RunFlags, RunPlan};
use agent_channel::types::{DialFn, PauseFuture};
use std::time::Duration;
use tokio::time::Instant;


/// The parts of a run that a test builds without an agent file of its own.
#[derive(Default)]
pub struct Parts {
    pub gate: EventGate,
    pub lane: EventLane,
    pub flags: RunFlags,
}


pub fn ready_pause(_delay: Duration) -> PauseFuture {
    Box::pin(std::future::ready(()))
}


/// A plan over given dialers (orders, then events), with real threads and no pause between attempts.
pub fn plan_of<'a>(
    parts: &'a Parts,
    file: &'a AgentFile,
    executors: &'a Executors<'a>,
    (orders_dial, events_dial): (&'a DialFn, &'a DialFn),
    stop_at: Instant,
) -> RunPlan<'a> {
    RunPlan {
        file,
        executors,
        orders_dial,
        events_dial,
        pause: &ready_pause,
        spawn: agent_channel::blocking::spawn_named,
        lane: &parts.lane,
        gate: &parts.gate,
        flags: &parts.flags,
        stop_at,
    }
}


/// Executors that carry only what the test names.
pub fn bare_executors<'a>() -> Executors<'a> {
    Executors {
        version: TEST_VERSION,
        ..Executors::default()
    }
}
