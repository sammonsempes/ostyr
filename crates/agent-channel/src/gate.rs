use crate::client::random_jitter;
use crate::error::ChannelError;
use crate::relay::is_rate_refusal;
use std::future::Future;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::sleep;


/// Times a heartbeat, a report or a subscription refused on rate is sent again.
pub const MAX_URGENT_RETRIES: u32 = 20;


pub const URGENT_PAUSE_MILLIS: u64 = 1_000;


/// Largest random part added to `URGENT_PAUSE_MILLIS`.
pub const URGENT_JITTER_MILLIS: u64 = 250;


/// Shut while at least one urgent request is being tried again: no event batch starts meanwhile.
#[derive(Debug, Default)]
pub struct EventGate {
    pub holders: watch::Sender<usize>,
}


/// Keeps the gate shut until it is dropped.
#[derive(Debug)]
pub struct GateHold<'a> {
    pub gate: &'a EventGate,
}


impl Drop for GateHold<'_> {
    fn drop(&mut self) {
        self.gate.holders.send_modify(|holders| *holders = holders.saturating_sub(1));
    }
}


pub fn hold_events(gate: &EventGate) -> GateHold<'_> {
    gate.holders.send_modify(|holders| *holders = holders.saturating_add(1));
    GateHold { gate }
}


/// Waits until nobody holds the gate; a gate that is gone is open.
pub async fn gate_open(mut holders: watch::Receiver<usize>) {
    if let Err(error) = holders.wait_for(|count| *count == 0).await {
        tracing::warn!(%error, "event gate dropped, events go on");
    }
}


/// The pause before an urgent request is sent again, between one second and a quarter more as chosen by `jitter`.
pub fn urgent_delay(jitter: u64) -> Duration {
    Duration::from_millis(URGENT_PAUSE_MILLIS + jitter % (URGENT_JITTER_MILLIS + 1))
}


fn refused_on_rate<Output>(outcome: &Result<Output, ChannelError>) -> bool {
    outcome.as_ref().is_err_and(is_rate_refusal)
}


/// Sends a request that goes before the events: refused on rate, it is sent again at most `MAX_URGENT_RETRIES` times with the gate shut; any other outcome is given as it is.
pub async fn urgent<Output, Pending>(gate: &EventGate, call: impl Fn() -> Pending) -> Result<Output, ChannelError>
where
    Pending: Future<Output = Result<Output, ChannelError>>,
{
    let mut outcome = call().await;
    let held = refused_on_rate(&outcome).then(|| hold_events(gate));
    let mut retries = 0;
    while refused_on_rate(&outcome) && retries < MAX_URGENT_RETRIES {
        sleep(urgent_delay(random_jitter())).await;
        outcome = call().await;
        retries += 1;
    }
    drop(held);
    outcome
}
