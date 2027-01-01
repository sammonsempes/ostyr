//! The caller of an open terminal is checked again every 30 s: the first word that ends his right goes to the pump, once.
#![cfg(unix)]


use crate::types::{DelayFn, DrawFn, HeldCheckFn};
use agent_command::sign::os_random;
use agent_command::types::BoxError;
use core_api::idp_check::{recheck_held, Held, HeldRequest};
use core_api::types::SharedState;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{interval_at, timeout, Instant, MissedTickBehavior};


pub const RECHECK_SECONDS: u64 = 30;


/// One check, whatever it waits for; past it nothing is known.
pub const RECHECK_LIMIT_SECONDS: u64 = 10;


/// Checks in a row that could not be decided and are borne; the next one ends the terminal.
pub const MAX_DEFERRED: u32 = 2;


/// 12.5 hours of checks: above the longest session a policy allows (12 hours) and the last output of its client.
pub const MAX_RECHECKS: u32 = 1_500;


pub const RECHECK_DEFERRED: &str = "recheck_deferred";


/// The task of the checks ended without a word.
pub const RECHECK_LOST: &str = "recheck_lost";


pub const RECHECK_CAP: &str = "recheck_cap";


/// How the checks of one terminal run; a test replaces the check, the first delay and the cap.
#[derive(Clone)]
pub struct RecheckParts {
    pub check: HeldCheckFn,
    pub first_delay: DelayFn,
}


/// The task of the checks of one socket; its drop ends it.
pub struct RecheckTask {
    pub task: JoinHandle<()>,
}


impl Drop for RecheckTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}


pub fn recheck_parts() -> RecheckParts {
    RecheckParts {
        check: Arc::new(|app, held| Box::pin(async move { recheck_held(&app, held).await })),
        first_delay,
    }
}


/// 1 to 30 s, so that terminals opened together do not ask together for the few places of the check; the whole period when the system gives no random byte.
pub fn delay_from(draw: DrawFn) -> Duration {
    let mut drawn = [0; size_of::<u64>()];
    let seconds = match draw(&mut drawn) {
        Ok(()) => u64::from_le_bytes(drawn) % RECHECK_SECONDS + 1,
        Err(error) => {
            let cause = error.to_string();
            tracing::warn!(terminal_recheck_delay = cause);
            RECHECK_SECONDS
        }
    };
    Duration::from_secs(seconds)
}


pub fn first_delay() -> Duration {
    delay_from(|buffer| os_random(buffer).map_err(BoxError::from))
}


/// One check under its limit; no answer in time is not an end.
pub async fn check_once(app: &SharedState, held: &HeldRequest, check: &HeldCheckFn) -> Held {
    timeout(Duration::from_secs(RECHECK_LIMIT_SECONDS), check(Arc::clone(app), held.clone()))
        .await
        .unwrap_or(Held::Deferred)
}


/// Checks at once, then after the first delay, then every `RECHECK_SECONDS`, up to the word that ends the terminal.
pub async fn watch(app: SharedState, held: HeldRequest, parts: RecheckParts) -> &'static str {
    let mut ticks = interval_at(Instant::now() + (parts.first_delay)(), Duration::from_secs(RECHECK_SECONDS));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (mut word, mut deferred, mut turns) = (None, 0, 0);
    while word.is_none() && turns < MAX_RECHECKS {
        if turns > 0 {
            ticks.tick().await;
        }
        let outcome = check_once(&app, &held, &parts.check).await;
        deferred = if outcome == Held::Deferred { deferred + 1 } else { 0 };
        word = match outcome {
            Held::Ended(reason) => Some(reason),
            Held::Alive | Held::Deferred => (deferred > MAX_DEFERRED).then_some(RECHECK_DEFERRED),
        };
        turns += 1;
    }
    word.unwrap_or(RECHECK_CAP)
}


/// Starts the checks of one socket. A task that panics drops the sender: the pump reads that as an end, never as "still allowed".
pub fn start_recheck(app: SharedState, held: HeldRequest, parts: RecheckParts) -> (RecheckTask, oneshot::Receiver<&'static str>) {
    let (sender, word) = oneshot::channel();
    let task = tokio::spawn(async move {
        let told = sender.send(watch(app, held, parts).await).is_ok();
        tracing::debug!(told, "terminal checks over");
    });
    (RecheckTask { task }, word)
}
