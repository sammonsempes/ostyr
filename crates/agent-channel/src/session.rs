use crate::agent_app::{announce_healthy, now_seconds, run_attempts, settle_events, AgentFile, EventsOutcome};
use crate::blocking::{await_started, start_on_thread, CLAIM_SITE, CLAIM_THREAD, SETTLE_SITE, SETTLE_THREAD};
use crate::client::{deliver_events, heartbeat, run_commands_until};
use crate::error::{AppError, ChannelError};
use crate::gate::{urgent, EventGate};
use crate::model::{CommandRun, Delivered, Executors};
use crate::proto::EventBatch;
use crate::relay::{error_text, is_rate_refusal, tripped};
use crate::spool::{claim_spool, Spool, MAX_SPOOL_BATCHES};
use crate::types::{DialFn, ExecuteFn, PauseFn, SpawnFn};
use agent_command::model::Verifier;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::time::{sleep, sleep_until, Instant};
use tonic::transport::Channel;


/// How long the agent asks the gateway to keep an order stream with nothing to send; an old gateway ends it at once.
pub const ORDER_WAIT_SECONDS: u32 = 60;


pub const HEARTBEAT_SECONDS: u64 = 30;


/// A run starts no new order and no new claim after this, whatever the server does.
pub const RUN_MAX_SECONDS: u64 = 90;


pub const MAX_BEATS_PER_SESSION: u64 = RUN_MAX_SECONDS / HEARTBEAT_SECONDS;


/// Pause between two claims of the spool, equal to the `AGENT_CYCLE_SECONDS` of both agents.
pub const CLAIM_PAUSE_SECONDS: u64 = 5;


/// 90 s of claims every 5 s, and 90 s of full claims at 200 lines a second.
pub const MAX_CLAIMS_PER_RUN: u32 = 36;


/// The connection of the events is dropped after this long without a line.
pub const EVENTS_IDLE_SECONDS: u64 = 60;


/// The connection of the events, kept from one claim to the next: a server that stops reading them blocks no heartbeat.
#[derive(Debug, Default)]
pub struct EventLane {
    pub channel: Mutex<Option<Channel>>,
}


/// The signals of one run: the endpoint failed, no new claim starts, a delivery is cut, the events side is done.
#[derive(Debug, Default)]
pub struct RunFlags {
    pub trip: Arc<watch::Sender<bool>>,
    pub ending: watch::Sender<bool>,
    pub cut: watch::Sender<bool>,
    pub drained: watch::Sender<bool>,
}


/// What both sides of a run share; both dialers give a channel whose heartbeat was answered.
#[derive(Clone, Copy)]
pub struct RunPlan<'a> {
    pub file: &'a AgentFile,
    pub executors: &'a Executors<'a>,
    pub orders_dial: &'a DialFn,
    pub events_dial: &'a DialFn,
    pub pause: &'a PauseFn,
    pub spawn: SpawnFn,
    pub lane: &'a EventLane,
    pub gate: &'a EventGate,
    pub flags: &'a RunFlags,
    pub stop_at: Instant,
}


/// When a run stops: `RUN_MAX_SECONDS` after its start, or the cut of a relay if it comes first.
pub fn run_end(start: Instant, cut: Option<Instant>) -> Instant {
    let longest = start + Duration::from_secs(RUN_MAX_SECONDS);
    cut.map_or(longest, |at| at.min(longest))
}


fn lane_of(lane: &EventLane) -> MutexGuard<'_, Option<Channel>> {
    lane.channel.lock().unwrap_or_else(PoisonError::into_inner)
}


/// Drops the connection of the events once no line went through it for `EVENTS_IDLE_SECONDS`.
pub fn drop_idle(lane: &EventLane, idle: Duration) {
    if idle >= Duration::from_secs(EVENTS_IDLE_SECONDS) {
        *lane_of(lane) = None;
    }
}


/// The dialer of the orders: first the channel that `select_endpoint` opened, then `dial` for each new attempt.
pub fn first_dialer(channel: Channel, dial: Box<DialFn>) -> Box<DialFn> {
    let first = Mutex::new(Some(channel));
    Box::new(move || match first.lock().unwrap_or_else(PoisonError::into_inner).take() {
        Some(opened) => Box::pin(std::future::ready(Ok(opened))),
        None => dial(),
    })
}


/// The kept channel if it still answers a heartbeat, else a new one that is kept; a refusal on rate keeps it and fails the attempt.
async fn lane_channel(dial: &DialFn, lane: &EventLane, version: &str) -> Result<Channel, ChannelError> {
    let kept = lane_of(lane).clone();
    let probed = match kept {
        Some(channel) => heartbeat(channel.clone(), version).await.map(|_reply| channel),
        None => Err(ChannelError::EndpointLost),
    };
    match probed {
        Err(error) if !is_rate_refusal(&error) => {
            let fresh = dial().await?;
            *lane_of(lane) = Some(fresh.clone());
            Ok(fresh)
        }
        other => other,
    }
}


/// The dialer of the events: one connection for the claims of a run.
pub fn lane_dialer(dial: Box<DialFn>, lane: Arc<EventLane>, version: String) -> Box<DialFn> {
    let shared: Arc<DialFn> = Arc::from(dial);
    Box::new(move || {
        let attempt_dial = Arc::clone(&shared);
        let attempt_lane = Arc::clone(&lane);
        let sent_version = version.clone();
        Box::pin(async move { lane_channel(attempt_dial.as_ref(), &attempt_lane, &sent_version).await })
    })
}


/// Sends a heartbeat every `HEARTBEAT_SECONDS`; ends only when one fails, which trips the endpoint. A refusal on rate is no failure.
pub async fn keep_beating(channel: Channel, plan: &RunPlan<'_>) -> ChannelError {
    let mut failed = None;
    let mut beats = 0;
    while failed.is_none() && beats < MAX_BEATS_PER_SESSION {
        sleep(Duration::from_secs(HEARTBEAT_SECONDS)).await;
        let beat = urgent(plan.gate, || heartbeat(channel.clone(), plan.executors.version)).await;
        failed = beat.err().filter(|error| !is_rate_refusal(error));
        beats += 1;
    }
    match failed {
        Some(error) => {
            let text = error_text(&error);
            tracing::warn!(error = ?text, "heartbeat of the run failed, the run ends");
            plan.flags.trip.send_replace(true);
            error
        }
        None => std::future::pending().await,
    }
}


/// The end of the orders: the end of the run, or the events side is done.
async fn orders_over(stop_at: Instant, drained: watch::Receiver<bool>) {
    tokio::select! {
        () = sleep_until(stop_at) => {}
        () = tripped(drained) => {}
    }
}


/// One order stream held open on a channel that answered, with its heartbeats; `healthy` is notified before the first order is read.
pub async fn session_attempt(plan: &RunPlan<'_>, verifier: &Verifier, execute: &ExecuteFn<'_>) -> Result<CommandRun, ChannelError> {
    let channel = (plan.orders_dial)().await?;
    announce_healthy(plan.executors.healthy);
    let stop = Box::pin(orders_over(plan.stop_at, plan.flags.drained.subscribe()));
    let orders = run_commands_until(channel.clone(), verifier, &now_seconds, execute, stop, (ORDER_WAIT_SECONDS, plan.gate));
    tokio::select! {
        biased;
        run = orders => run,
        error = keep_beating(channel.clone(), plan) => Err(error),
    }
}


/// Completes when an executor asks for a redial; without a `Notify` it never completes.
pub async fn restart_requested(restart: Option<&Notify>) {
    match restart {
        Some(notify) => notify.notified().await,
        None => std::future::pending().await,
    }
}


/// What cuts a run at once: its endpoint failed, or an executor changed the host's network, which is no failure.
async fn run_cut(plan: &RunPlan<'_>) -> Result<CommandRun, AppError> {
    tokio::select! {
        biased;
        () = tripped(plan.flags.trip.subscribe()) => Err(AppError::Channel(ChannelError::EndpointLost)),
        () = restart_requested(plan.executors.restart) => Ok(CommandRun::default()),
    }
}


/// Follows the orders until they end or the run is cut, then tells the events side; a delivery in flight can still be cut.
pub async fn follow_orders(plan: &RunPlan<'_>, verifier: &Verifier, execute: &ExecuteFn<'_>) -> Result<CommandRun, AppError> {
    let mut cut = Box::pin(run_cut(plan));
    let (run, was_cut) = tokio::select! {
        biased;
        run = &mut cut => (run, true),
        run = run_attempts(|| session_attempt(plan, verifier, execute), plan.pause) => (run, false),
    };
    plan.flags.cut.send_replace(was_cut);
    plan.flags.ending.send_replace(true);
    if was_cut {
        run
    } else {
        tokio::select! {
            biased;
            () = tripped(plan.flags.drained.subscribe()) => run,
            late = &mut cut => {
                plan.flags.cut.send_replace(true);
                late
            }
        }
    }
}


/// Claims the spool on its own thread.
pub async fn claim_on_thread(file: &AgentFile, spawn: SpawnFn) -> Result<Spool, AppError> {
    let owned = file.clone();
    let claim = start_on_thread(spawn, CLAIM_THREAD, move || claim_spool(&owned));
    await_started(CLAIM_SITE, claim).await?
}


/// Settles one claim on its own thread.
pub async fn settle_on_thread(
    file: &AgentFile,
    spool: &Spool,
    delivery: Result<Delivered, ChannelError>,
    spawn: SpawnFn,
) -> Result<EventsOutcome, AppError> {
    let owned_file = file.clone();
    let owned_spool = spool.clone();
    let settle = start_on_thread(spawn, SETTLE_THREAD, move || settle_events(&owned_file, &owned_spool, delivery));
    await_started(SETTLE_SITE, settle).await?
}


/// Delivers one claim, or gives up at once when the run is cut: the claimed file is then sent again by the next run.
async fn deliver_or_cut(plan: &RunPlan<'_>, batches: Vec<EventBatch>) -> Result<Delivered, ChannelError> {
    tokio::select! {
        biased;
        () = tripped(plan.flags.cut.subscribe()) => Err(ChannelError::EndpointLost),
        delivery = deliver_events(plan.events_dial, plan.pause, batches, plan.gate) => delivery,
    }
}


/// Whether another claim may start: at once after a full one that was delivered, else after `CLAIM_PAUSE_SECONDS`; never once the run is ending.
async fn goes_on(flags: &RunFlags, at_once: bool) -> bool {
    if at_once {
        !*flags.ending.borrow()
    } else {
        tokio::select! {
            biased;
            () = tripped(flags.ending.subscribe()) => false,
            () = sleep(Duration::from_secs(CLAIM_PAUSE_SECONDS)) => true,
        }
    }
}


/// Delivers and settles the first claim, then claims again while the run lasts, one claim at a time and at most `MAX_CLAIMS_PER_RUN`.
pub async fn deliver_claims(plan: &RunPlan<'_>, first: Spool) -> Result<EventsOutcome, AppError> {
    let mut total = EventsOutcome {
        acknowledged: Vec::new(),
        failures: 0,
    };
    let mut spool = first;
    let mut last_line = Instant::now();
    let mut claims = 1;
    let mut going = true;
    while going && claims <= MAX_CLAIMS_PER_RUN {
        let lines = spool.batches.len();
        let delivery = deliver_or_cut(plan, spool.batches.clone()).await;
        let at_once = lines >= MAX_SPOOL_BATCHES && delivery.is_ok();
        let events = settle_on_thread(plan.file, &spool, delivery, plan.spawn).await?;
        total.acknowledged.extend(events.acknowledged);
        total.failures += events.failures;
        if lines > 0 {
            last_line = Instant::now();
        }
        going = goes_on(plan.flags, at_once).await;
        drop_idle(plan.lane, last_line.elapsed());
        claims += 1;
        if going && claims <= MAX_CLAIMS_PER_RUN {
            spool = claim_on_thread(plan.file, plan.spawn).await?;
        }
    }
    Ok(total)
}


/// Runs the orders and the events side by side; the end of either ends the other, the claim in hand is always settled.
pub async fn run_session(
    plan: &RunPlan<'_>,
    first: Spool,
    verifier: &Verifier,
    execute: &ExecuteFn<'_>,
) -> (Result<EventsOutcome, AppError>, Result<CommandRun, AppError>) {
    let events = async {
        let settled = deliver_claims(plan, first).await;
        plan.flags.drained.send_replace(true);
        settled
    };
    tokio::join!(events, follow_orders(plan, verifier, execute))
}
