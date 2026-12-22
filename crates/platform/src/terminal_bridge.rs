//! The platform end of one terminal session, started before the order is published: the server has processed its `shell.out` subscription first.
#![cfg(unix)]


use crate::commands_nats::{connect_options, NatsSettings};
use crate::shell_open::ShellPath;
use crate::terminal_caps::{reserve, CapRefusal, LiveKey, QueuedItem, Reservation, STATE_CLOSING, STATE_JOINED, STATE_WAITING};
use crate::types::TerminalClock;
use agent_command::types::BoxError;
use async_nats::{Client, Subscriber};
use bytes::Bytes;
use command_issue::issue::IssueAction;
use core_config::reload::current_config;
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use futures_util::StreamExt;
use remote_shell::attach_ticket_model::TICKET_SECONDS;
use remote_shell::backend::pg_store_fn;
use remote_shell::claim_model::SecretStore;
use remote_shell::error::StoreError;
use remote_shell::frames::{on_browser, on_clock, on_nats, on_stream_closed, start};
use remote_shell::frames_model::{AgentItem, BrowserItem, Closed, FrameSession, Identity, NatsMessage, Step};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::open_store::close_without_recording;
use remote_shell::session::CloseReason;
use remote_shell::sign_model::OrderRequest;
use remote_shell::types::SharedStore;
use siem_ingest::error::NatsError;
use siem_ingest::nats::{bounded, millis};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::mpsc::{channel, Sender};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{interval, Instant};


/// Messages of `shell.out` waiting for the bridge: half a second of the gateway's frame budget; past it messages are lost and the session ends on the sequence gap.
pub const SUBSCRIPTION_CAPACITY: usize = 512;


/// Commands waiting in the NATS client, as the gateway's own `SHELL_CLIENT_CAPACITY`: a publish on a dead link fills it, then waits under `publish_limit`.
pub const TERMINAL_CLIENT_CAPACITY: usize = 256;


/// Agent items waiting for the browser; a full queue ends the session.
pub const ITEMS_CAPACITY: usize = 2_048;


/// Bytes of agent data one session may hold for its browser, queued or being recorded; past it the session ends.
pub const ITEMS_BYTES: usize = 8_388_608;


pub const QUEUE_FULL: &str = "queue_full";


pub const QUEUE_BYTES: &str = "queue_bytes";


/// How often the timers of the frame session are read.
pub const POLL_MILLIS: u64 = 1_000;


/// A bridge that no browser joined within the ticket's life plus the clock skew is closed `abandoned`.
pub const ABANDON_SECONDS: u64 = (TICKET_SECONDS + MAX_CLOCK_SKEW_SECONDS).unsigned_abs();


/// Events one bridge handles at most: a hard cap on the loop, whatever the peers do.
pub const MAX_SESSION_STEPS: u64 = 10_000_000;


pub const PROBE_LOST: &str = "the subscription probe never came back";


pub const SUBJECT_IN: &str = "shell.in";


pub const SUBJECT_OUT: &str = "shell.out";


/// The ids of one session, from the order the route signed, never from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeRequest {
    pub tenant: String,
    pub agent: String,
    pub session: String,
    pub requester: String,
}


#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("terminal bridge refused: {0}")]
    Cap(#[from] CapRefusal),
    #[error("terminal NATS options refused")]
    Options(#[source] NatsError),
    #[error("terminal NATS connection failed")]
    Connect(#[source] NatsError),
    #[error("terminal subscription failed")]
    Subscribe(#[source] NatsError),
    #[error("terminal row close refused the tenant")]
    Scope(#[source] PgError),
    #[error("terminal row close failed")]
    Row(#[source] StoreError),
}


/// What the task of one bridge holds; every end is injected so a test runs it without a gateway.
pub struct Wiring {
    pub client: Client,
    pub identity: Identity,
    pub secrets: Arc<SecretStore>,
    pub clock: Arc<TerminalClock>,
    pub items: Sender<QueuedItem>,
    pub room: Arc<Semaphore>,
    pub publish_limit: Duration,
    pub store: SharedStore,
    pub state: Arc<AtomicU8>,
}


pub struct SessionEnds {
    pub wiring: Wiring,
    pub subscription: Subscriber,
    pub poll: Duration,
    pub max_steps: u64,
    pub reservation: Reservation,
}


/// Aborts the task of a bridge whose order was not published; dropping it frees the reservation.
pub struct BridgeGuard {
    pub handle: Option<JoinHandle<CloseReason>>,
}


impl Drop for BridgeGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}


/// Seconds since `origin` on the monotonic clock.
pub fn elapsed_seconds(origin: Instant) -> u64 {
    Instant::now().saturating_duration_since(origin).as_secs()
}


/// Wall seconds at the start plus the monotonic time since: the secret's expiry is wall time and a clock step never moves the timers back.
pub fn session_clock(start_wall: u64, origin: Instant) -> Arc<TerminalClock> {
    Arc::new(move || start_wall.saturating_add(elapsed_seconds(origin)))
}


pub fn subject_of(prefix: &str, identity: &Identity) -> String {
    format!("{prefix}.{}.{}.{}", identity.tenant, identity.agent, identity.session_id)
}


/// Only an `OpenShell` order has a bridge; the tenant, agent, session and requester are those of the signed order.
pub fn bridge_request_of(order: &OrderRequest, action: &IssueAction) -> Option<BridgeRequest> {
    match action {
        IssueAction::OpenShell { requester, session_id, .. } => Some(BridgeRequest {
            tenant: order.tenant.clone(),
            agent: order.agent_id.clone(),
            session: session_id.clone(),
            requester: requester.clone(),
        }),
        _other => None,
    }
}


/// Connects under the connect deadline with the subscription and command queues bounded.
pub async fn connect_terminal(settings: &NatsSettings) -> Result<Client, BridgeError> {
    let options = connect_options(settings, Arc::new(AtomicBool::new(false))).map_err(BridgeError::Options)?;
    bounded(
        millis(settings.connect_timeout_ms),
        options
            .subscription_capacity(SUBSCRIPTION_CAPACITY)
            .client_capacity(TERMINAL_CLIENT_CAPACITY)
            .connect(settings.url.as_str()),
    )
    .await
    .map_err(BridgeError::Connect)
}


/// A subscription and a probe on a private inbox, then one message through that inbox: the server handles one connection's commands in order, so the probe coming back proves the server processed the subscription, not that its permissions accepted it.
pub async fn confirmed_subscription(client: &Client, subject: String) -> Result<Subscriber, BoxError> {
    let subscription = client.subscribe(subject).await?;
    let inbox = client.new_inbox();
    let mut probe = client.subscribe(inbox.clone()).await?;
    client.publish(inbox, Bytes::new()).await?;
    probe.next().await.ok_or(PROBE_LOST)?;
    Ok(subscription)
}


/// The server has processed the subscription when this returns, under one deadline.
pub async fn subscribe_confirmed(client: &Client, subject: String, limit: Duration) -> Result<Subscriber, BridgeError> {
    bounded(limit, confirmed_subscription(client, subject))
        .await
        .map_err(BridgeError::Subscribe)
}


/// The production `ConfirmFn`.
pub fn confirm_subscription<'a>(
    client: &'a Client,
    subject: String,
    limit: Duration,
) -> Pin<Box<dyn Future<Output = Result<Subscriber, BridgeError>> + Send + 'a>> {
    Box::pin(subscribe_confirmed(client, subject, limit))
}


/// Reserves every cap, connects, subscribes to `shell.out` and confirms it; what it returns is all the production session runs on.
pub async fn bridge_ends(path: &ShellPath, request: &BridgeRequest) -> Result<SessionEnds, BridgeError> {
    let runtime = &path.runtime;
    let (items, receiver) = channel(ITEMS_CAPACITY);
    let key = LiveKey {
        tenant: request.tenant.clone(),
        subject: request.requester.clone(),
        session: request.session.clone(),
    };
    let reservation = reserve(&runtime.terminal, key, receiver)?;
    let settings = current_config(&runtime.commands.publisher.settings);
    let client = connect_terminal(&settings).await?;
    let identity = Identity {
        tenant: request.tenant.clone(),
        agent: request.agent.clone(),
        session_id: request.session.clone(),
    };
    let publish_limit = millis(settings.publish_timeout_ms);
    let subscription = (runtime.confirm)(&client, subject_of(SUBJECT_OUT, &identity), publish_limit).await?;
    let wiring = Wiring {
        client,
        identity,
        secrets: Arc::clone(&runtime.claims.secrets),
        clock: session_clock((runtime.commands.clock)(), Instant::now()),
        items,
        room: Arc::new(Semaphore::new(ITEMS_BYTES)),
        publish_limit,
        store: pg_store_fn(&path.engine, &path.permits),
        state: Arc::clone(&reservation.state),
    };
    Ok(SessionEnds {
        wiring,
        subscription,
        poll: millis(POLL_MILLIS),
        max_steps: MAX_SESSION_STEPS,
        reservation,
    })
}


/// Starts the frame session on its production ends: all before the order is published.
pub async fn open_bridge(path: &ShellPath, request: &BridgeRequest) -> Result<BridgeGuard, BridgeError> {
    bridge_ends(path, request).await.map(spawn_session)
}


pub fn spawn_session(ends: SessionEnds) -> BridgeGuard {
    BridgeGuard {
        handle: Some(tokio::spawn(run_session(ends))),
    }
}


/// The order went out: the bridge outlives the guard. The order failed, `Unconfirmed` included: it is aborted and its reservation freed.
pub fn settle_bridge(guard: BridgeGuard, published: bool) {
    if published {
        let mut kept = guard;
        kept.handle.take();
    } else {
        drop(guard);
    }
}


pub fn demoted(reason: CloseReason) -> CloseReason {
    if reason == CloseReason::AgentExit {
        CloseReason::ChannelDead
    } else {
        reason
    }
}


/// Publishes the sealed messages on `shell.in`, each under `publish_limit`; false when any publish failed or expired.
pub async fn publish_all(wiring: &Wiring, messages: Vec<Vec<u8>>) -> bool {
    let subject = subject_of(SUBJECT_IN, &wiring.identity);
    let mut sent = true;
    for message in messages {
        if let Err(error) = bounded(wiring.publish_limit, wiring.client.publish(subject.clone(), Bytes::from(message))).await {
            let cause = error.to_string();
            tracing::warn!(terminal_publish_failed = cause);
            sent = false;
        }
    }
    sent
}


/// The room of an item: agent data takes its length out of `ITEMS_BYTES`, the fixed-size items take none.
pub fn room_of(room: &Arc<Semaphore>, item: &AgentItem) -> Result<Option<OwnedSemaphorePermit>, &'static str> {
    match item {
        AgentItem::Data(bytes) => {
            let wanted = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            Arc::clone(room)
                .try_acquire_many_owned(wanted)
                .map(Some)
                .map_err(|_closed_or_short| QUEUE_BYTES)
        }
        AgentItem::Attached | AgentItem::Tick | AgentItem::Ended { .. } => Ok(None),
    }
}


/// Queues one item with its room; the word of the refusal when the bytes or the queue are full, or the queue is gone.
pub fn queue_item(wiring: &Wiring, item: AgentItem) -> Result<(), &'static str> {
    let room = room_of(&wiring.room, &item)?;
    wiring.items.try_send(QueuedItem { item, room }).map_err(|_full_or_gone| QUEUE_FULL)
}


/// Queues the agent items for the browser up to the first refusal; false when one was refused.
pub fn deliver(wiring: &Wiring, items: Vec<AgentItem>) -> bool {
    match items.into_iter().try_for_each(|item| queue_item(wiring, item)) {
        Ok(()) => true,
        Err(word) => {
            tracing::warn!(terminal_items_refused = word);
            false
        }
    }
}


/// One step's effects, then its close: a close that rests on a publish that failed is never `agent_exit`, and a failed effect alone ends the session.
pub async fn apply(wiring: &Wiring, step: Step) -> Option<Closed> {
    let published = publish_all(wiring, step.publish).await;
    let delivered = deliver(wiring, step.items);
    match (step.closed, published && delivered) {
        (Some(closed), true) => Some(closed),
        (Some(closed), false) => Some(Closed {
            reason: demoted(closed.reason),
            ..closed
        }),
        (None, false) => Some(Closed {
            reason: CloseReason::ChannelDead,
            end: None,
        }),
        (None, true) => None,
    }
}


/// The abandon timer fires once, and only if the one compare and swap from waiting to closing wins against a joining browser.
pub fn tick_step(wiring: &Wiring, session: &mut FrameSession, started: u64, abandoned: &mut bool) -> Step {
    let now = (wiring.clock)();
    let due = !*abandoned && now.saturating_sub(started) >= ABANDON_SECONDS;
    if due
        && wiring
            .state
            .compare_exchange(STATE_WAITING, STATE_CLOSING, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        *abandoned = true;
        on_browser(session, now, BrowserItem::Close(CloseReason::Abandoned))
    } else {
        on_clock(session, now)
    }
}


pub async fn row_close(store: &SharedStore, identity: &Identity, reason: CloseReason, now: u64) -> Result<(), BridgeError> {
    let scope = tenant_scope(&identity.tenant).map_err(BridgeError::Scope)?;
    let mut exec = |held: &TenantScope, statement| store(held.clone(), statement);
    let at = i64::try_from(now).unwrap_or(i64::MAX);
    close_without_recording(&mut exec, &scope, &identity.session_id, reason, at)
        .await
        .map_err(BridgeError::Row)
}


/// A joined bridge's row is closed by its recorder; an unjoined one is closed here, bare.
pub async fn settle_row(wiring: &Wiring, reason: CloseReason) {
    if wiring.state.load(Ordering::SeqCst) != STATE_JOINED {
        if let Err(error) = row_close(&wiring.store, &wiring.identity, reason, (wiring.clock)()).await {
            let cause = error.to_string();
            tracing::warn!(terminal_row_close_failed = cause);
        }
    }
}


pub fn closed_of(closed: &Mutex<Option<Closed>>) -> Option<Closed> {
    *closed.lock().unwrap_or_else(PoisonError::into_inner)
}


/// Runs the frame session with no browser needed, until it closes; the reservation is freed when this returns.
pub async fn run_session(ends: SessionEnds) -> CloseReason {
    let SessionEnds {
        wiring,
        mut subscription,
        poll,
        max_steps,
        reservation: _reservation,
    } = ends;
    let started = (wiring.clock)();
    let mut session = start(wiring.identity.clone(), started);
    let mut ticker = interval(poll);
    let mut abandoned = false;
    let closed: Mutex<Option<Closed>> = Mutex::new(None);
    for _step in (0..max_steps).take_while(|_step| closed_of(&closed).is_none()) {
        let step = tokio::select! {
            message = subscription.next() => match message {
                Some(received) => {
                    let flagged = received.headers.is_some();
                    on_nats(&mut session, &wiring.secrets, (wiring.clock)(), &NatsMessage { payload: &received.payload, flagged })
                }
                None => on_stream_closed(&mut session),
            },
            _tick = ticker.tick() => tick_step(&wiring, &mut session, started, &mut abandoned),
        };
        let ended = apply(&wiring, step).await;
        *closed.lock().unwrap_or_else(PoisonError::into_inner) = ended;
    }
    let reason = closed_of(&closed).map_or(CloseReason::ChannelDead, |ended| ended.reason);
    settle_row(&wiring, reason).await;
    reason
}
