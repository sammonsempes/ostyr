//! The platform end of one terminal session, started before the order is published: the server has processed its `shell.out` subscription first.
#![cfg(unix)]


use crate::commands_nats::{connect_options, NatsSettings};
use crate::serve::PLATFORM_STOPPING;
use crate::shell_open::ShellPath;
use crate::terminal_caps::{
    asked_to_stop, close_unrecorded, reserve, session_sides, AgentSide, CapRefusal, LiveKey, QueuedItem, Reservation, SessionTerms, STATE_CLOSING,
};
use crate::terminal_wire::ClientItem;
use crate::types::{RowAttempt, TerminalClock};
use agent_command::types::BoxError;
use async_nats::{Client, Event, Message, Subscriber};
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
use remote_shell::frames::{on_browser, on_clock, on_nats, on_stream_closed, start, takes_input};
use remote_shell::frames_model::{AgentItem, BrowserItem, Closed, FrameSession, Identity, NatsMessage, Step};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::open_store::close_unproved;
use remote_shell::serve::get_session;
use remote_shell::session::CloseReason;
use remote_shell::sign_model::OrderRequest;
use remote_shell::types::{Seconds, SharedStore};
use siem_ingest::error::NatsError;
use siem_ingest::nats::{bounded, millis};
use std::fmt;
use std::future::{ready, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::oneshot::error::RecvError;
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::error::Elapsed;
use tokio::time::{interval, sleep, timeout_at, Instant};


/// Messages of `shell.out` waiting for the bridge: half a second of the gateway's frame budget; past it messages are lost and the session ends on the sequence gap.
pub const SUBSCRIPTION_CAPACITY: usize = 512;


/// Commands waiting in the NATS client, as the gateway's own `SHELL_CLIENT_CAPACITY`: a publish on a dead link fills it, then waits under `publish_limit`.
pub const TERMINAL_CLIENT_CAPACITY: usize = 256;


/// Failed reconnections in a row before the NATS client gives up for good (async-nats counts the tries before each one, and 0 means no limit): a session ends at its first disconnect, so nothing waits for a later one.
pub const TERMINAL_MAX_RECONNECTS: usize = 1;


/// Agent items waiting for the browser; a full queue ends the session.
pub const ITEMS_CAPACITY: usize = 2_048;


/// Bytes of agent data one session may hold for its browser, queued or being recorded; past it the session ends.
pub const ITEMS_BYTES: usize = 8_388_608;


pub const QUEUE_FULL: &str = "queue_full";


pub const QUEUE_BYTES: &str = "queue_bytes";


/// How often the timers of the frame session are read.
pub const POLL_MILLIS: u64 = 1_000;


/// A bridge that no recorder owns within the ticket's life plus the clock skew is closed `abandoned`.
pub const ABANDON_SECONDS: u64 = (TICKET_SECONDS + MAX_CLOCK_SKEW_SECONDS).unsigned_abs();


/// Events one bridge handles at most: a hard cap on the loop, whatever the peers do.
pub const MAX_SESSION_STEPS: u64 = 10_000_000;


/// Tries of one row close: 64 bridges ended by one NATS stop share the module's 4 connections, and a busy pool answers at once.
pub const ROW_CLOSE_ATTEMPTS: u32 = 40;


pub const ROW_CLOSE_PAUSE_MILLIS: u64 = 250;


/// All the tries of one row close together: a try alone may wait for a connect and a statement.
pub const ROW_CLOSE_LIMIT_SECONDS: u64 = 20;


pub const PROBE_LOST: &str = "the subscription probe never came back";


/// The cause of a row left open by a session that ended without its row close: a panic or an abort, never told apart and never quoted.
pub const ROW_UNSETTLED: &str = "the session ended before its row close";


pub const SUBJECT_IN: &str = "shell.in";


pub const SUBJECT_OUT: &str = "shell.out";


/// The ids, the longest duration and the signing time of one session, from the order the route signed, never from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeRequest {
    pub tenant: String,
    pub agent: String,
    pub session: String,
    pub requester: String,
    pub max_seconds: u32,
    pub issued_at: u64,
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
    #[error("terminal row close ran out of time")]
    RowLimit(#[source] Elapsed),
    #[error("terminal publish failed: {0}")]
    Publish(#[source] NatsError),
    #[error("terminal flush failed")]
    Flush(#[source] NatsError),
    #[error("terminal connection lost")]
    Lost,
}


/// Why the NATS connection of a session can no longer be trusted; the first one is kept, but a disconnect replaces a slow consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatsLoss {
    Disconnected,
    SlowConsumer,
}


impl fmt::Display for NatsLoss {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            NatsLoss::Disconnected => "nats_disconnected",
            NatsLoss::SlowConsumer => "slow_consumer",
        })
    }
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
    pub loss: watch::Receiver<Option<NatsLoss>>,
    pub stop: watch::Receiver<bool>,
    pub poll: Duration,
    pub max_steps: u64,
    pub input: Receiver<ClientItem>,
    pub agent_end: oneshot::Receiver<CloseReason>,
    pub client_end: oneshot::Sender<CloseReason>,
    pub row: RowWatch,
    pub reservation: Arc<Reservation>,
}


/// Names the row left open when a session ends without its row close (a panic, an abort, a runtime stop); it is made before the task is, so an abort before the first poll is named too.
pub struct RowWatch {
    pub session: String,
    pub state: Arc<AtomicU8>,
    pub owed: Arc<AtomicBool>,
}


impl Drop for RowWatch {
    fn drop(&mut self) {
        if self.owed.load(Ordering::SeqCst) && claim_row(&self.state) {
            let session = self.session.as_str();
            tracing::error!(session, terminal_row_left_open = ROW_UNSETTLED);
        }
    }
}


/// What became of the order a bridge was opened for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderFate {
    Published,
    Refused,
    Unconfirmed,
}


/// One turn of the traffic: what the agent's subscription gave, or one item of the client.
pub enum Traffic {
    Agent(Option<Message>),
    Client(ClientItem),
}


/// Aborts the task of a bridge whose order was not published; dropping it frees the reservation.
pub struct BridgeGuard {
    pub handle: Option<JoinHandle<CloseReason>>,
    pub owed: Arc<AtomicBool>,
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
        IssueAction::OpenShell {
            requester,
            session_id,
            max_seconds,
            ..
        } => Some(BridgeRequest {
            tenant: order.tenant.clone(),
            agent: order.agent_id.clone(),
            session: session_id.clone(),
            requester: requester.clone(),
            max_seconds: *max_seconds,
            issued_at: order.issued_at,
        }),
        _other => None,
    }
}


/// Stores the first loss of a connection, then only a disconnect that follows a slow consumer: the check after the flush must see it.
pub fn note_loss(losses: &watch::Sender<Option<NatsLoss>>, event: &Event) {
    let seen = match event {
        Event::Disconnected => Some(NatsLoss::Disconnected),
        Event::SlowConsumer(_) => Some(NatsLoss::SlowConsumer),
        _other => None,
    };
    losses.send_if_modified(|held| {
        let kept = if *held == Some(NatsLoss::SlowConsumer) {
            seen.or(*held)
        } else {
            held.or(seen)
        };
        let changed = *held != kept;
        *held = kept;
        changed
    });
}


/// Connects under the connect deadline with the subscription and command queues bounded; the receiver holds the first loss of the connection.
pub async fn connect_terminal(settings: &NatsSettings) -> Result<(Client, watch::Receiver<Option<NatsLoss>>), BridgeError> {
    let (losses, loss) = watch::channel(None);
    let options = connect_options(settings, Arc::new(AtomicBool::new(false))).map_err(BridgeError::Options)?;
    let client = bounded(
        millis(settings.connect_timeout_ms),
        options
            .subscription_capacity(SUBSCRIPTION_CAPACITY)
            .client_capacity(TERMINAL_CLIENT_CAPACITY)
            .max_reconnects(TERMINAL_MAX_RECONNECTS)
            .event_callback(move |event| {
                note_loss(&losses, &event);
                ready(())
            })
            .connect(settings.url.as_str()),
    )
    .await
    .map_err(BridgeError::Connect)?;
    Ok((client, loss))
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


/// Reserves every cap, connects, subscribes to `shell.out` and confirms it; what it returns is all the production session runs on. The session's clock never starts before the order, whose time is the row's `opened_at`.
pub async fn bridge_ends(path: &ShellPath, request: &BridgeRequest) -> Result<SessionEnds, BridgeError> {
    let runtime = &path.runtime;
    let (
        AgentSide {
            items,
            input,
            agent_end,
            client_end,
        },
        client_side,
    ) = session_sides();
    let key = LiveKey {
        tenant: request.tenant.clone(),
        subject: request.requester.clone(),
        session: request.session.clone(),
    };
    let clock = session_clock((runtime.commands.clock)().max(request.issued_at), Instant::now());
    let terms = SessionTerms {
        max_seconds: u64::from(request.max_seconds),
        clock: Arc::clone(&clock),
    };
    let reservation = reserve(&runtime.terminal, key, terms, client_side)?;
    let settings = current_config(&runtime.commands.publisher.settings);
    let (client, loss) = connect_terminal(&settings).await?;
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
        clock,
        items,
        room: Arc::new(Semaphore::new(ITEMS_BYTES)),
        publish_limit,
        store: pg_store_fn(&path.engine, &path.permits),
        state: Arc::clone(&reservation.state),
    };
    Ok(SessionEnds {
        wiring,
        subscription,
        loss,
        stop: runtime.terminal.stop.subscribe(),
        poll: millis(POLL_MILLIS),
        max_steps: MAX_SESSION_STEPS,
        input,
        agent_end,
        client_end,
        row: RowWatch {
            session: request.session.clone(),
            state: Arc::clone(&reservation.state),
            owed: Arc::new(AtomicBool::new(true)),
        },
        reservation,
    })
}


/// Starts the frame session on its production ends: all before the order is published.
pub async fn open_bridge(path: &ShellPath, request: &BridgeRequest) -> Result<BridgeGuard, BridgeError> {
    bridge_ends(path, request).await.map(spawn_session)
}


pub fn spawn_session(ends: SessionEnds) -> BridgeGuard {
    let owed = Arc::clone(&ends.row.owed);
    BridgeGuard {
        handle: Some(tokio::spawn(run_session(ends))),
        owed,
    }
}


/// The order went out: the bridge outlives the guard. The order failed: it is aborted and its reservation freed; the open route closes the row of a refused order, and nobody that of an unconfirmed one.
pub fn settle_bridge(mut guard: BridgeGuard, fate: OrderFate) {
    match fate {
        OrderFate::Published => drop(guard.handle.take()),
        OrderFate::Refused => guard.owed.store(false, Ordering::SeqCst),
        OrderFate::Unconfirmed => {}
    }
}


pub fn demoted(reason: CloseReason) -> CloseReason {
    if reason == CloseReason::AgentExit {
        CloseReason::ChannelDead
    } else {
        reason
    }
}


/// One sealed message on `shell.in` under `publish_limit`; nothing leaves on a connection that was lost, even one opened again since.
pub async fn publish_one(wiring: &Wiring, loss: &watch::Receiver<Option<NatsLoss>>, subject: &str, message: Vec<u8>) -> Result<(), BridgeError> {
    still_connected(loss)?;
    bounded(wiring.publish_limit, wiring.client.publish(subject.to_owned(), Bytes::from(message)))
        .await
        .map_err(BridgeError::Publish)
}


/// Publishes the sealed messages up to the first failure; false when one failed or expired.
pub async fn publish_all(wiring: &Wiring, loss: &watch::Receiver<Option<NatsLoss>>, messages: Vec<Vec<u8>>) -> bool {
    let subject = subject_of(SUBJECT_IN, &wiring.identity);
    let mut failed = None;
    for message in messages {
        if failed.is_none() {
            failed = publish_one(wiring, loss, &subject, message).await.err();
        }
    }
    if let Some(error) = &failed {
        let cause = error.to_string();
        tracing::warn!(terminal_publish_failed = cause);
    }
    failed.is_none()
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
pub async fn apply(wiring: &Wiring, loss: &watch::Receiver<Option<NatsLoss>>, step: Step) -> Option<Closed> {
    let published = publish_all(wiring, loss, step.publish).await;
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


/// The abandon timer fires once, and only if its swap to closing wins against the recorder: a browser that joined and never recorded is abandoned too.
pub fn tick_step(wiring: &Wiring, session: &mut FrameSession, started: u64) -> Step {
    let now = (wiring.clock)();
    if now.saturating_sub(started) >= ABANDON_SECONDS && close_unrecorded(&wiring.state).is_ok() {
        on_browser(session, now, BrowserItem::Close(CloseReason::Abandoned))
    } else {
        on_clock(session, now)
    }
}


/// The client's side is over: its reason closes the agent's side. A side that vanished without one is `channel_dead`, and it can never vouch for the agent's own end.
pub fn end_step(session: &mut FrameSession, now: u64, told: Result<CloseReason, RecvError>) -> Step {
    let reason = told.map_or(CloseReason::ChannelDead, demoted);
    on_browser(session, now, BrowserItem::Close(reason))
}


/// The platform is stopping: the agent's side is closed `channel_dead`, a reason the register knows; the log has the precise word.
pub fn stop_step(session: &mut FrameSession, now: u64) -> Step {
    let named = session.identity.session_id.as_str();
    tracing::info!(session = named, terminal_stopped = PLATFORM_STOPPING);
    on_browser(session, now, BrowserItem::Close(CloseReason::ChannelDead))
}


pub fn client_step(session: &mut FrameSession, now: u64, item: &ClientItem) -> Step {
    let borrowed = match item {
        ClientItem::Data(bytes) => BrowserItem::Data(bytes),
        ClientItem::Resize { cols, rows } => BrowserItem::Resize { cols: *cols, rows: *rows },
    };
    on_browser(session, now, borrowed)
}


/// The next message of the agent or item of the client, at random when both are ready, so a flood of one never starves the other; the client is read only once the agent is attached and while the gateway keeps up.
pub async fn next_traffic(subscription: &mut Subscriber, input: &mut Receiver<ClientItem>, window_open: bool) -> Traffic {
    tokio::select! {
        message = subscription.next() => Traffic::Agent(message),
        Some(item) = input.recv(), if window_open => Traffic::Client(item),
    }
}


pub fn agent_step(wiring: &Wiring, session: &mut FrameSession, message: Option<Message>) -> Step {
    match message {
        Some(received) => {
            let flagged = received.headers.is_some();
            let shown = NatsMessage {
                payload: &received.payload,
                flagged,
            };
            on_nats(session, &wiring.secrets, (wiring.clock)(), &shown)
        }
        None => on_stream_closed(session),
    }
}


/// What a bare close that matched no row means, read from the row: closed already, opened after the time asked, or not there; a failed read is its own refusal. Nothing is repaired here.
pub async fn read_back(store: &SharedStore, scope: &TenantScope, session: &str, session_id: String) -> StoreError {
    let mut exec = |held: &TenantScope, statement| store(held.clone(), statement);
    match get_session(&mut exec, scope, session).await {
        Ok(Some(row)) if row.closed_at.is_some() => StoreError::AlreadyClosed { session_id },
        Ok(Some(_open)) => StoreError::CloseBeforeOpen { session_id },
        Ok(None) => StoreError::Unknown { session_id },
        Err(error) => error,
    }
}


/// Closes the row of `(tenant, session)` with no proved recording; `file_bytes` is what a file may hold on disk.
pub async fn close_unproved_row(
    store: &SharedStore,
    (tenant, session): (&str, &str),
    reason: CloseReason,
    at: Seconds,
    file_bytes: Option<u64>,
) -> Result<(), BridgeError> {
    let scope = tenant_scope(tenant).map_err(BridgeError::Scope)?;
    let mut exec = |held: &TenantScope, statement| store(held.clone(), statement);
    match close_unproved(&mut exec, &scope, session, reason, at, file_bytes).await {
        Err(StoreError::AlreadyClosed { session_id }) => Err(BridgeError::Row(read_back(store, &scope, session, session_id).await)),
        outcome => outcome.map_err(BridgeError::Row),
    }
}


pub async fn row_close(store: &SharedStore, identity: &Identity, reason: CloseReason, now: u64) -> Result<(), BridgeError> {
    let at = Seconds::try_from(now).unwrap_or(Seconds::MAX);
    close_unproved_row(store, (&identity.tenant, &identity.session_id), reason, at, None).await
}


/// Every store refusal is tried again but three, which another try with the same time cannot change.
pub fn worth_retrying(outcome: &Result<(), BridgeError>) -> bool {
    match outcome {
        Err(BridgeError::Row(error)) => !matches!(
            error,
            StoreError::AlreadyClosed { .. } | StoreError::CloseBeforeOpen { .. } | StoreError::Unknown { .. }
        ),
        _done_or_final => false,
    }
}


/// Tries a row close up to `ROW_CLOSE_ATTEMPTS` times, `ROW_CLOSE_PAUSE_MILLIS` apart; the last outcome is returned.
pub async fn repeat_row(attempt: &mut RowAttempt<'_>) -> Result<(), BridgeError> {
    let mut outcome = attempt().await;
    let mut attempts = 1;
    while worth_retrying(&outcome) && attempts < ROW_CLOSE_ATTEMPTS {
        sleep(millis(ROW_CLOSE_PAUSE_MILLIS)).await;
        outcome = attempt().await;
        attempts += 1;
    }
    outcome
}


/// The tries of one row close, all of them before `deadline`; a caller that retries again passes the same one.
pub async fn retry_row(attempt: &mut RowAttempt<'_>, deadline: Instant) -> Result<(), BridgeError> {
    timeout_at(deadline, repeat_row(attempt))
        .await
        .unwrap_or_else(|elapsed| Err(BridgeError::RowLimit(elapsed)))
}


/// Closes the row of an unrecorded session, bare; when it stays open one error names the session and the stale sweep closes it later.
pub async fn settle_row(store: &SharedStore, identity: &Identity, reason: CloseReason, closed_at: u64) {
    let deadline = Instant::now() + Duration::from_secs(ROW_CLOSE_LIMIT_SECONDS);
    match retry_row(&mut || Box::pin(row_close(store, identity, reason, closed_at)), deadline).await {
        Ok(()) => {}
        Err(BridgeError::Row(StoreError::AlreadyClosed { .. })) => tracing::warn!(terminal_row_close_failed = "already_closed"),
        Err(error) => {
            let (session, cause) = (identity.session_id.as_str(), error.to_string());
            tracing::error!(session, terminal_row_left_open = cause);
        }
    }
}


/// The first act after the loop. A swap won, or a state already closing: the row is this task's to close. Both swaps lost: it is the recorder's.
pub fn claim_row(state: &AtomicU8) -> bool {
    match close_unrecorded(state) {
        Ok(_waiting_or_joined) => true,
        Err(standing) => standing == STATE_CLOSING,
    }
}


/// The first loss of the connection; a receiver whose sender is gone has no connection left to watch.
pub async fn next_loss(loss: &mut watch::Receiver<Option<NatsLoss>>) -> NatsLoss {
    loss.wait_for(Option::is_some)
        .await
        .map_or(NatsLoss::Disconnected, |held| held.unwrap_or(NatsLoss::Disconnected))
}


/// A loss ends the session `channel_dead` at once: after a disconnect nothing is published, a slow consumer still gets the platform's sealed end out.
pub fn loss_step(session: &mut FrameSession, now: u64, loss: NatsLoss) -> Step {
    let word = loss.to_string();
    tracing::warn!(terminal_nats_loss = word);
    let step = match loss {
        NatsLoss::Disconnected => Step::default(),
        NatsLoss::SlowConsumer => on_browser(session, now, BrowserItem::Close(CloseReason::ChannelDead)),
    };
    Step {
        closed: Some(Closed {
            reason: CloseReason::ChannelDead,
            end: None,
        }),
        ..step
    }
}


pub fn still_connected(loss: &watch::Receiver<Option<NatsLoss>>) -> Result<(), BridgeError> {
    if *loss.borrow() == Some(NatsLoss::Disconnected) {
        Err(BridgeError::Lost)
    } else {
        Ok(())
    }
}


/// Writes what was published to the socket, under `publish_limit`; the second check is for a connection lost and opened again meanwhile, whose messages are gone.
pub async fn flush_end(wiring: &Wiring, loss: &watch::Receiver<Option<NatsLoss>>) -> Result<(), BridgeError> {
    still_connected(loss)?;
    bounded(wiring.publish_limit, wiring.client.flush()).await.map_err(BridgeError::Flush)?;
    still_connected(loss)
}


/// The reason the session keeps: a last end that did not leave is never `agent_exit`; a session a disconnect already ended has nothing to flush.
pub async fn final_reason(wiring: &Wiring, loss: &watch::Receiver<Option<NatsLoss>>, reason: CloseReason) -> CloseReason {
    if reason == CloseReason::ChannelDead && still_connected(loss).is_err() {
        reason
    } else {
        match flush_end(wiring, loss).await {
            Ok(()) => reason,
            Err(error) => {
                let cause = error.to_string();
                tracing::warn!(terminal_flush_failed = cause);
                demoted(reason)
            }
        }
    }
}


pub fn closed_of(closed: &Mutex<Option<Closed>>) -> Option<Closed> {
    *closed.lock().unwrap_or_else(PoisonError::into_inner)
}


/// Hands the final reason to the client's side; it may be gone already.
pub fn tell_client(client_end: oneshot::Sender<CloseReason>, reason: CloseReason) {
    if client_end.send(reason).is_err() {
        tracing::debug!("no client side is left to hear the end of the session");
    }
}


/// Runs the frame session with no browser needed, until it closes; its share of the reservation is dropped when this returns.
pub async fn run_session(ends: SessionEnds) -> CloseReason {
    let SessionEnds {
        wiring,
        mut subscription,
        mut loss,
        mut stop,
        poll,
        max_steps,
        mut input,
        mut agent_end,
        client_end,
        row,
        reservation: _reservation,
    } = ends;
    let started = (wiring.clock)();
    let mut session = start(wiring.identity.clone(), started);
    let mut ticker = interval(poll);
    let mut told = false;
    let mut stopping = false;
    let closed: Mutex<Option<Closed>> = Mutex::new(None);
    for _step in (0..max_steps).take_while(|_step| closed_of(&closed).is_none()) {
        let window_open = takes_input(&session);
        let step = tokio::select! {
            biased;
            first = next_loss(&mut loss) => loss_step(&mut session, (wiring.clock)(), first),
            () = asked_to_stop(&mut stop), if !stopping => {
                stopping = true;
                stop_step(&mut session, (wiring.clock)())
            }
            end = &mut agent_end, if !told => {
                told = true;
                end_step(&mut session, (wiring.clock)(), end)
            }
            _tick = ticker.tick() => tick_step(&wiring, &mut session, started),
            traffic = next_traffic(&mut subscription, &mut input, window_open) => match traffic {
                Traffic::Agent(message) => agent_step(&wiring, &mut session, message),
                Traffic::Client(item) => client_step(&mut session, (wiring.clock)(), &item),
            },
        };
        let ended = apply(&wiring, &loss, step).await;
        *closed.lock().unwrap_or_else(PoisonError::into_inner) = ended;
    }
    let reason = closed_of(&closed).map_or(CloseReason::ChannelDead, |ended| ended.reason);
    let unrecorded = claim_row(&wiring.state);
    drop(subscription);
    drop(input);
    drop(session);
    let last = final_reason(&wiring, &loss, reason).await;
    let Wiring {
        client,
        identity,
        clock,
        items,
        store,
        ..
    } = wiring;
    tell_client(client_end, last);
    drop(items);
    drop(client);
    if unrecorded {
        settle_row(&store, &identity, last, clock()).await;
    }
    row.owed.store(false, Ordering::SeqCst);
    last
}
