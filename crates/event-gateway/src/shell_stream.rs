use crate::error::GatewayError;
use crate::model::{Gateway, GatewaySettings, Pulse, Refusals, ShellConnection, ShellEntry, ShellLink, ShellMark, ShellPump, ShellStop, MODULE};
use crate::publish::check_identity;
use crate::session::{backoff_delay, connect_options, connection_fields, settings_of};
use agent_channel::model::{
    AgentCloseReason, Identity, ShellEnd, ShellInput, ShellSinkEvent, ShellState, MAX_SHELL_FRAME_BYTES, MAX_SHELL_SESSIONS, SHELL_OUTBOUND_CAPACITY,
};
use agent_channel::types::{BoxError, SharedShell, ShellInputStream, ShellSink, ShellSource};
use async_nats::{Client, Event, Message, Subscriber};
use bytes::Bytes;
use futures_util::stream::{self, StreamExt, TryStreamExt};
use siem_ingest::nats::{bounded, mark_dropped, millis};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{timeout, Instant};
use tracing::warn;


/// The subject the gateway publishes on: `shell.out.<tenant>.<agent>.<session id>`.
pub const SHELL_OUT_PREFIX: &str = "shell.out";


/// The subject the gateway subscribes to: `shell.in.<tenant>.<agent>.<session id>`.
pub const SHELL_IN_PREFIX: &str = "shell.in";


/// Gateway to platform, once, after the agent's `Open` passed the gate; the message has no payload.
pub const KIND_ATTACHED: u8 = 0;


/// A sealed frame, relayed byte-exact in both directions.
pub const KIND_FRAME: u8 = 1;


/// Gateway to platform: the session ended, one reason byte follows.
pub const KIND_END: u8 = 2;


/// Gateway to platform: one `shell.in` message was handed to the agent's side; no payload.
pub const KIND_TAKEN: u8 = 3;


pub const END_AGENT_EXITED: u8 = 1;


pub const END_AGENT_ERROR: u8 = 2;


pub const END_DEAD: u8 = 3;


pub const END_LIFETIME: u8 = 4;


pub const END_BUDGET: u8 = 5;


pub const END_MALFORMED: u8 = 6;


pub const END_SEND_TIMEOUT: u8 = 7;


pub const END_DROPPED: u8 = 8;


pub const END_TRANSPORT: u8 = 9;


pub const END_OVERSIZED: u8 = 10;


pub const END_BAD_MESSAGE: u8 = 11;


pub const END_PLATFORM_DEAD: u8 = 12;


/// Messages the shell connection buffers per subscription: the worst case is this many times the server's `max_payload` per session.
pub const SHELL_SUBSCRIPTION_CAPACITY: usize = 8;


/// Outbound commands the shell connection queues: at most this many frames of `MAX_SHELL_FRAME_BYTES`, so 16 MiB (async-nats defaults to 2048).
pub const SHELL_CLIENT_CAPACITY: usize = 256;


/// Seconds with no `shell.in` message after `attached` before the session ends; the platform ticks every 15 s and the agent's own timer is 45 s.
pub const SHELL_PLATFORM_DEAD_SECONDS: u64 = 60;


/// One NATS message: the kind byte, then the payload.
pub fn shell_message(kind: u8, payload: &[u8]) -> Bytes {
    let mut message = Vec::with_capacity(payload.len() + 1);
    message.push(kind);
    message.extend_from_slice(payload);
    Bytes::from(message)
}


/// A session id that can be one NATS subject token: ASCII letters, digits, `_` and `-`; the agent grammar also admits `.`.
pub fn session_id_is_token(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id
            .chars()
            .all(|letter| letter.is_ascii_alphanumeric() || letter == '_' || letter == '-')
}


/// A shell subject built from the certificate identity and the gate-checked session id only.
pub fn shell_subject(prefix: &str, identity: &Identity, session_id: &str) -> Result<String, GatewayError> {
    check_identity(identity)?;
    if session_id_is_token(session_id) {
        Ok(format!("{prefix}.{}.{}.{session_id}", identity.tenant, identity.agent_id))
    } else {
        Err(GatewayError::Identity)
    }
}


/// The reason byte of a kind 2 message; the gateway's own ends published their byte themselves and a sink failure publishes nothing.
pub fn end_reason(end: ShellEnd) -> Option<u8> {
    match end {
        ShellEnd::AgentClosed(AgentCloseReason::Exited) => Some(END_AGENT_EXITED),
        ShellEnd::AgentClosed(AgentCloseReason::AgentError) => Some(END_AGENT_ERROR),
        ShellEnd::Dead => Some(END_DEAD),
        ShellEnd::Lifetime => Some(END_LIFETIME),
        ShellEnd::Budget => Some(END_BUDGET),
        ShellEnd::Malformed => Some(END_MALFORMED),
        ShellEnd::SendTimeout => Some(END_SEND_TIMEOUT),
        ShellEnd::Dropped => Some(END_DROPPED),
        ShellEnd::Transport => Some(END_TRANSPORT),
        ShellEnd::Oversized => Some(END_OVERSIZED),
        ShellEnd::PlatformClosed | ShellEnd::SinkTimeout | ShellEnd::SinkFailed => None,
    }
}


/// The reason byte the pump publishes for its own stop; a lost connection or a gone receiver publishes nothing.
pub fn stop_reason(stop: ShellStop) -> Option<u8> {
    match stop {
        ShellStop::BadMessage => Some(END_BAD_MESSAGE),
        ShellStop::PlatformDead => Some(END_PLATFORM_DEAD),
        ShellStop::NatsFailed | ShellStop::Detached => None,
    }
}


/// Counts the stop of a pump; a gone receiver is the agent side ending first and counts nothing.
pub fn count_stop(refusals: &Refusals, stop: ShellStop) {
    match stop {
        ShellStop::BadMessage => refusals.shell_bad_message.fetch_add(1, Ordering::SeqCst),
        ShellStop::NatsFailed => refusals.shell_nats_failed.fetch_add(1, Ordering::SeqCst),
        ShellStop::PlatformDead => refusals.shell_platform_dead.fetch_add(1, Ordering::SeqCst),
        ShellStop::Detached => 0,
    };
}


/// The frame of a `shell.in` message: no header, no status, kind 1, then 1 to `MAX_SHELL_FRAME_BYTES` bytes; anything else is a bad message.
pub fn checked_input(message: &Message) -> Result<Vec<u8>, ShellStop> {
    let split = Some(message)
        .filter(|checked| checked.headers.is_none() && checked.status.is_none())
        .and_then(|checked| checked.payload.split_first());
    match split {
        Some((&KIND_FRAME, frame)) if (1..=MAX_SHELL_FRAME_BYTES).contains(&frame.len()) => Ok(frame.to_vec()),
        _ => Err(ShellStop::BadMessage),
    }
}


pub fn lock_registry(gateway: &Gateway) -> MutexGuard<'_, crate::types::ShellRegistry> {
    gateway.shell_registry.lock().unwrap_or_else(PoisonError::into_inner)
}


/// Registers the session synchronously, before the stream is first polled; the registry holds at most `MAX_SHELL_SESSIONS` and refuses a duplicate.
pub fn register_session(gateway: &Gateway, identity: &Identity, session_id: &str) -> Result<(Arc<ShellEntry>, String), GatewayError> {
    let subject_out = shell_subject(SHELL_OUT_PREFIX, identity, session_id)?;
    let subject_in = shell_subject(SHELL_IN_PREFIX, identity, session_id)?;
    let (mark, _initial) = watch::channel(ShellMark::Pending);
    let entry = Arc::new(ShellEntry { mark, subject_out });
    let key = (identity.clone(), session_id.to_owned());
    let mut registry = lock_registry(gateway);
    if registry.len() >= MAX_SHELL_SESSIONS || registry.contains_key(&key) {
        Err(GatewayError::ShellRegistry)
    } else {
        registry.insert(key, Arc::clone(&entry));
        Ok((entry, subject_in))
    }
}


pub fn lookup_session(gateway: &Gateway, identity: &Identity, session_id: &str) -> Option<Arc<ShellEntry>> {
    lock_registry(gateway).get(&(identity.clone(), session_id.to_owned())).cloned()
}


/// A change of a connection setting, or a disconnect, makes the live shell connection stale.
pub fn connection_is_fresh(connection: &ShellConnection, settings: &GatewaySettings) -> bool {
    !connection.dropped.load(Ordering::SeqCst) && connection_fields(&connection.settings) == connection_fields(settings)
}


/// One WARN per summary interval for a dropped `shell.in` message (the sid cannot name a tenant), then nothing; `log_summary` re-arms it.
pub fn warn_slow_consumer(refusals: &Refusals) {
    if !refusals.shell_slow_warned.swap(true, Ordering::SeqCst) {
        warn!("a shell subscription lost messages, the receivers' sequence will catch it");
    }
}


/// A disconnect marks the connection stale and wakes every session on it; a slow consumer cannot be tied to a session and is counted gateway-wide.
pub fn note_shell_event(dropped: &AtomicBool, disconnects: &watch::Sender<u64>, refusals: &Refusals, event: &Event) {
    mark_dropped(dropped, event);
    match event {
        Event::Disconnected => disconnects.send_modify(|count| *count = count.wrapping_add(1)),
        Event::SlowConsumer(_) => {
            refusals.shell_slow_consumer.fetch_add(1, Ordering::SeqCst);
            warn_slow_consumer(refusals);
        }
        _ => {}
    }
}


/// The dedicated connection: its own subscription capacity, the same settings and credentials as the shared one.
pub async fn open_shell_connection(settings: &Arc<GatewaySettings>, refusals: &Arc<Refusals>) -> Result<ShellConnection, GatewayError> {
    let dropped = Arc::new(AtomicBool::new(false));
    let (notifier, _initial) = watch::channel(u64::MIN);
    let disconnects = Arc::new(notifier);
    let (flag, wake, counts) = (Arc::clone(&dropped), Arc::clone(&disconnects), Arc::clone(refusals));
    let options = connect_options(settings, Arc::clone(&dropped))?
        .subscription_capacity(SHELL_SUBSCRIPTION_CAPACITY)
        .client_capacity(SHELL_CLIENT_CAPACITY)
        .name(format!("{MODULE}-shell"))
        .event_callback(move |event| {
            let (seen, woken, counted) = (Arc::clone(&flag), Arc::clone(&wake), Arc::clone(&counts));
            async move { note_shell_event(&seen, &woken, &counted, &event) }
        });
    let client = bounded(millis(settings.connect_timeout_ms), options.connect(settings.nats_url.as_str())).await?;
    Ok(ShellConnection {
        client,
        dropped,
        disconnects,
        settings: Arc::clone(settings),
    })
}


/// Opens a connection unless the last failure is still inside its backoff.
pub async fn open_or_back_off(
    link: &mut ShellLink,
    settings: &Arc<GatewaySettings>,
    refusals: &Arc<Refusals>,
) -> Result<Arc<ShellConnection>, GatewayError> {
    let now = Instant::now();
    if link.retry_at.is_some_and(|at| now < at) {
        Err(GatewayError::BackingOff)
    } else {
        let opened = open_shell_connection(settings, refusals).await;
        match &opened {
            Ok(_) => {
                link.failures = 0;
                link.retry_at = None;
            }
            Err(_) => {
                link.failures = link.failures.saturating_add(1);
                link.retry_at = Some(now + backoff_delay(settings, link.failures));
                warn!(failures = link.failures, "the shell NATS connection failed, backing off");
            }
        }
        opened.map(Arc::new)
    }
}


/// The live shell connection or a new one; the lock is held only here, never while publishing.
pub async fn shell_connection(gateway: &Gateway, settings: &Arc<GatewaySettings>) -> Result<Arc<ShellConnection>, GatewayError> {
    let mut link = gateway.shell_link.lock().await;
    let kept = link.connection.take().filter(|connection| connection_is_fresh(connection, settings));
    let live = match kept {
        Some(connection) => connection,
        None => open_or_back_off(&mut link, settings, &gateway.refusals).await?,
    };
    link.connection = Some(Arc::clone(&live));
    Ok(live)
}


/// Subscribes to `shell.in`, then publishes `attached` on the same connection: both commands travel in order on one connection.
pub async fn subscribe_and_announce(live: &ShellConnection, entry: &ShellEntry, subject_in: &str) -> Result<Subscriber, GatewayError> {
    let subscriber = live.client.subscribe(subject_in.to_owned()).await?;
    live.client.publish(entry.subject_out.clone(), shell_message(KIND_ATTACHED, &[])).await?;
    Ok(subscriber)
}


/// Subscribes, announces, then marks the entry: the sink publishes nothing before the mark.
pub async fn attach(refusals: &Refusals, live: &ShellConnection, entry: &ShellEntry, subject_in: &str) -> Result<Subscriber, ShellStop> {
    let subscriber = subscribe_and_announce(live, entry, subject_in).await.map_err(|error| {
        warn!(%error, "the shell session could not be attached to NATS");
        ShellStop::NatsFailed
    })?;
    refusals.shell_sessions.fetch_add(1, Ordering::SeqCst);
    entry.mark.send_replace(ShellMark::Attached(live.client.clone()));
    Ok(subscriber)
}


/// One message of the subscription or the dead timer; the state is kept until the subscription closes.
pub async fn next_pulse(state: Option<Subscriber>) -> Option<(Pulse, Option<Subscriber>)> {
    let mut subscriber = state?;
    let next = timeout(
        Duration::from_secs(SHELL_PLATFORM_DEAD_SECONDS),
        futures_util::StreamExt::next(&mut subscriber),
    )
    .await;
    match next {
        Ok(Some(message)) => Some((Pulse::Message(message), Some(subscriber))),
        Ok(None) => Some((Pulse::Closed, None)),
        Err(_elapsed) => Some((Pulse::Silent, Some(subscriber))),
    }
}


/// Tells the platform that one of its messages was handed over, under `publish_timeout_ms`; the platform sends only so many without a receipt.
pub async fn publish_taken(live: &ShellConnection, entry: &ShellEntry) -> Result<(), ShellStop> {
    let receipt = live.client.publish(entry.subject_out.clone(), shell_message(KIND_TAKEN, &[]));
    bounded(millis(live.settings.publish_timeout_ms), receipt).await.map_err(|error| {
        warn!(%error, "a shell receipt could not be published");
        ShellStop::NatsFailed
    })
}


/// Hands one pulse to the agent side, then sends its receipt: before the hand-over it would open the platform's window on a full queue. The first refusal ends the session.
pub async fn forward_pulse(
    refusals: &Refusals,
    live: &ShellConnection,
    entry: &ShellEntry,
    sender: &mpsc::Sender<ShellInput>,
    pulse: Pulse,
) -> Result<(), ShellStop> {
    match pulse {
        Pulse::Silent => Err(ShellStop::PlatformDead),
        Pulse::Closed | Pulse::Disconnected => Err(ShellStop::NatsFailed),
        Pulse::Message(message) => {
            let frame = checked_input(&message)?;
            let length = u64::try_from(frame.len()).unwrap_or(u64::MAX);
            sender.send(ShellInput::Data(frame)).await.map_err(|_closed| ShellStop::Detached)?;
            refusals.shell_bytes_in.fetch_add(length, Ordering::SeqCst);
            publish_taken(live, entry).await
        }
    }
}


/// Reads `shell.in` until the first stop; the stream of pulses ends only after a stop.
pub async fn relay_inputs(
    refusals: &Refusals,
    live: &ShellConnection,
    entry: &ShellEntry,
    subscriber: Subscriber,
    sender: &mpsc::Sender<ShellInput>,
) -> ShellStop {
    let messages = stream::unfold(Some(subscriber), next_pulse);
    let changes = live.disconnects.subscribe();
    let disconnects = stream::unfold(changes, |mut waiting| async move {
        waiting.changed().await.ok().map(|()| (Pulse::Disconnected, waiting))
    });
    stream::select(messages, disconnects)
        .map(Ok)
        .try_for_each(|pulse| forward_pulse(refusals, live, entry, sender, pulse))
        .await
        .err()
        .unwrap_or(ShellStop::NatsFailed)
}


/// Publishes the pump's own end message; a failure is logged with fixed text.
pub async fn publish_stop(client: &Client, entry: &ShellEntry, stop: ShellStop) {
    if let Some(reason) = stop_reason(stop) {
        if client
            .publish(entry.subject_out.clone(), shell_message(KIND_END, &[reason]))
            .await
            .is_err()
        {
            warn!("the shell end message could not be published");
        }
    }
}


/// The pump of one session: connect, attach, relay `shell.in` to the agent side, publish its own end; ending closes the channel.
pub async fn pump_session(gateway: Arc<Gateway>, entry: Arc<ShellEntry>, subject_in: String, sender: mpsc::Sender<ShellInput>) {
    let settings = settings_of(&gateway);
    let connected = shell_connection(&gateway, &settings).await;
    let attached = match connected {
        Ok(live) => attach(&gateway.refusals, &live, &entry, &subject_in)
            .await
            .map(|subscriber| (live, subscriber)),
        Err(error) => {
            warn!(%error, "the shell connection is unavailable");
            Err(ShellStop::NatsFailed)
        }
    };
    let stop = match attached {
        Ok((live, subscriber)) => {
            let reason = relay_inputs(&gateway.refusals, &live, &entry, subscriber, &sender).await;
            publish_stop(&live.client, &entry, reason).await;
            reason
        }
        Err(refused) => {
            entry.mark.send_replace(ShellMark::Failed);
            refused
        }
    };
    count_stop(&gateway.refusals, stop);
}


/// The input stream of one session; it holds the pump, so dropping it stops the pump and frees the registry place.
pub fn open_input(gateway: &Arc<Gateway>, identity: Identity, session_id: String) -> ShellInputStream {
    match register_session(gateway, &identity, &session_id) {
        Ok((entry, subject_in)) => {
            let (sender, receiver) = mpsc::channel(SHELL_OUTBOUND_CAPACITY);
            let handle = tokio::spawn(pump_session(Arc::clone(gateway), entry, subject_in, sender));
            let pump = ShellPump {
                handle,
                gateway: Arc::clone(gateway),
                key: (identity, session_id),
            };
            Box::pin(stream::unfold((receiver, pump), |(mut inputs, held)| async move {
                inputs.recv().await.map(|input| (input, (inputs, held)))
            }))
        }
        Err(error) => {
            gateway.refusals.shell_refused.fetch_add(1, Ordering::SeqCst);
            warn!(%error, "a shell session was not registered, closed");
            Box::pin(stream::empty())
        }
    }
}


/// The source of the shell route: the platform's input of one session, read from `shell.in`.
pub fn shell_source(gateway: Arc<Gateway>) -> ShellSource {
    Box::new(move |identity, session_id| open_input(&gateway, identity, session_id))
}


/// The client of an attached session; waits for the mark and fails when the pump failed or is gone.
pub async fn attached_client(entry: &ShellEntry) -> Result<Client, GatewayError> {
    let mut marks = entry.mark.subscribe();
    let seen = marks.wait_for(|mark| !matches!(mark, ShellMark::Pending)).await?;
    match &*seen {
        ShellMark::Attached(client) => Ok(client.clone()),
        ShellMark::Pending | ShellMark::Failed => Err(GatewayError::ShellNotAttached),
    }
}


/// Counts a failed publish and gives the fixed error.
pub fn publish_failed(refusals: &Refusals) -> GatewayError {
    refusals.shell_nats_failed.fetch_add(1, Ordering::SeqCst);
    GatewayError::ShellPublish
}


/// Agent output: waits for the attach mark, then publishes the sealed frame byte-exact on the connection the session started with.
pub async fn publish_output(gateway: &Gateway, identity: &Identity, session_id: &str, bytes: &[u8]) -> Result<(), GatewayError> {
    let entry = lookup_session(gateway, identity, session_id).ok_or(GatewayError::ShellNotAttached)?;
    let client = attached_client(&entry).await?;
    client
        .publish(entry.subject_out.clone(), shell_message(KIND_FRAME, bytes))
        .await
        .map_err(|_error| publish_failed(&gateway.refusals))?;
    gateway
        .refusals
        .shell_bytes_out
        .fetch_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX), Ordering::SeqCst);
    Ok(())
}


/// The end of the stream as the platform sees it; the pump's own ends were published by the pump.
pub async fn publish_ended(gateway: &Gateway, identity: &Identity, session_id: &str, end: ShellEnd) -> Result<(), GatewayError> {
    match end_reason(end) {
        None => Ok(()),
        Some(reason) => {
            let subject = shell_subject(SHELL_OUT_PREFIX, identity, session_id)?;
            let connection = shell_connection(gateway, &settings_of(gateway)).await?;
            connection
                .client
                .publish(subject, shell_message(KIND_END, &[reason]))
                .await
                .map_err(|_error| publish_failed(&gateway.refusals))
        }
    }
}


/// One event of the agent's stream; a keepalive is not published.
pub async fn relay_event(gateway: &Gateway, identity: &Identity, session_id: &str, event: ShellSinkEvent) -> Result<(), GatewayError> {
    match event {
        ShellSinkEvent::Tick => Ok(()),
        ShellSinkEvent::Output(bytes) => publish_output(gateway, identity, session_id, &bytes).await,
        ShellSinkEvent::Ended(end) => publish_ended(gateway, identity, session_id, end).await,
    }
}


/// The sink of the shell route.
pub fn shell_sink(gateway: Arc<Gateway>) -> ShellSink {
    Box::new(move |identity, session_id, event| {
        let relaying = Arc::clone(&gateway);
        Box::pin(async move { relay_event(&relaying, &identity, &session_id, event).await.map_err(BoxError::from) })
    })
}


/// The shell route's state: the gateway's gate, the NATS sink and the NATS source.
pub fn mounted_shell(gateway: &Arc<Gateway>) -> SharedShell {
    Arc::new(ShellState {
        gate: Arc::clone(&gateway.shell_gate),
        sink: shell_sink(Arc::clone(gateway)),
        source: shell_source(Arc::clone(gateway)),
    })
}
