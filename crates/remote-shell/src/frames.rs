use crate::claim_model::SecretStore;
use crate::frames_model::{
    After, AgentItem, BrowserItem, Closed, EndCounts, FrameSession, Identity, Inbound, Live, NatsMessage, Phase, Step, Winding, AGENT_END_WORD,
    ATTACH_DEADLINE_SECONDS, END_WAIT_SECONDS, END_WORDS, INPUT_WINDOW, KIND_ATTACHED, KIND_END, KIND_FRAME, KIND_TAKEN, MAX_BROWSER_MESSAGE_BYTES,
    PLATFORM_END_REASON, PLATFORM_ROLE, TAKEN_DEAD_SECONDS, TICK_DEAD_SECONDS, TICK_SECONDS, UNKNOWN_END_WORD,
};
use crate::secret_store::take_secret;
use crate::session::{CloseReason, SessionEvent};
use agent_command::error::FrameError;
use agent_command::shell_frame::{open, open_channel, seal, Message, Outgoing, MAX_SHELL_DATA_BYTES, MAX_SHELL_FRAME_BYTES, MAX_TERMINAL_DIMENSION};


/// The longest inbound message: the kind byte and one frame.
pub const MAX_INBOUND_BYTES: usize = 1 + MAX_SHELL_FRAME_BYTES;


/// A session that waits for the gateway's attach; nothing is taken from the secret store and nothing is published yet.
pub fn start(identity: Identity, now: u64) -> FrameSession {
    FrameSession {
        identity,
        phase: Phase::Waiting { since: now },
    }
}


/// The word of a gateway kind 2 payload: one known reason byte, else `unknown`; the byte itself is never kept.
pub fn end_word(payload: &[u8]) -> &'static str {
    match payload {
        [reason] => END_WORDS
            .iter()
            .find(|(byte, _word)| byte == reason)
            .map_or(UNKNOWN_END_WORD, |(_byte, word)| word),
        _ => UNKNOWN_END_WORD,
    }
}


/// Checks a message before any copy: no header or status, at most `MAX_INBOUND_BYTES`, a known kind with the right payload shape.
pub fn classify<'payload>(message: &NatsMessage<'payload>) -> Inbound<'payload> {
    let split = (!message.flagged && message.payload.len() <= MAX_INBOUND_BYTES)
        .then(|| message.payload.split_first())
        .flatten();
    match split {
        Some((&KIND_ATTACHED, [])) => Inbound::Attached,
        Some((&KIND_FRAME, frame)) => Inbound::Frame(frame),
        Some((&KIND_END, rest)) => Inbound::GatewayEnd(end_word(rest)),
        Some((&KIND_TAKEN, [])) => Inbound::Taken,
        _ => Inbound::Bad,
    }
}


/// The kind byte then the sealed frame, as `shell.in` carries it.
pub fn message_of(frame: Vec<u8>) -> Vec<u8> {
    let mut message = Vec::with_capacity(1 + frame.len());
    message.push(KIND_FRAME);
    message.extend_from_slice(&frame);
    message
}


/// Ends the session: the phase is closed and the step carries the one close.
pub fn settle(step: Step, reason: CloseReason, end: Option<EndCounts>) -> (Phase, Step) {
    (
        Phase::Closed,
        Step {
            closed: Some(Closed { reason, end }),
            ..step
        },
    )
}


/// Seals every part in order; a failure stops at once.
pub fn seal_all(live: &mut Live, parts: &[Outgoing]) -> Result<Vec<Vec<u8>>, FrameError> {
    parts.iter().map(|part| seal(&mut live.channel.send, part).map(message_of)).collect()
}


/// Seals, records the send time and one missing receipt per message, then applies `after`; a seal failure closes the session `frame_error`.
pub fn send_then(mut live: Box<Live>, parts: &[Outgoing], now: u64, after: After, items: Vec<AgentItem>) -> (Phase, Step) {
    match seal_all(&mut live, parts) {
        Err(_) => settle(Step { items, ..Step::default() }, CloseReason::FrameError, None),
        Ok(publish) => {
            live.last_sent = now;
            if live.untaken == 0 {
                live.waiting_since = now;
            }
            live.untaken += publish.len();
            let step = Step {
                publish,
                items,
                ..Step::default()
            };
            match after {
                After::Keep => (Phase::Live(live), step),
                After::Wind(winding) => {
                    live.winding = Some(winding);
                    (Phase::Live(live), step)
                }
                After::Close { reason, end } => settle(step, reason, end),
            }
        }
    }
}


/// The one take of the secret and the one channel of the session, then the first sealed tick.
pub fn attach(identity: &Identity, secrets: &SecretStore, now: u64) -> (Phase, Step) {
    match take_secret(secrets, &identity.tenant, &identity.session_id, now) {
        Err(_) => settle(Step::default(), CloseReason::SecretExpired, None),
        Ok(secret) => match open_channel(secret, PLATFORM_ROLE, &identity.tenant, &identity.agent, &identity.session_id) {
            Err(_) => settle(Step::default(), CloseReason::FrameError, None),
            Ok(channel) => {
                let live = Box::new(Live {
                    channel,
                    last_sent: now,
                    last_valid: now,
                    untaken: 0,
                    waiting_since: now,
                    winding: None,
                });
                send_then(live, &[Outgoing::Tick], now, After::Keep, vec![AgentItem::Attached])
            }
        },
    }
}


/// An opened agent message as an item; a resize cannot come from the agent and is a wrong direction.
pub fn item_of(message: Message) -> Result<AgentItem, FrameError> {
    match message {
        Message::Data(bytes) => Ok(AgentItem::Data(bytes)),
        Message::Tick => Ok(AgentItem::Tick),
        Message::End { frames, bytes, .. } => Ok(AgentItem::Ended {
            authenticated: true,
            frames,
            bytes,
            word: AGENT_END_WORD,
        }),
        Message::Resize { .. } => Err(FrameError::WrongDirection),
    }
}


/// The session event an agent item stands for: output and ticks never count as input, and the attach is no event.
pub fn event_of(item: &AgentItem) -> Option<SessionEvent> {
    match item {
        AgentItem::Data(_) => Some(SessionEvent::Output),
        AgentItem::Tick => Some(SessionEvent::Tick),
        AgentItem::Attached | AgentItem::Ended { .. } => None,
    }
}


/// An authenticated agent end: with the platform end already sent the session closes with the platform's reason, else the platform end is sealed first.
pub fn agent_end(live: Box<Live>, item: AgentItem, end_counts: EndCounts, now: u64) -> (Phase, Step) {
    let counts = Some(end_counts);
    match live.winding.and_then(|winding| winding.reason) {
        Some(reason) => settle(
            Step {
                items: vec![item],
                ..Step::default()
            },
            reason,
            counts,
        ),
        None => send_then(
            live,
            &[Outgoing::End { reason: PLATFORM_END_REASON }],
            now,
            After::Close {
                reason: CloseReason::AgentExit,
                end: counts,
            },
            vec![item],
        ),
    }
}


/// One frame of the session: a count mismatch of the end is its own close, every other failure is `frame_error`.
pub fn live_frame(mut live: Box<Live>, frame: &[u8], now: u64) -> (Phase, Step) {
    match open(&mut live.channel.receive, frame).and_then(item_of) {
        Err(FrameError::EndCounts) => settle(Step::default(), CloseReason::CountMismatch, None),
        Err(_) => settle(Step::default(), CloseReason::FrameError, None),
        Ok(item @ AgentItem::Ended { frames, bytes, .. }) => agent_end(live, item, EndCounts { frames, bytes }, now),
        Ok(item) => {
            live.last_valid = now;
            (
                Phase::Live(live),
                Step {
                    items: vec![item],
                    ..Step::default()
                },
            )
        }
    }
}


/// A gateway kind 2 starts the grace for the agent's sealed end; after the platform end was sent the window already runs.
pub fn live_gateway_end(mut live: Box<Live>, word: &'static str, now: u64) -> (Phase, Step) {
    if live.winding.is_none() {
        live.winding = Some(Winding {
            deadline: now.saturating_add(END_WAIT_SECONDS),
            reason: None,
        });
    }
    (
        Phase::Live(live),
        Step {
            items: vec![AgentItem::Ended {
                authenticated: false,
                frames: 0,
                bytes: 0,
                word,
            }],
            ..Step::default()
        },
    )
}


/// The receipt of one message; one that answers no message is out of order.
pub fn live_taken(mut live: Box<Live>, now: u64) -> (Phase, Step) {
    if live.untaken == 0 {
        settle(Step::default(), CloseReason::FrameError, None)
    } else {
        live.untaken -= 1;
        live.waiting_since = now;
        (Phase::Live(live), Step::default())
    }
}


/// The caller may read the next browser item: the session is live and its window is open. A closed window only leaves the input where it is.
pub fn takes_input(session: &FrameSession) -> bool {
    matches!(&session.phase, Phase::Live(live) if live.untaken < INPUT_WINDOW)
}


/// One inbound `shell.out` message; the secret is taken only on the first valid kind 0.
pub fn on_nats(session: &mut FrameSession, secrets: &SecretStore, now: u64, message: &NatsMessage) -> Step {
    let inbound = classify(message);
    let phase = std::mem::replace(&mut session.phase, Phase::Closed);
    let (next, step) = match (phase, inbound) {
        (Phase::Closed, _) => (Phase::Closed, Step::default()),
        (_, Inbound::Bad) | (Phase::Live(_), Inbound::Attached) | (Phase::Waiting { .. }, Inbound::Frame(_) | Inbound::Taken) => {
            settle(Step::default(), CloseReason::FrameError, None)
        }
        (Phase::Waiting { .. }, Inbound::Attached) => attach(&session.identity, secrets, now),
        (Phase::Waiting { .. }, Inbound::GatewayEnd(_)) => settle(Step::default(), CloseReason::UnauthenticatedEnd, None),
        (Phase::Live(live), Inbound::Frame(frame)) => live_frame(live, frame, now),
        (Phase::Live(live), Inbound::GatewayEnd(word)) => live_gateway_end(live, word, now),
        (Phase::Live(live), Inbound::Taken) => live_taken(live, now),
    };
    session.phase = next;
    step
}


/// A refused browser item: counted, nothing sealed.
pub fn refused_step() -> Step {
    Step {
        refused: 1,
        ..Step::default()
    }
}


/// A terminal side is 1 to `MAX_TERMINAL_DIMENSION`.
pub fn resizable(cols: u16, rows: u16) -> bool {
    (1..=MAX_TERMINAL_DIMENSION).contains(&cols) && (1..=MAX_TERMINAL_DIMENSION).contains(&rows)
}


/// The platform closes: its end is sealed and published, then the agent's end is awaited for `END_WAIT_SECONDS`.
pub fn platform_close(live: Box<Live>, reason: CloseReason, now: u64) -> (Phase, Step) {
    if live.winding.is_some() {
        (Phase::Live(live), Step::default())
    } else {
        let winding = Winding {
            deadline: now.saturating_add(END_WAIT_SECONDS),
            reason: Some(reason),
        };
        send_then(
            live,
            &[Outgoing::End { reason: PLATFORM_END_REASON }],
            now,
            After::Wind(winding),
            Vec::new(),
        )
    }
}


/// One browser item in a live session: nothing is sealed once an end is awaited, and an empty or oversized message or a bad size is refused alone.
pub fn live_browser(live: Box<Live>, item: BrowserItem, now: u64) -> (Phase, Step) {
    match item {
        BrowserItem::Close(reason) => platform_close(live, reason, now),
        BrowserItem::Data(bytes) if live.winding.is_some() || bytes.is_empty() || bytes.len() > MAX_BROWSER_MESSAGE_BYTES => {
            (Phase::Live(live), refused_step())
        }
        BrowserItem::Data(bytes) => {
            let parts: Vec<Outgoing> = bytes.chunks(MAX_SHELL_DATA_BYTES).map(Outgoing::Data).collect();
            send_then(live, &parts, now, After::Keep, Vec::new())
        }
        BrowserItem::Resize { cols, rows } if live.winding.is_some() || !resizable(cols, rows) => (Phase::Live(live), refused_step()),
        BrowserItem::Resize { cols, rows } => send_then(live, &[Outgoing::Resize { cols, rows }], now, After::Keep, Vec::new()),
    }
}


/// One browser item: before the first tick nothing is queued, a close ends the session at once.
pub fn on_browser(session: &mut FrameSession, now: u64, item: BrowserItem) -> Step {
    let phase = std::mem::replace(&mut session.phase, Phase::Closed);
    let (next, step) = match (phase, item) {
        (Phase::Closed, _) => (Phase::Closed, Step::default()),
        (Phase::Waiting { .. }, BrowserItem::Close(reason)) => settle(Step::default(), reason, None),
        (waiting @ Phase::Waiting { .. }, BrowserItem::Data(_) | BrowserItem::Resize { .. }) => (waiting, refused_step()),
        (Phase::Live(live), live_item) => live_browser(live, live_item, now),
    };
    session.phase = next;
    step
}


/// No valid frame of the agent, or no receipt of the gateway for the messages sent, for too long.
pub fn channel_dead(live: &Live, now: u64) -> bool {
    now.saturating_sub(live.last_valid) >= TICK_DEAD_SECONDS || live.untaken > 0 && now.saturating_sub(live.waiting_since) >= TAKEN_DEAD_SECONDS
}


/// A tick is due when nothing was sent for a while; behind a closed window none leaves, the messages on their way already prove the platform alive.
pub fn tick_due(live: &Live, now: u64) -> bool {
    live.winding.is_none() && live.untaken < INPUT_WINDOW && now.saturating_sub(live.last_sent) >= TICK_SECONDS
}


/// The timers of a live session in order: the awaited end, the two dead timers, then the tick.
pub fn live_clock(live: Box<Live>, now: u64) -> (Phase, Step) {
    if live.winding.is_some_and(|winding| now >= winding.deadline) {
        settle(Step::default(), CloseReason::UnauthenticatedEnd, None)
    } else if channel_dead(&live, now) {
        settle(Step::default(), CloseReason::ChannelDead, None)
    } else if tick_due(&live, now) {
        send_then(live, &[Outgoing::Tick], now, After::Keep, Vec::new())
    } else {
        (Phase::Live(live), Step::default())
    }
}


/// The clock: the attach deadline of a waiting session, the timers of a live one.
pub fn on_clock(session: &mut FrameSession, now: u64) -> Step {
    let phase = std::mem::replace(&mut session.phase, Phase::Closed);
    let (next, step) = match phase {
        Phase::Closed => (Phase::Closed, Step::default()),
        Phase::Waiting { since } if now.saturating_sub(since) >= ATTACH_DEADLINE_SECONDS => settle(Step::default(), CloseReason::ClaimFailed, None),
        waiting @ Phase::Waiting { .. } => (waiting, Step::default()),
        Phase::Live(live) => live_clock(live, now),
    };
    session.phase = next;
    step
}


/// The stream of `shell.out` ended: a session never attached failed its claim, a live one is truncated and never `agent_exit`.
pub fn on_stream_closed(session: &mut FrameSession) -> Step {
    let phase = std::mem::replace(&mut session.phase, Phase::Closed);
    let (next, step) = match phase {
        Phase::Closed => (Phase::Closed, Step::default()),
        Phase::Waiting { .. } => settle(Step::default(), CloseReason::ClaimFailed, None),
        Phase::Live(_) => settle(Step::default(), CloseReason::UnauthenticatedEnd, None),
    };
    session.phase = next;
    step
}
