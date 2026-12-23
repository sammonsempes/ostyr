use crate::banner::shell_banner;
use crate::error::ShellError;
use crate::model::{
    idle_seconds_of, max_seconds_of, session_id_of, Bounds, EndReason, Limit, Live, PtyHandle, ShellEnv, Stopped, VerifiedOpenShell, Wire,
    AGENT_ROLE, END_EXITED, END_IDLE, END_MAX_SECONDS, END_OUTPUT_TOTAL, END_PLATFORM, END_SHELL_GONE, GATE_STEPS, INBOUND_FRAMES, MAX_SESSION_STEPS,
    OUTBOUND_FRAMES, OUTPUT_TOTAL_NOTICE, PACE_FRAME_BYTES, PACE_INTERVAL_MILLIS, PRODUCTION_BOUNDS, SHELL_EXIT_FLUSH_SECONDS, TICK_DEAD_SECONDS,
    TICK_SECONDS,
};
use crate::session::attach_end;
use agent_channel::error::ChannelError;
use agent_channel::model::{ClaimedShell, ShellClientEnd, MAX_SHELL_FRAME_OVERHEAD};
use agent_channel::shell_client::forward_resize;
use agent_channel::types::ShellReader;
use agent_command::error::FrameError;
use agent_command::shell_frame::{
    open, open_channel, receive_ended, seal, Channel as Frames, Message, Outgoing, MAX_SHELL_DATA_BYTES, MAX_SHELL_FRAME_BYTES,
};
use bytes::BytesMut;
use futures_util::{stream, StreamExt, TryStreamExt};
use std::io;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinError;
use tokio::time::{sleep_until, timeout, timeout_at, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::task::AbortOnDropHandle;
use tonic::transport::Channel;


/// Both frame directions of this session, opened with the one secret of the claim (consumed here) and the identity read once from the certificate.
pub fn open_frames(claimed: ClaimedShell, session_id: &str) -> Result<Frames, FrameError> {
    open_channel(claimed.secret, AGENT_ROLE, &claimed.tenant, &claimed.agent_id, session_id)
}


/// Starts the attach on its own task, so a send to it never waits on a poll of the session.
pub fn attach_wire(channel: Channel, session_id: &str, frames: Frames, env: &ShellEnv<'_>) -> Wire {
    let (outbound, queued) = mpsc::channel(OUTBOUND_FRAMES);
    let (sink, inbound) = mpsc::channel(INBOUND_FRAMES);
    let reader: ShellReader = Box::pin(ReceiverStream::new(queued).map(Ok));
    let attach = AbortOnDropHandle::new(tokio::spawn((env.attach)(channel, session_id.to_owned(), reader, sink)));
    let now = Instant::now();
    Wire {
        frames,
        outbound,
        inbound,
        attach,
        tick_at: now + Duration::from_secs(TICK_SECONDS),
        limit: Limit {
            at: now + Duration::from_secs(TICK_DEAD_SECONDS),
            reason: EndReason::Dead,
        },
        pending: BytesMut::new(),
        send_at: now,
        sent: 0,
    }
}


/// A frame the codec refuses to seal ends the session: the key is exhausted or the direction already ended.
pub fn seal_refused(error: FrameError) -> EndReason {
    tracing::warn!(%error, "shell frame cannot be sealed");
    EndReason::FrameError
}


/// Seals one frame and counts it as the gateway will at most: its length and `MAX_SHELL_FRAME_OVERHEAD`; any frame moves the next tick.
pub fn seal_counted(wire: &mut Wire, outgoing: &Outgoing<'_>) -> Result<Vec<u8>, EndReason> {
    let frame = seal(&mut wire.frames.send, outgoing).map_err(seal_refused)?;
    wire.sent = wire.sent.saturating_add(wire_bytes(frame.len()));
    wire.tick_at = Instant::now() + Duration::from_secs(TICK_SECONDS);
    Ok(frame)
}


/// The most bytes a sealed frame of this length takes on the wire.
pub fn wire_bytes(sealed: usize) -> u64 {
    u64::try_from(sealed.saturating_add(MAX_SHELL_FRAME_OVERHEAD)).unwrap_or(u64::MAX)
}


/// Whether a data frame of `taken` bytes would pass the session's total; judged before the seal, so no sequence number is burnt.
pub fn passes_total(wire: &Wire, taken: usize, total: u64) -> bool {
    let sealed = taken.saturating_add(MAX_SHELL_FRAME_BYTES - MAX_SHELL_DATA_BYTES);
    wire.sent.saturating_add(wire_bytes(sealed)) > total
}


/// Seals one frame and waits for its place in the queue: for the gate, the banner and the last words only, never for a step; any send moves the next tick, and a send that waits past the limit ends the session.
pub async fn send_frame(wire: &mut Wire, outgoing: &Outgoing<'_>) -> Result<(), EndReason> {
    let frame = seal_counted(wire, outgoing)?;
    match timeout_at(wire.limit.at, wire.outbound.send(frame)).await {
        Err(_elapsed) => Err(wire.limit.reason),
        Ok(Err(_closed)) => Err(EndReason::AttachFailed),
        Ok(Ok(())) => Ok(()),
    }
}


/// Seals terminal bytes at once as data frames of at most `PACE_FRAME_BYTES`: the banner and the last words, which are not paced.
pub async fn send_data(wire: &mut Wire, bytes: &[u8]) -> Result<(), EndReason> {
    stream::iter(bytes.chunks(PACE_FRAME_BYTES))
        .map(Ok)
        .try_fold(wire, |held, chunk| async move {
            send_frame(held, &Outgoing::Data(chunk)).await.map(|()| held)
        })
        .await
        .map(|_held| ())
}


/// Waits until a queue has room and gives the place back: the session is the only sender, so the place is still there for `put`.
pub async fn room(queue: &mpsc::Sender<Vec<u8>>, closed: EndReason) -> Result<(), EndReason> {
    queue.reserve().await.map(drop).map_err(|_closed| closed)
}


/// Waits until `at`, then for room in the outbound queue; dropped at any point, it has done nothing.
pub async fn room_at(outbound: &mpsc::Sender<Vec<u8>>, at: Instant) -> Result<(), EndReason> {
    sleep_until(at).await;
    room(outbound, EndReason::AttachFailed).await
}


/// Queues one item without waiting; a refusal ends the session with `refused`, it is never ignored.
pub fn put(queue: &mpsc::Sender<Vec<u8>>, item: Vec<u8>, refused: EndReason) -> Result<(), EndReason> {
    queue.try_send(item).map_err(|error| {
        tracing::warn!(%error, "shell queue refused an item");
        refused
    })
}


/// Seals one frame and queues it without waiting, once `room_at` found room; any send moves the next tick.
pub fn queue_frame(wire: &mut Wire, outgoing: &Outgoing<'_>) -> Result<(), EndReason> {
    let frame = seal_counted(wire, outgoing)?;
    put(&wire.outbound, frame, EndReason::AttachFailed)
}


/// Queues the front of the pending output as one data frame, unless it would pass the session's total; the next one waits a whole interval from now, so a late send never earns two.
pub fn queue_pending(wire: &mut Wire, total: u64) -> Result<(), EndReason> {
    let taken = wire.pending.len().min(PACE_FRAME_BYTES);
    if passes_total(wire, taken, total) {
        tracing::warn!(total, "shell output total reached");
        Err(EndReason::OutputTotal)
    } else {
        let chunk = wire.pending.split_to(taken);
        wire.send_at = Instant::now() + Duration::from_millis(PACE_INTERVAL_MILLIS);
        queue_frame(wire, &Outgoing::Data(&chunk))
    }
}


/// The first frame of the platform must be a tick: it proves the platform holds the secret.
pub fn first_tick(frames: &mut Frames, frame: Option<Vec<u8>>) -> Result<(), EndReason> {
    let bytes = frame.ok_or(EndReason::UnauthenticatedEnd)?;
    match open(&mut frames.receive, &bytes) {
        Ok(Message::Tick) => Ok(()),
        Ok(_other) => {
            tracing::warn!("the first shell frame of the platform is not a tick");
            Err(EndReason::FrameError)
        }
        Err(error) => {
            tracing::warn!(%error, "the first shell frame of the platform cannot be opened");
            Err(EndReason::FrameError)
        }
    }
}


/// Opens the one frame the attach may have queued before it ended, so a platform end that arrived with the close counts.
pub fn drain_pending(wire: &mut Wire) {
    if let Ok(bytes) = wire.inbound.try_recv() {
        if let Err(error) = open(&mut wire.frames.receive, &bytes) {
            tracing::warn!(%error, "the last shell frame of the platform cannot be opened");
        }
    }
}


/// How the attach ended: a close with no sealed end of the platform is an unauthenticated end, never a clean one.
pub fn attach_stop(wire: &mut Wire, joined: Result<Result<ShellClientEnd, ChannelError>, JoinError>) -> EndReason {
    match joined {
        Err(error) => {
            tracing::warn!(%error, "shell attach task failed");
            EndReason::AttachFailed
        }
        Ok(attached) => {
            drain_pending(wire);
            match (receive_ended(&wire.frames.receive), attach_end(attached)) {
                (true, _reason) => EndReason::PlatformEnded,
                (false, EndReason::Attached(ShellClientEnd::ServerClosed | ShellClientEnd::StreamEnded)) => EndReason::UnauthenticatedEnd,
                (false, reason) => reason,
            }
        }
    }
}


/// Waits for the first valid tick of the platform; the agent ticks meanwhile, and nothing is spawned before it.
pub async fn gate_step(mut wire: Wire) -> Result<(Wire, bool), Box<Stopped>> {
    let dead_at = wire.limit.at;
    let outcome = tokio::select! {
        biased;
        () = sleep_until(dead_at) => Err(EndReason::Dead),
        joined = &mut wire.attach => Err(attach_stop(&mut wire, joined)),
        frame = wire.inbound.recv() => first_tick(&mut wire.frames, frame).map(|()| true),
        () = sleep_until(wire.tick_at) => send_frame(&mut wire, &Outgoing::Tick).await.map(|()| false),
    };
    match outcome {
        Ok(passed) => Ok((wire, passed)),
        Err(reason) => Err(Box::new(Stopped { reason, wire })),
    }
}


/// Waits for the first valid tick of the platform, at most `GATE_STEPS` waits; the agent ticks meanwhile.
pub async fn await_first_tick(wire: Wire) -> Result<Wire, Box<Stopped>> {
    await_first_tick_limited(wire, GATE_STEPS).await
}


/// The first-tick wait with an explicit bound on its waits.
pub async fn await_first_tick_limited(wire: Wire, steps: u64) -> Result<Wire, Box<Stopped>> {
    let (waited, passed) = stream::iter(0..steps)
        .map(Ok::<u64, Box<Stopped>>)
        .try_fold((wire, false), |(held, done), _step| async move {
            if done {
                Ok((held, done))
            } else {
                gate_step(held).await
            }
        })
        .await?;
    if passed {
        Ok(waited)
    } else {
        Err(Box::new(Stopped {
            reason: EndReason::Exhausted,
            wire: waited,
        }))
    }
}


/// Hands the waiting typed item to the shell, once there is room for it.
pub fn hand_over(live: &mut Live) -> Result<(), EndReason> {
    let Live { typed, pty, .. } = live;
    typed.take().map_or(Ok(()), |data| {
        let bytes: &[u8] = (*data).as_ref();
        put(&pty.input, bytes.to_vec(), EndReason::ShellGone)
    })
}


/// One frame of the platform: opened first, then it moves the dead timer; only data moves the idle timer, and it waits in `typed` for room.
pub fn on_frame(live: &mut Live, frame: Option<Vec<u8>>) -> Result<(), EndReason> {
    let bytes = frame.ok_or(EndReason::UnauthenticatedEnd)?;
    let message = open(&mut live.wire.frames.receive, &bytes).map_err(|error| {
        tracing::warn!(%error, "shell frame of the platform refused");
        EndReason::FrameError
    })?;
    live.dead_at = Instant::now() + Duration::from_secs(TICK_DEAD_SECONDS);
    match message {
        Message::Data(data) => {
            live.idle_at = Instant::now() + live.idle;
            live.typed = Some(Box::new(data));
            Ok(())
        }
        Message::Resize { cols, rows } => {
            forward_resize(&live.pty.resize, cols, rows);
            Ok(())
        }
        Message::Tick => Ok(()),
        Message::End { .. } => Err(EndReason::PlatformEnded),
    }
}


/// Keeps one read of the shell for the paced sends; false once the output has ended.
pub fn on_output(wire: &mut Wire, chunk: Option<io::Result<Vec<u8>>>) -> Result<bool, EndReason> {
    match chunk {
        Some(Ok(bytes)) => {
            wire.pending.extend_from_slice(&bytes);
            Ok(true)
        }
        Some(Err(error)) => {
            tracing::warn!(kind = ?error.kind(), "shell output failed");
            Err(EndReason::ShellGone)
        }
        None => Ok(false),
    }
}


/// One wait of the flush, paced and held back like a step; `reading` is false once the output has ended, and nothing pending then ends it.
pub async fn flush_step(live: &mut Live, reading: bool) -> Result<bool, EndReason> {
    let Live { wire, pty, total, .. } = live;
    tokio::select! {
        biased;
        room = room_at(&wire.outbound, wire.send_at), if !wire.pending.is_empty() => room.and_then(|()| queue_pending(wire, *total)).map(|()| reading),
        chunk = pty.output.next(), if reading && wire.pending.len() < PACE_FRAME_BYTES => on_output(wire, chunk),
        else => Err(EndReason::ShellExited),
    }
}


/// After the shell exited, its last output gets `SHELL_EXIT_FLUSH_SECONDS` to be read and sent; what is still pending then goes with the last words.
pub async fn flush_output(live: &mut Live) -> EndReason {
    let steps = stream::iter(0..MAX_SESSION_STEPS)
        .map(Ok::<u64, EndReason>)
        .try_fold((live, true), |(held, reading), _step| async move {
            flush_step(held, reading).await.map(|goes_on| (held, goes_on))
        });
    match timeout(Duration::from_secs(SHELL_EXIT_FLUSH_SECONDS), steps).await {
        Err(_elapsed) => {
            tracing::warn!(seconds = SHELL_EXIT_FLUSH_SECONDS, "shell output not flushed in time");
            EndReason::ShellExited
        }
        Ok(flushed) => flushed.err().unwrap_or(EndReason::Exhausted),
    }
}


/// One wait of the session, every wait a branch and the first ready one decides: limits, attach, exit, typed input, platform, paced output, reads, tick.
pub async fn step(live: &mut Live) -> Result<(), EndReason> {
    tokio::select! {
        biased;
        () = sleep_until(live.wire.limit.at) => Err(live.wire.limit.reason),
        () = sleep_until(live.idle_at) => Err(EndReason::Idle),
        () = sleep_until(live.dead_at) => Err(EndReason::Dead),
        joined = &mut live.wire.attach => Err(attach_stop(&mut live.wire, joined)),
        () = &mut live.pty.exit => Err(flush_output(live).await),
        room = room(&live.pty.input, EndReason::ShellGone), if live.typed.is_some() => room.and_then(|()| hand_over(live)),
        frame = live.wire.inbound.recv(), if live.typed.is_none() => on_frame(live, frame),
        room = room_at(&live.wire.outbound, live.wire.send_at), if !live.wire.pending.is_empty() => room.and_then(|()| queue_pending(&mut live.wire, live.total)),
        chunk = live.pty.output.next(), if live.wire.pending.len() < PACE_FRAME_BYTES => read_step(&mut live.wire, chunk),
        room = room_at(&live.wire.outbound, live.wire.tick_at) => room.and_then(|()| queue_frame(&mut live.wire, &Outgoing::Tick)),
    }
}


/// A read during the session: the end of the output ends it.
pub fn read_step(wire: &mut Wire, chunk: Option<io::Result<Vec<u8>>>) -> Result<(), EndReason> {
    on_output(wire, chunk).and_then(|goes_on| if goes_on { Ok(()) } else { Err(EndReason::ShellExited) })
}


/// At most `max_steps` waits; the end comes back with the link, so a sealed end can still be sent.
pub async fn run_steps(live: Live, max_steps: u64) -> Stopped {
    let folded = stream::iter(0..max_steps)
        .map(Ok::<u64, Stopped>)
        .try_fold(live, |mut running, _step| async move {
            match step(&mut running).await {
                Ok(()) => Ok(running),
                Err(reason) => Err(Stopped { reason, wire: running.wire }),
            }
        })
        .await;
    match folded {
        Err(stopped) => stopped,
        Ok(exhausted) => Stopped {
            reason: EndReason::Exhausted,
            wire: exhausted.wire,
        },
    }
}


/// The reason byte of the agent's own sealed end, for the ends where the platform can still be told.
pub fn end_byte(reason: EndReason) -> Option<u8> {
    match reason {
        EndReason::MaxSeconds => Some(END_MAX_SECONDS),
        EndReason::Idle => Some(END_IDLE),
        EndReason::ShellExited => Some(END_EXITED),
        EndReason::ShellGone => Some(END_SHELL_GONE),
        EndReason::PlatformEnded => Some(END_PLATFORM),
        EndReason::OutputTotal => Some(END_OUTPUT_TOTAL),
        EndReason::Attached(_)
        | EndReason::AttachFailed
        | EndReason::ClaimFailed
        | EndReason::FrameError
        | EndReason::Dead
        | EndReason::UnauthenticatedEnd
        | EndReason::Exhausted => None,
    }
}


/// The last words, unpaced and never judged against the total: the output already read, the notice of an `OutputTotal`, then the sealed end, all under one deadline of `SHELL_EXIT_FLUSH_SECONDS`.
pub async fn last_words(wire: &mut Wire, reason: EndReason, code: u8) -> Result<(), EndReason> {
    wire.limit = Limit {
        at: Instant::now() + Duration::from_secs(SHELL_EXIT_FLUSH_SECONDS),
        reason,
    };
    let pending = wire.pending.split();
    send_data(wire, &pending).await?;
    send_data(wire, notice_of(reason)).await?;
    send_frame(wire, &Outgoing::End { reason: code }).await
}


/// What the user is told before the end: only a session cut by its total gets a notice.
pub fn notice_of(reason: EndReason) -> &'static [u8] {
    if reason == EndReason::OutputTotal {
        OUTPUT_TOTAL_NOTICE
    } else {
        &[]
    }
}


/// Sends the last words, closes the outbound queue and gives the attach `SHELL_EXIT_FLUSH_SECONDS` to put them on the wire.
pub async fn seal_end(mut wire: Wire, reason: EndReason, code: u8) {
    if let Err(unsent) = last_words(&mut wire, reason, code).await {
        tracing::warn!(?unsent, "shell end not sent");
    }
    let Wire { outbound, mut attach, .. } = wire;
    drop(outbound);
    if !attach.is_finished() && timeout(Duration::from_secs(SHELL_EXIT_FLUSH_SECONDS), &mut attach).await.is_err() {
        tracing::warn!(seconds = SHELL_EXIT_FLUSH_SECONDS, "shell attach did not end after the sealed end");
    }
}


/// Ends the session: a sealed end first where the platform can still be told, then the attach is dropped and aborted.
pub async fn finish(stopped: Stopped) -> EndReason {
    let Stopped { reason, wire } = stopped;
    match end_byte(reason) {
        Some(code) => seal_end(wire, reason, code).await,
        None => drop(wire),
    }
    reason
}


/// The shell is running, with at most `bounds` of steps and output total: the limits start now, the banner is the first sealed data, then the steps until the first end.
pub async fn run_live(order: &VerifiedOpenShell, mut wire: Wire, pty: PtyHandle, env: &ShellEnv<'_>, bounds: Bounds) -> EndReason {
    let started = Instant::now();
    wire.limit = Limit {
        at: started + Duration::from_secs(u64::from(max_seconds_of(order))),
        reason: EndReason::MaxSeconds,
    };
    let idle = Duration::from_secs(u64::from(idle_seconds_of(order)));
    let mut live = Live {
        wire,
        pty,
        typed: None,
        idle,
        idle_at: started + idle,
        dead_at: started + Duration::from_secs(TICK_DEAD_SECONDS),
        total: bounds.total,
    };
    let banner = shell_banner(order, &env.agent_id);
    let stopped = match send_data(&mut live.wire, &banner).await {
        Err(reason) => Stopped { reason, wire: live.wire },
        Ok(()) => run_steps(live, bounds.max_steps).await,
    };
    finish(stopped).await
}


/// The shell is spawned only after the first tick; a failed spawn refuses the session and drops the link.
pub async fn spawn_and_run(order: &VerifiedOpenShell, wire: Wire, env: &ShellEnv<'_>, bounds: Bounds) -> Result<EndReason, ShellError> {
    match (env.spawn)(order).await {
        Err(source) => Err(ShellError::Spawn(source)),
        Ok(pty) => Ok(run_live(order, wire, pty, env, bounds).await),
    }
}


/// The frames of one session with its bounds, the most steps and the output total; a secret that cannot open the channel ends it as a failed claim.
pub async fn drive_limited(
    order: &VerifiedOpenShell,
    channel: Channel,
    claimed: ClaimedShell,
    env: &ShellEnv<'_>,
    bounds: Bounds,
) -> Result<EndReason, ShellError> {
    match open_frames(claimed, session_id_of(order)) {
        Err(error) => {
            tracing::warn!(%error, "shell frames cannot be opened");
            Ok(EndReason::ClaimFailed)
        }
        Ok(frames) => match await_first_tick(attach_wire(channel, session_id_of(order), frames, env)).await {
            Err(stopped) => Ok(finish(*stopped).await),
            Ok(gated) => spawn_and_run(order, gated, env, bounds).await,
        },
    }
}


/// The production entry of one session after its claim.
pub async fn drive(order: &VerifiedOpenShell, channel: Channel, claimed: ClaimedShell, env: &ShellEnv<'_>) -> Result<EndReason, ShellError> {
    drive_limited(order, channel, claimed, env, PRODUCTION_BOUNDS).await
}
