use crate::banner::shell_banner;
use crate::error::ShellError;
use crate::model::{
    idle_seconds_of, max_seconds_of, session_id_of, EndReason, Limit, Live, PtyHandle, ShellEnv, Stopped, VerifiedOpenShell, Wire, AGENT_ROLE,
    END_EXITED, END_IDLE, END_MAX_SECONDS, END_PLATFORM, END_SHELL_GONE, GATE_STEPS, INBOUND_FRAMES, MAX_SESSION_STEPS, OUTBOUND_FRAMES,
    SHELL_EXIT_FLUSH_SECONDS, TICK_DEAD_SECONDS, TICK_SECONDS,
};
use crate::session::attach_end;
use agent_channel::error::ChannelError;
use agent_channel::model::{ClaimedShell, ShellClientEnd};
use agent_channel::shell_client::forward_resize;
use agent_channel::types::ShellReader;
use agent_command::error::FrameError;
use agent_command::shell_frame::{open, open_channel, receive_ended, seal, Channel as Frames, Message, Outgoing, MAX_SHELL_DATA_BYTES};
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
    }
}


/// A frame the codec refuses to seal ends the session: the key is exhausted or the direction already ended.
pub fn seal_refused(error: FrameError) -> EndReason {
    tracing::warn!(%error, "shell frame cannot be sealed");
    EndReason::FrameError
}


/// Seals one frame and queues it for the attach; any send moves the next tick, and a send that waits past the limit ends the session.
pub async fn send_frame(wire: &mut Wire, outgoing: &Outgoing<'_>) -> Result<(), EndReason> {
    let frame = seal(&mut wire.frames.send, outgoing).map_err(seal_refused)?;
    wire.tick_at = Instant::now() + Duration::from_secs(TICK_SECONDS);
    match timeout_at(wire.limit.at, wire.outbound.send(frame)).await {
        Err(_elapsed) => Err(wire.limit.reason),
        Ok(Err(_closed)) => Err(EndReason::AttachFailed),
        Ok(Ok(())) => Ok(()),
    }
}


/// Seals terminal bytes as data frames of at most `MAX_SHELL_DATA_BYTES`.
pub async fn send_data(wire: &mut Wire, bytes: &[u8]) -> Result<(), EndReason> {
    stream::iter(bytes.chunks(MAX_SHELL_DATA_BYTES))
        .map(Ok)
        .try_fold(wire, |held, chunk| async move {
            send_frame(held, &Outgoing::Data(chunk)).await.map(|()| held)
        })
        .await
        .map(|_held| ())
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


/// Hands platform input to the shell; a shell that stops taking it ends at `max_seconds`.
pub async fn forward_input(live: &mut Live, data: &[u8]) -> Result<(), EndReason> {
    match timeout_at(live.wire.limit.at, live.pty.input.send(data.to_vec())).await {
        Err(_elapsed) => Err(live.wire.limit.reason),
        Ok(Err(_closed)) => Err(EndReason::ShellGone),
        Ok(Ok(())) => Ok(()),
    }
}


/// One frame of the platform: opened first, then it moves the dead timer; only data moves the idle timer.
pub async fn on_frame(live: &mut Live, frame: Option<Vec<u8>>) -> Result<(), EndReason> {
    let bytes = frame.ok_or(EndReason::UnauthenticatedEnd)?;
    let message = open(&mut live.wire.frames.receive, &bytes).map_err(|error| {
        tracing::warn!(%error, "shell frame of the platform refused");
        EndReason::FrameError
    })?;
    live.dead_at = Instant::now() + Duration::from_secs(TICK_DEAD_SECONDS);
    match message {
        Message::Data(data) => {
            live.idle_at = Instant::now() + live.idle;
            forward_input(live, &data).await
        }
        Message::Resize { cols, rows } => {
            forward_resize(&live.pty.resize, cols, rows);
            Ok(())
        }
        Message::Tick => Ok(()),
        Message::End { .. } => Err(EndReason::PlatformEnded),
    }
}


pub async fn on_output(live: &mut Live, chunk: Option<io::Result<Vec<u8>>>) -> Result<(), EndReason> {
    match chunk {
        Some(Ok(bytes)) => send_data(&mut live.wire, &bytes).await,
        Some(Err(error)) => {
            tracing::warn!(kind = ?error.kind(), "shell output failed");
            Err(EndReason::ShellGone)
        }
        None => Err(EndReason::ShellExited),
    }
}


/// After the shell exited, its last output gets `SHELL_EXIT_FLUSH_SECONDS` to be sealed.
pub async fn flush_output(live: &mut Live) -> Result<(), EndReason> {
    let Live { wire, pty, .. } = live;
    let drained = timeout(
        Duration::from_secs(SHELL_EXIT_FLUSH_SECONDS),
        pty.output
            .by_ref()
            .map_err(|error| {
                tracing::warn!(kind = ?error.kind(), "shell output failed while flushing");
                EndReason::ShellGone
            })
            .try_fold(wire, |held, bytes| async move { send_data(held, &bytes).await.map(|()| held) }),
    )
    .await;
    match drained {
        Err(_elapsed) => {
            tracing::warn!(seconds = SHELL_EXIT_FLUSH_SECONDS, "shell output not flushed in time");
            Ok(())
        }
        Ok(done) => done.map(|_held| ()),
    }
}


/// One wait of the session: the limits, the attach, the platform, the shell, then the tick; the first that is ready decides.
pub async fn step(live: &mut Live) -> Result<(), EndReason> {
    tokio::select! {
        biased;
        () = sleep_until(live.wire.limit.at) => Err(live.wire.limit.reason),
        () = sleep_until(live.idle_at) => Err(EndReason::Idle),
        () = sleep_until(live.dead_at) => Err(EndReason::Dead),
        joined = &mut live.wire.attach => Err(attach_stop(&mut live.wire, joined)),
        () = &mut live.pty.exit => flush_output(live).await.and(Err(EndReason::ShellExited)),
        frame = live.wire.inbound.recv() => on_frame(live, frame).await,
        chunk = live.pty.output.next() => on_output(live, chunk).await,
        () = sleep_until(live.wire.tick_at) => send_frame(&mut live.wire, &Outgoing::Tick).await,
    }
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
        EndReason::Attached(_)
        | EndReason::AttachFailed
        | EndReason::ClaimFailed
        | EndReason::FrameError
        | EndReason::Dead
        | EndReason::UnauthenticatedEnd
        | EndReason::Exhausted => None,
    }
}


/// Seals the end with the real counts, closes the outbound queue and gives the attach `SHELL_EXIT_FLUSH_SECONDS` to put it on the wire.
pub async fn seal_end(mut wire: Wire, code: u8) {
    if let Err(reason) = send_frame(&mut wire, &Outgoing::End { reason: code }).await {
        tracing::warn!(?reason, "shell end not sent");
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
        Some(code) => seal_end(wire, code).await,
        None => drop(wire),
    }
    reason
}


/// The shell is running: the limits start now, the banner is the first sealed data, then the steps until the first end.
pub async fn run_live(order: &VerifiedOpenShell, mut wire: Wire, pty: PtyHandle, env: &ShellEnv<'_>, max_steps: u64) -> EndReason {
    let started = Instant::now();
    wire.limit = Limit {
        at: started + Duration::from_secs(u64::from(max_seconds_of(order))),
        reason: EndReason::MaxSeconds,
    };
    let idle = Duration::from_secs(u64::from(idle_seconds_of(order)));
    let mut live = Live {
        wire,
        pty,
        idle,
        idle_at: started + idle,
        dead_at: started + Duration::from_secs(TICK_DEAD_SECONDS),
    };
    let banner = shell_banner(order, &env.agent_id);
    let stopped = match send_data(&mut live.wire, &banner).await {
        Err(reason) => Stopped { reason, wire: live.wire },
        Ok(()) => run_steps(live, max_steps).await,
    };
    finish(stopped).await
}


/// The shell is spawned only after the first tick; a failed spawn refuses the session and drops the link.
pub async fn spawn_and_run(order: &VerifiedOpenShell, wire: Wire, env: &ShellEnv<'_>, max_steps: u64) -> Result<EndReason, ShellError> {
    match (env.spawn)(order).await {
        Err(source) => Err(ShellError::Spawn(source)),
        Ok(pty) => Ok(run_live(order, wire, pty, env, max_steps).await),
    }
}


/// The frames of one session with a bound on its steps; a secret that cannot open the channel ends it as a failed claim.
pub async fn drive_limited(
    order: &VerifiedOpenShell,
    channel: Channel,
    claimed: ClaimedShell,
    env: &ShellEnv<'_>,
    max_steps: u64,
) -> Result<EndReason, ShellError> {
    match open_frames(claimed, session_id_of(order)) {
        Err(error) => {
            tracing::warn!(%error, "shell frames cannot be opened");
            Ok(EndReason::ClaimFailed)
        }
        Ok(frames) => match await_first_tick(attach_wire(channel, session_id_of(order), frames, env)).await {
            Err(stopped) => Ok(finish(*stopped).await),
            Ok(gated) => spawn_and_run(order, gated, env, max_steps).await,
        },
    }
}


/// The production entry of one session after its claim.
pub async fn drive(order: &VerifiedOpenShell, channel: Channel, claimed: ClaimedShell, env: &ShellEnv<'_>) -> Result<EndReason, ShellError> {
    drive_limited(order, channel, claimed, env, MAX_SESSION_STEPS).await
}
