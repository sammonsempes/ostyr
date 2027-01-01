use crate::support::{
    command_of, default_order, env_of, failing_claim, fake_pty, fakes_with, fixed_fill, forbidden_spawn, hold_script, once_spawn, open_action,
    order_of, platform_frames, recorded, sealed, unopenable_claim, Fakes, Platform, Pty, Script, AGENT, FEED_DEPTH, IDLE_SECONDS, MAX_SECONDS,
    SESSION, SMALL_COLS, SMALL_ROWS, TENANT,
};
use crate::types::TestResult;
use agent_channel::model::{
    ClaimedShell, ShellClientEnd, MAX_SHELL_BYTES_PER_SESSION, MAX_SHELL_FRAMES_PER_SECOND, MAX_SHELL_FRAMES_PER_SESSION, MAX_SHELL_FRAME_OVERHEAD,
    SHELL_KEEPALIVE_SECONDS,
};
use agent_command::error::FrameError;
use agent_command::model::MAX_SHELL_SECONDS;
use agent_command::shell_claim::new_shell_secret;
use agent_command::shell_frame::{open, Message, Outgoing, Role};
use agent_shell::banner::shell_banner;
use agent_shell::model::{
    Bounds, EndReason, Limit, Live, ShellOutcome, Stopped, VerifiedOpenShell, AGENT_ROLE, END_EXITED, END_IDLE, END_MAX_SECONDS, END_OUTPUT_TOTAL,
    END_PLATFORM, END_SHELL_GONE, INBOUND_FRAMES, MAX_SESSION_STEPS, OUTBOUND_FRAMES, OUTPUT_TOTAL_BYTES, OUTPUT_TOTAL_NOTICE,
    OUTPUT_TOTAL_RESERVE_BYTES, PACE_FRAME_BYTES, PACE_INTERVAL_MILLIS, PRODUCTION_BOUNDS, SHELL_EXIT_FLUSH_SECONDS, TICK_DEAD_SECONDS, TICK_SECONDS,
};
use agent_shell::sealed::{
    attach_wire, await_first_tick_limited, drive_limited, end_byte, finish, flush_step, hand_over, last_words, open_frames, put, queue_frame,
    seal_refused, step,
};
use agent_shell::session::run_shell_session;
use futures_util::StreamExt;
use std::error::Error;
use std::future::Future;
use std::io;
use std::time::Duration;
use tokio::time::{advance, sleep, timeout, Instant};
use tonic::transport::Endpoint;


const SHORT_MAX: u32 = 100;


const SHORT_IDLE: u32 = 60;


const NEAR_DEAD: u64 = 40;


const FLOOD_FRAMES: usize = 24;


const EARLY_LIMIT: u32 = 30;


const LATE_LIMIT: u32 = 100;


const SINGLE_READS: usize = 100;


const READ_BYTES: usize = 4_096;


const FLOOD_READS: usize = 1 << 16;


const FLOOD_SECONDS: u64 = 10;


const STALL_SECONDS: u64 = 2;


const PACE_BYTES_PINNED: usize = 16_384;


const PACE_MILLIS_PINNED: u64 = 50;


const MARGIN: u64 = 10;


const FLUSH_PINNED: u64 = 5;


const TICK_PINNED: u64 = 15;


const DEAD_PINNED: u64 = 45;


const QUEUES_PINNED: (usize, usize) = (8, 1);


const MIXED_BYTES: usize = 1_048_576;


const MIXED_READS: [usize; 6] = [1, 4_096, 17, 1_000, 4_095, 2];


const PATTERN_PERIOD: usize = 251;


const OUTPUT_TURNS: usize = 60;


const PASTE_ITEMS: usize = 40;


const EXIT_READS: usize = 10;


const MANY_FRAMES: usize = 2_000;


const QUIET_TICKS: usize = 4;


const LAST_FRAMES: usize = 2;


const END_BYTES_PINNED: [u8; 6] = [1, 2, 3, 4, 5, 6];


const NOTICE_PINNED: &[u8] = b"\x18\r\n[session ended: output limit reached]\r\n";


const RESERVE_PINNED: u64 = 262_144;


/// Sequence, kind and tag of a sealed frame, then the most its message adds.
const FRAME_COST: u64 = 29;


/// The reason byte and the two counts of the end.
const END_PAYLOAD: u64 = 17;


const LAZY: &str = "http://127.0.0.1:1";


const LAST_WORDS: &[u8] = b"last words";


const SMALL_CAP: u64 = 2;


const FIRST_CIPHER_BYTE: usize = 8;


const OTHER_FILL: u8 = 9;


const WIDE: u16 = 132;


const TALL: u16 = 43;


const TYPING_TURNS: usize = 6;


const BANNER_AND_ECHO_FRAMES: u64 = 2;


const BANNER_AND_TWO_FRAMES: u64 = 3;


const PATTERN: u8 = 7;


const REST_BYTES: usize = 5;


const GARBAGE: [u8; 3] = [1, 2, 3];


const FLUSH: u64 = SHELL_EXIT_FLUSH_SECONDS;


const SKIPPED_TICKS: usize = 8;


const SKIPPED_FRAMES: usize = 16;


fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}


pub struct Rest {
    pub feed: tokio::sync::mpsc::Sender<io::Result<Vec<u8>>>,
    pub typed: tokio::sync::mpsc::Receiver<Vec<u8>>,
    pub exit: tokio::sync::oneshot::Sender<()>,
    pub latest: std::sync::Arc<std::sync::Mutex<Option<(u16, u16)>>>,
}


fn holding(pty: Pty, script: Script) -> Result<(Fakes, Rest), Box<dyn Error>> {
    let Pty {
        handle,
        feed,
        typed,
        exit,
        latest,
        wakes: _wakes,
    } = pty;
    let fakes = fakes_with(move |calls| once_spawn(calls, handle), script)?;
    Ok((fakes, Rest { feed, typed, exit, latest }))
}


async fn recv(platform: &mut Platform) -> Result<Message, Box<dyn Error>> {
    let bytes = platform.from_agent.next().await.ok_or("the agent queue closed")??;
    Ok(open(&mut platform.frames.receive, &bytes)?)
}


async fn recv_data(platform: &mut Platform) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut found = None;
    for _attempt in 0..SKIPPED_TICKS {
        if found.is_none() {
            match recv(platform).await? {
                Message::Data(bytes) => found = Some(bytes.to_vec()),
                Message::Tick => {}
                Message::End { .. } | Message::Resize { .. } => Err("not data")?,
            }
        }
    }
    found.ok_or_else(|| "no data".into())
}


async fn send(platform: &mut Platform, outgoing: &Outgoing<'_>) -> Result<(), Box<dyn Error>> {
    let frame = sealed(&mut platform.frames, outgoing)?;
    Ok(platform.to_agent.send(frame).await?)
}


async fn send_raw(platform: &Platform, frame: Vec<u8>) -> Result<(), Box<dyn Error>> {
    if platform.to_agent.send(frame).await.is_err() {
        tracing::info!("the session no longer reads");
    }
    Ok(())
}


async fn ended_with_tick(
    session: impl Future<Output = Result<ShellOutcome, agent_shell::error::ShellError>>,
    handover: tokio::sync::oneshot::Receiver<Platform>,
    drive: impl AsyncFnOnce(Platform) -> Result<Platform, Box<dyn Error>>,
) -> Result<(ShellOutcome, Platform), Box<dyn Error>> {
    let driver = async {
        let mut platform = handover.await?;
        send(&mut platform, &Outgoing::Tick).await?;
        drive(platform).await
    };
    let (outcome, driven) = tokio::join!(session, driver);
    Ok((outcome?, driven?))
}


fn calls_of(fakes: &Fakes) -> Result<Vec<&'static str>, Box<dyn Error>> {
    recorded(&fakes.calls)
}


#[tokio::test(start_paused = true)]
async fn the_shell_is_spawned_only_after_the_first_valid_tick_and_the_banner_leads() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, mut pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let order = default_order()?;
    let banner = shell_banner(&order, AGENT);
    let session = run_shell_session(order, &env);
    let driver = async {
        let mut platform = handover.await?;
        sleep(seconds(TICK_SECONDS - 1)).await;
        assert_eq!(calls_of(&fakes)?, vec!["cleanup", "dial", "claim", "attach"]);
        send(&mut platform, &Outgoing::Tick).await?;
        assert_eq!(recv_data(&mut platform).await?, banner);
        assert_eq!(calls_of(&fakes)?, vec!["cleanup", "dial", "claim", "attach", "spawn"]);
        pty.feed.send(Ok(b"hello".to_vec())).await?;
        assert_eq!(recv_data(&mut platform).await?, b"hello");
        send(&mut platform, &Outgoing::Data(b"ls\n")).await?;
        assert_eq!(pty.typed.recv().await, Some(b"ls\n".to_vec()));
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        assert!(matches!(recv(&mut platform).await?, Message::End { reason: END_PLATFORM, .. }));
        Ok::<_, Box<dyn Error>>(())
    };
    let (outcome, driven) = tokio::join!(session, driver);
    driven?;
    assert_eq!(outcome?.reason, EndReason::PlatformEnded);
    assert_eq!(calls_of(&fakes)?.last(), Some(&"cleanup"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_agent_ticks_while_it_waits_and_no_tick_in_time_ends_dead_with_no_spawn() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let order = default_order()?;
    let session = async {
        let outcome = run_shell_session(order, &env).await;
        Ok::<_, agent_shell::error::ShellError>((outcome?, started.elapsed()))
    };
    let driver = async {
        let mut platform = handover.await?;
        assert!(matches!(recv(&mut platform).await?, Message::Tick));
        assert_eq!(started.elapsed(), seconds(TICK_SECONDS));
        Ok::<_, Box<dyn Error>>(platform)
    };
    let (outcome, platform) = tokio::join!(session, driver);
    drop(platform?);
    let (ended, elapsed) = outcome?;
    assert_eq!(ended.reason, EndReason::Dead);
    assert_eq!(elapsed, seconds(TICK_DEAD_SECONDS));
    assert!(!calls_of(&fakes)?.contains(&"spawn"));
    Ok(())
}


async fn gate_refuses(first: Vec<u8>) -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let driver = async {
        let platform = handover.await?;
        send_raw(&platform, first).await?;
        Ok::<_, Box<dyn Error>>(platform)
    };
    let (outcome, platform) = tokio::join!(session, driver);
    drop(platform?);
    assert_eq!(outcome?.reason, EndReason::FrameError);
    assert!(!calls_of(&fakes)?.contains(&"spawn"));
    assert_eq!(calls_of(&fakes)?.last(), Some(&"cleanup"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_first_frame_that_is_not_a_tick_spawns_nothing() -> TestResult {
    let mut frames = platform_frames()?;
    gate_refuses(sealed(&mut frames, &Outgoing::Data(b"x"))?).await?;
    let mut ending = platform_frames()?;
    gate_refuses(sealed(&mut ending, &Outgoing::End { reason: 1 })?).await?;
    let mut resizing = platform_frames()?;
    gate_refuses(sealed(
        &mut resizing,
        &Outgoing::Resize {
            cols: SMALL_COLS,
            rows: SMALL_ROWS,
        },
    )?)
    .await
}


#[tokio::test(start_paused = true)]
async fn a_tampered_first_tick_and_a_tick_at_another_sequence_spawn_nothing() -> TestResult {
    let mut frames = platform_frames()?;
    let mut tampered = sealed(&mut frames, &Outgoing::Tick)?;
    if let Some(last) = tampered.last_mut() {
        *last ^= 1;
    }
    gate_refuses(tampered).await?;
    let mut skipping = platform_frames()?;
    sealed(&mut skipping, &Outgoing::Tick)?;
    gate_refuses(sealed(&mut skipping, &Outgoing::Tick)?).await
}


async fn refused_after_the_tick(attack: impl AsyncFnOnce(&mut Platform) -> Result<(), Box<dyn Error>>) -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, platform) = ended_with_tick(session, handover, async |mut platform| {
        attack(&mut platform).await?;
        Ok(platform)
    })
    .await?;
    drop(platform);
    assert_eq!(outcome.reason, EndReason::FrameError);
    assert!(outcome.cleanup_clean);
    assert_eq!(calls_of(&fakes)?.last(), Some(&"cleanup"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_tampered_frame_ends_the_session_and_the_cleanup_runs() -> TestResult {
    refused_after_the_tick(async |platform| {
        let mut frame = sealed(&mut platform.frames, &Outgoing::Data(b"rm -rf /"))?;
        if let Some(first_cipher) = frame.get_mut(FIRST_CIPHER_BYTE) {
            *first_cipher ^= 1;
        }
        send_raw(platform, frame).await
    })
    .await
}


#[tokio::test(start_paused = true)]
async fn a_replayed_frame_ends_the_session() -> TestResult {
    refused_after_the_tick(async |platform| {
        let frame = sealed(&mut platform.frames, &Outgoing::Data(b"id\n"))?;
        send_raw(platform, frame.clone()).await?;
        send_raw(platform, frame).await
    })
    .await
}


#[tokio::test(start_paused = true)]
async fn a_reordered_frame_ends_the_session() -> TestResult {
    refused_after_the_tick(async |platform| {
        let first = sealed(&mut platform.frames, &Outgoing::Data(b"a"))?;
        let second = sealed(&mut platform.frames, &Outgoing::Data(b"b"))?;
        send_raw(platform, second).await?;
        send_raw(platform, first).await
    })
    .await
}


#[tokio::test(start_paused = true)]
async fn a_frame_reflected_from_the_agent_direction_ends_the_session() -> TestResult {
    refused_after_the_tick(async |platform| {
        let banner = platform.from_agent.next().await.ok_or("no banner")??;
        send_raw(platform, banner).await
    })
    .await
}


#[tokio::test(start_paused = true)]
async fn an_older_session_frame_of_another_secret_is_refused() -> TestResult {
    refused_after_the_tick(async |platform| {
        let other = new_shell_secret(other_fill)?;
        let mut foreign = agent_command::shell_frame::open_channel(other, Role::Platform, TENANT, AGENT, SESSION)?;
        send_raw(platform, sealed(&mut foreign, &Outgoing::Data(b"x"))?).await
    })
    .await
}


fn other_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(OTHER_FILL);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_resize_frame_resizes_the_pty_and_agent_ticks_after_silence() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        send(&mut platform, &Outgoing::Resize { cols: WIDE, rows: TALL }).await?;
        sleep(seconds(1)).await;
        assert_eq!(crate::support::latest_size(&pty.latest), Some((WIDE, TALL)));
        assert!(matches!(recv(&mut platform).await?, Message::Tick));
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        Ok(platform)
    })
    .await?;
    drop(platform);
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn ticks_move_the_dead_timer_only_and_data_moves_the_idle_timer() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, MAX_SECONDS, SHORT_IDLE)?, &env);
    let (outcome, platform) = ended_with_tick(session, handover, async |mut platform| {
        sleep(seconds(NEAR_DEAD)).await;
        send(&mut platform, &Outgoing::Tick).await?;
        Ok(platform)
    })
    .await?;
    drop(platform);
    assert_eq!(outcome.reason, EndReason::Idle);
    assert_eq!(started.elapsed(), seconds(u64::from(SHORT_IDLE) + FLUSH));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn data_from_the_platform_moves_the_idle_timer() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, MAX_SECONDS, SHORT_IDLE)?, &env);
    let (outcome, platform) = ended_with_tick(session, handover, async |mut platform| {
        sleep(seconds(NEAR_DEAD)).await;
        send(&mut platform, &Outgoing::Data(b"x")).await?;
        sleep(seconds(NEAR_DEAD)).await;
        send(&mut platform, &Outgoing::Tick).await?;
        Ok(platform)
    })
    .await?;
    drop(platform);
    assert_eq!(outcome.reason, EndReason::Idle);
    assert_eq!(started.elapsed(), seconds(NEAR_DEAD + u64::from(SHORT_IDLE) + FLUSH));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn max_seconds_ends_with_a_sealed_end_while_the_platform_keeps_typing() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, SHORT_MAX, IDLE_SECONDS)?, &env);
    let (outcome, mut platform) = ended_with_tick(session, handover, async |mut platform| {
        for _turn in 0..TYPING_TURNS {
            sleep(seconds(TICK_SECONDS)).await;
            if send(&mut platform, &Outgoing::Data(b"x")).await.is_err() {
                tracing::info!("the session ended");
            }
        }
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::MaxSeconds);
    assert_eq!(started.elapsed(), seconds(u64::from(SHORT_MAX) + FLUSH));
    let tail = recv_end(&mut platform).await?;
    assert_eq!(tail, END_MAX_SECONDS);
    Ok(())
}


async fn recv_end(platform: &mut Platform) -> Result<u8, Box<dyn Error>> {
    let mut found = None;
    for _attempt in 0..SKIPPED_FRAMES {
        if found.is_none() {
            if let Message::End { reason, .. } = recv(platform).await? {
                found = Some(reason);
            }
        }
    }
    found.ok_or_else(|| "no end".into())
}


#[tokio::test(start_paused = true)]
async fn the_exit_flushes_the_last_output_then_seals_an_end_with_the_real_counts() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let order = default_order()?;
    let banner_bytes = shell_banner(&order, AGENT).len();
    let session = run_shell_session(order, &env);
    let (outcome, mut platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
        pty.exit.send(()).map_err(|()| "exit receiver gone")?;
        sleep(seconds(1)).await;
        drop(pty.feed);
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::ShellExited);
    assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
    match recv(&mut platform).await? {
        Message::End { reason, frames, bytes } => {
            assert_eq!(reason, END_EXITED);
            assert_eq!(frames, BANNER_AND_ECHO_FRAMES);
            assert_eq!(bytes, u64::try_from(banner_bytes + LAST_WORDS.len())?);
        }
        Message::Data(_) | Message::Tick | Message::Resize { .. } => Err("not an end")?,
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_exit_whose_output_never_ends_is_cut_after_the_flush_time() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let started = Instant::now();
    let (outcome, _platform) = ended_with_tick(session, handover, async |platform| {
        pty.exit.send(()).map_err(|()| "exit receiver gone")?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::ShellExited);
    assert_eq!(started.elapsed(), seconds(FLUSH + FLUSH));
    drop(pty.feed);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_output_error_while_flushing_ends_as_gone() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, mut platform) = ended_with_tick(session, handover, async |platform| {
        pty.feed.send(Err(io::Error::other("broken"))).await?;
        pty.exit.send(()).map_err(|()| "exit receiver gone")?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::ShellGone);
    assert_eq!(recv_end(&mut platform).await?, END_SHELL_GONE);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_output_error_ends_the_session_as_gone() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |platform| {
        sleep(seconds(1)).await;
        pty.feed.send(Err(io::Error::other("broken"))).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::ShellGone);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_closed_output_ends_the_session_as_exited_with_a_sealed_end() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, mut platform) = ended_with_tick(session, handover, async |platform| {
        sleep(seconds(1)).await;
        drop(pty.feed);
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::ShellExited);
    assert_eq!(recv_end(&mut platform).await?, END_EXITED);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_shell_that_no_longer_takes_input_ends_the_session() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        drop(pty.typed);
        send(&mut platform, &Outgoing::Data(b"x")).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::ShellGone);
    Ok(())
}


async fn fill_the_input(platform: &mut Platform) {
    for _turn in 0..FLOOD_FRAMES {
        if send(platform, &Outgoing::Data(b"x")).await.is_err() {
            tracing::info!("the session no longer reads");
        }
    }
}


async fn never_read_input(limits: (u32, u32)) -> Result<(EndReason, Duration), Box<dyn Error>> {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, limits.0, limits.1)?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        fill_the_input(&mut platform).await;
        Ok(platform)
    })
    .await?;
    drop(pty.typed);
    Ok((outcome.reason, started.elapsed()))
}


#[tokio::test(start_paused = true)]
async fn a_shell_that_never_reads_its_input_ends_at_its_limits() -> TestResult {
    let limited = seconds(u64::from(EARLY_LIMIT) + FLUSH);
    assert_eq!(never_read_input((EARLY_LIMIT, LATE_LIMIT)).await?, (EndReason::MaxSeconds, limited));
    assert_eq!(never_read_input((LATE_LIMIT, EARLY_LIMIT)).await?, (EndReason::Idle, limited));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_paste_nobody_takes_ends_dead_when_the_platform_is_silent() -> TestResult {
    assert_eq!(
        never_read_input((MAX_SECONDS, LATE_LIMIT)).await?,
        (EndReason::Dead, seconds(TICK_DEAD_SECONDS))
    );
    Ok(())
}


async fn output_nobody_takes(ticking: bool) -> Result<(EndReason, Duration), Box<dyn Error>> {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, LATE_LIMIT, MAX_SECONDS)?, &env);
    let flood = tokio::spawn(feed_reads(pty.feed, FLOOD_READS, vec![PATTERN; READ_BYTES]));
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        for _turn in 0..TYPING_TURNS {
            sleep(seconds(TICK_SECONDS)).await;
            if ticking {
                send(&mut platform, &Outgoing::Tick).await?;
            }
        }
        Ok(platform)
    })
    .await?;
    flood.abort();
    Ok((outcome.reason, started.elapsed()))
}


#[tokio::test(start_paused = true)]
async fn an_attach_that_takes_no_frames_ends_at_max_seconds_or_dead_when_the_platform_is_silent() -> TestResult {
    let limited = seconds(u64::from(LATE_LIMIT) + FLUSH + FLUSH);
    assert_eq!(output_nobody_takes(true).await?, (EndReason::MaxSeconds, limited));
    assert_eq!(output_nobody_takes(false).await?.0, EndReason::Dead);
    Ok(())
}


/// Feeds the same read `count` times and returns how many the session took before it was gone.
async fn feed_reads(feed: tokio::sync::mpsc::Sender<io::Result<Vec<u8>>>, count: usize, read: Vec<u8>) -> usize {
    let mut taken = 0;
    for _turn in 0..count {
        if feed.send(Ok(read.clone())).await.is_ok() {
            taken += 1;
        }
    }
    taken
}


#[tokio::test(start_paused = true)]
async fn data_over_the_pace_is_sealed_in_frames_of_at_most_the_pace() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, mut platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        pty.feed.send(Ok(vec![PATTERN; PACE_FRAME_BYTES + REST_BYTES])).await?;
        assert_eq!(recv_data(&mut platform).await?.len(), PACE_FRAME_BYTES);
        assert_eq!(recv_data(&mut platform).await?.len(), REST_BYTES);
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    assert!(matches!(
        recv(&mut platform).await?,
        Message::End {
            frames: BANNER_AND_TWO_FRAMES,
            ..
        }
    ));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_close_with_no_sealed_end_is_an_unauthenticated_end_whatever_the_close() -> TestResult {
    for end in [ShellClientEnd::ServerClosed, ShellClientEnd::StreamEnded] {
        let pty = fake_pty();
        let fakes = fakes_with(move |calls| once_spawn(calls, pty.handle), Script::TickThenFinish(end))?;
        let outcome = run_shell_session(default_order()?, &env_of(&fakes)?).await?;
        assert_eq!(outcome.reason, EndReason::UnauthenticatedEnd);
    }
    let held = fake_pty();
    let dead = fakes_with(move |calls| once_spawn(calls, held.handle), Script::TickThenFinish(ShellClientEnd::Dead))?;
    let reason = run_shell_session(default_order()?, &env_of(&dead)?).await?.reason;
    assert_eq!(reason, EndReason::Attached(ShellClientEnd::Dead));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_dropped_platform_queue_is_an_unauthenticated_end() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |platform| {
        let Platform {
            frames,
            from_agent,
            to_agent,
        } = platform;
        drop(to_agent);
        Ok(Platform {
            frames,
            from_agent,
            to_agent: tokio::sync::mpsc::channel(1).0,
        })
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::UnauthenticatedEnd);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_end_that_arrives_with_the_close_counts_and_a_bad_frame_does_not() -> TestResult {
    let mut frames = platform_frames()?;
    sealed(&mut frames, &Outgoing::Tick)?;
    let end = sealed(&mut frames, &Outgoing::End { reason: 1 })?;
    let pty = fake_pty();
    let fakes = fakes_with(move |calls| once_spawn(calls, pty.handle), Script::BufferedThenFinish(end))?;
    let outcome = run_shell_session(default_order()?, &env_of(&fakes)?).await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    let kept = fake_pty();
    let garbage = fakes_with(move |calls| once_spawn(calls, kept.handle), Script::BufferedThenFinish(GARBAGE.to_vec()))?;
    let refused = run_shell_session(default_order()?, &env_of(&garbage)?).await?;
    assert_eq!(refused.reason, EndReason::UnauthenticatedEnd);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_attach_that_ends_before_the_banner_is_queued_ends_as_failed() -> TestResult {
    let pty = fake_pty();
    let fakes = fakes_with(
        move |calls| once_spawn(calls, pty.handle),
        Script::TickAndGo(ShellClientEnd::ServerClosed),
    )?;
    let outcome = run_shell_session(default_order()?, &env_of(&fakes)?).await?;
    assert_eq!(outcome.reason, EndReason::AttachFailed);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_attach_task_that_panics_ends_as_failed_and_cleans_up() -> TestResult {
    let fakes = fakes_with(forbidden_spawn, Script::Panic)?;
    let outcome = run_shell_session(default_order()?, &env_of(&fakes)?).await?;
    assert_eq!(outcome.reason, EndReason::AttachFailed);
    assert!(outcome.cleanup_clean);
    assert!(!calls_of(&fakes)?.contains(&"spawn"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_failed_claim_ends_the_session_and_nothing_is_attached_or_spawned() -> TestResult {
    let mut fakes = fakes_with(forbidden_spawn, Script::Finish(Ok(ShellClientEnd::Dead)))?;
    fakes.claim = failing_claim(&fakes.calls);
    let outcome = run_shell_session(default_order()?, &env_of(&fakes)?).await?;
    assert_eq!(outcome.reason, EndReason::ClaimFailed);
    assert!(outcome.cleanup_clean);
    assert_eq!(calls_of(&fakes)?, vec!["cleanup", "dial", "claim", "cleanup"]);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_secret_whose_identities_the_frames_refuse_is_a_failed_claim() -> TestResult {
    let mut fakes = fakes_with(forbidden_spawn, Script::Finish(Ok(ShellClientEnd::Dead)))?;
    fakes.claim = unopenable_claim(&fakes.calls);
    let outcome = run_shell_session(default_order()?, &env_of(&fakes)?).await?;
    assert_eq!(outcome.reason, EndReason::ClaimFailed);
    assert_eq!(calls_of(&fakes)?, vec!["cleanup", "dial", "claim", "cleanup"]);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_claim_gets_the_key_id_that_verified_the_order_and_its_session() -> TestResult {
    let mut command = command_of(open_action("claimed-session", MAX_SECONDS, IDLE_SECONDS));
    command.key_id = "key-77".to_owned();
    let order = VerifiedOpenShell::try_from(command)?;
    let fakes = fakes_with(forbidden_spawn, Script::Finish(Ok(ShellClientEnd::Dead)))?;
    run_shell_session(order, &env_of(&fakes)?).await?;
    assert_eq!(
        *fakes.claim_log.lock().map_err(|_poisoned| "poisoned")?,
        vec![("key-77".to_owned(), "claimed-session".to_owned())]
    );
    Ok(())
}


#[test]
fn the_agent_always_opens_the_frames_as_the_agent() -> TestResult {
    assert_eq!(AGENT_ROLE, Role::Agent);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_claimed_secret_is_consumed_by_the_one_channel_the_session_opens() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, mut platform) = ended_with_tick(session, handover, async |mut platform| {
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    assert_eq!(fakes.claim_log.lock().map_err(|_poisoned| "poisoned")?.len(), 1);
    assert!(matches!(recv(&mut platform).await?, Message::Data(_banner)));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_step_bound_ends_a_session_that_reaches_it() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let order = default_order()?;
    let claimed = ClaimedShell {
        secret: new_shell_secret(fixed_fill)?,
        tenant: TENANT.to_owned(),
        agent_id: AGENT.to_owned(),
    };
    let channel = Endpoint::from_static(LAZY).connect_lazy();
    let session = drive_limited(
        &order,
        channel,
        claimed,
        &env,
        Bounds {
            max_steps: SMALL_CAP,
            total: OUTPUT_TOTAL_BYTES,
        },
    );
    let driver = async {
        let mut platform = handover.await?;
        for _turn in 0..SMALL_CAP + 1 {
            send(&mut platform, &Outgoing::Tick).await?;
        }
        Ok::<_, Box<dyn Error>>(platform)
    };
    let (reason, platform) = tokio::join!(session, driver);
    drop(platform?);
    assert_eq!(reason?, EndReason::Exhausted);
    Ok(())
}


#[test]
fn the_end_reason_bytes_name_each_end_the_platform_can_still_be_told() -> TestResult {
    assert_eq!(end_byte(EndReason::MaxSeconds), Some(END_MAX_SECONDS));
    assert_eq!(end_byte(EndReason::Idle), Some(END_IDLE));
    assert_eq!(end_byte(EndReason::ShellExited), Some(END_EXITED));
    assert_eq!(end_byte(EndReason::ShellGone), Some(END_SHELL_GONE));
    assert_eq!(end_byte(EndReason::PlatformEnded), Some(END_PLATFORM));
    assert_eq!(end_byte(EndReason::OutputTotal), Some(END_OUTPUT_TOTAL));
    assert_eq!(
        [END_EXITED, END_MAX_SECONDS, END_IDLE, END_PLATFORM, END_SHELL_GONE, END_OUTPUT_TOTAL],
        END_BYTES_PINNED
    );
    let silent = [
        EndReason::Attached(ShellClientEnd::Dead),
        EndReason::AttachFailed,
        EndReason::ClaimFailed,
        EndReason::FrameError,
        EndReason::Dead,
        EndReason::UnauthenticatedEnd,
        EndReason::Exhausted,
    ];
    assert!(silent.iter().all(|reason| end_byte(*reason).is_none()));
    Ok(())
}


#[test]
fn a_frame_the_codec_cannot_seal_ends_the_session_as_a_frame_error() -> TestResult {
    assert_eq!(seal_refused(FrameError::Exhausted), EndReason::FrameError);
    assert_eq!(seal_refused(FrameError::Ended), EndReason::FrameError);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_link_and_its_keys_are_dropped_when_the_session_ends() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, mut platform) = ended_with_tick(session, handover, async |platform| {
        send_raw(&platform, GARBAGE.to_vec()).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::FrameError);
    let mut released = false;
    for _frame in 0..SKIPPED_FRAMES {
        if !released {
            match tokio::time::timeout(seconds(FLUSH), platform.from_agent.next()).await {
                Ok(None) => released = true,
                Ok(Some(_skipped)) => {}
                Err(_elapsed) => Err("the session kept its link after its end")?,
            }
        }
    }
    assert!(released);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_gate_with_no_wait_left_is_exhausted_and_hands_its_link_back() -> TestResult {
    let (script, _handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let claimed = ClaimedShell {
        secret: new_shell_secret(fixed_fill)?,
        tenant: TENANT.to_owned(),
        agent_id: AGENT.to_owned(),
    };
    let channel = Endpoint::from_static(LAZY).connect_lazy();
    let wire = attach_wire(channel, SESSION, open_frames(claimed, SESSION)?, &env);
    let stopped = await_first_tick_limited(wire, 0).await.err().ok_or("the gate passed with no wait")?;
    assert_eq!(stopped.reason, EndReason::Exhausted);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_platform_that_goes_silent_after_the_first_tick_ends_dead() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, _pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(order_of(SESSION, MAX_SECONDS, SHORT_IDLE)?, &env);
    let (outcome, platform) = ended_with_tick(session, handover, async |platform| Ok(platform)).await?;
    drop(platform);
    assert_eq!(outcome.reason, EndReason::Dead);
    Ok(())
}


fn interval() -> Duration {
    Duration::from_millis(PACE_INTERVAL_MILLIS)
}


/// The data frames that arrive within `length`, each with its instant and size; the platform ticks every `TICK_SECONDS`.
async fn frames_during(platform: &mut Platform, length: Duration) -> Result<Vec<(Instant, usize)>, Box<dyn Error>> {
    let until = Instant::now() + length;
    let mut ticked = Instant::now();
    let mut found = Vec::new();
    while Instant::now() < until && found.len() < FLOOD_READS {
        if ticked.elapsed() >= seconds(TICK_SECONDS) {
            send(platform, &Outgoing::Tick).await?;
            ticked = Instant::now();
        }
        if let Ok(Message::Data(bytes)) = timeout(seconds(1), recv(platform)).await.unwrap_or_else(|_quiet| Err("quiet".into())) {
            found.push((Instant::now(), bytes.len()));
        }
    }
    Ok(found)
}


#[tokio::test(start_paused = true)]
async fn one_byte_reads_are_sent_as_one_frame_per_interval() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        sleep(seconds(1)).await;
        let fed = Instant::now();
        for i in 0..SINGLE_READS {
            pty.feed.send(Ok(vec![u8::try_from(i)?])).await?;
        }
        let mut shown = recv_data(&mut platform).await?;
        assert_eq!(fed.elapsed(), Duration::ZERO);
        shown.extend(recv_data(&mut platform).await?);
        assert_eq!(fed.elapsed(), interval());
        assert_eq!(shown, (0..SINGLE_READS).map(u8::try_from).collect::<Result<Vec<_>, _>>()?);
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_flood_never_passes_the_pace() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let flood = tokio::spawn(feed_reads(pty.feed, FLOOD_READS, vec![PATTERN; READ_BYTES]));
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        let steady = frames_during(&mut platform, seconds(FLOOD_SECONDS)).await?;
        assert!(steady.len() > OUTBOUND_FRAMES);
        assert!(steady.iter().all(|(_at, size)| *size <= PACE_BYTES_PINNED));
        assert!(steady
            .iter()
            .zip(steady.iter().skip(1))
            .all(|((before, _), (after, _))| after.duration_since(*before) >= interval()));
        sleep(seconds(STALL_SECONDS)).await;
        let resumed = Instant::now();
        let after_stall = frames_during(&mut platform, seconds(1)).await?;
        let bunched = after_stall.iter().filter(|(at, _size)| at.duration_since(resumed) < interval()).count();
        assert_eq!(bunched, OUTBOUND_FRAMES + 1);
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        Ok(platform)
    })
    .await?;
    flood.abort();
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    Ok(())
}


#[test]
fn the_limits_the_pace_rests_on_are_pinned() -> TestResult {
    assert_eq!(SHELL_EXIT_FLUSH_SECONDS, FLUSH_PINNED);
    assert_eq!(TICK_SECONDS, TICK_PINNED);
    assert_eq!(TICK_DEAD_SECONDS, DEAD_PINNED);
    assert_eq!((OUTBOUND_FRAMES, INBOUND_FRAMES), QUEUES_PINNED);
    Ok(())
}


#[test]
fn the_pace_stays_far_below_the_limits_of_the_gateway() -> TestResult {
    assert_eq!(PACE_FRAME_BYTES, PACE_BYTES_PINNED);
    assert_eq!(PACE_INTERVAL_MILLIS, PACE_MILLIS_PINNED);
    let millis = u64::try_from(seconds(1).as_millis())?;
    let frames = millis / PACE_INTERVAL_MILLIS;
    let rate = u64::from(MAX_SHELL_FRAMES_PER_SECOND);
    assert!(frames <= rate / MARGIN);
    assert!(frames * TICK_DEAD_SECONDS < rate);
    let longest = u64::from(MAX_SHELL_SECONDS);
    let unpaced = longest / TICK_SECONDS + longest / SHELL_KEEPALIVE_SECONDS;
    assert!(frames * longest + unpaced < MAX_SHELL_FRAMES_PER_SESSION);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_pty_is_not_read_while_a_frame_is_pending() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        let mut taken = 0;
        for _turn in 0..SINGLE_READS {
            if timeout(Duration::from_secs(1), pty.feed.send(Ok(vec![PATTERN; READ_BYTES])))
                .await
                .is_ok()
            {
                taken += 1;
            } else {
                send(&mut platform, &Outgoing::Tick).await?;
            }
        }
        let reads_per_frame = PACE_FRAME_BYTES / READ_BYTES;
        assert_eq!(taken, 1 + (OUTBOUND_FRAMES - 1) * reads_per_frame + reads_per_frame + FEED_DEPTH);
        send(&mut platform, &Outgoing::Data(b"x")).await?;
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    Ok(())
}


/// Output whose every position is told apart from its neighbours.
fn pattern(length: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok((0..length)
        .map(|i| u8::try_from((i + i / PATTERN_PERIOD) % PATTERN_PERIOD))
        .collect::<Result<Vec<_>, _>>()?)
}


async fn feed_mixed(feed: tokio::sync::mpsc::Sender<io::Result<Vec<u8>>>, whole: Vec<u8>) {
    let mut rest = whole.as_slice();
    for size in MIXED_READS.iter().cycle().take(MIXED_BYTES) {
        if !rest.is_empty() {
            let (read, after) = rest.split_at(rest.len().min(*size));
            rest = after;
            if feed.send(Ok(read.to_vec())).await.is_err() {
                tracing::info!("the session no longer reads the output");
            }
        }
    }
}


/// Every data byte until the sealed end, then the counts of that end; the queue is closed behind it.
async fn read_to_the_end(platform: &mut Platform) -> Result<(Vec<u8>, u8, u64), Box<dyn Error>> {
    let mut shown = Vec::new();
    let mut end = None;
    for _frame in 0..MANY_FRAMES {
        if end.is_none() {
            match timeout(seconds(TICK_SECONDS + 1), recv(platform)).await?? {
                Message::Data(bytes) => shown.extend_from_slice(&bytes),
                Message::End { reason, bytes, .. } => end = Some((reason, bytes)),
                Message::Tick => {}
                Message::Resize { .. } => Err("a resize from the agent")?,
            }
        }
    }
    let (reason, bytes) = end.ok_or("no end")?;
    assert!(platform.from_agent.next().await.is_none());
    Ok((shown, reason, bytes))
}


#[tokio::test(start_paused = true)]
async fn every_byte_read_reaches_the_platform_in_order() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let order = default_order()?;
    let mut expected = shell_banner(&order, AGENT);
    let whole = pattern(MIXED_BYTES)?;
    expected.extend_from_slice(&whole);
    let session = run_shell_session(order, &env);
    let feeder = tokio::spawn(feed_mixed(pty.feed, whole));
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        let (shown, reason, bytes) = read_to_the_end(&mut platform).await?;
        assert_eq!(reason, END_EXITED);
        assert_eq!(bytes, u64::try_from(expected.len())?);
        assert!(shown == expected);
        Ok(platform)
    })
    .await?;
    feeder.await?;
    assert_eq!(outcome.reason, EndReason::ShellExited);
    Ok(())
}


/// A session past its gate and its banner, to be driven one step at a time.
async fn live_session() -> Result<(Live, Platform, Rest), Box<dyn Error>> {
    let (script, handover) = hold_script();
    let fakes = fakes_with(forbidden_spawn, script)?;
    let env = env_of(&fakes)?;
    let claimed = ClaimedShell {
        secret: new_shell_secret(fixed_fill)?,
        tenant: TENANT.to_owned(),
        agent_id: AGENT.to_owned(),
    };
    let channel = Endpoint::from_static(LAZY).connect_lazy();
    let mut wire = attach_wire(channel, SESSION, open_frames(claimed, SESSION)?, &env);
    let platform = handover.await?;
    let Pty {
        handle,
        feed,
        typed,
        exit,
        latest,
        wakes: _wakes,
    } = fake_pty();
    let far = Instant::now() + seconds(u64::from(MAX_SECONDS));
    wire.tick_at = far;
    wire.limit = Limit {
        at: far,
        reason: EndReason::MaxSeconds,
    };
    let live = Live {
        wire,
        pty: handle,
        typed: None,
        idle: seconds(u64::from(MAX_SECONDS)),
        idle_at: far,
        dead_at: far,
        total: OUTPUT_TOTAL_BYTES,
    };
    sleep(seconds(1)).await;
    Ok((live, platform, Rest { feed, typed, exit, latest }))
}


fn type_now(platform: &mut Platform, text: &[u8]) -> TestResult {
    let frame = sealed(&mut platform.frames, &Outgoing::Data(text))?;
    Ok(platform.to_agent.try_send(frame)?)
}


fn free_places(live: &Live) -> usize {
    live.wire.outbound.capacity()
}


#[tokio::test(start_paused = true)]
async fn a_typed_byte_goes_before_waiting_output() -> TestResult {
    let (mut live, mut platform, mut pty) = live_session().await?;
    live.wire.pending.extend_from_slice(LAST_WORDS);
    type_now(&mut platform, b"x")?;
    assert_eq!(step(&mut live).await, Ok(()));
    assert_eq!((live.typed.is_some(), free_places(&live)), (true, OUTBOUND_FRAMES));
    assert_eq!(step(&mut live).await, Ok(()));
    assert_eq!(pty.typed.try_recv()?, b"x");
    assert_eq!((live.typed.is_some(), free_places(&live)), (false, OUTBOUND_FRAMES));
    assert_eq!(step(&mut live).await, Ok(()));
    assert_eq!((live.wire.pending.is_empty(), free_places(&live)), (true, OUTBOUND_FRAMES - 1));
    assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn waiting_output_goes_before_a_read_and_a_read_before_a_tick() -> TestResult {
    let (mut live, mut platform, pty) = live_session().await?;
    live.wire.pending.extend_from_slice(LAST_WORDS);
    pty.feed.try_send(Ok(b"later".to_vec()))?;
    assert_eq!(step(&mut live).await, Ok(()));
    assert_eq!((live.wire.pending.is_empty(), free_places(&live)), (true, OUTBOUND_FRAMES - 1));
    assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
    live.wire.tick_at = Instant::now() - seconds(1);
    assert_eq!(step(&mut live).await, Ok(()));
    assert_eq!((live.wire.pending.to_vec(), free_places(&live)), (b"later".to_vec(), OUTBOUND_FRAMES));
    assert_eq!(step(&mut live).await, Ok(()));
    assert!(matches!(recv(&mut platform).await?, Message::Tick));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn each_end_goes_before_the_next_one_and_before_the_typed_input() -> TestResult {
    let (mut live, mut platform, mut pty) = live_session().await?;
    let past = Instant::now() - seconds(1);
    let far = live.idle_at;
    live.wire.limit.at = past;
    live.idle_at = past;
    live.dead_at = past;
    live.wire.attach = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async { Ok(ShellClientEnd::Dead) }));
    pty.exit.send(()).map_err(|()| "exit receiver gone")?;
    type_now(&mut platform, b"x")?;
    sleep(seconds(1)).await;
    assert_eq!(step(&mut live).await, Err(EndReason::MaxSeconds));
    live.wire.limit.at = far;
    assert_eq!(step(&mut live).await, Err(EndReason::Idle));
    live.idle_at = far;
    assert_eq!(step(&mut live).await, Err(EndReason::Dead));
    live.dead_at = far;
    assert_eq!(step(&mut live).await, Err(EndReason::Attached(ShellClientEnd::Dead)));
    assert!(pty.typed.try_recv().is_err());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_exit_goes_before_a_typed_item_that_has_room() -> TestResult {
    let (mut live, _platform, mut pty) = live_session().await?;
    live.typed = Some(Box::new(b"x".to_vec()));
    pty.exit.send(()).map_err(|()| "exit receiver gone")?;
    drop(pty.feed);
    assert_eq!(step(&mut live).await, Err(EndReason::ShellExited));
    assert!(pty.typed.try_recv().is_err());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_step_with_nothing_ready_waits() -> TestResult {
    let (mut live, _platform, _pty) = live_session().await?;
    assert!(timeout(seconds(1), step(&mut live)).await.is_err());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_flush_with_nothing_left_to_read_or_send_is_over_at_once() -> TestResult {
    let (mut live, mut platform, pty) = live_session().await?;
    drop(pty.feed);
    live.wire.pending.extend_from_slice(LAST_WORDS);
    assert_eq!(flush_step(&mut live, true).await, Ok(true));
    assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
    assert_eq!(flush_step(&mut live, true).await, Ok(false));
    assert_eq!(flush_step(&mut live, false).await, Err(EndReason::ShellExited));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_flush_does_not_read_while_a_frame_is_pending() -> TestResult {
    let (mut live, _platform, pty) = live_session().await?;
    live.wire.pending.resize(PACE_FRAME_BYTES, PATTERN);
    live.wire.send_at = Instant::now() + interval();
    pty.feed.try_send(Ok(LAST_WORDS.to_vec()))?;
    assert_eq!(flush_step(&mut live, true).await, Ok(true));
    assert_eq!((live.wire.pending.len(), free_places(&live)), (0, OUTBOUND_FRAMES - 1));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_queue_that_refuses_an_item_ends_the_session() -> TestResult {
    let (mut live, platform, pty) = live_session().await?;
    for _frame in 0..OUTBOUND_FRAMES {
        assert_eq!(queue_frame(&mut live.wire, &Outgoing::Tick), Ok(()));
    }
    assert_eq!(queue_frame(&mut live.wire, &Outgoing::Tick), Err(EndReason::AttachFailed));
    drop(platform.from_agent);
    live.wire.pending.extend_from_slice(LAST_WORDS);
    assert_eq!(step(&mut live).await, Err(EndReason::AttachFailed));
    drop(pty.typed);
    live.typed = Some(Box::new(b"x".to_vec()));
    assert_eq!(step(&mut live).await, Err(EndReason::ShellGone));
    assert_eq!(hand_over(&mut live), Err(EndReason::ShellGone));
    assert_eq!(hand_over(&mut live), Ok(()));
    assert_eq!(put(&live.pty.input, Vec::new(), EndReason::ShellGone), Err(EndReason::ShellGone));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_paste_into_a_program_that_echoes_does_not_stop_the_output() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, mut pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |platform| {
        let Platform {
            mut frames,
            mut from_agent,
            to_agent,
        } = platform;
        from_agent.next().await.ok_or("no banner")??;
        let paste = (0..PASTE_ITEMS)
            .map(|i| sealed(&mut frames, &Outgoing::Data(format!("item {i}").as_bytes())))
            .collect::<Result<Vec<_>, _>>()?;
        let sink = to_agent.clone();
        let paster = tokio::spawn(async move {
            for frame in paste {
                sink.send(frame).await?;
            }
            Ok::<_, tokio::sync::mpsc::error::SendError<Vec<u8>>>(())
        });
        sleep(seconds(1)).await;
        assert!(!paster.is_finished());
        for _turn in 0..EXIT_READS {
            pty.feed.send(Ok(b"echo".to_vec())).await?;
            timeout(seconds(1), from_agent.next()).await?.ok_or("no output")??;
        }
        assert!(!paster.is_finished());
        for i in 0..PASTE_ITEMS {
            assert_eq!(pty.typed.recv().await, Some(format!("item {i}").into_bytes()));
        }
        paster.await??;
        to_agent.send(sealed(&mut frames, &Outgoing::End { reason: 1 })?).await?;
        Ok(Platform {
            frames,
            from_agent,
            to_agent,
        })
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    Ok(())
}


/// Floods the output until neither the frame queue nor the pending output has room.
async fn fill_the_output(feed: &tokio::sync::mpsc::Sender<io::Result<Vec<u8>>>) -> TestResult {
    let mut full = false;
    for _turn in 0..SINGLE_READS {
        if !full {
            full = timeout(seconds(1), feed.send(Ok(vec![PATTERN; READ_BYTES])))
                .await
                .map(|sent| sent.is_err())
                .unwrap_or(true);
        }
    }
    assert!(full);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn output_that_cannot_leave_does_not_stop_the_input() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, mut pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        fill_the_output(&pty.feed).await?;
        send(&mut platform, &Outgoing::Data(b"x")).await?;
        assert_eq!(timeout(seconds(1), pty.typed.recv()).await?, Some(b"x".to_vec()));
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    Ok(())
}


async fn both_queues_full(limits: (u32, u32)) -> Result<(EndReason, Duration), Box<dyn Error>> {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, limits.0, limits.1)?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        for _item in 0..FEED_DEPTH + INBOUND_FRAMES + 1 {
            send(&mut platform, &Outgoing::Data(b"x")).await?;
        }
        fill_the_output(&pty.feed).await?;
        Ok(platform)
    })
    .await?;
    drop(pty.typed);
    Ok((outcome.reason, started.elapsed()))
}


#[tokio::test(start_paused = true)]
async fn the_limits_end_a_session_whose_two_queues_are_full() -> TestResult {
    let given_up = seconds(u64::from(EARLY_LIMIT) + FLUSH + FLUSH);
    assert_eq!(both_queues_full((EARLY_LIMIT, LATE_LIMIT)).await?, (EndReason::MaxSeconds, given_up));
    assert_eq!(both_queues_full((LATE_LIMIT, EARLY_LIMIT)).await?, (EndReason::Idle, given_up));
    Ok(())
}


async fn input_ready_at_the_limit(limits: (u32, u32)) -> Result<EndReason, Box<dyn Error>> {
    let (script, handover) = hold_script();
    let (fakes, mut pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(order_of(SESSION, limits.0, limits.1)?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        type_now(&mut platform, b"x")?;
        advance(seconds(u64::from(EARLY_LIMIT) + 1)).await;
        Ok(platform)
    })
    .await?;
    assert!(pty.typed.try_recv().is_err());
    Ok(outcome.reason)
}


#[tokio::test(start_paused = true)]
async fn a_limit_reached_with_input_ready_wins() -> TestResult {
    assert_eq!(input_ready_at_the_limit((EARLY_LIMIT, LATE_LIMIT)).await?, EndReason::MaxSeconds);
    assert_eq!(input_ready_at_the_limit((LATE_LIMIT, EARLY_LIMIT)).await?, EndReason::Idle);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_silent_platform_still_ends_dead_while_output_flows() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, MAX_SECONDS, LATE_LIMIT)?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        for _turn in 0..NEAR_DEAD {
            sleep(seconds(1)).await;
            pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
            assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
        }
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::Dead);
    assert_eq!(started.elapsed(), seconds(TICK_DEAD_SECONDS));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_exit_sends_everything_read_before_the_end() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let order = default_order()?;
    let banner = shell_banner(&order, AGENT);
    let whole = pattern(EXIT_READS * READ_BYTES)?;
    let session = run_shell_session(order, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        assert_eq!(recv_data(&mut platform).await?, banner);
        for read in whole.chunks(READ_BYTES) {
            pty.feed.try_send(Ok(read.to_vec()))?;
        }
        pty.exit.send(()).map_err(|()| "exit receiver gone")?;
        drop(pty.feed);
        let exited = Instant::now();
        let (shown, reason, bytes) = read_to_the_end(&mut platform).await?;
        assert!(shown == whole);
        assert_eq!(reason, END_EXITED);
        assert_eq!(bytes, u64::try_from(banner.len() + whole.len())?);
        assert!(exited.elapsed() >= interval() + interval());
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::ShellExited);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_forced_end_sends_the_pending_bytes_first() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        pty.feed.send(Ok(b"first".to_vec())).await?;
        assert_eq!(recv_data(&mut platform).await?, b"first");
        let left = Instant::now();
        pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
        sleep(Duration::from_millis(1)).await;
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        let (shown, reason, _bytes) = read_to_the_end(&mut platform).await?;
        assert_eq!((shown.as_slice(), reason), (LAST_WORDS, END_PLATFORM));
        assert!(left.elapsed() < interval());
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_last_words_are_the_pending_output_then_one_end() -> TestResult {
    let (mut live, mut platform, _pty) = live_session().await?;
    live.wire.pending.extend_from_slice(LAST_WORDS);
    live.wire.send_at = Instant::now() + seconds(1);
    assert_eq!(last_words(&mut live.wire, EndReason::Idle, END_IDLE).await, Ok(()));
    assert_eq!(free_places(&live), OUTBOUND_FRAMES - LAST_FRAMES);
    assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
    assert!(matches!(recv(&mut platform).await?, Message::End { reason: END_IDLE, .. }));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_end_that_cannot_be_sent_gives_up_after_the_flush_time() -> TestResult {
    let (mut live, platform, _pty) = live_session().await?;
    for _frame in 0..OUTBOUND_FRAMES {
        assert_eq!(queue_frame(&mut live.wire, &Outgoing::Tick), Ok(()));
    }
    live.wire.pending.extend_from_slice(LAST_WORDS);
    let started = Instant::now();
    let reason = finish(Stopped {
        reason: EndReason::Idle,
        wire: live.wire,
    })
    .await;
    assert_eq!(reason, EndReason::Idle);
    assert_eq!(started.elapsed(), seconds(FLUSH + FLUSH));
    drop(platform);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_tick_leaves_when_nothing_else_does() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(order_of(SESSION, MAX_SECONDS, MAX_SECONDS)?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        for _tick in 0..QUIET_TICKS {
            let quiet = Instant::now();
            assert!(matches!(recv(&mut platform).await?, Message::Tick));
            assert_eq!(quiet.elapsed(), seconds(TICK_SECONDS));
            send(&mut platform, &Outgoing::Tick).await?;
        }
        for _turn in 0..OUTPUT_TURNS {
            sleep(seconds(1)).await;
            pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
            assert!(matches!(recv(&mut platform).await?, Message::Data(_output)));
            send(&mut platform, &Outgoing::Tick).await?;
        }
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::PlatformEnded);
    Ok(())
}


/// What a data frame of these bytes counts for against the total.
fn cost(bytes: &[u8]) -> Result<u64, Box<dyn Error>> {
    Ok(u64::try_from(bytes.len())? + FRAME_COST)
}


/// One whole session with this output total, driven by `drive` after the first tick; `quiet` delays that tick.
async fn session_with_total(
    total: u64,
    quiet: Duration,
    drive: impl AsyncFnOnce(Platform, Rest) -> Result<(), Box<dyn Error>>,
) -> Result<EndReason, Box<dyn Error>> {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let order = default_order()?;
    let claimed = ClaimedShell {
        secret: new_shell_secret(fixed_fill)?,
        tenant: TENANT.to_owned(),
        agent_id: AGENT.to_owned(),
    };
    let bounds = Bounds {
        max_steps: MAX_SESSION_STEPS,
        total,
    };
    let session = drive_limited(&order, Endpoint::from_static(LAZY).connect_lazy(), claimed, &env, bounds);
    let driver = async {
        let mut platform = handover.await?;
        sleep(quiet).await;
        send(&mut platform, &Outgoing::Tick).await?;
        drive(platform, pty).await
    };
    let (reason, driven) = tokio::join!(session, driver);
    driven?;
    Ok(reason?)
}


/// Asserts that the session ends with these bytes, the notice and one end of byte 6 with the real counts, and nothing after it.
async fn ends_by_the_total(platform: &mut Platform, waiting: &[u8], sent: (u64, u64)) -> TestResult {
    let (frames_before, bytes_before) = sent;
    assert!(matches!(recv(platform).await?, Message::Data(bytes) if *bytes == waiting));
    assert!(matches!(recv(platform).await?, Message::Data(bytes) if *bytes == NOTICE_PINNED));
    match recv(platform).await? {
        Message::End { reason, frames, bytes } => {
            assert_eq!(reason, END_OUTPUT_TOTAL);
            assert_eq!(frames, frames_before + u64::try_from(LAST_FRAMES)?);
            assert_eq!(bytes, bytes_before + u64::try_from(waiting.len() + NOTICE_PINNED.len())?);
        }
        Message::Data(_) | Message::Tick | Message::Resize { .. } => Err("not an end")?,
    }
    assert!(platform.from_agent.next().await.is_none());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_total_ends_the_session_with_the_notice_then_a_sealed_end() -> TestResult {
    let banner = shell_banner(&default_order()?, AGENT);
    let total = cost(&banner)? + cost(b"shown")?;
    let reason = session_with_total(total, Duration::ZERO, async |mut platform, pty| {
        assert_eq!(recv_data(&mut platform).await?, banner);
        pty.feed.send(Ok(b"shown".to_vec())).await?;
        assert_eq!(recv_data(&mut platform).await?, b"shown");
        pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
        let sent = u64::try_from(banner.len() + b"shown".len())?;
        ends_by_the_total(&mut platform, LAST_WORDS, (BANNER_AND_ECHO_FRAMES, sent)).await
    })
    .await?;
    assert_eq!(reason, EndReason::OutputTotal);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_session_exactly_at_the_total_goes_on() -> TestResult {
    let banner = shell_banner(&default_order()?, AGENT);
    let total = cost(&banner)? + cost(LAST_WORDS)?;
    let reason = session_with_total(total, Duration::ZERO, async |mut platform, mut pty| {
        assert_eq!(recv_data(&mut platform).await?, banner);
        pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
        assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
        send(&mut platform, &Outgoing::Data(b"x")).await?;
        assert_eq!(pty.typed.recv().await, Some(b"x".to_vec()));
        send(&mut platform, &Outgoing::End { reason: 1 }).await?;
        assert_eq!(recv_end(&mut platform).await?, END_PLATFORM);
        Ok(())
    })
    .await?;
    assert_eq!(reason, EndReason::PlatformEnded);
    let over = session_with_total(total - 1, Duration::ZERO, async |mut platform, pty| {
        assert_eq!(recv_data(&mut platform).await?, banner);
        pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
        ends_by_the_total(&mut platform, LAST_WORDS, (1, u64::try_from(banner.len())?)).await
    })
    .await?;
    assert_eq!(over, EndReason::OutputTotal);
    Ok(())
}


/// One tick of the agent before the first tick of the platform, the banner, one tick while the shell is quiet, then one read.
async fn after_two_ticks(total: u64) -> Result<EndReason, Box<dyn Error>> {
    session_with_total(total, seconds(TICK_SECONDS + 1), async |mut platform, pty| {
        assert!(matches!(recv(&mut platform).await?, Message::Tick));
        assert!(matches!(recv(&mut platform).await?, Message::Data(_banner)));
        assert!(matches!(recv(&mut platform).await?, Message::Tick));
        pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
        assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
        send(&mut platform, &Outgoing::Tick).await?;
        let end = sealed(&mut platform.frames, &Outgoing::End { reason: 1 })?;
        send_raw(&platform, end).await
    })
    .await
}


#[tokio::test(start_paused = true)]
async fn ticks_and_the_banner_are_counted() -> TestResult {
    let ticks = FRAME_COST * u64::try_from(LAST_FRAMES)?;
    let total = cost(&shell_banner(&default_order()?, AGENT))? + ticks + cost(LAST_WORDS)?;
    assert_eq!(after_two_ticks(total).await?, EndReason::PlatformEnded);
    assert_eq!(after_two_ticks(total - 1).await?, EndReason::OutputTotal);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_idle_end_just_under_the_total_still_sends_pending_and_end() -> TestResult {
    let (mut live, mut platform, _pty) = live_session().await?;
    live.total = FRAME_COST;
    live.wire.sent = live.total;
    live.wire.pending.extend_from_slice(LAST_WORDS);
    live.wire.send_at = Instant::now() + seconds(1);
    live.idle_at = Instant::now();
    let reason = step(&mut live).await.err().ok_or("the session goes on")?;
    finish(Stopped { reason, wire: live.wire }).await;
    assert_eq!(reason, EndReason::Idle);
    assert_eq!(recv_data(&mut platform).await?, LAST_WORDS);
    assert!(matches!(recv(&mut platform).await?, Message::End { reason: END_IDLE, .. }));
    assert!(platform.from_agent.next().await.is_none());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_total_reached_during_the_exit_flush_gives_one_end() -> TestResult {
    let banner = shell_banner(&default_order()?, AGENT);
    let reason = session_with_total(cost(&banner)?, Duration::ZERO, async |mut platform, pty| {
        assert_eq!(recv_data(&mut platform).await?, banner);
        pty.exit.send(()).map_err(|()| "exit receiver gone")?;
        sleep(seconds(1)).await;
        pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
        ends_by_the_total(&mut platform, LAST_WORDS, (1, u64::try_from(banner.len())?)).await
    })
    .await?;
    assert_eq!(reason, EndReason::OutputTotal);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_reserve_covers_the_longest_session() -> TestResult {
    assert_eq!(OUTPUT_TOTAL_RESERVE_BYTES, RESERVE_PINNED);
    assert_eq!(OUTPUT_TOTAL_BYTES + OUTPUT_TOTAL_RESERVE_BYTES, MAX_SHELL_BYTES_PER_SESSION);
    assert_eq!(OUTPUT_TOTAL_NOTICE, NOTICE_PINNED);
    let longest = u64::from(MAX_SHELL_SECONDS);
    let keepalives = longest / SHELL_KEEPALIVE_SECONDS * u64::try_from(MAX_SHELL_FRAME_OVERHEAD)?;
    let ticks = longest / TICK_SECONDS * FRAME_COST;
    let (mut live, _platform, _pty) = live_session().await?;
    let waiting = PACE_FRAME_BYTES - 1 + READ_BYTES;
    live.wire.pending.resize(waiting, PATTERN);
    assert_eq!(last_words(&mut live.wire, EndReason::OutputTotal, END_OUTPUT_TOTAL).await, Ok(()));
    let payload = u64::try_from(waiting + NOTICE_PINNED.len())? + END_PAYLOAD;
    let frames = u64::try_from(OUTBOUND_FRAMES - free_places(&live))?;
    assert_eq!(live.wire.sent, payload + frames * FRAME_COST);
    assert!(keepalives + ticks + live.wire.sent <= OUTPUT_TOTAL_RESERVE_BYTES);
    Ok(())
}


#[test]
fn a_session_in_production_gets_the_step_bound_and_the_output_total() -> TestResult {
    assert_eq!(PRODUCTION_BOUNDS.max_steps, MAX_SESSION_STEPS);
    assert_eq!(PRODUCTION_BOUNDS.total, MAX_SHELL_BYTES_PER_SESSION - RESERVE_PINNED);
    Ok(())
}


#[cfg(target_os = "linux")]
#[test]
fn the_reads_the_reserve_counts_are_the_real_ones() -> TestResult {
    assert_eq!(agent_shell::spawn::OUTPUT_CHUNK_BYTES, READ_BYTES);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_whole_session_ends_at_the_total_of_its_environment() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let mut env = env_of(&fakes)?;
    let order = default_order()?;
    env.bounds.total = cost(&shell_banner(&order, AGENT))?;
    let session = run_shell_session(order, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        pty.feed.send(Ok(LAST_WORDS.to_vec())).await?;
        let (_shown, reason, _bytes) = timeout(seconds(FLUSH), read_to_the_end(&mut platform)).await??;
        assert_eq!(reason, END_OUTPUT_TOTAL);
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::OutputTotal);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn only_an_opened_frame_moves_the_dead_timer() -> TestResult {
    let (mut live, _platform, mut pty) = live_session().await?;
    let dead_at = Instant::now() + seconds(1);
    live.dead_at = dead_at;
    live.typed = Some(Box::new(b"x".to_vec()));
    assert_eq!(step(&mut live).await, Ok(()));
    assert_eq!((pty.typed.try_recv()?, live.dead_at), (b"x".to_vec(), dead_at));
    Ok(())
}
