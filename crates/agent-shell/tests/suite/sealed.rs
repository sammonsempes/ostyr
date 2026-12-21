use crate::support::{
    command_of, default_order, env_of, failing_claim, fake_pty, fakes_with, fixed_fill, forbidden_spawn, hold_script, once_spawn, open_action,
    order_of, platform_frames, recorded, sealed, unopenable_claim, Fakes, Platform, Pty, Script, AGENT, IDLE_SECONDS, MAX_SECONDS, SESSION,
    SMALL_COLS, SMALL_ROWS, TENANT,
};
use crate::types::TestResult;
use agent_channel::model::{ClaimedShell, ShellClientEnd};
use agent_command::error::FrameError;
use agent_command::shell_claim::new_shell_secret;
use agent_command::shell_frame::{open, Message, Outgoing, Role, MAX_SHELL_DATA_BYTES};
use agent_shell::banner::shell_banner;
use agent_shell::model::{
    EndReason, ShellOutcome, VerifiedOpenShell, AGENT_ROLE, END_EXITED, END_IDLE, END_MAX_SECONDS, END_PLATFORM, END_SHELL_GONE,
    SHELL_EXIT_FLUSH_SECONDS, TICK_DEAD_SECONDS, TICK_SECONDS,
};
use agent_shell::sealed::{attach_wire, await_first_tick_limited, drive_limited, end_byte, open_frames, seal_refused};
use agent_shell::session::run_shell_session;
use futures_util::StreamExt;
use std::error::Error;
use std::future::Future;
use std::io;
use std::time::Duration;
use tokio::time::{sleep, Instant};
use tonic::transport::Endpoint;


const SHORT_MAX: u32 = 100;


const SHORT_IDLE: u32 = 60;


const NEAR_DEAD: u64 = 40;


const FLOOD_FRAMES: usize = 24;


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
    assert!(started.elapsed() >= seconds(FLUSH));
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


#[tokio::test(start_paused = true)]
async fn a_shell_that_never_reads_its_input_ends_at_max_seconds() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, SHORT_MAX, IDLE_SECONDS)?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |mut platform| {
        for _turn in 0..FLOOD_FRAMES {
            if send(&mut platform, &Outgoing::Data(b"x")).await.is_err() {
                tracing::info!("the session no longer reads");
            }
        }
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::MaxSeconds);
    assert_eq!(started.elapsed(), seconds(u64::from(SHORT_MAX) + FLUSH));
    drop(pty.typed);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_attach_that_takes_no_frames_holds_the_output_back_until_max_seconds() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let started = Instant::now();
    let session = run_shell_session(order_of(SESSION, SHORT_MAX, IDLE_SECONDS)?, &env);
    let (outcome, _platform) = ended_with_tick(session, handover, async |platform| {
        for _turn in 0..FLOOD_FRAMES {
            if pty.feed.send(Ok(b"noise".to_vec())).await.is_err() {
                tracing::info!("the session no longer reads the output");
            }
        }
        Ok(platform)
    })
    .await?;
    assert_eq!(outcome.reason, EndReason::MaxSeconds);
    assert!(started.elapsed() >= seconds(u64::from(SHORT_MAX)));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn data_over_the_frame_size_is_sealed_in_frames_of_at_most_the_codec_bound() -> TestResult {
    let (script, handover) = hold_script();
    let (fakes, pty) = holding(fake_pty(), script)?;
    let env = env_of(&fakes)?;
    let session = run_shell_session(default_order()?, &env);
    let (outcome, mut platform) = ended_with_tick(session, handover, async |mut platform| {
        recv_data(&mut platform).await?;
        pty.feed.send(Ok(vec![PATTERN; MAX_SHELL_DATA_BYTES + REST_BYTES])).await?;
        assert_eq!(recv_data(&mut platform).await?.len(), MAX_SHELL_DATA_BYTES);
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
    let session = drive_limited(&order, channel, claimed, &env, SMALL_CAP);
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
