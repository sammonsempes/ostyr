use crate::rig::{approve, start_platform, Platform, LOOPBACK_NOW};
use crate::support::{
    claiming, clean_cleanup, default_order, env_of, fake_pty, fixed_clock, new_calls, once_spawn, order_of, platform_frames, recorded, sealed, Fakes,
    IDLE_SECONDS, SESSION, SMALL_COLS, SMALL_ROWS,
};
use crate::types::TestResult;
use agent_channel::limits::system_now;
use agent_channel::model::{AgentCloseReason, ShellEnd, ShellInput, ShellSinkEvent};
use agent_channel::proto::ShellCloseReason;
use agent_command::shell_frame::{open, Channel as Frames, Message, Outgoing};
use agent_shell::banner::shell_banner;
use agent_shell::model::{EndReason, ShellOutcome, END_MAX_SECONDS};
use agent_shell::session::{attach_fn, run_shell_session};
use agent_shell::types::DialFn;
use std::error::Error;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;


const SHORT_LIMIT: u32 = 1;


const LONG_LIMIT: u32 = 600;


const WAIT_SECONDS: u64 = 60;


const WIDE: u16 = 132;


const TALL: u16 = 43;


const EXITED: u8 = 1;


const SMALL_READS: usize = 2_000;


const FRAMES_ALLOWED: usize = 200;


fn dial_to(platform: &Platform) -> Box<DialFn> {
    let channel = platform.channel.clone();
    Box::new(move || {
        let ready_channel = channel.clone();
        Box::pin(async move { Ok(ready_channel) })
    })
}


fn real_fakes(platform: &Platform, handle: agent_shell::model::PtyHandle) -> Result<Fakes, Box<dyn Error>> {
    let calls = new_calls();
    let claim_log = Arc::new(Mutex::new(Vec::new()));
    Ok(Fakes {
        clock: fixed_clock(LOOPBACK_NOW),
        dial: dial_to(platform),
        claim: claiming(&calls, &claim_log),
        claim_log,
        spawn: once_spawn(&calls, handle),
        attach: attach_fn(),
        cleanup: clean_cleanup(&calls),
        directory: crate::support::private_tempdir()?,
        store_lock: Mutex::new(()),
        calls,
    })
}


async fn next_event(platform: &mut Platform) -> Result<ShellSinkEvent, Box<dyn Error>> {
    timeout(Duration::from_secs(WAIT_SECONDS), platform.events.recv())
        .await?
        .ok_or_else(|| "the platform sink closed".into())
}


async fn next_message(platform: &mut Platform, frames: &mut Frames) -> Result<Message, Box<dyn Error>> {
    match next_event(platform).await? {
        ShellSinkEvent::Output(bytes) => Ok(open(&mut frames.receive, &bytes)?),
        other => Err(format!("unexpected event {other:?}").into()),
    }
}


async fn send_sealed(platform: &Platform, frames: &mut Frames, outgoing: &Outgoing<'_>) -> Result<(), Box<dyn Error>> {
    Ok(platform.input.send(ShellInput::Data(sealed(frames, outgoing)?)).await?)
}


async fn outcome_of(fakes: &Fakes, limits: (u32, u32)) -> Result<ShellOutcome, Box<dyn Error>> {
    let env = env_of(fakes)?;
    let order = order_of(SESSION, limits.0, limits.1)?;
    Ok(timeout(Duration::from_secs(WAIT_SECONDS), run_shell_session(order, &env)).await??)
}


#[tokio::test]
async fn sealed_frames_cross_the_real_attach_both_ways_whole_and_in_order() -> TestResult {
    let mut platform = start_platform(Box::new(system_now)).await?;
    approve(&platform, SESSION)?;
    let mut pty = fake_pty();
    let fakes = real_fakes(&platform, pty.handle)?;
    let session = outcome_of(&fakes, (LONG_LIMIT, IDLE_SECONDS));
    let banner = shell_banner(&default_order()?, "agent-1");
    let feed = pty.feed;
    let driver = async {
        let mut frames = platform_frames()?;
        send_sealed(&platform, &mut frames, &Outgoing::Tick).await?;
        assert!(matches!(next_message(&mut platform, &mut frames).await?, Message::Data(bytes) if *bytes == banner));
        feed.send(Ok(b"hello".to_vec())).await?;
        assert!(matches!(next_message(&mut platform, &mut frames).await?, Message::Data(bytes) if *bytes == b"hello"));
        send_sealed(&platform, &mut frames, &Outgoing::Resize { cols: WIDE, rows: TALL }).await?;
        send_sealed(&platform, &mut frames, &Outgoing::Data(b"ls\n")).await?;
        assert_eq!(pty.typed.recv().await, Some(b"ls\n".to_vec()));
        assert_eq!(crate::support::latest_size(&pty.latest), Some((WIDE, TALL)));
        pty.wakes.try_recv()?;
        drop(feed);
        assert!(matches!(
            next_message(&mut platform, &mut frames).await?,
            Message::End { reason: EXITED, .. }
        ));
        assert_eq!(
            next_event(&mut platform).await?,
            ShellSinkEvent::Ended(ShellEnd::AgentClosed(AgentCloseReason::Exited))
        );
        Ok::<_, Box<dyn Error>>(())
    };
    let (outcome, driven) = tokio::join!(session, driver);
    driven?;
    assert_eq!(outcome?.reason, EndReason::ShellExited);
    assert_eq!(recorded(&fakes.calls)?, vec!["cleanup", "claim", "spawn", "cleanup"]);
    Ok(())
}


#[tokio::test]
async fn a_plaintext_close_from_the_platform_is_an_unauthenticated_end() -> TestResult {
    let platform = start_platform(Box::new(system_now)).await?;
    approve(&platform, SESSION)?;
    let pty = fake_pty();
    let fakes = real_fakes(&platform, pty.handle)?;
    let session = outcome_of(&fakes, (LONG_LIMIT, IDLE_SECONDS));
    let closing = async {
        let mut frames = platform_frames()?;
        send_sealed(&platform, &mut frames, &Outgoing::Tick).await?;
        platform.input.send(ShellInput::Close(ShellCloseReason::UserClose)).await?;
        Ok::<_, Box<dyn Error>>(())
    };
    let (outcome, closed) = tokio::join!(session, closing);
    closed?;
    assert_eq!(outcome?.reason, EndReason::UnauthenticatedEnd);
    assert_eq!(recorded(&fakes.calls)?.last(), Some(&"cleanup"));
    drop(pty.feed);
    Ok(())
}


#[tokio::test]
async fn a_plaintext_resize_from_the_platform_ends_the_session() -> TestResult {
    let platform = start_platform(Box::new(system_now)).await?;
    approve(&platform, SESSION)?;
    let pty = fake_pty();
    let fakes = real_fakes(&platform, pty.handle)?;
    let session = outcome_of(&fakes, (LONG_LIMIT, IDLE_SECONDS));
    let resizing = async {
        let mut frames = platform_frames()?;
        send_sealed(&platform, &mut frames, &Outgoing::Tick).await?;
        platform
            .input
            .send(ShellInput::Resize {
                cols: u32::from(SMALL_COLS),
                rows: u32::from(SMALL_ROWS),
            })
            .await?;
        Ok::<_, Box<dyn Error>>(())
    };
    let (outcome, sent) = tokio::join!(session, resizing);
    sent?;
    assert_eq!(outcome?.reason, EndReason::Attached(agent_channel::model::ShellClientEnd::Malformed));
    assert!(pty.latest.lock().map_err(|_poisoned| "poisoned")?.is_none());
    drop(pty.feed);
    Ok(())
}


#[tokio::test]
async fn an_attach_the_platform_refuses_ends_as_failed_before_any_spawn() -> TestResult {
    let platform = start_platform(Box::new(system_now)).await?;
    let pty = fake_pty();
    let fakes = real_fakes(&platform, pty.handle)?;
    let outcome = outcome_of(&fakes, (LONG_LIMIT, IDLE_SECONDS)).await?;
    assert_eq!(outcome.reason, EndReason::AttachFailed);
    assert!(outcome.cleanup_clean);
    assert_eq!(recorded(&fakes.calls)?, vec!["cleanup", "claim", "cleanup"]);
    drop(pty.feed);
    Ok(())
}


#[tokio::test]
async fn max_seconds_ends_a_real_attach_with_a_sealed_end() -> TestResult {
    let mut platform = start_platform(Box::new(system_now)).await?;
    approve(&platform, SESSION)?;
    let pty = fake_pty();
    let fakes = real_fakes(&platform, pty.handle)?;
    let session = outcome_of(&fakes, (SHORT_LIMIT, IDLE_SECONDS));
    let driver = async {
        let mut frames = platform_frames()?;
        send_sealed(&platform, &mut frames, &Outgoing::Tick).await?;
        assert!(matches!(next_message(&mut platform, &mut frames).await?, Message::Data(_banner)));
        assert!(matches!(
            next_message(&mut platform, &mut frames).await?,
            Message::End { reason: END_MAX_SECONDS, .. }
        ));
        Ok::<_, Box<dyn Error>>(())
    };
    let (outcome, driven) = tokio::join!(session, driver);
    driven?;
    assert_eq!(outcome?.reason, EndReason::MaxSeconds);
    drop(pty.feed);
    Ok(())
}


/// The meter's clock is frozen, so every frame of the session falls in its one window, however slow the host is.
#[tokio::test]
async fn a_flood_through_the_real_meter_ends_by_its_own_exit() -> TestResult {
    let frozen = system_now();
    let mut platform = start_platform(Box::new(move || frozen)).await?;
    approve(&platform, SESSION)?;
    let pty = fake_pty();
    let fakes = real_fakes(&platform, pty.handle)?;
    let session = outcome_of(&fakes, (LONG_LIMIT, IDLE_SECONDS));
    let feed = pty.feed;
    let mut expected = shell_banner(&default_order()?, "agent-1");
    (0..SMALL_READS).for_each(|i| expected.extend_from_slice(format!("{i} ").as_bytes()));
    let feeder = tokio::spawn(async move {
        for i in 0..SMALL_READS {
            feed.send(Ok(format!("{i} ").into_bytes())).await?;
        }
        Ok::<_, tokio::sync::mpsc::error::SendError<std::io::Result<Vec<u8>>>>(())
    });
    let driver = async {
        let mut frames = platform_frames()?;
        send_sealed(&platform, &mut frames, &Outgoing::Tick).await?;
        let mut shown = Vec::new();
        let mut ended = false;
        for _frame in 0..FRAMES_ALLOWED {
            if !ended {
                match next_message(&mut platform, &mut frames).await? {
                    Message::Data(bytes) => shown.extend_from_slice(&bytes),
                    Message::End { reason, .. } => ended = reason == EXITED,
                    Message::Tick | Message::Resize { .. } => Err("unexpected frame")?,
                }
            }
        }
        assert!(ended);
        assert!(shown == expected);
        assert_eq!(
            next_event(&mut platform).await?,
            ShellSinkEvent::Ended(ShellEnd::AgentClosed(AgentCloseReason::Exited))
        );
        Ok::<_, Box<dyn Error>>(())
    };
    let (outcome, driven) = tokio::join!(session, driver);
    driven?;
    assert_eq!(outcome?.reason, EndReason::ShellExited);
    feeder.await??;
    Ok(())
}
