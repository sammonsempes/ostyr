//! Drives agent-shell sessions over a fake PTY and the real `attach_shell` against a loopback T749 shell route, the platform holding the secret, and prints each end reason.

#[path = "../tests/suite/rig.rs"]
mod rig;


use agent_channel::error::ChannelError;
use agent_channel::limits::system_now;
use agent_channel::model::{ClaimedShell, ShellInput, ShellSinkEvent};
use agent_channel::proto::ShellCloseReason;
use agent_channel::shell_client::detached_resize;
use agent_command::model::{Action, Command, KeyClass, NONCE_LENGTH};
use agent_command::shell_claim::new_shell_secret;
use agent_command::shell_frame::{open, open_channel, seal, Channel as Frames, Message, Outgoing, Role};
use agent_shell::model::{PtyHandle, ShellEnv, ShellOutcome, VerifiedOpenShell, PRODUCTION_BOUNDS};
use agent_shell::session::{attach_fn, run_shell_session};
use rig::{approve, start_platform, Platform, LOOPBACK_NOW};
use std::error::Error;
use std::io::{self, Write};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
#[cfg(unix)]
use tokio::time::sleep;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;


const SESSION: &str = "demo-session";


const SECRET_FILL: u8 = 3;


const GUARD_SECONDS: u64 = 30;


const LONG_LIMIT: u32 = 600;


const SHORT_LIMIT: u32 = 1;


const QUEUE_DEPTH: usize = 16;


const LIFETIME: u64 = 300;


#[cfg(target_os = "linux")]
const RESIZE_FLOOD: u32 = 1_000;


#[cfg(target_os = "linux")]
const FLOOD_BASE: u32 = 1;


#[cfg(target_os = "linux")]
const FINAL_COLUMNS: u16 = 132;


#[cfg(target_os = "linux")]
const FINAL_ROWS: u16 = 43;


#[cfg(target_os = "linux")]
const SETTLE_MILLIS: u64 = 500;


#[cfg(target_os = "linux")]
const MAX_EVENTS: u32 = 40;


#[cfg(unix)]
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;


struct Fake {
    feed: mpsc::Sender<io::Result<Vec<u8>>>,
    typed: mpsc::Receiver<Vec<u8>>,
    _exit: oneshot::Sender<()>,
}


fn order_with(limits: (u32, u32)) -> Result<VerifiedOpenShell, Box<dyn Error>> {
    let command = Command {
        key_id: "demo-key".to_owned(),
        key_class: KeyClass::Sensitive,
        agent_id: "agent-1".to_owned(),
        tenant: "acme".to_owned(),
        issued_at: LOOPBACK_NOW,
        expires_at: LOOPBACK_NOW + LIFETIME,
        sequence: 1,
        nonce: [0; NONCE_LENGTH],
        action: Action::OpenShell {
            session_id: SESSION.to_owned(),
            asset: "asset-1".to_owned(),
            ticket: "TCK-1".to_owned(),
            requester: "alice@example.org".to_owned(),
            approvers: vec!["bob@example.org".to_owned()],
            max_seconds: limits.0,
            idle_seconds: limits.1,
        },
    };
    Ok(VerifiedOpenShell::try_from(command)?)
}


fn fixed_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(SECRET_FILL);
    Ok(())
}


fn platform_frames() -> Result<Frames, Box<dyn Error>> {
    Ok(open_channel(new_shell_secret(fixed_fill)?, Role::Platform, "acme", "agent-1", SESSION)?)
}


async fn send_sealed(platform: &Platform, frames: &mut Frames, outgoing: &Outgoing<'_>) -> Result<(), Box<dyn Error>> {
    Ok(platform.input.send(ShellInput::Data(seal(&mut frames.send, outgoing)?)).await?)
}


fn shown(message: &Message) -> String {
    match message {
        Message::Data(bytes) => format!("data {:?}", String::from_utf8_lossy(bytes)),
        Message::End { reason, frames, bytes } => format!("end reason={reason} frames={frames} bytes={bytes}"),
        Message::Resize { cols, rows } => format!("resize {cols}x{rows}"),
        Message::Tick => "tick".to_owned(),
    }
}


async fn next_message(platform: &mut Platform, frames: &mut Frames) -> Result<Message, Box<dyn Error>> {
    let event = tokio::time::timeout(Duration::from_secs(GUARD_SECONDS), platform.events.recv())
        .await?
        .ok_or("the platform sink closed")?;
    match event {
        ShellSinkEvent::Output(bytes) => Ok(open(&mut frames.receive, &bytes)?),
        other => Err(format!("unexpected event {other:?}").into()),
    }
}


fn fake_pty() -> (PtyHandle, Fake) {
    let (feed, output) = mpsc::channel(QUEUE_DEPTH);
    let (input, typed) = mpsc::channel(QUEUE_DEPTH);
    let (exit, exited) = oneshot::channel::<()>();
    let handle = PtyHandle {
        output: Box::pin(ReceiverStream::new(output)),
        input,
        resize: detached_resize(),
        exit: Box::pin(async move {
            if exited.await.is_err() {
                std::future::pending::<()>().await;
            }
        }),
    };
    (handle, Fake { feed, typed, _exit: exit })
}


async fn run(channel: Channel, handle: PtyHandle, limits: (u32, u32)) -> Result<ShellOutcome, Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let slot = Mutex::new(Some(handle));
    let env = ShellEnv {
        agent_id: "agent-1".to_owned(),
        store_directory: directory.path().to_path_buf(),
        store_owner: owner_of(directory.path())?,
        store_lock: &Mutex::new(()),
        clock: &|| LOOPBACK_NOW,
        dial: &move || {
            let dialled = channel.clone();
            Box::pin(async move { Ok(dialled) })
        },
        claim: &|_channel, _key_id, _session| {
            Box::pin(async {
                Ok(ClaimedShell {
                    secret: new_shell_secret(fixed_fill).map_err(|_error| ChannelError::ShellClaim)?,
                    tenant: "acme".to_owned(),
                    agent_id: "agent-1".to_owned(),
                })
            })
        },
        spawn: &move |_order| {
            let taken = slot
                .lock()
                .ok()
                .and_then(|mut held| held.take())
                .ok_or_else(|| io::Error::other("spawned twice"));
            Box::pin(std::future::ready(taken))
        },
        attach: &*attach_fn(),
        cleanup: &|| Box::pin(std::future::ready(Ok(0))),
        bounds: PRODUCTION_BOUNDS,
    };
    Ok(run_shell_session(order_with(limits)?, &env).await?)
}


#[cfg(unix)]
fn owner_of(path: &std::path::Path) -> Result<u32, Box<dyn Error>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))?;
    Ok(std::fs::metadata(path)?.uid())
}


#[cfg(not(unix))]
fn owner_of(_path: &std::path::Path) -> Result<u32, Box<dyn Error>> {
    Ok(0)
}


async fn echo_and_exit(out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let mut platform = start_platform(Box::new(system_now)).await?;
    approve(&platform, SESSION)?;
    let (handle, mut fake) = fake_pty();
    let session = run(platform.channel.clone(), handle, (LONG_LIMIT, LONG_LIMIT));
    let driver = async {
        let mut frames = platform_frames()?;
        send_sealed(&platform, &mut frames, &Outgoing::Tick).await?;
        writeln!(out, "platform sees: {}", shown(&next_message(&mut platform, &mut frames).await?))?;
        fake.feed.send(Ok(b"hello from the shell\n".to_vec())).await?;
        writeln!(out, "platform sees: {}", shown(&next_message(&mut platform, &mut frames).await?))?;
        send_sealed(&platform, &mut frames, &Outgoing::Data(b"ls\n")).await?;
        writeln!(out, "shell typed: {:?}", fake.typed.recv().await)?;
        drop(fake.feed);
        writeln!(out, "platform sees: {}", shown(&next_message(&mut platform, &mut frames).await?))?;
        Ok::<_, Box<dyn Error>>(())
    };
    let (outcome, driven) = tokio::join!(session, driver);
    driven?;
    writeln!(out, "echo and exit: {:?}", outcome?.reason)?;
    Ok(())
}


async fn platform_close(out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let platform = start_platform(Box::new(system_now)).await?;
    approve(&platform, SESSION)?;
    let (handle, _fake) = fake_pty();
    let session = run(platform.channel.clone(), handle, (LONG_LIMIT, LONG_LIMIT));
    let closing = async { Ok::<_, Box<dyn Error>>(platform.input.send(ShellInput::Close(ShellCloseReason::UserClose)).await?) };
    let (outcome, closed) = tokio::join!(session, closing);
    closed?;
    writeln!(out, "platform close with no sealed end: {:?}", outcome?.reason)?;
    Ok(())
}


async fn refused_attach(out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let platform = start_platform(Box::new(system_now)).await?;
    let (handle, _fake) = fake_pty();
    let outcome = run(platform.channel.clone(), handle, (LONG_LIMIT, LONG_LIMIT)).await?;
    writeln!(out, "refused attach: {:?}, cleanup clean: {}", outcome.reason, outcome.cleanup_clean)?;
    Ok(())
}


async fn max_seconds(out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let platform = start_platform(Box::new(system_now)).await?;
    approve(&platform, SESSION)?;
    let (handle, _fake) = fake_pty();
    let session = run(platform.channel.clone(), handle, (SHORT_LIMIT, LONG_LIMIT));
    let ticking = async {
        let mut frames = platform_frames()?;
        send_sealed(&platform, &mut frames, &Outgoing::Tick).await
    };
    let (outcome, ticked) = tokio::join!(session, ticking);
    ticked?;
    writeln!(out, "max seconds: {:?}", outcome?.reason)?;
    Ok(())
}


#[cfg(target_os = "linux")]
async fn real_resize(out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let mut platform = start_platform(Box::new(system_now)).await?;
    approve(&platform, SESSION)?;
    let home = tempfile::tempdir()?;
    let environment = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned()), ("TERM".to_owned(), "xterm".to_owned())];
    let handle = agent_shell::spawn::spawn_pty("/bin/sh", &[], &environment, home.path())?;
    let dropped = std::sync::Arc::clone(&handle.resize.dropped);
    let session = run(platform.channel.clone(), handle, (LONG_LIMIT, LONG_LIMIT));
    let driver = async {
        let mut frames = platform_frames()?;
        send_sealed(&platform, &mut frames, &Outgoing::Tick).await?;
        send_sealed(&platform, &mut frames, &Outgoing::Data(b"stty size\n")).await?;
        for turn in 0..RESIZE_FLOOD {
            let side = u16::try_from(FLOOD_BASE + turn)?;
            send_sealed(&platform, &mut frames, &Outgoing::Resize { cols: side, rows: side }).await?;
        }
        send_sealed(
            &platform,
            &mut frames,
            &Outgoing::Resize {
                cols: FINAL_COLUMNS,
                rows: FINAL_ROWS,
            },
        )
        .await?;
        sleep(Duration::from_millis(SETTLE_MILLIS)).await;
        send_sealed(&platform, &mut frames, &Outgoing::Data(b"stty size\n")).await?;
        let wanted = format!("{FINAL_ROWS} {FINAL_COLUMNS}");
        let mut seen = String::new();
        for _event in 0..MAX_EVENTS {
            if !seen.contains(&wanted) {
                if let Message::Data(bytes) = next_message(&mut platform, &mut frames).await? {
                    seen.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
        }
        writeln!(out, "terminal output after the resize flood: {seen:?}")?;
        send_sealed(&platform, &mut frames, &Outgoing::End { reason: 1 }).await?;
        Ok::<_, Box<dyn Error>>(())
    };
    let (outcome, driven) = tokio::join!(session, driver);
    driven?;
    writeln!(
        out,
        "real resize: {:?}, resize_dropped={}",
        outcome?.reason,
        dropped.load(std::sync::atomic::Ordering::Relaxed)
    )?;
    Ok(())
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut out = io::stdout();
    echo_and_exit(&mut out).await?;
    platform_close(&mut out).await?;
    refused_attach(&mut out).await?;
    max_seconds(&mut out).await?;
    #[cfg(target_os = "linux")]
    real_resize(&mut out).await?;
    Ok(())
}
