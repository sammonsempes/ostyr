use crate::types::{Calls, ClaimLog, PlatformHandover};
use agent_channel::error::ChannelError;
use agent_channel::model::{ClaimedShell, ResizeHook, ShellClientEnd};
use agent_channel::types::{ShellFrameSink, ShellReader};
use agent_command::model::{Action, Command, KeyClass, NONCE_LENGTH};
use agent_command::shell_claim::new_shell_secret;
use agent_command::shell_frame::{open_channel, seal, Channel as Frames, Outgoing, Role};
use agent_shell::model::{PtyHandle, ShellEnv, VerifiedOpenShell, PRODUCTION_BOUNDS};
use agent_shell::types::{AttachFn, ClaimFn, CleanupFn, ClockFn, DialFn, SpawnFn};
use std::error::Error;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Endpoint;
use tonic::Code;


pub const TENANT: &str = "acme";


pub const SECRET_FILL: u8 = 7;


pub const SMALL_COLS: u16 = 80;


pub const SMALL_ROWS: u16 = 24;


pub const TICK_GAP_SECONDS: u64 = 1;


pub const NOW: u64 = 1_000_000;


pub const LIFETIME: u64 = 300;


pub const MAX_SECONDS: u32 = 600;


pub const IDLE_SECONDS: u32 = 60;


pub const SESSION: &str = "session-1";


pub const AGENT: &str = "agent-1";


pub const FEED_DEPTH: usize = 16;


#[cfg(unix)]
pub const PRIVATE_DIRECTORY_MODE: u32 = 0o700;


#[cfg(unix)]
pub const PRIVATE_FILE_MODE: u32 = 0o600;


pub const LAZY_ADDRESS: &str = "http://127.0.0.1:1";


pub fn new_calls() -> Calls {
    Arc::new(Mutex::new(Vec::new()))
}


pub fn recorded(calls: &Calls) -> Result<Vec<&'static str>, Box<dyn Error>> {
    Ok(calls.lock().map_err(|_poisoned| "calls poisoned")?.clone())
}


pub fn note(calls: &Calls, call: &'static str) {
    if let Ok(mut held) = calls.lock() {
        held.push(call);
    }
}


pub fn open_action(session: &str, max_seconds: u32, idle_seconds: u32) -> Action {
    Action::OpenShell {
        session_id: session.to_owned(),
        asset: "asset-1".to_owned(),
        ticket: "TCK-1".to_owned(),
        requester: "alice@example.org".to_owned(),
        approvers: vec!["bob@example.org".to_owned(), "carol@example.org".to_owned()],
        max_seconds,
        idle_seconds,
    }
}


pub fn command_of(action: Action) -> Command {
    Command {
        key_id: "key-1".to_owned(),
        key_class: KeyClass::Sensitive,
        agent_id: AGENT.to_owned(),
        tenant: "acme".to_owned(),
        issued_at: NOW,
        expires_at: NOW + LIFETIME,
        sequence: 1,
        nonce: [0; NONCE_LENGTH],
        action,
    }
}


pub fn order_of(session: &str, max_seconds: u32, idle_seconds: u32) -> Result<VerifiedOpenShell, Box<dyn Error>> {
    Ok(VerifiedOpenShell::try_from(command_of(open_action(session, max_seconds, idle_seconds)))?)
}


pub fn default_order() -> Result<VerifiedOpenShell, Box<dyn Error>> {
    order_of(SESSION, MAX_SECONDS, IDLE_SECONDS)
}


#[cfg(unix)]
pub fn owner_of(path: &Path) -> Result<u32, Box<dyn Error>> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(path)?.uid())
}


#[cfg(not(unix))]
pub fn owner_of(_path: &Path) -> Result<u32, Box<dyn Error>> {
    Ok(0)
}


pub struct Pty {
    pub handle: PtyHandle,
    pub feed: mpsc::Sender<io::Result<Vec<u8>>>,
    pub typed: mpsc::Receiver<Vec<u8>>,
    pub exit: oneshot::Sender<()>,
    pub latest: Arc<Mutex<Option<(u16, u16)>>>,
    pub wakes: std::sync::mpsc::Receiver<()>,
}


pub fn fake_pty() -> Pty {
    let (feed, output) = mpsc::channel(FEED_DEPTH);
    let (input, typed) = mpsc::channel(FEED_DEPTH);
    let (exit, exited) = oneshot::channel();
    let (wake, wakes) = std::sync::mpsc::sync_channel(1);
    let latest = Arc::new(Mutex::new(None));
    Pty {
        handle: PtyHandle {
            output: Box::pin(ReceiverStream::new(output)),
            input,
            resize: ResizeHook {
                latest: Arc::clone(&latest),
                wake,
                dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            },
            exit: Box::pin(async move {
                if exited.await.is_err() {
                    std::future::pending::<()>().await;
                }
            }),
        },
        feed,
        typed,
        exit,
        latest,
        wakes,
    }
}


pub fn once_spawn(calls: &Calls, handle: PtyHandle) -> Box<SpawnFn> {
    let slot = Mutex::new(Some(handle));
    let spawned = Arc::clone(calls);
    Box::new(move |_order| {
        note(&spawned, "spawn");
        let taken = slot
            .lock()
            .ok()
            .and_then(|mut held| held.take())
            .ok_or_else(|| io::Error::other("spawned twice"));
        Box::pin(std::future::ready(taken))
    })
}


pub fn failing_spawn(calls: &Calls) -> Box<SpawnFn> {
    let spawned = Arc::clone(calls);
    Box::new(move |_order| {
        note(&spawned, "spawn");
        Box::pin(std::future::ready(Err(io::Error::other("no pty"))))
    })
}


pub fn forbidden_spawn(calls: &Calls) -> Box<SpawnFn> {
    let spawned = Arc::clone(calls);
    Box::new(move |_order| {
        note(&spawned, "spawn-forbidden");
        Box::pin(std::future::ready(Err(io::Error::other("must not spawn"))))
    })
}


pub fn fixed_clock(now: u64) -> Box<ClockFn> {
    Box::new(move || now)
}


pub fn lazy_dial(calls: &Calls) -> Box<DialFn> {
    let dialled = Arc::clone(calls);
    Box::new(move || {
        note(&dialled, "dial");
        Box::pin(async { Ok(Endpoint::from_static(LAZY_ADDRESS).connect_lazy()) })
    })
}


pub fn failing_dial(calls: &Calls) -> Box<DialFn> {
    let dialled = Arc::clone(calls);
    Box::new(move || {
        note(&dialled, "dial");
        Box::pin(async { Err(ChannelError::Status(Box::new(tonic::Status::unavailable("down")))) })
    })
}


/// Each call of the cleanup answers the next entry (`None` is an error); the last entry repeats.
pub fn scripted_cleanup(calls: &Calls, answers: Vec<Option<usize>>) -> Box<CleanupFn> {
    let cleaned = Arc::clone(calls);
    let position = AtomicUsize::new(0);
    Box::new(move || {
        note(&cleaned, "cleanup");
        let index = position.fetch_add(1, Ordering::SeqCst).min(answers.len().saturating_sub(1));
        let answer = match answers.get(index).copied().flatten() {
            Some(left) => Ok(left),
            None => Err(io::Error::other("cleanup failed")),
        };
        Box::pin(std::future::ready(answer))
    })
}


pub fn clean_cleanup(calls: &Calls) -> Box<CleanupFn> {
    scripted_cleanup(calls, vec![Some(0)])
}


#[derive(Clone)]
pub enum Script {
    Peer(PlatformHandover),
    Finish(Result<ShellClientEnd, Code>),
    TickThenFinish(ShellClientEnd),
    TickAndGo(ShellClientEnd),
    BufferedThenFinish(Vec<u8>),
    Panic,
}


pub struct Platform {
    pub frames: Frames,
    pub from_agent: ShellReader,
    pub to_agent: ShellFrameSink,
}


pub fn fixed_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    buffer.fill(SECRET_FILL);
    Ok(())
}


/// The platform end of the frames the fake claim hands the agent: the same secret, the other role.
pub fn platform_frames() -> Result<Frames, Box<dyn Error>> {
    platform_frames_for(SESSION)
}


pub fn platform_frames_for(session_id: &str) -> Result<Frames, Box<dyn Error>> {
    Ok(open_channel(new_shell_secret(fixed_fill)?, Role::Platform, TENANT, AGENT, session_id)?)
}


pub fn sealed(frames: &mut Frames, outgoing: &Outgoing<'_>) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(seal(&mut frames.send, outgoing)?)
}


pub fn hold_script() -> (Script, oneshot::Receiver<Platform>) {
    let (sender, receiver) = oneshot::channel();
    (Script::Peer(Arc::new(Mutex::new(Some(sender)))), receiver)
}


pub fn scripted_attach(calls: &Calls, script: Script) -> Box<AttachFn> {
    let attached = Arc::clone(calls);
    Box::new(move |_channel, session, reader, sink| {
        note(&attached, "attach");
        let behaviour = script.clone();
        Box::pin(async move { play(behaviour, &session, reader, sink).await })
    })
}


pub async fn play(script: Script, session: &str, reader: ShellReader, sink: ShellFrameSink) -> Result<ShellClientEnd, ChannelError> {
    match script {
        Script::Peer(handover) => {
            let sender = handover.lock().ok().and_then(|mut held| held.take());
            let frames = platform_frames_for(session).map_err(|_error| ChannelError::ShellClaim)?;
            if let Some(taker) = sender {
                let platform = Platform {
                    frames,
                    from_agent: reader,
                    to_agent: sink,
                };
                if taker.send(platform).is_err() {
                    tracing::warn!("handover receiver gone");
                }
            }
            std::future::pending::<Result<ShellClientEnd, ChannelError>>().await
        }
        Script::Finish(Ok(end)) => Ok(end),
        Script::Finish(Err(code)) => Err(ChannelError::Status(Box::new(tonic::Status::new(code, "refused")))),
        Script::TickThenFinish(end) => {
            let mut frames = platform_frames_for(session).map_err(|_error| ChannelError::ShellClaim)?;
            let tick = sealed(&mut frames, &Outgoing::Tick).map_err(|_error| ChannelError::ShellClaim)?;
            if sink.send(tick).await.is_err() {
                tracing::warn!("the session is gone");
            }
            tokio::time::sleep(std::time::Duration::from_secs(TICK_GAP_SECONDS)).await;
            drop(reader);
            Ok(end)
        }
        Script::TickAndGo(end) => {
            let mut frames = platform_frames_for(session).map_err(|_error| ChannelError::ShellClaim)?;
            let tick = sealed(&mut frames, &Outgoing::Tick).map_err(|_error| ChannelError::ShellClaim)?;
            if sink.send(tick).await.is_err() {
                tracing::warn!("the session is gone");
            }
            drop(reader);
            std::future::pending::<()>().await;
            Ok(end)
        }
        Script::BufferedThenFinish(frame) => {
            let mut frames = platform_frames_for(session).map_err(|_error| ChannelError::ShellClaim)?;
            let tick = sealed(&mut frames, &Outgoing::Tick).map_err(|_error| ChannelError::ShellClaim)?;
            if sink.send(tick).await.is_err() {
                tracing::warn!("the session is gone");
            }
            tokio::time::sleep(std::time::Duration::from_secs(TICK_GAP_SECONDS)).await;
            if sink.send(frame).await.is_err() {
                tracing::warn!("the session is gone");
            }
            drop(reader);
            Ok(ShellClientEnd::ServerClosed)
        }
        Script::Panic => std::panic::resume_unwind(Box::new("the attach task panics")),
    }
}


/// Records the key id and session id of each claim and answers with the secret the platform end of `platform_frames` holds.
pub fn claiming(calls: &Calls, log: &ClaimLog) -> Box<ClaimFn> {
    let claimed = Arc::clone(calls);
    let seen = Arc::clone(log);
    Box::new(move |_channel, key_id, session_id| {
        note(&claimed, "claim");
        if let Ok(mut held) = seen.lock() {
            held.push((key_id, session_id));
        }
        Box::pin(async {
            Ok(ClaimedShell {
                secret: new_shell_secret(fixed_fill).map_err(|_error| ChannelError::ShellClaim)?,
                tenant: TENANT.to_owned(),
                agent_id: AGENT.to_owned(),
            })
        })
    })
}


pub fn failing_claim(calls: &Calls) -> Box<ClaimFn> {
    let claimed = Arc::clone(calls);
    Box::new(move |_channel, _key_id, _session_id| {
        note(&claimed, "claim");
        Box::pin(async { Err(ChannelError::ShellClaim) })
    })
}


/// A claim whose tenant the frame grammar refuses, so the frames cannot be opened.
pub fn unopenable_claim(calls: &Calls) -> Box<ClaimFn> {
    let claimed = Arc::clone(calls);
    Box::new(move |_channel, _key_id, _session_id| {
        note(&claimed, "claim");
        Box::pin(async {
            Ok(ClaimedShell {
                secret: new_shell_secret(fixed_fill).map_err(|_error| ChannelError::ShellClaim)?,
                tenant: String::new(),
                agent_id: AGENT.to_owned(),
            })
        })
    })
}


pub struct Fakes {
    pub calls: Calls,
    pub clock: Box<ClockFn>,
    pub dial: Box<DialFn>,
    pub claim: Box<ClaimFn>,
    pub claim_log: ClaimLog,
    pub spawn: Box<SpawnFn>,
    pub attach: Box<AttachFn>,
    pub cleanup: Box<CleanupFn>,
    pub directory: TempDir,
    pub store_lock: Mutex<()>,
}


pub fn fakes_with(spawn: impl FnOnce(&Calls) -> Box<SpawnFn>, script: Script) -> Result<Fakes, Box<dyn Error>> {
    let calls = new_calls();
    let claim_log: ClaimLog = Arc::new(Mutex::new(Vec::new()));
    Ok(Fakes {
        clock: fixed_clock(NOW),
        dial: lazy_dial(&calls),
        claim: claiming(&calls, &claim_log),
        claim_log,
        spawn: spawn(&calls),
        attach: scripted_attach(&calls, script),
        cleanup: clean_cleanup(&calls),
        directory: private_tempdir()?,
        store_lock: Mutex::new(()),
        calls,
    })
}


pub fn env_of<'env>(fakes: &'env Fakes) -> Result<ShellEnv<'env>, Box<dyn Error>> {
    Ok(ShellEnv {
        agent_id: AGENT.to_owned(),
        store_directory: fakes.directory.path().to_path_buf(),
        store_owner: owner_of(fakes.directory.path())?,
        store_lock: &fakes.store_lock,
        clock: &*fakes.clock,
        dial: &*fakes.dial,
        claim: &*fakes.claim,
        spawn: &*fakes.spawn,
        attach: &*fakes.attach,
        cleanup: &*fakes.cleanup,
        bounds: PRODUCTION_BOUNDS,
    })
}


#[cfg(unix)]
pub fn private_tempdir() -> Result<TempDir, Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir()?;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))?;
    Ok(directory)
}


#[cfg(not(unix))]
pub fn private_tempdir() -> Result<TempDir, Box<dyn Error>> {
    Ok(tempfile::tempdir()?)
}


#[cfg(unix)]
pub fn write_private(path: &Path, content: &[u8]) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, content)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
    Ok(())
}


pub fn latest_size(latest: &Mutex<Option<(u16, u16)>>) -> Option<(u16, u16)> {
    latest.lock().ok().and_then(|slot| *slot)
}
