//! Live proof of the paced output: one session of the real shell account over the real spawner, `attach_shell`, gateway route and meter, driven by the actions of the command line.

#[cfg(target_os = "linux")]
#[path = "../tests/suite/rig.rs"]
mod rig;


#[cfg(target_os = "linux")]
mod pace {
    use crate::rig::{approve, start_platform, Platform, LOOPBACK_NOW};
    use agent_channel::error::ChannelError;
    use agent_channel::limits::system_now;
    use agent_channel::model::{ClaimedShell, ShellInput, ShellSinkEvent, MAX_SHELL_FRAME_OVERHEAD};
    use agent_command::model::{Action, Command, KeyClass, NONCE_LENGTH};
    use agent_command::shell_claim::new_shell_secret;
    use agent_command::shell_frame::{open, open_channel, seal, Channel as Frames, Message, Outgoing, ReceiveState, Role, SendState};
    use agent_shell::hooks::production_hooks;
    use agent_shell::model::{ShellEnv, VerifiedOpenShell, PRODUCTION_BOUNDS, SHELL_ACCOUNT};
    use agent_shell::session::{attach_fn, run_shell_session};
    use std::collections::VecDeque;
    use std::error::Error;
    use std::fs::File;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;
    use tokio::sync::mpsc;
    use tokio::time::{sleep, timeout, Instant};
    use tonic::transport::Channel;


    const SESSION: &str = "pace-session";


    const SECRET_FILL: u8 = 3;


    const LIFETIME: u64 = 300;


    const PRIVATE_DIRECTORY_MODE: u32 = 0o700;


    const CTRL_C: &[u8] = b"\x03";


    const PASTE_PART: usize = 32_768;


    const PASTE_LINE: usize = 64;


    const RESIZE_SIDES: u16 = 200;


    const TICK_EVERY_SECONDS: u64 = 10;


    const POLL_MILLIS: u64 = 5;


    const POLLS_PER_SECOND: u64 = 200;


    const TAIL_BYTES: usize = 262_144;


    const LAST_EVENTS_SECONDS: u64 = 2;


    const MAX_READS: u64 = 1 << 32;


    const USAGE: &str = "usage: shell_pace <output file> <max seconds> <idle seconds> <action>...\n\
        actions: type:<line> ctrlc wait:<seconds> expect:<text>:<seconds> paste:<bytes> resizes:<count> stop-reading read-again silent end";


    struct Shared {
        done: AtomicBool,
        paused: AtomicBool,
        tail: Mutex<Vec<u8>>,
    }


    struct Tally {
        frames: u64,
        ticks: u64,
        bytes: u64,
        wire: u64,
        largest: usize,
        window: VecDeque<Instant>,
        busiest: usize,
        end: String,
    }


    struct Typist<'run> {
        input: &'run mpsc::Sender<ShellInput>,
        send: SendState,
        ticked: Instant,
        silent: bool,
    }


    fn fixed_fill(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
        buffer.fill(SECRET_FILL);
        Ok(())
    }


    fn order(limits: (u32, u32)) -> Result<VerifiedOpenShell, Box<dyn Error>> {
        Ok(VerifiedOpenShell::try_from(Command {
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
        })?)
    }


    fn peak_memory() -> Result<String, Box<dyn Error>> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        Ok(status
            .lines()
            .find(|line| line.starts_with("VmHWM"))
            .unwrap_or("VmHWM unknown")
            .replace('\t', " "))
    }


    async fn session(channel: Channel, limits: (u32, u32), shared: &Shared) -> Result<String, Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))?;
        let hooks = production_hooks(SHELL_ACCOUNT)?;
        let env = ShellEnv {
            agent_id: "agent-1".to_owned(),
            store_directory: directory.path().to_path_buf(),
            store_owner: std::fs::metadata(directory.path())?.uid(),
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
            spawn: hooks.spawn.as_ref(),
            attach: &*attach_fn(),
            cleanup: hooks.cleanup.as_ref(),
            bounds: PRODUCTION_BOUNDS,
        };
        let outcome = run_shell_session(order(limits)?, &env).await;
        shared.done.store(true, Ordering::SeqCst);
        let ended = outcome?;
        Ok(format!("{:?}, cleanup clean: {}", ended.reason, ended.cleanup_clean))
    }


    fn count_frame(tally: &mut Tally, length: usize) {
        let now = Instant::now();
        tally.frames += 1;
        tally.bytes += length as u64;
        tally.largest = tally.largest.max(length);
        tally.window.push_back(now);
        let old = tally
            .window
            .iter()
            .take_while(|at| now.duration_since(**at) >= Duration::from_secs(1))
            .count();
        tally.window.drain(..old);
        tally.busiest = tally.busiest.max(tally.window.len());
    }


    fn note_output(shared: &Shared, bytes: &[u8]) {
        let mut tail = shared.tail.lock().unwrap_or_else(PoisonError::into_inner);
        tail.extend_from_slice(bytes);
        let excess = tail.len().saturating_sub(TAIL_BYTES);
        tail.drain(..excess);
    }


    fn on_event(
        event: ShellSinkEvent,
        receive: &mut ReceiveState,
        file: &mut File,
        tally: &mut Tally,
        shared: &Shared,
    ) -> Result<bool, Box<dyn Error>> {
        match event {
            ShellSinkEvent::Output(sealed) => {
                tally.wire += (sealed.len() + MAX_SHELL_FRAME_OVERHEAD) as u64;
                match open(receive, &sealed)? {
                    Message::Data(bytes) => {
                        count_frame(tally, bytes.len());
                        file.write_all(&bytes)?;
                        note_output(shared, &bytes);
                        Ok(false)
                    }
                    Message::End { reason, frames, bytes } => {
                        tally.end.push_str(&format!("sealed end reason={reason} frames={frames} bytes={bytes}; "));
                        Ok(false)
                    }
                    Message::Tick => {
                        tally.ticks += 1;
                        Ok(false)
                    }
                    Message::Resize { .. } => Err("a resize from the agent".into()),
                }
            }
            ShellSinkEvent::Tick => Ok(false),
            ShellSinkEvent::Ended(end) => {
                tally.end.push_str(&format!("gateway end {end:?}"));
                Ok(true)
            }
        }
    }


    async fn read_events(
        events: &mut mpsc::Receiver<ShellSinkEvent>,
        mut receive: ReceiveState,
        path: &str,
        shared: &Shared,
    ) -> Result<Tally, Box<dyn Error>> {
        let mut file = File::create(path)?;
        let mut tally = Tally {
            frames: 0,
            ticks: 0,
            bytes: 0,
            wire: 0,
            largest: 0,
            window: VecDeque::new(),
            busiest: 0,
            end: String::new(),
        };
        let mut ended = false;
        let mut reads = 0;
        while !ended && reads < MAX_READS {
            reads += 1;
            let finished = shared.done.load(Ordering::SeqCst);
            if shared.paused.load(Ordering::SeqCst) && !finished {
                sleep(Duration::from_millis(POLL_MILLIS)).await;
            } else {
                match timeout(Duration::from_secs(LAST_EVENTS_SECONDS), events.recv()).await {
                    Ok(Some(event)) => ended = on_event(event, &mut receive, &mut file, &mut tally, shared)?,
                    Ok(None) => ended = true,
                    Err(_quiet) => ended = finished,
                }
            }
        }
        Ok(tally)
    }


    async fn send(typist: &mut Typist<'_>, outgoing: &Outgoing<'_>) -> Result<(), Box<dyn Error>> {
        let sealed = seal(&mut typist.send, outgoing)?;
        typist
            .input
            .send(ShellInput::Data(sealed))
            .await
            .map_err(|_closed| "the session no longer reads".into())
    }


    async fn pause(typist: &mut Typist<'_>, shared: &Shared, polls: u64, wanted: &[u8]) -> Result<bool, Box<dyn Error>> {
        let mut found = false;
        for _turn in 0..polls {
            if !found && !shared.done.load(Ordering::SeqCst) {
                if !typist.silent && typist.ticked.elapsed() >= Duration::from_secs(TICK_EVERY_SECONDS) {
                    send(typist, &Outgoing::Tick).await?;
                    typist.ticked = Instant::now();
                }
                sleep(Duration::from_millis(POLL_MILLIS)).await;
                found = !wanted.is_empty() && {
                    let tail = shared.tail.lock().unwrap_or_else(PoisonError::into_inner);
                    tail.windows(wanted.len()).any(|part| part == wanted)
                };
            }
        }
        Ok(found)
    }


    async fn paste(typist: &mut Typist<'_>, total: usize) -> Result<(), Box<dyn Error>> {
        let text: Vec<u8> = (0..total).map(|i| if i % PASTE_LINE == PASTE_LINE - 1 { b'\n' } else { b'p' }).collect();
        for part in text.chunks(PASTE_PART) {
            send(typist, &Outgoing::Data(part)).await?;
        }
        Ok(())
    }


    async fn act(typist: &mut Typist<'_>, shared: &Shared, action: &str) -> Result<String, Box<dyn Error>> {
        let (name, value) = action.split_once(':').unwrap_or((action, ""));
        let mut note = String::new();
        match name {
            "type" => send(typist, &Outgoing::Data(format!("{value}\n").as_bytes())).await?,
            "ctrlc" => send(typist, &Outgoing::Data(CTRL_C)).await?,
            "wait" => {
                pause(typist, shared, value.parse::<u64>()? * POLLS_PER_SECOND, &[]).await?;
            }
            "expect" => {
                let (text, seconds) = value.rsplit_once(':').ok_or(USAGE)?;
                let found = pause(typist, shared, seconds.parse::<u64>()? * POLLS_PER_SECOND, text.as_bytes()).await?;
                note = format!(" found={found}");
            }
            "paste" => paste(typist, value.parse()?).await?,
            "resizes" => {
                for i in 0..value.parse::<u16>()? {
                    let side = 1 + i % RESIZE_SIDES;
                    send(typist, &Outgoing::Resize { cols: side, rows: side }).await?;
                    send(typist, &Outgoing::Tick).await?;
                }
            }
            "stop-reading" => shared.paused.store(true, Ordering::SeqCst),
            "read-again" => shared.paused.store(false, Ordering::SeqCst),
            "silent" => typist.silent = true,
            "end" => send(typist, &Outgoing::End { reason: 1 }).await?,
            _ => Err(USAGE)?,
        }
        Ok(note)
    }


    async fn drive(
        input: &mpsc::Sender<ShellInput>,
        state: SendState,
        actions: &[String],
        shared: &Shared,
        started: Instant,
    ) -> Result<(), Box<dyn Error>> {
        let mut typist = Typist {
            input,
            send: state,
            ticked: Instant::now(),
            silent: false,
        };
        send(&mut typist, &Outgoing::Tick).await?;
        for action in actions {
            let from = Instant::now();
            let shown = match act(&mut typist, shared, action).await {
                Ok(note) => note,
                Err(error) => format!(" failed: {error}"),
            };
            let (at, took, memory) = (started.elapsed().as_millis(), from.elapsed().as_millis(), peak_memory()?);
            writeln!(std::io::stdout(), "[{at} ms] {action}: {took} ms{shown} ({memory})")?;
        }
        Ok(())
    }

    pub async fn run() -> Result<(), Box<dyn Error>> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let [path, max_seconds, idle_seconds, actions @ ..] = arguments.as_slice() else {
            Err(USAGE)?
        };
        let shared = Shared {
            done: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            tail: Mutex::new(Vec::new()),
        };
        let mut platform: Platform = start_platform(Box::new(system_now)).await?;
        approve(&platform, SESSION)?;
        let Frames { send: sending, receive } = open_channel(new_shell_secret(fixed_fill)?, Role::Platform, "acme", "agent-1", SESSION)?;
        let started = Instant::now();
        let limits = (max_seconds.parse()?, idle_seconds.parse()?);
        let (outcome, tally, driven) = tokio::join!(
            async {
                let ended = session(platform.channel.clone(), limits, &shared).await;
                (ended, started.elapsed())
            },
            read_events(&mut platform.events, receive, path, &shared),
            drive(&platform.input, sending, actions, &shared, started),
        );
        driven?;
        let (ended, lasted) = outcome;
        let seen = tally?;
        let mut out = std::io::stdout();
        writeln!(out, "session: {} after {} ms", ended?, lasted.as_millis())?;
        writeln!(out, "platform: {}", seen.end)?;
        writeln!(
            out,
            "data frames={} bytes={} wire bytes at most={} largest={} ticks={} most frames in one second={} frames/s={:.1} {}",
            seen.frames,
            seen.bytes,
            seen.wire,
            seen.largest,
            seen.ticks,
            seen.busiest,
            seen.frames as f64 / lasted.as_secs_f64(),
            peak_memory()?
        )?;
        Ok(())
    }
}


#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    pace::run().await
}


#[cfg(not(target_os = "linux"))]
fn main() {}
