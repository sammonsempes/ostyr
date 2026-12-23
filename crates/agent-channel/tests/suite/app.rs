use crate::harness::{bounded, make_platform, scoped_logging};
use crate::harness::{client_paths, server_paths};
use crate::harness::{long_tempdir, TEST_VERSION};
use crate::pki::{agent_spec, write_file, AGENT_URI, PRIVATE_MODE, SERVER_NAME, WORLD_READABLE_MODE};
use crate::services::agent_verifier;
use crate::types::TestResult;
use agent_channel::agent_app::{
    dialer, dispatch_command, execute_fn, load_agent_file, record_commands, run_agent_with, run_attempts, run_streams, session_attempt,
    settle_and_join, settle_events, start_worker, AgentFile, MAX_AGENT_ATTEMPTS,
};
use agent_channel::app::{alerting_audit, append_bounded, read_bounded_line, reload_context, shared_log_audit, BoundedLine};
use agent_channel::client::deliver_events;
use agent_channel::commands::{agent_directory, command_source, paths_of, read_envelope, read_envelopes, MAX_COMMAND_FILES, MAX_ENVELOPE_FILE_BYTES};
use agent_channel::error::{AppError, ChannelError, SinkError};
use agent_channel::model::{ClientTlsPaths, Delivered, ExecuteRefusal, Executors, Identity, Sources, StreamEnd, DEFAULT_MAX_MESSAGE_BYTES};
use agent_channel::proto::EventBatch;
use agent_channel::relay::HoldDown;
use agent_channel::server_app::{bind_server, file_events, file_sources, load_server_file, run_server, run_server_with_clock, ServerFile};
use agent_channel::sink::{file_sink, load_seen, open_event_store, parse_line, store_batch, EventStore};
use agent_channel::spool::{
    append_back, append_chunks, claim_spool, count_lines, finish_spool, line_limit, load_claimed, quarantine, read_sequence, rewrite_lines,
    rewrite_lines_between, suffixed, write_sequence, SequenceState, ASIDE_SUFFIX, MAX_REJECTED_BYTES, MAX_SPOOL_BATCHES, REJECTED_SUFFIX,
    RETURN_CHUNK_BYTES, SENDING_SUFFIX,
};
use agent_channel::spool_dirs::{open_spool_dirs_with, SpoolDirs};
use agent_channel::tls::{client_config, plain_readers};
use agent_channel::types::{DialFuture, ExecuteFn, PauseFuture};
use agent_command::keys::open_keys_engine;
use agent_command::model::{Action, Command, KeyClass, PackageManager, NONCE_LENGTH};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::verify::open_verifier;
use core_audit::error::AuditError;
use core_audit::log::{genesis_log, open_file_log};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::reload::MAX_VALUE_CHARS;
use data_encoding::HEXLOWER;
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use prost::Message;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Cursor, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};


pub fn no_sync() -> io::Result<()> {
    Ok(())
}


const WORKER_QUEUE_FOR_TEST: usize = 8;


const SECOND_SEQUENCE: u64 = 2;


const COMMANDS_QUEUED: usize = 2;


const KEY_SEED: u8 = 9;


const SEED_LENGTH: usize = 32;


const KEY_ID: &str = "routine-1";


const LIFETIME: u64 = 600;


const KEY_LIFETIME: u64 = 86_400;


const TWICE: usize = 2;


const FIRST: u64 = 1;


const SECOND: u64 = 2;


const TWICE_COUNT: u64 = 2;


const SEVEN: u64 = 7;


const THIRD: usize = 3;


const THIRD_SEQUENCE: u64 = 3;


const AV_SCAN_CALLS: u32 = 3;


const WORKER_ROOM: usize = 4;


const EXECUTOR_KINDS: usize = 8;


const FOURTH_SEQUENCE: u64 = 4;


const OVERSIZED_LINE: usize = 1_048_577;


const AFTER_THIRD: usize = 4;


const LIMIT: usize = 1_048_576;


const SMALL_SERVER_LIMIT: usize = 1_024;


const BIG_LINE: usize = 2_000;


const QUARANTINE_CAP: u64 = 8;


const FOURTH: usize = 4;


const FILLER: u8 = 0;


const SHELL_MAX_SECONDS: u32 = 60;


const SHELL_IDLE_SECONDS: u32 = 30;


const AGENT_YAML: &str = "server: 127.0.0.1:1\nserver_name: x\ncertificate: c\nkey: k\nplatform_ca: p\ntenant: t\nagent_id: a\n\
keys_file: k\nstate_file: s\naudit_file: a\nspool_file: s\nsequence_file: q\nexecuted_file: e\n";


const LINE_OF_ONE_KIBIBYTE: usize = 1_023;


const THREE_CHUNKS: usize = 3;


const INVALID_UTF8: &[u8] = &[u8::MAX, u8::MAX - 1, b'\n'];


const OVERSIZE_EXTRA: usize = 1;


/// Requests per window the rate test server allows.
const SMALL_RATE: u32 = 2;


/// Seconds of the rate window of the rate test server, also the pause of the agent.
const RATE_WINDOW: u64 = 1;


/// Server handshake deadline of the rate test, the largest the settings accept.
const HANDSHAKE_SECONDS: u64 = 60;


/// First-request and request deadlines of the rate test, far beyond any run.
const FAR_SECONDS: u64 = 3600;


/// Dials of the rate test: one, then the refused one and its retry.
const EXPECTED_DIALS: u32 = 3;


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("injected"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct FlushFailing;


impl Write for FlushFailing {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("injected"))
    }
}


pub fn failing_sync() -> io::Result<()> {
    Err(io::Error::other("injected"))
}


#[derive(Default)]
struct FlakyWriter {
    failed: bool,
    written: Vec<u8>,
}


impl Write for FlakyWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.failed {
            self.written.extend_from_slice(buffer);
            Ok(buffer.len())
        } else {
            self.failed = true;
            Err(io::Error::other("injected"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub struct Fixture {
    pub server: ServerFile,
    pub agent: AgentFile,
}


fn epoch_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


fn signed(sequence: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let command = Command {
        key_id: KEY_ID.to_owned(),
        key_class: KeyClass::Routine,
        agent_id: "agent-1".to_owned(),
        tenant: "acme".to_owned(),
        issued_at: epoch_seconds(),
        expires_at: epoch_seconds() + LIFETIME,
        sequence,
        nonce: [1; NONCE_LENGTH],
        action: Action::Ping,
    };
    let signer = memory_signer(SigningKey::from_bytes(&[KEY_SEED; SEED_LENGTH]));
    Ok(sign_command(&command, KEY_ID, signer.as_ref())?)
}


pub fn fixture(dir: &Path) -> Result<Fixture, Box<dyn std::error::Error>> {
    let platform = make_platform()?;
    let server_tls = server_paths(dir, &platform)?;
    let agent_tls = client_paths(dir, "agent", &platform, &platform.agent_ca, &agent_spec(&[AGENT_URI]))?;
    let public = HEXLOWER.encode(&SigningKey::from_bytes(&[KEY_SEED; SEED_LENGTH]).verifying_key().to_bytes());
    let keys = write_file(
        dir,
        "keys.yaml",
        &format!(
            "keys:\n  - id: {KEY_ID}\n    class: routine\n    public_key: {public}\n    not_before: {}\n    not_after: {}\n",
            epoch_seconds() - LIFETIME,
            epoch_seconds() + KEY_LIFETIME
        ),
        WORLD_READABLE_MODE,
    )?;
    let commands_dir = dir.join("commands");
    let agent_commands = commands_dir.join("acme@agent-1");
    fs::create_dir_all(&agent_commands)?;
    fs::write(agent_commands.join("1-valid"), signed(1)?)?;
    fs::write(agent_commands.join("2-junk"), b"junk")?;
    let spool = write_file(dir, "spool.txt", "{\"event\":1}\n{\"event\":2}\n", PRIVATE_MODE)?;
    write_file(dir, "agent-state.json", "routine 0 sensitive 0\n", PRIVATE_MODE)?;
    Ok(Fixture {
        server: ServerFile {
            listen: "127.0.0.1:0".to_owned(),
            relay_listen: None,
            certificate: server_tls.certificate,
            key: server_tls.key,
            agent_ca: server_tls.agent_ca,
            device_ca: None,
            revocation_file: write_file(dir, "revoked.yaml", "revoked_serials: []\n", WORLD_READABLE_MODE)?,
            settings_file: write_file(dir, "settings.yaml", "{}\n", WORLD_READABLE_MODE)?,
            audit_file: dir.join("server-audit.log"),
            events_file: dir.join("events.log"),
            commands_dir,
        },
        agent: AgentFile {
            server: "127.0.0.1:1".to_owned(),
            server_name: SERVER_NAME.to_owned(),
            relays: Vec::new(),
            certificate: agent_tls.certificate,
            key: agent_tls.key,
            platform_ca: agent_tls.platform_ca,
            tenant: "acme".to_owned(),
            agent_id: "agent-1".to_owned(),
            keys_file: keys,
            state_file: dir.join("agent-state.json"),
            audit_file: dir.join("agent-audit.log"),
            spool_file: spool,
            sequence_file: dir.join("agent-sequence"),
            executed_file: dir.join("executed.log"),
        },
    })
}


async fn no_pause(_delay: Duration) {}


fn identity() -> Identity {
    Identity {
        tenant: "acme".to_owned(),
        agent_id: "agent-1".to_owned(),
    }
}


fn batch(sequence: u64) -> EventBatch {
    EventBatch {
        sequence,
        ecs_json: b"{}".to_vec(),
        ..EventBatch::default()
    }
}


fn entry() -> NewEntry {
    NewEntry {
        timestamp: time::OffsetDateTime::UNIX_EPOCH,
        actor: Actor {
            kind: ActorKind::System,
            id: "test".to_owned(),
        },
        tenant: "acme".to_owned(),
        module: "test".to_owned(),
        action: "config.reload".to_owned(),
        target: "x".to_owned(),
        outcome: Outcome::Success,
        request_id: "r".to_owned(),
        justification: None,
        parameters: Default::default(),
    }
}


pub fn command(sequence: u64) -> Command {
    Command {
        key_id: KEY_ID.to_owned(),
        key_class: KeyClass::Routine,
        agent_id: "agent-1".to_owned(),
        tenant: "acme".to_owned(),
        issued_at: 0,
        expires_at: 1,
        sequence,
        nonce: [0; NONCE_LENGTH],
        action: Action::Ping,
    }
}


pub fn accept_any_acl(_directory: &std::fs::File, _shown: &Path) -> Result<(), sys_windows::types::DirAclError> {
    Ok(())
}


async fn run_once(agent: &AgentFile) -> Result<agent_channel::agent_app::AgentOutcome, Box<dyn std::error::Error>> {
    let dirs = open_spool_dirs_with(agent, accept_any_acl)?;
    run_with(agent, &dirs).await
}


fn accept_command(_command: Command) -> Result<(), ExecuteRefusal> {
    Ok(())
}


fn accepting_pings() -> Executors<'static> {
    Executors {
        ping: Some(&accept_command),
        version: TEST_VERSION,
        ..Executors::default()
    }
}


async fn run_with(agent: &AgentFile, dirs: &SpoolDirs) -> Result<agent_channel::agent_app::AgentOutcome, Box<dyn std::error::Error>> {
    run_with_memory(agent, dirs, &std::sync::Arc::default()).await
}


async fn run_with_memory(
    agent: &AgentFile,
    dirs: &SpoolDirs,
    memory: &std::sync::Arc<agent_channel::agent_app::ResetMemory>,
) -> Result<agent_channel::agent_app::AgentOutcome, Box<dyn std::error::Error>> {
    Ok(bounded(run_agent_with(
        agent,
        dirs,
        &|delay| Box::pin(no_pause(delay)),
        &accepting_pings(),
        &HoldDown::default(),
        memory,
        &plain_readers(),
    ))
    .await??)
}


#[tokio::test]
async fn a_batch_lands_once_a_resent_batch_is_deduplicated_and_a_command_reaches_the_worker() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let first = run_once(&agent).await?;
    assert_eq!(first.acknowledged, vec![FIRST, SECOND]);
    assert_eq!((first.run.accepted, first.run.refused, first.executed), (1, 1, 1));
    assert!(!agent.spool_file.exists());
    fs::write(&agent.spool_file, "NEW-A\nNEW-B\n")?;
    let second = run_once(&agent).await?;
    assert_eq!(second.acknowledged, vec![THIRD_SEQUENCE, FOURTH_SEQUENCE]);
    assert_eq!((second.run.accepted, second.run.refused, second.executed), (0, TWICE_COUNT, 0));
    assert_eq!(fs::read_to_string(&server.events_file)?.lines().count(), TWICE * TWICE);
    assert!(fs::read_to_string(&agent.executed_file)?.contains("acme agent-1 1 Ping"));
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    let reopened = open_event_store(&server.events_file)?;
    assert_eq!(reopened.seen.len(), TWICE * TWICE);
    Ok(())
}


#[tokio::test]
async fn an_agent_started_without_its_state_file_refuses_a_command_issued_before_its_start() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    fs::remove_file(&agent.state_file)?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let first = run_once(&agent).await?;
    assert_eq!((first.run.accepted, first.run.refused, first.executed), (0, TWICE_COUNT, 0));
    assert!(!agent.state_file.exists());
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    Ok(())
}


#[tokio::test]
async fn two_cycles_share_one_memory_and_the_second_refuses_the_resent_command_after_the_state_is_deleted() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let memory = std::sync::Arc::new(agent_channel::agent_app::ResetMemory::default());
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let first = run_with_memory(&agent, &dirs, &memory).await?;
    assert_eq!((first.run.accepted, first.run.refused, first.executed), (1, 1, 1));
    let remembered = {
        let state = memory.inner.lock().map_err(|_| "poisoned")?;
        (state.first_open, state.accepted_max)
    };
    assert!(remembered.0.is_some() && remembered.1.is_some());
    fs::remove_file(&agent.state_file)?;
    let second = run_with_memory(&agent, &dirs, &memory).await?;
    assert_eq!((second.run.accepted, second.run.refused, second.executed), (0, TWICE_COUNT, 0));
    let kept = {
        let state = memory.inner.lock().map_err(|_| "poisoned")?;
        (state.first_open, state.accepted_max)
    };
    assert_eq!(kept, remembered);
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    Ok(())
}


#[tokio::test]
async fn a_restart_request_ends_the_run_without_failure_and_keeps_the_spool() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let restart = tokio::sync::Notify::new();
    restart.notify_one();
    let executors = Executors {
        restart: Some(&restart),
        version: TEST_VERSION,
        ..Executors::default()
    };
    let dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let outcome = bounded(run_agent_with(
        &agent,
        &dirs,
        &|delay| Box::pin(no_pause(delay)),
        &executors,
        &HoldDown::default(),
        &std::sync::Arc::default(),
        &plain_readers(),
    ))
    .await??;
    assert_eq!((outcome.run.accepted, outcome.run.refused, outcome.event_failures), (0, 0, 1));
    assert!(suffixed(&agent.spool_file, SENDING_SUFFIX).exists());
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    Ok(())
}


#[tokio::test]
async fn without_a_notify_a_restart_never_comes() -> TestResult {
    let pending = agent_channel::agent_app::restart_requested(None);
    assert!(tokio::time::timeout(std::time::Duration::ZERO, pending).await.is_err());
    Ok(())
}


#[tokio::test]
async fn a_restarted_server_still_deduplicates() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    let mut lines = 0;
    for _round in 0..TWICE {
        let listener = bind_server(&server).await?;
        agent.server = listener.local_addr()?.to_string();
        let (stop, stopped) = oneshot::channel::<()>();
        let handle = tokio::spawn(run_server(
            server.clone(),
            listener,
            None,
            Box::pin(async move {
                if let Err(error) = stopped.await {
                    tracing::warn!(%error, "stop sender dropped");
                }
            }),
            file_sources(&server)?,
            None,
        ));
        run_once(&agent).await?;
        stop.send(()).map_err(|()| "server already stopped")?;
        bounded(handle).await???;
        lines = fs::read_to_string(&server.events_file)?.lines().count();
    }
    assert_eq!(lines, TWICE);
    Ok(())
}


#[tokio::test]
async fn the_server_refuses_bad_files() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, .. } = fixture(dir.path())?;
    assert!(load_server_file(&dir.path().join("missing.yaml")).is_err());
    let unknown = ServerFile {
        listen: "not-an-address".to_owned(),
        relay_listen: None,
        ..server.clone()
    };
    assert!(bind_server(&unknown).await.is_err());
    let corrupt = ServerFile {
        events_file: write_file(dir.path(), "corrupt.log", "garbage\n", PRIVATE_MODE)?,
        ..server.clone()
    };
    assert!(matches!(file_events(&corrupt), Err(AppError::Sink(SinkError::Corrupt { line: 1 }))));
    let text = format!(
        "listen: 127.0.0.1:0\ncertificate: {0}\nkey: {0}\nagent_ca: {0}\nrevocation_file: {0}\nsettings_file: {0}\naudit_file: {0}\nevents_file: {0}\ncommands_dir: {0}\n",
        dir.path().display()
    );
    let file = write_file(dir.path(), "server.yaml", &text, PRIVATE_MODE)?;
    assert_eq!(load_server_file(&file)?.listen, "127.0.0.1:0");
    Ok(())
}


#[tokio::test]
async fn the_agent_refuses_bad_files_and_addresses() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { agent, .. } = fixture(dir.path())?;
    let bad_address = AgentFile {
        server: "nowhere".to_owned(),
        ..agent.clone()
    };
    assert!(matches!(run_once(&bad_address).await, Err(error) if error.to_string().contains("endpoint 0 is refused")));
    let gone = dir.path().join("gone").join("file");
    let seq_dir = dir.path().join("seq-dir");
    fs::create_dir(&seq_dir)?;
    fs::write(&agent.spool_file, "")?;
    let good_dirs = open_spool_dirs_with(&agent, accept_any_acl)?;
    let broken = [
        AgentFile {
            certificate: gone.clone(),
            ..agent.clone()
        },
        AgentFile {
            sequence_file: seq_dir,
            ..agent.clone()
        },
        AgentFile {
            audit_file: gone.clone(),
            ..agent.clone()
        },
        AgentFile {
            keys_file: gone.clone(),
            ..agent.clone()
        },
        AgentFile {
            executed_file: gone.clone(),
            ..agent.clone()
        },
        AgentFile {
            state_file: gone.clone(),
            ..agent.clone()
        },
    ];
    let corrupt = write_file(dir.path(), "corrupt-state.json", "not json", PRIVATE_MODE)?;
    let every_broken = [
        broken.to_vec(),
        vec![AgentFile {
            state_file: corrupt,
            ..agent.clone()
        }],
    ]
    .concat();
    for file in &every_broken {
        assert!(run_with(file, &good_dirs).await.is_err());
    }
    assert!(load_agent_file(&dir.path().join("missing.yaml")).is_err());
    let file = write_file(dir.path(), "agent.yaml", AGENT_YAML, PRIVATE_MODE)?;
    assert_eq!(load_agent_file(&file)?.agent_id, "a");
    Ok(())
}


#[tokio::test]
async fn an_unreachable_server_exhausts_the_attempts() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { mut agent, .. } = fixture(dir.path())?;
    fs::write(&agent.spool_file, "")?;
    let reserved = tokio::net::TcpSocket::new_v4()?;
    reserved.bind("127.0.0.1:0".parse()?)?;
    agent.server = reserved.local_addr()?.to_string();
    let outcome = run_once(&agent).await;
    assert!(matches!(outcome, Err(error) if error.to_string().contains("abandoned")));
    fs::write(&agent.spool_file, "{\"event\":1}\n")?;
    assert!(run_once(&agent).await.is_err());
    Ok(())
}


#[tokio::test]
async fn a_timed_out_call_is_a_failed_attempt() -> TestResult {
    let _logging = scoped_logging();
    let calls = AtomicU32::new(0);
    let pauses = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&pauses);
    let pause = move |_delay: Duration| {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {}) as agent_channel::types::PauseFuture
    };
    let output = run_attempts(
        || {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if call == 0 {
                    Err(ChannelError::CallTimedOut { seconds: 1 })
                } else {
                    Ok(call)
                }
            }
        },
        &pause,
    )
    .await?;
    assert_eq!((output, pauses.load(Ordering::SeqCst)), (1, 1));
    let exhausted = run_attempts(|| async { Err::<(), _>(ChannelError::CallTimedOut { seconds: 1 }) }, &pause).await;
    assert!(matches!(
        exhausted,
        Err(AppError::AttemptsExhausted {
            attempts: MAX_AGENT_ATTEMPTS,
            rate_refused: false,
            last: Some(_)
        })
    ));
    Ok(())
}


#[tokio::test]
async fn the_worker_records_and_the_executor_returns_at_once() -> TestResult {
    let _logging = scoped_logging();
    let (sender, receiver) = mpsc::channel(1);
    let execute = execute_fn(sender);
    assert_eq!(execute(command(FIRST)), Ok(()));
    assert_eq!(execute(command(SECOND)), Err(ExecuteRefusal::Busy));
    drop(execute);
    let mut recorded = FlakyWriter::default();
    assert_eq!(record_commands(receiver, &mut recorded).await, 0);
    let (flaky_sender, flaky_receiver) = mpsc::channel(TWICE);
    flaky_sender.send(command(FIRST)).await?;
    flaky_sender.send(command(SECOND)).await?;
    drop(flaky_sender);
    let mut flaky = FlakyWriter::default();
    assert_eq!(record_commands(flaky_receiver, &mut flaky).await, 1);
    assert_eq!(String::from_utf8(flaky.written)?, "acme agent-1 2 Ping\n");
    Ok(())
}


#[tokio::test]
async fn the_sink_deduplicates_and_survives_failures() -> TestResult {
    let _logging = scoped_logging();
    let store = Mutex::new(EventStore {
        writer: Box::new(Vec::new()),
        sync: Box::new(no_sync),
        seen: HashSet::new(),
    });
    assert!(store_batch(&store, identity(), &batch(1))?);
    assert!(!store_batch(&store, identity(), &batch(1))?);
    assert!(store_batch(&store, identity(), &batch(SECOND))?);
    let failing = Arc::new(Mutex::new(EventStore {
        writer: Box::new(FailingWriter),
        sync: Box::new(no_sync),
        seen: HashSet::new(),
    }));
    let sink = file_sink(Arc::clone(&failing));
    assert!(sink(identity(), batch(1)).await.is_err());
    let working = Arc::new(Mutex::new(EventStore {
        writer: Box::new(Vec::new()),
        sync: Box::new(no_sync),
        seen: HashSet::new(),
    }));
    let good = file_sink(working);
    good(identity(), batch(1)).await.map_err(|error| error.to_string())?;
    Ok(())
}


#[test]
fn a_failed_flush_or_sync_is_not_acknowledged() -> TestResult {
    let _logging = scoped_logging();
    let flushing = Mutex::new(EventStore {
        writer: Box::new(FlushFailing),
        sync: Box::new(no_sync),
        seen: HashSet::new(),
    });
    assert!(store_batch(&flushing, identity(), &batch(1)).is_err());
    let syncing = Mutex::new(EventStore {
        writer: Box::new(Vec::new()),
        sync: Box::new(failing_sync),
        seen: HashSet::new(),
    });
    assert!(store_batch(&syncing, identity(), &batch(1)).is_err());
    Ok(())
}


#[test]
fn event_lines_are_parsed_strictly() -> TestResult {
    assert_eq!(parse_line("acme agent-1 7 7b7d", 1)?, (identity(), SEVEN));
    assert!(matches!(parse_line("acme", THIRD), Err(SinkError::Corrupt { line: THIRD })));
    assert!(matches!(
        parse_line("acme agent-1 x 00", FOURTH),
        Err(SinkError::Corrupt { line: FOURTH })
    ));
    assert_eq!(load_seen(&mut Cursor::new("acme agent-1 1 00\nacme agent-1 1 00\n"))?.len(), 1);
    Ok(())
}


#[test]
fn the_events_file_must_open() -> TestResult {
    let dir = long_tempdir()?;
    assert!(matches!(
        open_event_store(&dir.path().join("missing").join("events.log")),
        Err(SinkError::Open { .. })
    ));
    let invalid = dir.path().join("invalid.log");
    fs::write(&invalid, INVALID_UTF8)?;
    assert!(matches!(open_event_store(&invalid), Err(SinkError::Io(_))));
    Ok(())
}


#[tokio::test]
async fn the_command_source_reads_a_bounded_directory() -> TestResult {
    let dir = long_tempdir()?;
    let agent_dir = agent_directory(dir.path(), &identity());
    assert_eq!(agent_dir.file_name().and_then(|name| name.to_str()), Some("acme@agent-1"));
    fs::create_dir_all(&agent_dir)?;
    (0..=MAX_COMMAND_FILES).try_for_each(|index| fs::write(agent_dir.join(format!("{index:03}")), b"x"))?;
    let source = command_source(dir.path().to_path_buf());
    assert_eq!(source(identity()).collect::<Vec<_>>().await.len(), MAX_COMMAND_FILES);
    let other = Identity {
        tenant: "acme".to_owned(),
        agent_id: "agent-2".to_owned(),
    };
    assert!(source(other).collect::<Vec<_>>().await.is_empty());
    let big = dir.path().join("big");
    fs::write(&big, vec![FILLER; usize::try_from(MAX_ENVELOPE_FILE_BYTES)? + OVERSIZE_EXTRA])?;
    assert!(read_envelope(&big).is_err());
    assert!(paths_of(std::iter::once(Err(io::Error::other("injected")))).is_err());
    let oversized_dir = dir.path().join("oversized");
    fs::create_dir_all(&oversized_dir)?;
    fs::write(
        oversized_dir.join("a"),
        vec![FILLER; usize::try_from(MAX_ENVELOPE_FILE_BYTES)? + OVERSIZE_EXTRA],
    )?;
    assert!(read_envelopes(&oversized_dir).is_err());
    Ok(())
}


#[test]
fn a_failed_audit_append_is_passed_on_as_an_alert() -> TestResult {
    let _logging = scoped_logging();
    let failing = alerting_audit(Box::new(|_entry| Err(AuditError::LogPoisoned)));
    assert!(failing(entry()).is_err());
    let log = Arc::new(genesis_log(io::sink()));
    let working = alerting_audit(Box::new(move |new_entry| core_audit::log::append(&log, new_entry)));
    assert!(working(entry()).is_ok());
    let dir = long_tempdir()?;
    let file_log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    assert!(shared_log_audit(&file_log)(entry()).is_ok());
    let context = reload_context(Path::new("x.yaml"), "module", "tenant", "request");
    assert_eq!((context.target.as_str(), context.module.as_str()), ("x.yaml", "module"));
    Ok(())
}


const OMITTED_FOR_TEST: usize = 88;


const SILENT_FOR_TEST: u64 = 42;


#[test]
fn undeclared_parameters_are_redacted_and_long_values_cut() -> TestResult {
    let log = genesis_log(io::sink());
    let mut with_parameters = entry();
    with_parameters.parameters = [
        ("result".to_owned(), "applied".to_owned()),
        ("reason".to_owned(), "r".repeat(MAX_VALUE_CHARS + OMITTED_FOR_TEST)),
        ("password".to_owned(), "hunter2".to_owned()),
    ]
    .into();
    let record = append_bounded(&log, with_parameters)?;
    let get = |key: &str| record.parameters.get(key).map(String::as_str);
    assert_eq!(get("result"), Some("applied"));
    assert_eq!(get("password"), Some("[REDACTED]"));
    let marker = format!("[value truncated, {OMITTED_FOR_TEST} characters omitted]");
    assert!(get("reason").is_some_and(|reason| reason.ends_with(&marker)));
    Ok(())
}


#[test]
fn a_presence_entry_keeps_silent_seconds() -> TestResult {
    let log = genesis_log(io::sink());
    let identity = identity();
    let record = append_bounded(
        &log,
        agent_channel::presence::presence_entry(&identity, "agent.silent", Outcome::Failure, SILENT_FOR_TEST),
    )?;
    assert_eq!(record.parameters.get("silent_seconds").map(String::as_str), Some("42"));
    Ok(())
}


#[tokio::test]
async fn a_failed_heartbeat_fails_the_session_attempt() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let reserved = tokio::net::TcpSocket::new_v4()?;
    reserved.bind("127.0.0.1:0".parse()?)?;
    let address = reserved.local_addr()?;
    let channel = tonic::transport::Endpoint::from_static(agent_channel::model::PLACEHOLDER_ENDPOINT).connect_with_connector_lazy(tower::service_fn(
        move |_uri: http::Uri| async move { tokio::net::TcpStream::connect(address).await.map(hyper_util::rt::TokioIo::new) },
    ));
    let dial: Box<agent_channel::types::DialFn> = Box::new(move || {
        let ready = channel.clone();
        Box::pin(async move { Ok(ready) })
    });
    let verifier = agent_verifier(dir.path())?;
    let execute = execute_fn(mpsc::channel(1).0);
    let outcome = bounded(session_attempt(dial.as_ref(), &verifier, execute.as_ref(), TEST_VERSION)).await?;
    assert!(outcome.is_err());
    Ok(())
}


fn spool_agent(dir: &Path) -> Result<AgentFile, Box<dyn std::error::Error>> {
    Ok(AgentFile {
        spool_file: dir.join("spool"),
        sequence_file: dir.join("sequence"),
        ..load_agent_file(&write_file(dir, "agent.yaml", AGENT_YAML, PRIVATE_MODE)?)?
    })
}


fn sequences(agent: &AgentFile) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    Ok(claim_spool(agent)?.batches.iter().map(|batch| batch.sequence).collect())
}


#[test]
fn a_changed_spool_gets_new_sequences_and_a_crashed_claim_keeps_its_own() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = spool_agent(dir.path())?;
    assert!(claim_spool(&agent)?.batches.is_empty());
    fs::write(&agent.spool_file, "a\nb\n")?;
    let first = claim_spool(&agent)?;
    assert_eq!(
        first.batches.iter().map(|batch| batch.ecs_json.clone()).collect::<Vec<_>>(),
        vec![b"a".to_vec(), b"b".to_vec()]
    );
    assert_eq!(sequences(&agent)?, vec![FIRST, SECOND]);
    assert!(finish_spool(&first, &[FIRST]).is_ok());
    assert!(first.sending.exists());
    assert!(finish_spool(&first, &[FIRST, SECOND]).is_ok());
    assert!(!first.sending.exists());
    assert!(finish_spool(&first, &[FIRST, SECOND]).is_ok());
    fs::write(&agent.spool_file, "c\n")?;
    assert_eq!(sequences(&agent)?, vec![THIRD_SEQUENCE]);
    assert_eq!(
        read_sequence(&agent.sequence_file)?,
        SequenceState {
            used: THIRD_SEQUENCE,
            count: 1
        }
    );
    Ok(())
}


#[test]
fn lines_that_raced_the_claim_or_exceed_the_cap_return_to_the_spool() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = spool_agent(dir.path())?;
    let sending = suffixed(&agent.spool_file, SENDING_SUFFIX);
    fs::write(&sending, "a\nb\nc\n")?;
    write_sequence(&agent.sequence_file, SequenceState { used: SECOND, count: SECOND })?;
    assert_eq!(sequences(&agent)?, vec![FIRST, SECOND]);
    assert_eq!(fs::read_to_string(&agent.spool_file)?, "c\n");
    let many = "x\n".repeat(MAX_SPOOL_BATCHES + TWICE);
    fs::write(&agent.spool_file, many)?;
    fs::remove_file(&sending)?;
    assert_eq!(count_lines(&agent.spool_file, LIMIT)?, u64::try_from(MAX_SPOOL_BATCHES)?);
    assert_eq!(claim_spool(&agent)?.batches.len(), MAX_SPOOL_BATCHES);
    assert_eq!(fs::read_to_string(&agent.spool_file)?, "x\nx\n");
    assert_eq!(
        load_claimed(&fs::File::open(&sending)?, &agent.spool_file, u64::MAX, LIMIT)?.0.len(),
        MAX_SPOOL_BATCHES
    );
    assert_eq!(fs::read_to_string(&agent.spool_file)?.lines().count(), TWICE);
    append_back(std::iter::empty(), &dir.path().join("none"))?;
    assert!(!dir.path().join("none").exists());
    assert!(append_back(std::iter::once(Err(io::Error::other("injected"))), &dir.path().join("failed")).is_err());
    assert!(append_back(std::iter::once(Ok(String::new())), &dir.path().join("gone").join("spool")).is_err());
    Ok(())
}


#[test]
fn an_oversized_spool_line_is_refused_and_counted_not_buffered() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = spool_agent(dir.path())?;
    let huge = "y".repeat(OVERSIZED_LINE);
    fs::write(&agent.spool_file, format!("a\n{huge}\nb\n{huge}"))?;
    assert_eq!(sequences(&agent)?, vec![FIRST, SECOND]);
    fs::write(dir.path().join("invalid"), INVALID_UTF8)?;
    assert_eq!(count_lines(&dir.path().join("invalid"), LIMIT)?, 0);
    assert!(count_lines(&dir.path().join("missing"), LIMIT).is_err());
    assert!(load_claimed(&fs::File::open(dir.path().join("invalid"))?, &agent.spool_file, 1, LIMIT)?
        .0
        .is_empty());
    Ok(())
}


#[test]
fn the_bounded_reader_cuts_at_the_limit() -> TestResult {
    let mut input = Cursor::new(b"abc\nabcd\nabcde\nxyz".to_vec());
    assert_eq!(read_bounded_line(&mut input, THIRD)?, Some(BoundedLine::Text("abc".to_owned())));
    assert_eq!(
        read_bounded_line(&mut input, THIRD)?,
        Some(BoundedLine::Oversized { bytes: AFTER_THIRD + 1 })
    );
    assert_eq!(
        read_bounded_line(&mut input, THIRD)?,
        Some(BoundedLine::Oversized { bytes: AFTER_THIRD + TWICE })
    );
    assert_eq!(read_bounded_line(&mut input, THIRD)?, Some(BoundedLine::Text("xyz".to_owned())));
    assert_eq!(read_bounded_line(&mut input, THIRD)?, None);
    let mut exact = Cursor::new(b"abcd".to_vec());
    assert_eq!(read_bounded_line(&mut exact, THIRD)?, Some(BoundedLine::Oversized { bytes: THIRD + 1 }));
    Ok(())
}


#[test]
fn the_sequence_file_must_hold_two_numbers() -> TestResult {
    let dir = long_tempdir()?;
    let path = dir.path().join("sequence");
    assert_eq!(read_sequence(&path)?, SequenceState::default());
    for text in ["", "1", "1 x", "1 2 3"] {
        fs::write(&path, text)?;
        assert!(matches!(read_sequence(&path), Err(AppError::Sequence(_))));
    }
    assert!(matches!(read_sequence(dir.path()), Err(AppError::Io(_))));
    assert!(write_sequence(&dir.path().join("gone").join("sequence"), SequenceState::default()).is_err());
    Ok(())
}


#[test]
fn an_oversized_event_line_refuses_the_events_file() -> TestResult {
    let _logging = scoped_logging();
    let huge = "z".repeat(agent_channel::sink::MAX_EVENT_LINE_BYTES + THIRD);
    assert!(matches!(load_seen(&mut Cursor::new(huge.clone())), Err(SinkError::Corrupt { line: 1 })));
    let dir = long_tempdir()?;
    let path = dir.path().join("events.log");
    fs::write(&path, huge)?;
    assert!(matches!(open_event_store(&path), Err(SinkError::Corrupt { line: 1 })));
    Ok(())
}


#[test]
fn lines_returned_to_the_spool_are_returned_once_across_unfinished_runs() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = spool_agent(dir.path())?;
    fs::write(&agent.spool_file, "x\n".repeat(MAX_SPOOL_BATCHES) + "EXTRA\n")?;
    assert_eq!(claim_spool(&agent)?.batches.len(), MAX_SPOOL_BATCHES);
    assert_eq!(fs::read_to_string(&agent.spool_file)?, "EXTRA\n");
    assert_eq!(claim_spool(&agent)?.batches.len(), MAX_SPOOL_BATCHES);
    assert_eq!(claim_spool(&agent)?.batches.len(), MAX_SPOOL_BATCHES);
    assert_eq!(fs::read_to_string(&agent.spool_file)?, "EXTRA\n");
    Ok(())
}


#[test]
fn a_claimed_file_that_grew_after_it_was_read_is_kept() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = spool_agent(dir.path())?;
    fs::write(&agent.spool_file, "a\n")?;
    let claimed = claim_spool(&agent)?;
    let mut stale = fs::OpenOptions::new().append(true).open(&claimed.sending)?;
    writeln!(stale, "late")?;
    assert!(finish_spool(&claimed, &[FIRST]).is_ok());
    assert!(claimed.sending.exists());
    Ok(())
}


#[test]
fn a_spool_line_is_bounded_so_its_encoded_batch_fits_the_message_limit() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = spool_agent(dir.path())?;
    let bound = line_limit(&agent);
    let exact = "e".repeat(bound);
    let over = "o".repeat(bound + 1);
    fs::write(&agent.spool_file, format!("a\n{exact}\n{over}\nb\n"))?;
    let claimed = claim_spool(&agent)?;
    assert_eq!(
        claimed.batches.iter().map(|batch| batch.sequence).collect::<Vec<_>>(),
        vec![FIRST, SECOND, THIRD_SEQUENCE]
    );
    let encoded = |text: &str| EventBatch {
        sequence: u64::MAX,
        ecs_json: text.as_bytes().to_vec(),
        tenant: agent.tenant.clone(),
        agent_id: agent.agent_id.clone(),
    };
    assert!(encoded(&exact).encoded_len() <= DEFAULT_MAX_MESSAGE_BYTES);
    assert!(encoded(&over).encoded_len() > DEFAULT_MAX_MESSAGE_BYTES);
    assert_eq!(claimed.batches.get(1).map(|batch| batch.ecs_json.len()), Some(bound));
    Ok(())
}


#[test]
fn a_sequence_at_the_maximum_is_refused_not_wrapped() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let agent = spool_agent(dir.path())?;
    write_sequence(&agent.sequence_file, SequenceState { used: u64::MAX, count: 0 })?;
    assert!(matches!(claim_spool(&agent), Err(AppError::SequenceOverflow(_))));
    fs::write(&agent.spool_file, "a\n")?;
    assert!(matches!(claim_spool(&agent), Err(AppError::SequenceOverflow(_))));
    assert!(agent.spool_file.exists());
    write_sequence(&agent.sequence_file, SequenceState { used: u64::MAX, count: 1 })?;
    fs::write(suffixed(&agent.spool_file, SENDING_SUFFIX), "a\n")?;
    assert_eq!(sequences(&agent)?, vec![u64::MAX]);
    Ok(())
}


#[test]
fn a_late_write_to_the_claimed_file_stops_its_rewrite() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let path = dir.path().join("sending");
    fs::write(&path, "a\nb\n")?;
    let length = fs::metadata(&path)?.len();
    assert!(rewrite_lines(&path, &["a".to_owned()], length)?);
    assert_eq!(fs::read_to_string(&path)?, "a\n");
    fs::write(&path, "a\nlate\n")?;
    assert!(!rewrite_lines(&path, &["a".to_owned()], length)?);
    assert_eq!(fs::read_to_string(&path)?, "a\nlate\n");
    assert!(!suffixed(&path, ".tmp").exists());
    assert!(rewrite_lines(&dir.path().join("gone").join("sending"), &[], 0).is_err());
    assert!(rewrite_lines(&dir.path().join("missing"), &[], 0).is_err());
    Ok(())
}


#[test]
fn a_write_between_the_check_and_the_rename_is_detected_and_kept() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let path = dir.path().join("sending");
    fs::write(&path, "a\nb\n")?;
    let length = fs::metadata(&path)?.len();
    let target = path.clone();
    let late = move || {
        if let Err(error) = fs::OpenOptions::new()
            .append(true)
            .open(&target)
            .and_then(|mut file| file.write_all(b"late\n"))
        {
            tracing::warn!(%error, "test write failed");
        }
    };
    assert!(!rewrite_lines_between(&path, &["a".to_owned()], length, late)?);
    assert_eq!(fs::read_to_string(&path)?, "a\nb\nlate\n");
    assert!(!suffixed(&path, ASIDE_SUFFIX).exists());
    fs::write(&path, "a\nb\n")?;
    fs::write(suffixed(&path, ASIDE_SUFFIX), "stale")?;
    assert!(rewrite_lines(&path, &["a".to_owned()], length)?);
    assert_eq!(fs::read_to_string(&path)?, "a\n");
    fs::create_dir(suffixed(&path, ASIDE_SUFFIX))?;
    assert!(rewrite_lines(&path, &["a".to_owned()], TWICE_COUNT).is_err());
    Ok(())
}


#[test]
fn the_quarantine_keeps_refused_batches_within_its_size_cap() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let path = dir.path().join("spool.rejected");
    let refused = |text: &str| EventBatch {
        ecs_json: text.as_bytes().to_vec(),
        ..EventBatch::default()
    };
    assert_eq!(quarantine(&path, &[], MAX_REJECTED_BYTES)?, 0);
    assert!(!path.exists());
    assert_eq!(quarantine(&path, &[refused("aaa")], MAX_REJECTED_BYTES)?, 0);
    assert_eq!(quarantine(&path, &[refused("bbb")], MAX_REJECTED_BYTES)?, 0);
    assert_eq!(fs::read_to_string(&path)?, "aaa\nbbb\n");
    assert_eq!(quarantine(&path, &[refused("ccc")], QUARANTINE_CAP)?, 1);
    assert_eq!(fs::read_to_string(&path)?, "bbb\nccc\n");
    let invalid = EventBatch {
        ecs_json: INVALID_UTF8.to_vec(),
        ..EventBatch::default()
    };
    assert!(quarantine(&path, &[invalid], MAX_REJECTED_BYTES).is_err());
    let directory = dir.path().join("dir.rejected");
    fs::create_dir(&directory)?;
    assert_eq!(quarantine(&directory, &[refused("d")], MAX_REJECTED_BYTES)?, 0);
    let blocker = dir.path().join("blocker");
    fs::write(&blocker, "")?;
    assert_eq!(quarantine(&blocker.join("spool.rejected"), &[refused("e")], MAX_REJECTED_BYTES)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_batch_the_server_refuses_as_too_large_is_quarantined_and_delivery_goes_on() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    fs::write(&server.settings_file, format!("max_message_bytes: {SMALL_SERVER_LIMIT}\n"))?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let big = "b".repeat(BIG_LINE);
    fs::write(&agent.spool_file, format!("small-1\n{big}\nsmall-2\n"))?;
    let first = run_once(&agent).await?;
    assert_eq!(first.acknowledged, vec![FIRST, THIRD_SEQUENCE]);
    assert_eq!(fs::read_to_string(suffixed(&agent.spool_file, REJECTED_SUFFIX))?, format!("{big}\n"));
    assert!(!suffixed(&agent.spool_file, SENDING_SUFFIX).exists());
    fs::write(&agent.spool_file, "small-3\n")?;
    let second = run_once(&agent).await?;
    assert_eq!(second.acknowledged, vec![FOURTH_SEQUENCE]);
    assert!(!suffixed(&agent.spool_file, SENDING_SUFFIX).exists());
    assert_eq!(fs::read_to_string(suffixed(&agent.spool_file, REJECTED_SUFFIX))?, format!("{big}\n"));
    stop.send(()).map_err(|()| "server already stopped")?;
    handle.await??;
    Ok(())
}


#[tokio::test]
async fn a_backlog_over_the_server_rate_limit_is_all_delivered_and_none_quarantined() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, agent } = fixture(dir.path())?;
    fs::write(
        &server.settings_file,
        format!(
            "max_requests_per_window: {SMALL_RATE}\nrate_window_seconds: {RATE_WINDOW}\nhandshake_timeout_seconds: {HANDSHAKE_SECONDS}\n\
             first_request_timeout_seconds: {FAR_SECONDS}\nrequest_timeout_seconds: {FAR_SECONDS}\n"
        ),
    )?;
    let listener = bind_server(&server).await?;
    let listener_address = listener.local_addr()?;
    let start = Instant::now();
    let elapsed = Arc::new(AtomicU64::new(0));
    let read_clock = Arc::clone(&elapsed);
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server_with_clock(
        server.clone(),
        (listener, None),
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        Box::new(move || start + Duration::from_secs(read_clock.load(Ordering::SeqCst))),
        (None, None),
    ));
    let config = client_config(&ClientTlsPaths {
        certificate: agent.certificate.clone(),
        key: agent.key.clone(),
        platform_ca: agent.platform_ca.clone(),
    })?;
    let real_dial = dialer(listener_address, config, agent.server_name.clone());
    let dials = Arc::new(AtomicU32::new(0));
    let counted_dials = Arc::clone(&dials);
    let dial = move || -> DialFuture {
        counted_dials.fetch_add(1, Ordering::SeqCst);
        real_dial()
    };
    let pauses = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&pauses);
    let pause = move |_delay: Duration| -> PauseFuture {
        counted.fetch_add(1, Ordering::SeqCst);
        elapsed.fetch_add(RATE_WINDOW, Ordering::SeqCst);
        Box::pin(std::future::ready(()))
    };
    let first = bounded(deliver_events(&dial, &pause, vec![batch(FIRST)])).await??;
    let second = bounded(deliver_events(&dial, &pause, vec![batch(SECOND)])).await??;
    assert_eq!(first.acknowledged, vec![FIRST]);
    assert_eq!(second.acknowledged, vec![SECOND]);
    assert!(first.rejected.is_empty() && second.rejected.is_empty());
    assert_eq!(dials.load(Ordering::SeqCst), EXPECTED_DIALS);
    assert_eq!(pauses.load(Ordering::SeqCst), 1);
    stop.send(()).map_err(|()| "server already stopped")?;
    handle.await??;
    Ok(())
}


fn refusing_dial() -> DialFuture {
    Box::pin(async { Err(ChannelError::CallTimedOut { seconds: 1 }) })
}


#[tokio::test]
async fn a_failing_event_delivery_never_keeps_a_command_from_the_agent() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, agent } = fixture(dir.path())?;
    let listener = bind_server(&server).await?;
    let config = client_config(&ClientTlsPaths {
        certificate: agent.certificate.clone(),
        key: agent.key.clone(),
        platform_ca: agent.platform_ca.clone(),
    })?;
    let dial = dialer(listener.local_addr()?, config, agent.server_name.clone());
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    let spool = claim_spool(&agent)?;
    let log = Arc::new(open_file_log(&agent.audit_file)?);
    let keys = Arc::new(open_keys_engine(
        agent.keys_file.clone(),
        shared_log_audit(&log),
        reload_context(&agent.keys_file, "test", "acme", "keys"),
    )?);
    let verifier = open_verifier(&agent.agent_id, &agent.tenant, keys, &agent.state_file, &Arc::default(), 0)?;
    let (sender, receiver) = mpsc::channel(WORKER_QUEUE_FOR_TEST);
    let execute = execute_fn(sender);
    let pauses = Arc::new(AtomicU32::new(0));
    let counted = Arc::clone(&pauses);
    let pause = move |_delay: Duration| -> PauseFuture {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(()))
    };
    let (delivery, run) = bounded(run_streams(
        &refusing_dial,
        dial.as_ref(),
        &pause,
        spool.batches.clone(),
        &verifier,
        execute.as_ref(),
        StreamEnd {
            cut: None,
            healthy: None,
            version: TEST_VERSION,
        },
    ))
    .await?;
    assert!(matches!(delivery, Err(ChannelError::RetriesExhausted { .. })));
    assert!(pauses.load(Ordering::SeqCst) > 0);
    assert_eq!(run?.accepted, 1);
    drop(execute);
    assert_eq!(record_commands(receiver, Vec::new()).await, 1);
    let events = settle_events(&agent, &spool, delivery)?;
    assert_eq!((events.failures, events.acknowledged.len()), (1, 0));
    assert!(suffixed(&agent.spool_file, SENDING_SUFFIX).exists());
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    Ok(())
}


#[tokio::test]
async fn a_failed_settle_still_waits_for_the_worker_so_no_command_is_lost() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { agent, .. } = fixture(dir.path())?;
    let spool = claim_spool(&agent)?;
    let worker = start_worker(&agent.executed_file)?;
    let execute = execute_fn(worker.sender);
    assert_eq!(execute(command(1)), Ok(()));
    assert_eq!(execute(command(SECOND_SEQUENCE)), Ok(()));
    drop(execute);
    let delivered = Delivered {
        acknowledged: vec![1],
        rejected: vec![EventBatch {
            sequence: 1,
            ecs_json: INVALID_UTF8.to_vec(),
            ..EventBatch::default()
        }],
    };
    let settled = settle_and_join(&agent, &spool, Ok(delivered), worker.handle, agent_channel::blocking::spawn_named).await;
    assert!(settled.is_err());
    assert_eq!(fs::read_to_string(&agent.executed_file)?.lines().count(), COMMANDS_QUEUED);
    Ok(())
}


#[tokio::test]
async fn both_streams_stop_when_the_server_is_gone() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, agent } = fixture(dir.path())?;
    let listener = bind_server(&server).await?;
    let config = client_config(&ClientTlsPaths {
        certificate: agent.certificate.clone(),
        key: agent.key.clone(),
        platform_ca: agent.platform_ca.clone(),
    })?;
    let dial = dialer(listener.local_addr()?, config, agent.server_name.clone());
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        file_sources(&server)?,
        None,
    ));
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    let spool = claim_spool(&agent)?;
    let log = Arc::new(open_file_log(&agent.audit_file)?);
    let keys = Arc::new(open_keys_engine(
        agent.keys_file.clone(),
        shared_log_audit(&log),
        reload_context(&agent.keys_file, "test", "acme", "keys"),
    )?);
    let verifier = open_verifier(&agent.agent_id, &agent.tenant, keys, &agent.state_file, &Arc::default(), 0)?;
    let (sender, _receiver) = mpsc::channel(WORKER_QUEUE_FOR_TEST);
    let execute = execute_fn(sender);
    let (delivery, run) = bounded(run_streams(
        dial.as_ref(),
        dial.as_ref(),
        &|_delay: Duration| -> PauseFuture { Box::pin(std::future::ready(())) },
        spool.batches.clone(),
        &verifier,
        execute.as_ref(),
        StreamEnd {
            cut: None,
            healthy: None,
            version: TEST_VERSION,
        },
    ))
    .await?;
    assert!(delivery.is_err());
    assert!(matches!(run, Err(AppError::AttemptsExhausted { .. })));
    Ok(())
}


#[test]
fn an_overflow_of_three_chunks_goes_back_in_three_whole_writes() -> TestResult {
    let dir = long_tempdir()?;
    let line = "z".repeat(LINE_OF_ONE_KIBIBYTE);
    let lines_per_chunk = RETURN_CHUNK_BYTES / (LINE_OF_ONE_KIBIBYTE + 1);
    let all = vec![line.clone(); lines_per_chunk * THREE_CHUNKS];
    let spool = dir.path().join("spool");
    let writes = append_chunks(all.iter().cloned().map(Ok), &spool)?;
    assert_eq!(writes, u64::try_from(THREE_CHUNKS)?);
    assert_eq!(
        fs::read_to_string(&spool)?.lines().collect::<Vec<_>>(),
        all.iter().map(String::as_str).collect::<Vec<_>>()
    );
    let sending = dir.path().join("sending");
    fs::write(
        &sending,
        format!("first\n{}", all.iter().map(|text| format!("{text}\n")).collect::<String>()),
    )?;
    let returned = dir.path().join("returned");
    assert_eq!(
        load_claimed(&fs::File::open(&sending)?, &returned, 1, LIMIT)?,
        (vec!["first".to_owned()], true)
    );
    assert_eq!(fs::read_to_string(&returned)?.lines().count(), all.len());
    assert_eq!(fs::read_to_string(&sending)?.lines().count(), all.len() + 1);
    assert_eq!(append_chunks(std::iter::empty(), &dir.path().join("none"))?, 0);
    assert!(append_chunks(std::iter::once(Err(io::Error::other("injected"))), &dir.path().join("failed")).is_err());
    Ok(())
}


fn open_shell_command(sequence: u64) -> Command {
    Command {
        action: Action::OpenShell {
            session_id: "session-1".to_owned(),
            asset: "asset-1".to_owned(),
            ticket: "TCK-1".to_owned(),
            requester: "alice@example.org".to_owned(),
            approvers: vec!["bob@example.org".to_owned()],
            max_seconds: SHELL_MAX_SECONDS,
            idle_seconds: SHELL_IDLE_SECONDS,
        },
        ..command(sequence)
    }
}


fn desktop_action() -> Action {
    Action::OpenDesktop {
        session_id: "0123456789abcdef0123456789abcdef".to_owned(),
        requester: "alice".to_owned(),
        max_seconds: 1,
    }
}


#[test]
fn an_open_desktop_goes_to_the_desktop_executor_alone_and_is_recorded_after_it_admits() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let others = AtomicU32::new(0);
    let other: &ExecuteFn<'_> = &|_command| {
        others.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let desktop_calls = AtomicU32::new(0);
    let desktop: &ExecuteFn<'_> = &|_command| {
        desktop_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let executors = Executors {
        shell: Some(other),
        desktop: Some(desktop),
        ping: Some(other),
        collect_status: Some(other),
        isolate: Some(other),
        kill: Some(other),
        reboot: Some(other),
        stop: Some(other),
        quarantine: Some(other),
        av_scan: None,
        update: None,
        change_policy: None,
        deploy: None,
        restart: None,
        healthy: None,
        version: TEST_VERSION,
    };
    assert_eq!(dispatch_command(&sender, &executors, action_command(FIRST, desktop_action())), Ok(()));
    assert_eq!(dispatch_command(&sender, &executors, open_shell_command(SECOND)), Ok(()));
    assert_eq!((desktop_calls.load(Ordering::SeqCst), others.load(Ordering::SeqCst)), (1, 1));
    assert_eq!((receiver.try_recv()?.sequence, receiver.try_recv()?.sequence), (FIRST, SECOND));
    Ok(())
}


#[test]
fn a_refused_open_desktop_is_never_recorded() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let refuse: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Busy);
    let executors = Executors {
        desktop: Some(refuse),
        ..Executors::default()
    };
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(FIRST, desktop_action())),
        Err(ExecuteRefusal::Busy)
    );
    assert!(receiver.try_recv().is_err());
    Ok(())
}


#[test]
fn an_open_desktop_without_a_desktop_executor_is_refused_by_name_with_every_other_executor_and_never_recorded() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let calls = AtomicU32::new(0);
    let admit: &ExecuteFn<'_> = &|_command| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let executors = Executors {
        shell: Some(admit),
        desktop: None,
        ping: Some(admit),
        collect_status: Some(admit),
        isolate: Some(admit),
        kill: Some(admit),
        reboot: Some(admit),
        stop: Some(admit),
        quarantine: Some(admit),
        av_scan: None,
        update: None,
        change_policy: None,
        deploy: None,
        restart: None,
        healthy: None,
        version: TEST_VERSION,
    };
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(FIRST, desktop_action())),
        Err(ExecuteRefusal::NoDesktopExecutor)
    );
    assert_eq!(
        ExecuteRefusal::NoDesktopExecutor.to_string(),
        agent_channel::model::NO_DESKTOP_EXECUTOR_REASON
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(receiver.try_recv().is_err());
    Ok(())
}


fn shell_only<'a>(shell: &'a ExecuteFn<'a>) -> Executors<'a> {
    Executors {
        shell: Some(shell),
        ..Executors::default()
    }
}


fn action_command(sequence: u64, action: Action) -> Command {
    Command { action, ..command(sequence) }
}


#[test]
fn a_shell_order_without_a_shell_executor_is_refused_and_never_recorded() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(TWICE);
    assert_eq!(
        dispatch_command(&sender, &Executors::default(), open_shell_command(FIRST)),
        Err(ExecuteRefusal::NoShellExecutor)
    );
    assert!(receiver.try_recv().is_err());
    Ok(())
}


#[test]
fn a_shell_order_goes_to_the_shell_executor_and_is_recorded_only_after_it_admits() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(TWICE);
    let admit: &ExecuteFn<'_> = &|_command| Ok(());
    assert_eq!(dispatch_command(&sender, &shell_only(admit), open_shell_command(FIRST)), Ok(()));
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    let refuse: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Busy);
    assert_eq!(
        dispatch_command(&sender, &shell_only(refuse), open_shell_command(SECOND)),
        Err(ExecuteRefusal::Busy)
    );
    assert!(receiver.try_recv().is_err());
    let disabled: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::ShellDisabled);
    assert_eq!(
        dispatch_command(&sender, &shell_only(disabled), open_shell_command(SECOND)),
        Err(ExecuteRefusal::ShellDisabled)
    );
    Ok(())
}


#[test]
fn other_actions_never_reach_the_shell_executor() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(TWICE);
    let refuse: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Invalid);
    assert_eq!(
        dispatch_command(&sender, &shell_only(refuse), command(FIRST)),
        Err(ExecuteRefusal::Unsupported)
    );
    assert!(receiver.try_recv().is_err());
    Ok(())
}


#[test]
fn each_supported_action_goes_to_its_own_executor_and_is_recorded_after_admission() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let calls = std::sync::Mutex::new(Vec::new());
    let ping: &ExecuteFn<'_> = &|_command| {
        calls.lock().map_err(|_| ExecuteRefusal::Busy)?.push("ping");
        Ok(())
    };
    let collect: &ExecuteFn<'_> = &|_command| {
        calls.lock().map_err(|_| ExecuteRefusal::Busy)?.push("collect");
        Ok(())
    };
    let isolate: &ExecuteFn<'_> = &|_command| {
        calls.lock().map_err(|_| ExecuteRefusal::Busy)?.push("isolate");
        Err(ExecuteRefusal::Invalid)
    };
    let executors = Executors {
        shell: None,
        desktop: None,
        ping: Some(ping),
        collect_status: Some(collect),
        isolate: Some(isolate),
        kill: None,
        reboot: None,
        stop: None,
        quarantine: None,
        av_scan: None,
        update: None,
        change_policy: None,
        deploy: None,
        restart: None,
        healthy: None,
        version: TEST_VERSION,
    };
    assert_eq!(dispatch_command(&sender, &executors, action_command(FIRST, Action::Ping)), Ok(()));
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(SECOND, Action::CollectStatus)),
        Ok(())
    );
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(THIRD_SEQUENCE, Action::Isolate)),
        Err(ExecuteRefusal::Invalid)
    );
    assert_eq!(*calls.lock().map_err(|_| "poisoned")?, vec!["ping", "collect", "isolate"]);
    assert_eq!((receiver.try_recv()?.sequence, receiver.try_recv()?.sequence), (FIRST, SECOND));
    assert!(receiver.try_recv().is_err());
    Ok(())
}


#[test]
fn a_supported_action_without_its_executor_and_every_other_action_is_refused_and_never_recorded() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let none = Executors::default();
    let unsupported = [
        Action::Ping,
        Action::CollectStatus,
        Action::Isolate,
        Action::Kill {
            process_id: 1,
            start_ticks: 1,
            boot_id: "0a1b2c3d-4e5f-6789-abcd-ef0123456789".to_owned(),
        },
        Action::RunScript { script: "s".to_owned() },
        Action::Update {
            version: "1.0.0".to_owned(),
            sha256: String::new(),
            size: 1,
            release_signature: [0; agent_command::model::RELEASE_SIGNATURE_BYTES],
        },
        Action::Uninstall,
        Action::ChangePolicy {
            version: 1,
            policy: "p".to_owned(),
        },
        Action::InstallUpdates {
            packages: agent_command::model::PackageSelection::AllAllowed,
            reboot: agent_command::model::RebootPolicy::Never,
        },
        Action::Reboot {
            prompt_user: false,
            deadline: 1,
        },
        Action::RestoreQuarantine {
            entry: 1,
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        },
        Action::Scan { path: "/tmp".to_owned() },
    ];
    unsupported.into_iter().for_each(|action| {
        assert_eq!(
            dispatch_command(&sender, &none, action_command(FIRST, action)),
            Err(ExecuteRefusal::Unsupported)
        )
    });
    assert!(receiver.try_recv().is_err());
    Ok(())
}


#[test]
fn only_the_restore_reaches_the_quarantine_executor_and_nothing_else_is_executed() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let shell_calls = AtomicU32::new(0);
    let shell_admit: &ExecuteFn<'_> = &|_command| {
        shell_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let ping_calls = AtomicU32::new(0);
    let ping_admit: &ExecuteFn<'_> = &|_command| {
        ping_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let collect_status_calls = AtomicU32::new(0);
    let collect_status_admit: &ExecuteFn<'_> = &|_command| {
        collect_status_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let isolate_calls = AtomicU32::new(0);
    let isolate_admit: &ExecuteFn<'_> = &|_command| {
        isolate_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let kill_calls = AtomicU32::new(0);
    let kill_admit: &ExecuteFn<'_> = &|_command| {
        kill_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let reboot_calls = AtomicU32::new(0);
    let reboot_admit: &ExecuteFn<'_> = &|_command| {
        reboot_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let stop_calls = AtomicU32::new(0);
    let stop_admit: &ExecuteFn<'_> = &|_command| {
        stop_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let quarantine_calls = AtomicU32::new(0);
    let quarantine_admit: &ExecuteFn<'_> = &|_command| {
        quarantine_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let executors = Executors {
        shell: Some(shell_admit),
        desktop: None,
        ping: Some(ping_admit),
        collect_status: Some(collect_status_admit),
        isolate: Some(isolate_admit),
        kill: Some(kill_admit),
        reboot: Some(reboot_admit),
        stop: Some(stop_admit),
        quarantine: Some(quarantine_admit),
        av_scan: None,
        update: None,
        change_policy: None,
        deploy: None,
        restart: None,
        healthy: None,
        version: TEST_VERSION,
    };
    let counts = || {
        [
            shell_calls.load(Ordering::SeqCst),
            ping_calls.load(Ordering::SeqCst),
            collect_status_calls.load(Ordering::SeqCst),
            isolate_calls.load(Ordering::SeqCst),
            kill_calls.load(Ordering::SeqCst),
            reboot_calls.load(Ordering::SeqCst),
            stop_calls.load(Ordering::SeqCst),
            quarantine_calls.load(Ordering::SeqCst),
        ]
    };
    let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned();
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(FIRST, Action::Scan { path: "/tmp".to_owned() })),
        Err(ExecuteRefusal::Unsupported)
    );
    assert_eq!(counts(), [0; EXECUTOR_KINDS]);
    assert!(receiver.try_recv().is_err());
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(FIRST, Action::RestoreQuarantine { entry: 1, sha256 })),
        Ok(())
    );
    assert_eq!(counts(), [0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    Ok(())
}


#[test]
fn the_kind_names_are_fixed_and_hold_no_field() -> TestResult {
    assert_eq!(
        agent_channel::agent_app::action_kind(&Action::Kill {
            process_id: SEVEN as u32,
            start_ticks: 1,
            boot_id: "0a1b2c3d-4e5f-6789-abcd-ef0123456789".to_owned()
        }),
        "kill"
    );
    assert_eq!(agent_channel::agent_app::action_kind(&Action::Isolate), "isolate");
    assert_eq!(
        agent_channel::agent_app::action_kind(&Action::Stop {
            resume_after_seconds: agent_command::model::MIN_STOP_SECONDS
        }),
        "stop"
    );
    assert_eq!(agent_channel::agent_app::action_kind(&Action::Scan { path: "/".to_owned() }), "scan");
    assert_eq!(agent_channel::agent_app::action_kind(&Action::AvScan { path: "/".to_owned() }), "av_scan");
    assert_eq!(
        agent_channel::agent_app::action_kind(&Action::Quarantine {
            path: String::new(),
            sha256: String::new(),
            size: 0
        }),
        "quarantine"
    );
    assert_eq!(
        agent_channel::agent_app::action_kind(&Action::RestoreQuarantine {
            entry: 0,
            sha256: String::new()
        }),
        "restore_quarantine"
    );
    assert_eq!(agent_channel::agent_app::action_kind(&open_shell_command(FIRST).action), "open_shell");
    assert_eq!(agent_channel::agent_app::action_kind(&desktop_action()), "open_desktop");
    Ok(())
}


#[test]
fn a_failed_record_never_changes_the_verdict_of_an_admitted_order() -> TestResult {
    let _logging = scoped_logging();
    let (sender, receiver) = mpsc::channel(1);
    sender.try_send(command(FIRST))?;
    let admit: &ExecuteFn<'_> = &|_command| Ok(());
    assert_eq!(dispatch_command(&sender, &shell_only(admit), open_shell_command(SECOND)), Ok(()));
    drop(receiver);
    assert_eq!(dispatch_command(&sender, &shell_only(admit), open_shell_command(SECOND)), Ok(()));
    Ok(())
}


#[test]
fn every_refusal_reports_its_own_fixed_text() -> TestResult {
    let texts: Vec<String> = [
        ExecuteRefusal::Busy,
        ExecuteRefusal::NoShellExecutor,
        ExecuteRefusal::ShellDisabled,
        ExecuteRefusal::Invalid,
        ExecuteRefusal::Unsupported,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(texts.iter().collect::<std::collections::BTreeSet<_>>().len(), texts.len());
    assert_eq!(texts.first().map(String::as_str), Some(agent_channel::model::EXECUTOR_BUSY_REASON));
    let verdict = agent_channel::client::refusal_verdict(vec![1], ExecuteRefusal::NoShellExecutor);
    assert!(!verdict.accepted);
    assert_eq!(verdict.reason, agent_channel::model::NO_SHELL_EXECUTOR_REASON);
    Ok(())
}


fn stop_when(stopped: oneshot::Receiver<()>) -> agent_channel::types::ShutdownSignal {
    Box::pin(async move {
        if let Err(error) = stopped.await {
            tracing::warn!(%error, "stop sender dropped");
        }
    })
}


#[tokio::test]
async fn the_ready_signal_fires_once_the_server_is_open_and_a_dropped_receiver_is_tolerated() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, .. } = fixture(dir.path())?;
    let listener = bind_server(&server).await?;
    let (stop, stopped) = oneshot::channel::<()>();
    let (ready, started) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        stop_when(stopped),
        file_sources(&server)?,
        Some(ready),
    ));
    bounded(started).await??;
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    let second = bind_server(&server).await?;
    let (stop_again, stopped_again) = oneshot::channel::<()>();
    let (gone, nobody) = oneshot::channel::<()>();
    drop(nobody);
    let again = tokio::spawn(run_server(
        server.clone(),
        second,
        None,
        stop_when(stopped_again),
        file_sources(&server)?,
        Some(gone),
    ));
    stop_again.send(()).map_err(|()| "server already stopped")?;
    bounded(again).await???;
    Ok(())
}


#[tokio::test]
async fn a_refused_start_never_fires_the_ready_signal_and_names_the_audit_file() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, .. } = fixture(dir.path())?;
    let audit = dir.path().join("none").join("audit.log");
    let refused = ServerFile {
        audit_file: audit.clone(),
        ..server.clone()
    };
    let listener = bind_server(&refused).await?;
    let (ready, started) = oneshot::channel::<()>();
    let outcome = bounded(run_server(
        refused.clone(),
        listener,
        None,
        Box::pin(std::future::pending()),
        file_sources(&server)?,
        Some(ready),
    ))
    .await?;
    assert!(matches!(&outcome, Err(AppError::AuditFile { path, .. }) if *path == audit), "{outcome:?}");
    assert!(outcome
        .map_err(|error| error.to_string())
        .err()
        .is_some_and(|text| text.contains("audit.log")));
    assert!(started.await.is_err());
    let bad_revocations = ServerFile {
        revocation_file: dir.path().join("none").join("revoked.yaml"),
        ..server.clone()
    };
    let second = bind_server(&bad_revocations).await?;
    let (ready_again, started_again) = oneshot::channel::<()>();
    let failed = bounded(run_server(
        bad_revocations,
        second,
        None,
        Box::pin(std::future::pending()),
        file_sources(&server)?,
        Some(ready_again),
    ))
    .await?;
    assert!(failed.is_err());
    assert!(started_again.await.is_err());
    Ok(())
}


fn kill_action() -> Action {
    Action::Kill {
        process_id: 1,
        start_ticks: 1,
        boot_id: "0a1b2c3d-4e5f-6789-abcd-ef0123456789".to_owned(),
    }
}


#[test]
fn a_kill_goes_to_the_kill_executor_alone_and_is_recorded_only_after_it_admits() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let kills = AtomicU32::new(0);
    let kill: &ExecuteFn<'_> = &|_command| {
        kills.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let others = AtomicU32::new(0);
    let other: &ExecuteFn<'_> = &|_command| {
        others.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let executors = Executors {
        shell: Some(other),
        desktop: None,
        ping: Some(other),
        collect_status: Some(other),
        isolate: Some(other),
        kill: Some(kill),
        reboot: None,
        stop: None,
        quarantine: None,
        av_scan: None,
        update: None,
        change_policy: None,
        deploy: None,
        restart: None,
        healthy: None,
        version: TEST_VERSION,
    };
    assert_eq!(dispatch_command(&sender, &executors, action_command(FIRST, kill_action())), Ok(()));
    assert_eq!((kills.load(Ordering::SeqCst), others.load(Ordering::SeqCst)), (1, 0));
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    let busy: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Busy);
    let full = Executors {
        kill: Some(busy),
        ..Executors::default()
    };
    assert_eq!(
        dispatch_command(&sender, &full, action_command(SECOND, kill_action())),
        Err(ExecuteRefusal::Busy)
    );
    assert!(receiver.try_recv().is_err());
    let without = Executors {
        ping: Some(other),
        ..Executors::default()
    };
    assert_eq!(
        dispatch_command(&sender, &without, action_command(SECOND, kill_action())),
        Err(ExecuteRefusal::Unsupported)
    );
    assert_eq!(others.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn the_kill_record_keys_survive_the_declared_key_filter() -> TestResult {
    let dir = tempfile::tempdir()?;
    let log = open_file_log(&dir.path().join("audit"))?;
    let entry = NewEntry {
        timestamp: time::OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: "m".to_owned(),
        },
        tenant: "t".to_owned(),
        module: "m".to_owned(),
        action: "command.kill".to_owned(),
        target: "sequence 1".to_owned(),
        outcome: Outcome::Failure,
        request_id: "r".to_owned(),
        justification: None,
        parameters: [("start_ticks", "5"), ("cgroup", "name_too_long"), ("errno", "13"), ("other", "x")]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    };
    append_bounded(&log, entry)?;
    let text = fs::read_to_string(dir.path().join("audit"))?;
    assert!(text.contains("name_too_long") && text.contains("\"13\"") && text.contains("\"5\""));
    assert!(!text.contains("\"x\""));
    Ok(())
}


const REBOOT_QUEUE: usize = 4;


#[test]
fn a_reboot_goes_to_the_reboot_executor_alone_and_without_one_is_unsupported() -> TestResult {
    let (sender, mut receiver) = mpsc::channel(REBOOT_QUEUE);
    let reboots = AtomicU32::new(0);
    let reboot: &ExecuteFn<'_> = &|_command| {
        reboots.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let other: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Invalid);
    let executors = Executors {
        kill: Some(other),
        ping: Some(other),
        reboot: Some(reboot),
        ..Executors::default()
    };
    let action = Action::Reboot {
        prompt_user: false,
        deadline: 1,
    };
    assert_eq!(dispatch_command(&sender, &executors, action_command(FIRST, action.clone())), Ok(()));
    assert_eq!(reboots.load(Ordering::SeqCst), 1);
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    let without = Executors {
        kill: Some(other),
        ..Executors::default()
    };
    assert_eq!(
        dispatch_command(&sender, &without, action_command(SECOND, action)),
        Err(ExecuteRefusal::Unsupported)
    );
    Ok(())
}


#[test]
fn a_stop_goes_to_the_stop_executor_alone_and_without_one_is_unsupported() -> TestResult {
    let (sender, mut receiver) = mpsc::channel(REBOOT_QUEUE);
    let stops = AtomicU32::new(0);
    let stop: &ExecuteFn<'_> = &|_command| {
        stops.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let other: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Invalid);
    let executors = Executors {
        kill: Some(other),
        reboot: Some(other),
        stop: Some(stop),
        ..Executors::default()
    };
    let action = Action::Stop {
        resume_after_seconds: agent_command::model::MIN_STOP_SECONDS,
    };
    assert_eq!(dispatch_command(&sender, &executors, action_command(FIRST, action.clone())), Ok(()));
    assert_eq!(stops.load(Ordering::SeqCst), 1);
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    let without = Executors {
        kill: Some(other),
        reboot: Some(other),
        ..Executors::default()
    };
    assert_eq!(
        dispatch_command(&sender, &without, action_command(SECOND, action)),
        Err(ExecuteRefusal::Unsupported)
    );
    assert_eq!(stops.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn an_update_and_a_change_policy_go_to_their_own_executor_and_without_one_are_unsupported() -> TestResult {
    let (sender, mut receiver) = mpsc::channel(REBOOT_QUEUE);
    let updates = AtomicU32::new(0);
    let policies = AtomicU32::new(0);
    let update: &ExecuteFn<'_> = &|_command| {
        updates.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let change_policy: &ExecuteFn<'_> = &|_command| {
        policies.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let other: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Invalid);
    let executors = Executors {
        reboot: Some(other),
        update: Some(update),
        change_policy: Some(change_policy),
        ..Executors::default()
    };
    let update_action = Action::Update {
        version: "1.0.0".to_owned(),
        sha256: String::new(),
        size: 1,
        release_signature: [0; agent_command::model::RELEASE_SIGNATURE_BYTES],
    };
    let policy_action = Action::ChangePolicy {
        version: 1,
        policy: "p".to_owned(),
    };
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(FIRST, update_action.clone())),
        Ok(())
    );
    assert_eq!((updates.load(Ordering::SeqCst), policies.load(Ordering::SeqCst)), (1, 0));
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(SECOND, policy_action.clone())),
        Ok(())
    );
    assert_eq!((updates.load(Ordering::SeqCst), policies.load(Ordering::SeqCst)), (1, 1));
    assert_eq!(receiver.try_recv()?.sequence, SECOND);
    let only_policy = Executors {
        change_policy: Some(change_policy),
        ..Executors::default()
    };
    let only_update = Executors {
        update: Some(update),
        ..Executors::default()
    };
    assert_eq!(
        dispatch_command(&sender, &only_policy, action_command(FIRST, update_action)),
        Err(ExecuteRefusal::Unsupported)
    );
    assert_eq!(
        dispatch_command(&sender, &only_update, action_command(SECOND, policy_action)),
        Err(ExecuteRefusal::Unsupported)
    );
    assert_eq!((updates.load(Ordering::SeqCst), policies.load(Ordering::SeqCst)), (1, 1));
    assert!(receiver.try_recv().is_err());
    Ok(())
}


#[test]
fn a_busy_update_executor_refuses_and_records_nothing() -> TestResult {
    let (sender, mut receiver) = mpsc::channel(REBOOT_QUEUE);
    let busy: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Busy);
    let executors = Executors {
        update: Some(busy),
        ..Executors::default()
    };
    let action = Action::Update {
        version: "1.0.0".to_owned(),
        sha256: String::new(),
        size: 1,
        release_signature: [0; agent_command::model::RELEASE_SIGNATURE_BYTES],
    };
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(FIRST, action)),
        Err(ExecuteRefusal::Busy)
    );
    assert!(receiver.try_recv().is_err());
    Ok(())
}


#[tokio::test]
async fn a_recorded_change_policy_keeps_its_version_and_never_its_text() -> TestResult {
    let (sender, receiver) = mpsc::channel(REBOOT_QUEUE);
    let command = action_command(
        FIRST,
        Action::ChangePolicy {
            version: SECOND,
            policy: "POLICY-MARKER-TEXT".to_owned(),
        },
    );
    sender.send(command).await?;
    drop(sender);
    let mut recorded = Vec::new();
    assert_eq!(record_commands(receiver, &mut recorded).await, 1);
    let line = String::from_utf8(recorded)?;
    assert!(line.contains("ChangePolicy { version: 2 }"), "{line}");
    assert!(!line.contains("POLICY-MARKER"), "{line}");
    Ok(())
}


#[test]
fn a_quarantine_goes_to_the_quarantine_executor_alone_and_without_one_is_unsupported() -> TestResult {
    let (sender, mut receiver) = mpsc::channel(REBOOT_QUEUE);
    let taken = AtomicU32::new(0);
    let quarantine: &ExecuteFn<'_> = &|_command| {
        taken.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let other: &ExecuteFn<'_> = &|_command| Err(ExecuteRefusal::Invalid);
    let executors = Executors {
        stop: Some(other),
        kill: Some(other),
        quarantine: Some(quarantine),
        ..Executors::default()
    };
    let action = Action::Quarantine {
        path: "/tmp/a".to_owned(),
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        size: 1,
    };
    assert_eq!(dispatch_command(&sender, &executors, action_command(FIRST, action.clone())), Ok(()));
    assert_eq!(taken.load(Ordering::SeqCst), 1);
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    let without = Executors {
        stop: Some(other),
        ..Executors::default()
    };
    assert_eq!(
        dispatch_command(&sender, &without, action_command(SECOND, action)),
        Err(ExecuteRefusal::Unsupported)
    );
    Ok(())
}


#[test]
fn the_quarantine_record_keys_survive_the_declared_key_filter() -> TestResult {
    let keys: &[&str] = &agent_channel::app::AGENT_CHANNEL_DECLARED_KEYS;
    ["path", "still_running", "entry", "fs_magic", "errno"]
        .iter()
        .for_each(|key| assert!(keys.contains(key), "{key}"));
    Ok(())
}


#[test]
fn the_update_record_keys_survive_the_declared_key_filter() -> TestResult {
    let keys: &[&str] = &agent_channel::app::AGENT_CHANNEL_DECLARED_KEYS;
    ["version", "sha256", "size"].iter().for_each(|key| assert!(keys.contains(key), "{key}"));
    Ok(())
}


#[tokio::test]
async fn the_server_serves_the_injected_source_and_never_reads_the_directory() -> TestResult {
    let _logging = scoped_logging();
    let dir = long_tempdir()?;
    let Fixture { server, mut agent } = fixture(dir.path())?;
    fs::remove_dir_all(&server.commands_dir)?;
    let listener = bind_server(&server).await?;
    agent.server = listener.local_addr()?.to_string();
    let envelopes = vec![signed(1)?, b"junk".to_vec(), b"more".to_vec()];
    let sources = Sources {
        events: file_events(&server)?,
        commands: Box::new(move |_identity| Box::pin(tokio_stream::iter(envelopes.clone()))),
        packages: None,
        desktop: None,
        shell_claim: None,
        shell: None,
    };
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server(
        server.clone(),
        listener,
        None,
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "stop sender dropped");
            }
        }),
        sources,
        None,
    ));
    let outcome = run_once(&agent).await?;
    assert_eq!((outcome.run.accepted, outcome.run.refused, outcome.executed), (1, TWICE_COUNT, 1));
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    Ok(())
}


#[test]
fn av_scan_reaches_only_its_executor_once_and_its_verdict_is_unchanged() -> TestResult {
    let calls = AtomicU32::new(0);
    let quarantine_calls = AtomicU32::new(0);
    let av_scan: &ExecuteFn<'_> = &|command| {
        calls.fetch_add(1, Ordering::SeqCst);
        match command.sequence {
            FIRST => Ok(()),
            SECOND => Err(ExecuteRefusal::Busy),
            _ => Err(ExecuteRefusal::Invalid),
        }
    };
    let quarantine: &ExecuteFn<'_> = &|_command| {
        quarantine_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let executors = Executors {
        av_scan: Some(av_scan),
        quarantine: Some(quarantine),
        ..Executors::default()
    };
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let action = Action::AvScan { path: "C:\\".to_owned() };
    assert_eq!(dispatch_command(&sender, &executors, action_command(FIRST, action.clone())), Ok(()));
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    assert!(receiver.try_recv().is_err());
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(SECOND, action.clone())),
        Err(ExecuteRefusal::Busy)
    );
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(THIRD_SEQUENCE, action.clone())),
        Err(ExecuteRefusal::Invalid)
    );
    assert!(receiver.try_recv().is_err());
    assert_eq!(
        (calls.load(Ordering::SeqCst), quarantine_calls.load(Ordering::SeqCst)),
        (AV_SCAN_CALLS, 0)
    );
    let without = Executors {
        quarantine: Some(quarantine),
        ..Executors::default()
    };
    assert_eq!(
        dispatch_command(&sender, &without, action_command(FIRST, action)),
        Err(ExecuteRefusal::Unsupported)
    );
    assert_eq!(calls.load(Ordering::SeqCst), AV_SCAN_CALLS);
    assert!(receiver.try_recv().is_err());
    Ok(())
}


#[test]
fn a_deploy_order_is_unsupported_beside_every_other_executor_and_never_recorded() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let calls = AtomicU32::new(0);
    let other: &ExecuteFn<'_> = &|_command| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let executors = Executors {
        shell: Some(other),
        desktop: Some(other),
        ping: Some(other),
        collect_status: Some(other),
        isolate: Some(other),
        kill: Some(other),
        reboot: Some(other),
        stop: Some(other),
        quarantine: Some(other),
        av_scan: Some(other),
        update: Some(other),
        change_policy: Some(other),
        deploy: None,
        restart: None,
        healthy: None,
        version: TEST_VERSION,
    };
    let deploy = deploy_action();
    assert_eq!(agent_channel::agent_app::action_kind(&deploy), "deploy_package");
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(FIRST, deploy)),
        Err(ExecuteRefusal::Unsupported)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(receiver.try_recv().is_err());
    assert_eq!(dispatch_command(&sender, &executors, action_command(SECOND, Action::Ping)), Ok(()));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(receiver.try_recv()?.sequence, SECOND);
    Ok(())
}


fn deploy_action() -> Action {
    Action::DeployPackage {
        manager: PackageManager::Apt,
        package: "nginx".to_owned(),
        version: "1.24.0-2".to_owned(),
        service: Some("nginx.service".to_owned()),
        settle_seconds: 1,
    }
}


#[test]
fn a_deploy_order_reaches_only_its_executor_once_and_is_recorded_after_it_admits() -> TestResult {
    let _logging = scoped_logging();
    let (sender, mut receiver) = mpsc::channel(WORKER_ROOM);
    let others = AtomicU32::new(0);
    let deploys = AtomicU32::new(0);
    let other: &ExecuteFn<'_> = &|_command| {
        others.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let busy_after_one: &ExecuteFn<'_> = &|_command| {
        let earlier = deploys.fetch_add(1, Ordering::SeqCst);
        (earlier == 0).then_some(()).ok_or(ExecuteRefusal::Busy)
    };
    let executors = Executors {
        shell: Some(other),
        desktop: Some(other),
        ping: Some(other),
        collect_status: Some(other),
        isolate: Some(other),
        kill: Some(other),
        reboot: Some(other),
        stop: Some(other),
        quarantine: Some(other),
        av_scan: Some(other),
        update: Some(other),
        change_policy: Some(other),
        deploy: Some(busy_after_one),
        restart: None,
        healthy: None,
        version: TEST_VERSION,
    };
    assert_eq!(dispatch_command(&sender, &executors, action_command(FIRST, deploy_action())), Ok(()));
    assert_eq!(receiver.try_recv()?.sequence, FIRST);
    assert_eq!(
        dispatch_command(&sender, &executors, action_command(SECOND, deploy_action())),
        Err(ExecuteRefusal::Busy)
    );
    assert!(receiver.try_recv().is_err());
    assert_eq!(u64::from(deploys.load(Ordering::SeqCst)), SECOND);
    assert_eq!(others.load(Ordering::SeqCst), 0);
    Ok(())
}
