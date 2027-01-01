use crate::app::{debounce, keep_signals, reload_context, shared_log_audit, KEYS_FILE_DECLARED_KEY};
use crate::client::{backoff_delay, connect_channel, random_jitter};
use crate::error::{AppError, ChannelError};
use crate::gate::EventGate;
use crate::model::{ClientTlsPaths, CommandRun, Delivered, ExecuteRefusal, Executors, FileReaders};
use crate::relay::{
    endpoint_addresses, error_text, hold_internal, is_rate_refusal, pinned_dialer, select_endpoint, EndpointKind, HoldDown, Selected,
};
use crate::session::{claim_on_thread, first_dialer, lane_dialer, run_end, run_session, EventLane, RunFlags, RunPlan};
use crate::spool::{finish_spool, quarantine, suffixed, Spool, MAX_REJECTED_BYTES, REJECTED_SUFFIX};
use crate::spool_dirs::SpoolDirs;
use crate::tls::{client_config_with, platform_readers};
use crate::types::{AgentLoader, DialFn, ExecuteFn, PauseFn, SharedClientConfig};
use agent_command::cli::seconds_since_epoch;
use agent_command::keys::{keys_state, seen_digest};
pub use agent_command::model::ResetMemory;
use agent_command::model::{Action, Command, JudgedKeys, TrustedKeys};
use agent_command::types::SeenDigest;
use agent_command::verify::open_verifier;
use core_audit::log::{open_file_log, owner_only, AuditLog};
use core_audit::model::{NewEntry, Outcome};
#[cfg(any(unix, feature = "unjudged-files"))]
use core_config::load::load_file;
use core_config::plan::plan;
use core_config::reload::{current_config, diff_text, open_engine, reload_entry, ReloadContext, ReloadEngine};
use core_config::types::{ConfigState, SharedAuditFn};
use core_config::watch::watch_files;
use futures_util::StreamExt;
use serde::Deserialize;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;


pub const AGENT_MODULE: &str = "channel_agent";


/// Failed session attempts, dial and heartbeat and command stream together, before the agent gives up.
pub const MAX_AGENT_ATTEMPTS: u32 = 5;


/// Accepted commands waiting for the worker; a full queue refuses the command, reported to the server.
pub const WORKER_QUEUE: usize = 64;


#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFile {
    pub server: String,
    pub server_name: String,
    #[serde(default)]
    pub relays: Vec<String>,
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub platform_ca: PathBuf,
    pub tenant: String,
    pub agent_id: String,
    pub keys_file: PathBuf,
    pub state_file: PathBuf,
    pub audit_file: PathBuf,
    pub spool_file: PathBuf,
    pub sequence_file: PathBuf,
    pub executed_file: PathBuf,
}


/// What one agent run did: acknowledged event sequences, the command run, and the number of commands its worker recorded.
#[derive(Debug)]
pub struct AgentOutcome {
    pub acknowledged: Vec<u64>,
    pub event_failures: u32,
    pub internal_runs: u32,
    pub relay_runs: u32,
    pub run: CommandRun,
    pub executed: u64,
}


/// What event delivery settled in one run: the acknowledged sequences and how many deliveries failed.
#[derive(Debug)]
pub struct EventsOutcome {
    pub acknowledged: Vec<u64>,
    pub failures: u32,
}


/// The worker that records commands: the queue end handed to `ExecuteFn` and the task.
pub struct Worker {
    pub sender: mpsc::Sender<Command>,
    pub handle: JoinHandle<u64>,
}


#[cfg(any(unix, feature = "unjudged-files"))]
pub fn load_agent_file(path: &Path) -> Result<AgentFile, AppError> {
    let file = load_file::<AgentFile>(path)?;
    endpoint_addresses(&file)?;
    Ok(file)
}


/// The agent file loader of production: on Windows the judged one.
#[cfg(not(unix))]
pub fn platform_agent_loader() -> AgentLoader {
    load_agent_file_judged
}


/// The agent file loader of production: the plain one.
#[cfg(unix)]
pub fn platform_agent_loader() -> AgentLoader {
    load_agent_file
}


/// The agent file is read from its judged handle: no untrusted principal may write it.
#[cfg(not(unix))]
pub fn load_agent_file_judged(path: &Path) -> Result<AgentFile, AppError> {
    let name = path.display().to_string();
    let mut handle = sys_windows::native::open_judged_trusted(path).map_err(|source| {
        tracing::error!(%source, "agent file refused");
        AppError::FileAcl {
            path: path.to_path_buf(),
            source,
        }
    })?;
    let text = core_config::parse::read_text(&mut handle, &name)?;
    let file = core_config::parse::parse_document::<AgentFile>(&text, &name)?;
    endpoint_addresses(&file)?;
    Ok(file)
}


pub fn now_seconds() -> u64 {
    seconds_since_epoch(SystemTime::now().duration_since(UNIX_EPOCH))
}


/// The action as recorded: a policy keeps its version only, never its text.
pub fn recorded_action(action: &Action) -> String {
    match action {
        Action::ChangePolicy { version, .. } => format!("ChangePolicy {{ version: {version} }}"),
        other => format!("{other:?}"),
    }
}


/// Appends one line per command; a failed write is logged.
pub async fn record_commands<Output: Write>(receiver: mpsc::Receiver<Command>, mut out: Output) -> u64 {
    ReceiverStream::new(receiver)
        .fold(0, |count, command| {
            let action = recorded_action(&command.action);
            let written = writeln!(out, "{} {} {} {}", command.tenant, command.agent_id, command.sequence, action).and_then(|()| out.flush());
            match written {
                Ok(()) => std::future::ready(count + 1),
                Err(error) => {
                    tracing::error!(%error, "command not recorded");
                    std::future::ready(count)
                }
            }
        })
        .await
}


pub fn start_worker(path: &Path) -> Result<Worker, AppError> {
    let out = owner_only(OpenOptions::new().append(true).create(true)).open(path)?;
    let (sender, receiver) = mpsc::channel(WORKER_QUEUE);
    Ok(Worker {
        sender,
        handle: tokio::spawn(record_commands(receiver, out)),
    })
}


/// Hands the command to the recording worker and returns at once; a full or closed queue is `Busy`, so the command is reported refused.
pub fn record_command(sender: &mpsc::Sender<Command>, command: Command) -> Result<(), ExecuteRefusal> {
    sender
        .try_send(command)
        .inspect_err(|error| tracing::warn!(%error, "worker queue refused a command"))
        .map_err(|_refused| ExecuteRefusal::Busy)
}


pub fn execute_fn(sender: mpsc::Sender<Command>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| record_command(&sender, command))
}


/// The action's name for logs: the kind only, never its fields.
pub fn action_kind(action: &Action) -> &'static str {
    match action {
        Action::Ping => "ping",
        Action::CollectStatus => "collect_status",
        Action::Isolate => "isolate",
        Action::Kill { .. } => "kill",
        Action::RunScript { .. } => "run_script",
        Action::Update { .. } => "update",
        Action::Uninstall => "uninstall",
        Action::ChangePolicy { .. } => "change_policy",
        Action::InstallUpdates { .. } => "install_updates",
        Action::Reboot { .. } => "reboot",
        Action::OpenShell { .. } => "open_shell",
        Action::Stop { .. } => "stop",
        Action::Quarantine { .. } => "quarantine",
        Action::RestoreQuarantine { .. } => "restore_quarantine",
        Action::Scan { .. } => "scan",
        Action::OpenDesktop { .. } => "open_desktop",
        Action::AvScan { .. } => "av_scan",
        Action::DeployPackage { .. } => "deploy_package",
    }
}


/// The executor's verdict decides; the record in `executed_file` follows only an admitted command and is best effort.
pub fn admit_and_record(sender: &mpsc::Sender<Command>, executor: &ExecuteFn<'_>, command: Command) -> Result<(), ExecuteRefusal> {
    let copy = command.clone();
    executor(command).inspect(|()| {
        if sender.try_send(copy).is_err() {
            tracing::warn!("command admitted, not recorded");
        }
    })
}


/// A supported action goes to its executor alone; without one it is refused as unsupported, never recorded.
pub fn route_supported(sender: &mpsc::Sender<Command>, executor: Option<&ExecuteFn<'_>>, command: Command) -> Result<(), ExecuteRefusal> {
    match executor {
        Some(admit) => admit_and_record(sender, admit, command),
        None => refuse_unsupported(&command),
    }
}


pub fn refuse_unsupported(command: &Command) -> Result<(), ExecuteRefusal> {
    let kind = action_kind(&command.action);
    let sequence = command.sequence;
    tracing::warn!(kind, sequence, "command refused: action not supported");
    Err(ExecuteRefusal::Unsupported)
}


/// Routes each action to its own executor; an action nobody executes is refused by name, never recorded as done.
pub fn dispatch_command(sender: &mpsc::Sender<Command>, executors: &Executors<'_>, command: Command) -> Result<(), ExecuteRefusal> {
    match &command.action {
        Action::OpenShell { .. } => match executors.shell {
            Some(executor) => admit_and_record(sender, executor, command),
            None => {
                tracing::warn!("shell command refused: no shell executor");
                Err(ExecuteRefusal::NoShellExecutor)
            }
        },
        Action::OpenDesktop { .. } => match executors.desktop {
            Some(executor) => admit_and_record(sender, executor, command),
            None => {
                tracing::warn!("desktop command refused: no desktop executor");
                Err(ExecuteRefusal::NoDesktopExecutor)
            }
        },
        Action::Ping => route_supported(sender, executors.ping, command),
        Action::CollectStatus => route_supported(sender, executors.collect_status, command),
        Action::Isolate => route_supported(sender, executors.isolate, command),
        Action::Kill { .. } => route_supported(sender, executors.kill, command),
        Action::Reboot { .. } => route_supported(sender, executors.reboot, command),
        Action::Stop { .. } => route_supported(sender, executors.stop, command),
        Action::Quarantine { .. } | Action::RestoreQuarantine { .. } => route_supported(sender, executors.quarantine, command),
        Action::Update { .. } => route_supported(sender, executors.update, command),
        Action::ChangePolicy { .. } => route_supported(sender, executors.change_policy, command),
        Action::DeployPackage { .. } => route_supported(sender, executors.deploy, command),
        Action::RunScript { .. } | Action::Uninstall | Action::InstallUpdates { .. } | Action::Scan { .. } => refuse_unsupported(&command),
        Action::AvScan { .. } => route_supported(sender, executors.av_scan, command),
    }
}


pub fn dialer(address: SocketAddr, config: SharedClientConfig, server_name: String) -> Box<DialFn> {
    Box::new(move || {
        let shared = Arc::clone(&config);
        let name = server_name.clone();
        Box::pin(async move { connect_channel(address, shared, &name).await })
    })
}


/// Any error of an attempt, `CallTimedOut` included, is a failed attempt: logged, a jittered backoff, then the next one.
pub async fn run_attempts<Output, Attempt, Pending>(attempt: Attempt, pause: &PauseFn) -> Result<Output, AppError>
where
    Attempt: Fn() -> Pending,
    Pending: Future<Output = Result<Output, crate::error::ChannelError>>,
{
    let mut failures = 0;
    let mut outcome = None;
    let mut last = None;
    while outcome.is_none() && failures < MAX_AGENT_ATTEMPTS {
        match attempt().await {
            Ok(output) => outcome = Some(output),
            Err(error) => {
                let text = error_text(&error);
                tracing::warn!(error = ?text, failures, "agent session attempt failed");
                last = Some(error);
                pause(backoff_delay(failures, random_jitter())).await;
                failures += 1;
            }
        }
    }
    outcome.ok_or(AppError::AttemptsExhausted {
        attempts: failures,
        rate_refused: last.as_ref().is_some_and(is_rate_refusal),
        last: last.as_ref().map(error_text),
    })
}


/// Wakes the observer of a healthy channel, if any.
pub fn announce_healthy(healthy: Option<&tokio::sync::Notify>) {
    if let Some(notify) = healthy {
        notify.notify_one();
    }
}


/// A run that ended because the server refused on rate: the server answered, so nothing is held down.
pub fn ended_on_rate(run: &Result<CommandRun, AppError>) -> bool {
    matches!(run, Err(AppError::AttemptsExhausted { rate_refused: true, .. }))
}


/// An internal run that failed holds the internal endpoint down; a relay run that failed, a rate refusal, or any run that ended well, does not.
pub fn note_run(hold: &HoldDown, selected: &Selected, run: &Result<CommandRun, AppError>) {
    if selected.kind == EndpointKind::Internal && run.is_err() && !ended_on_rate(run) {
        hold_internal(hold);
    }
}


/// A failed delivery is logged and counted, its batches stay in the claimed spool for the next run; a delivery that settled is written out.
pub fn settle_events(file: &AgentFile, spool: &Spool, delivery: Result<Delivered, ChannelError>) -> Result<EventsOutcome, AppError> {
    match delivery {
        Ok(delivered) => {
            quarantine(&suffixed(&file.spool_file, REJECTED_SUFFIX), &delivered.rejected, MAX_REJECTED_BYTES)?;
            let settled: Vec<u64> = delivered
                .acknowledged
                .iter()
                .copied()
                .chain(delivered.rejected.iter().map(|batch| batch.sequence))
                .collect();
            finish_spool(spool, &settled)?;
            Ok(EventsOutcome {
                acknowledged: delivered.acknowledged,
                failures: 0,
            })
        }
        Err(error) => {
            let text = error_text(&error);
            tracing::error!(?text, "event delivery failed, the spool is kept for the next run");
            Ok(EventsOutcome {
                acknowledged: Vec::new(),
                failures: 1,
            })
        }
    }
}


/// Always waits for the worker, so no accepted command is lost to a failed settle; the settle error wins.
pub async fn join_worker(settled: Result<EventsOutcome, AppError>, handle: JoinHandle<u64>) -> Result<(EventsOutcome, u64), AppError> {
    let joined = handle.await;
    let events = settled?;
    let executed = joined?;
    Ok((events, executed))
}


/// `run_agent_with` over the readers of production (judged handles on Windows).
pub async fn run_agent(
    file: &AgentFile,
    checked: &SpoolDirs,
    pause: &PauseFn,
    executors: &Executors<'_>,
    hold: &HoldDown,
    memory: &Arc<ResetMemory>,
) -> Result<AgentOutcome, AppError> {
    run_agent_with(file, checked, pause, executors, hold, memory, &platform_readers()).await
}


/// Refuses an empty release version before any file is read or any dial is made.
pub fn require_version(version: &str) -> Result<(), AppError> {
    let refusal = version.is_empty().then_some(AppError::EmptyVersion);
    refusal.map_or(Ok(()), Err)
}


pub const KEYS_ORIGIN: &str = "keys-reload";


/// The origin suffix of the record of a first load, beside the `/watch` and `/sighup` of the reloads.
pub const ORIGIN_START_SUFFIX: &str = "/start";


/// Adds the digest of the file just judged to each record of the keys engine, and remembers it with its result once the record is written.
pub fn keys_audit(inner: Box<SharedAuditFn>, seen: SeenDigest, memory: Arc<ResetMemory>) -> Box<SharedAuditFn> {
    Box::new(move |entry| {
        let digest = seen_digest(&seen);
        let result = entry.parameters.get("result").cloned();
        let named = digest.iter().map(|text| (KEYS_FILE_DECLARED_KEY.to_owned(), text.clone()));
        let parameters = entry.parameters.into_iter().chain(named).collect();
        let record = inner(NewEntry { parameters, ..entry })?;
        if let Some((file_sha256, written)) = digest.zip(result) {
            *memory.judged.lock().unwrap_or_else(PoisonError::into_inner) = Some(JudgedKeys {
                file_sha256,
                result: written,
            });
        }
        Ok(record)
    })
}


/// Writes what a first load made of the file, unless the last record of the process says the same; a file that was not read is only logged by the caller. A failed write is logged and stops nothing.
pub fn record_first_load(
    audit: &SharedAuditFn,
    seen: &SeenDigest,
    memory: &ResetMemory,
    context: &ReloadContext,
    loaded: Result<Arc<TrustedKeys>, String>,
) {
    let (outcome, result, detail) = match loaded {
        Ok(keys) => (
            Outcome::Success,
            "applied",
            ("diff", diff_text(&plan(&keys_state(&keys), &ConfigState::new()))),
        ),
        Err(reason) => (Outcome::Denied, "refused", ("reason", reason)),
    };
    let judged = seen_digest(seen).map(|file_sha256| JudgedKeys {
        file_sha256,
        result: result.to_owned(),
    });
    let told = memory.judged.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if judged.is_some() && judged != told {
        if let Err(error) = audit(reload_entry(context, outcome, [("result", result.to_owned()), detail])) {
            tracing::error!(%error, "command keys record not written");
        }
    }
}


/// Opens the engine of the command keys and records its first load, taken or refused, before anything else of the run can use or replace the keys.
pub fn open_keys(
    file: &AgentFile,
    log: &Arc<AuditLog<File>>,
    memory: &Arc<ResetMemory>,
    readers: &FileReaders,
) -> Result<Arc<ReloadEngine<TrustedKeys>>, AppError> {
    let seen = SeenDigest::default();
    let context = reload_context(&file.keys_file, AGENT_MODULE, &file.tenant, KEYS_ORIGIN);
    let start = ReloadContext {
        origin: format!("{KEYS_ORIGIN}{ORIGIN_START_SUFFIX}"),
        ..context.clone()
    };
    let audit = || keys_audit(shared_log_audit(log), Arc::clone(&seen), Arc::clone(memory));
    let loader = (readers.keys_loader)(file.keys_file.clone(), Arc::clone(&seen));
    let opened = open_engine(loader, keys_state, Vec::new(), audit(), context);
    let loaded = opened.as_ref().map(current_config).map_err(ToString::to_string);
    record_first_load(audit().as_ref(), &seen, memory, &start, loaded);
    Ok(Arc::new(opened?))
}


/// Runs the command stream and the event delivery; the key, keys file and TLS files are read through `readers` before any dial.
pub async fn run_agent_with(
    file: &AgentFile,
    _checked: &SpoolDirs,
    pause: &PauseFn,
    executors: &Executors<'_>,
    hold: &HoldDown,
    memory: &Arc<ResetMemory>,
    readers: &FileReaders,
) -> Result<AgentOutcome, AppError> {
    require_version(executors.version)?;
    let addresses = endpoint_addresses(file)?;
    let log = Arc::new(open_file_log(&file.audit_file)?);
    let keys = open_keys(file, &log, memory, readers)?;
    let _watch = watch_files(Arc::clone(&keys), std::slice::from_ref(&file.keys_file), debounce())?;
    let _signals = keep_signals(Arc::clone(&keys))?;
    let config = client_config_with(
        &ClientTlsPaths {
            certificate: file.certificate.clone(),
            key: file.key.clone(),
            platform_ca: file.platform_ca.clone(),
        },
        readers,
    )?;
    let (selected, channel) = run_attempts(|| select_endpoint(&addresses, &config, &file.server_name, hold, executors.version), pause).await?;
    let end = run_end(Instant::now(), selected.cut);
    let flags = RunFlags::default();
    let pinned = || {
        let tripwire = Arc::clone(&flags.trip);
        pinned_dialer(
            selected.address,
            Arc::clone(&config),
            file.server_name.clone(),
            tripwire,
            executors.version.to_string(),
        )
    };
    let lane = Arc::new(EventLane::default());
    let orders_dial = first_dialer(channel, pinned());
    let events_dial = lane_dialer(pinned(), Arc::clone(&lane), executors.version.to_string());
    let spool = claim_on_thread(file, readers.spawn).await?;
    let verifier = open_verifier(&file.agent_id, &file.tenant, keys, &file.state_file, memory, now_seconds())?;
    let worker = start_worker(&file.executed_file)?;
    let sender = worker.sender;
    let execute = |command: Command| dispatch_command(&sender, executors, command);
    let plan = RunPlan {
        file,
        executors,
        orders_dial: orders_dial.as_ref(),
        events_dial: events_dial.as_ref(),
        pause,
        spawn: readers.spawn,
        lane: &lane,
        gate: &EventGate::default(),
        flags: &flags,
        stop_at: end,
    };
    let (settled, run) = run_session(&plan, spool, &verifier, &execute).await;
    drop(sender);
    note_run(hold, &selected, &run);
    let (events, executed) = join_worker(settled, worker.handle).await?;
    Ok(AgentOutcome {
        acknowledged: events.acknowledged,
        event_failures: events.failures,
        internal_runs: u32::from(selected.kind == EndpointKind::Internal),
        relay_runs: u32::from(selected.kind == EndpointKind::Relay),
        run: run?,
        executed,
    })
}
