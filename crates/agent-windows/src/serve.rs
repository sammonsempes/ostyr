//! The `ostyr-agent-windows` service: rounds over the settings file until the interrupt wait resolves; logs on stderr.

use crate::agent_file::{agent_file_path, judge_files, note_absent_state, platform_openers, read_agent_file, AgentFileError, Openers};
use crate::agent_log::{log_lost_line, log_paths, unreported};
use crate::av_scan::{av_scan_execute_fn, run_scan_worker, scan_permit, scan_queue};
use crate::cursor::{cursor_path, cursor_temporary_path};
use crate::deploy::deploy_step_fn;
use crate::deploy_interrupted::settle_interrupted;
use crate::deploy_pending::registry_reader;
use crate::deploy_restart::restart_keys;
use crate::deploy_slot::{deploy_execute_fn, unsupported_body, DeployEnv};
use crate::deploy_state::held_links;
use crate::desktop::{desktop_execute_fn, desktop_queue, production_desktop, run_desktop_worker};
use crate::desktop_handoff::SWEEP_FN;
use crate::desktop_unit::SERVICE_READ_FN;
use crate::dispatch::{
    admin_execute_fn, admin_queue, kill_execute_fn, run_admin_worker, AdminEnv, AdminKind, AGENT_WINDOWS_VERSION, COMMAND_MODULE, MAX_ORDER_POLLS,
    STATUS_FN, TERMINATE_FN,
};
use crate::envelope::{own_line, run_stamp, OwnLine};
use crate::error::RunError;
use crate::install::PROGRAM_PATH;
use crate::isolation::{IsolationEnv, ISOLATE_FN, ISOLATION_READ_SECONDS, LISTING_FN, MAX_RANGE_WORKERS, MAX_STATUS_READS, RANGE_FN};
use crate::lock::{lock_path, open_lock_file, take_lock_with, try_lock_exclusive, LockError};
use crate::metrics::MetricsHooks;
use crate::metrics_system::{no_metrics, production_metrics};
use crate::model::{
    PollEnv, RunEnd, RunRequest, KNOWN_CHANNELS, LOCK_ATTEMPTS, MAX_EVENTS_PER_POLL, MAX_OUTPUT_BYTES, QUERY_DEADLINE_SECONDS, WEVTUTIL_PATH,
};
use crate::outcome::OutcomeSink;
use crate::policy::policy_start;
use crate::policy_change::{policy_execute_fn, PolicyEnv, POLICY_POLL_MILLIS, REPLACE_FN};
use crate::release::{parse_action, state_at_start, IsolationAction};
use crate::round::{reload_once_per_refusal, run_round, RoundState, WingetHooks};
use crate::session::{boxed_cycles, race, sleep_pause, then_stop, Ended, SessionConfig};
use crate::settings::{audit_file_of, check_entries, observed_start_load, open_settings_from, settings_path, validate_settings, EntryCheck};
use crate::settings::{OpenError, Settings, SettingsError, DEFAULT_MAX_SPOOL_BYTES};
use crate::types::{
    DeployBodyFn, InterruptWait, IsolateWithFn, ListingFn, MetricsSource, OpenAuditFn, OpenImageFn, OpenLockFn, Pace, ProtectFn, RangeReadFn, RunFn,
    SharedGauge, SharedObserved, StageHook, SweepFn, WingetLock,
};
use crate::update_confirm::{watch_job, watched_marker, TRUSTED_OPEN, WATCH_THREAD};
use crate::update_install::{open_current_image, reap_program_temp, update_start, HeldImage};
use crate::update_stage::{claim_watch, production_stage_env, reap_at_start, update_dial, update_execute_fn, wall_seconds, StageEnv, PROTECT_FN};
use crate::winget_find::locate_winget;
use crate::winget_round::current_run_id;
use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::{spawn_named, start_on_thread};
use agent_channel::error::{AppError, BlockingError};
use agent_channel::model::{Executors, DEFAULT_MAX_MESSAGE_BYTES};
use agent_channel::relay::endpoint_addresses;
use agent_channel::spool::{append_locked, pause_between_lock_attempts, suffixed, ASIDE_SUFFIX, SENDING_SUFFIX, TEMPORARY_SUFFIX};
use agent_channel::spool_dirs::{open_parent, open_spool_dirs_judged, platform_acl_judge, platform_entries_judge, SpoolDirs};
use agent_channel::types::{EntriesJudge, ExecuteFn, SpawnFn};
use core_audit::error::AuditError;
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_config::error::ConfigError;
use core_config::reload::{current_config, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::error::Error;
use std::fs::File;
use std::future::Future;
use std::iter::once;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use sys_windows::range_workers::range_workers;
use sys_windows::types::{DirAclError, ServiceError};
use thiserror::Error;
use time::OffsetDateTime;
use tokio::sync::{Mutex, Notify};
use tracing::{info, warn};


pub const USAGE: &str =
    "usage: ostyr-agent-windows <state-dir> <spool> | ostyr-agent-windows service <state-dir> <spool> | ostyr-agent-windows install [--release-keys <file>]";


pub const SERVICE_WORD: &str = sys_windows::service_plan::SERVICE_MODE_WORD;


pub const INSTALL_WORD: &str = "install";


pub const RELEASE_KEYS_FLAG: &str = "--release-keys";


pub const ISOLATION_WORD: &str = "isolation";


pub const CONSENT_WORD: &str = sys_windows::consent_plan::HELPER_MODE;


pub const RESERVED_WORDS: [&str; 4] = [SERVICE_WORD, INSTALL_WORD, ISOLATION_WORD, CONSENT_WORD];


pub const MAX_ROUNDS: u64 = 100_000_000;


pub const EXIT_ROUND_CAP: u8 = 3;


pub const EXIT_LOG_REFUSED: u8 = 4;


pub const EXIT_FAILURE: u8 = 1;


pub const EXIT_UPDATE_RESTART: u8 = 5;


pub const GUARD_COUNT: usize = 2;


pub const LINE_LIMIT_DIVISOR: usize = 2;


pub const ACTOR: &str = "agent-windows";


pub const AUDIT_TENANT: &str = "all";


pub const AUDIT_TARGET: &str = "settings.yaml";


pub const AUDIT_REQUEST: &str = "reload";


#[derive(Debug, Error)]
pub enum StartError {
    #[error("state directory")]
    StateDir(#[source] AppError),
    #[error("spool directory")]
    SpoolDir(#[source] AppError),
    #[error("entry refused")]
    Entry(#[source] DirAclError),
    #[error("settings file refused")]
    Read(#[source] ConfigError),
    #[error("settings refused")]
    Invalid(#[from] SettingsError),
    #[error("settings not opened")]
    Open(#[from] OpenError),
    #[error("audit file refused")]
    Audit(#[from] AuditError),
    #[error("agent file")]
    AgentFile(#[from] AgentFileError),
    #[error("channel directories")]
    ChannelDirs(#[source] AppError),
    #[error("agent lock")]
    Lock(#[from] LockError),
    #[error("the running image cannot be opened")]
    Image(#[source] std::io::Error),
}


/// The two files a start creates when absent: the service passes the creating opens, `isolation release` the existing-only ones.
#[derive(Clone, Copy)]
pub struct SiteOpens {
    pub lock: OpenLockFn,
    pub audit: OpenAuditFn,
    pub image: OpenImageFn,
    pub protect: ProtectFn,
    pub program: &'static str,
    pub sweep: SweepFn,
    pub now: fn() -> u64,
}


/// What the service and the console form pass: both files are created when absent.
pub const CREATING_OPENS: SiteOpens = SiteOpens {
    lock: open_lock_file,
    audit: open_file_log,
    image: open_current_image,
    protect: PROTECT_FN,
    program: PROGRAM_PATH,
    sweep: SWEEP_FN,
    now: wall_seconds,
};


#[derive(Debug, Error)]
pub enum ServeError {
    #[error("{USAGE}")]
    Usage,
    #[error("stopped at the round cap of {MAX_ROUNDS} rounds, restart the service")]
    RoundCap,
    #[error("cannot start")]
    Start(#[from] StartError),
    #[error("cannot install logging")]
    Logging(#[source] Box<dyn Error + Send + Sync>),
    #[error("cannot open agent.log")]
    LogRefused(#[source] Box<dyn Error + Send + Sync>),
    #[error("unexpected_location: the service runs only from the installed program path")]
    UnexpectedLocation,
    #[error("the service mode only runs on Windows")]
    ServiceUnavailable,
    #[error("the install mode only runs on Windows")]
    InstallUnavailable,
    #[error("the release keys file cannot be read")]
    ReleaseKeysRead(#[source] std::io::Error),
    #[error("the release keys file is not a valid release keys file")]
    ReleaseKeysInvalid,
    #[error("release-keys.yaml already exists and is never overwritten")]
    ReleaseKeysExist,
    #[error("release-keys.yaml cannot be created")]
    ReleaseKeysFile(#[source] sys_windows::types::UpdateFileError),
    #[error("release-keys.yaml cannot be written")]
    ReleaseKeysWrite(#[source] std::io::Error),
    #[error("{WEVTUTIL_PATH} is missing (or the system volume is not C:), the installer refuses")]
    SystemVolume,
    #[error("the installed program is not named ostyr-agent-windows.exe")]
    ProgramName,
    #[error("cannot find or read the program")]
    Program(#[source] std::io::Error),
    #[error("cannot write the install report")]
    Report(#[source] std::io::Error),
    #[error("not_elevated: run the isolation commands from an elevated prompt")]
    NotElevated,
    #[error("site_not_started: start the Ostyr service once, then run isolation release")]
    SiteNotStarted,
    #[error("isolation release failed: {0}")]
    ReleaseFailed(&'static str),
    #[error("isolation release could not be audited")]
    ReleaseAudit(#[source] AuditError),
    #[error("the consent helper only runs on Windows")]
    ConsentUnavailable,
    #[error("the consent helper ended with the answer code {0}")]
    ConsentAnswer(u8),
    #[error("the service ends so that the service manager restarts it onto the installed update")]
    UpdateRestart,
    #[error("the service manager refused")]
    Service(#[from] ServiceError),
    #[error("cannot build the runtime")]
    Runtime(#[source] std::io::Error),
    #[error("cannot wait for the stop signal")]
    Interrupt(#[source] std::io::Error),
    #[error("the blocking site {site} did not run")]
    Blocking {
        site: &'static str,
        #[source]
        source: BlockingError,
    },
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Interrupted,
    RoundCap,
}


/// Everything the start produced, kept for the life of the rounds (the directory handles stay open).
pub struct Started {
    pub engine: ReloadEngine<Settings>,
    pub observed: SharedObserved,
    pub guards: [File; GUARD_COUNT],
    pub agent: AgentFile,
    pub spool_dirs: SpoolDirs,
    pub audit: Arc<AuditLog<File>>,
    pub lock: File,
    pub image: Arc<HeldImage>,
}


/// What the process or the service reports: 0 clean, `EXIT_FAILURE` any failure, `EXIT_ROUND_CAP`, `EXIT_LOG_REFUSED`.
pub fn exit_number(result: &Result<(), ServeError>) -> u8 {
    match result {
        Ok(()) => 0,
        Err(ServeError::RoundCap) => EXIT_ROUND_CAP,
        Err(ServeError::LogRefused(_)) => EXIT_LOG_REFUSED,
        Err(ServeError::UpdateRestart) => EXIT_UPDATE_RESTART,
        Err(ServeError::ConsentAnswer(code)) => *code,
        Err(_) => EXIT_FAILURE,
    }
}


pub fn exit_code(result: &Result<(), ServeError>) -> ExitCode {
    ExitCode::from(exit_number(result))
}


#[doc = "The state directory, judged, and its open handle: kept for as long as anything is opened inside it; only `judged_state_directory` builds one.\n\n```compile_fail,E0451\nlet _forged = agent_windows::serve::JudgedDirectory { path: std::path::PathBuf::new(), handle: std::fs::File::open(\"x\").unwrap() };\n```\n"]
#[derive(Debug)]
pub struct JudgedDirectory {
    path: PathBuf,
    handle: File,
}


pub fn judged_path(directory: &JudgedDirectory) -> &Path {
    &directory.path
}


pub fn judged_handle(directory: &JudgedDirectory) -> &File {
    &directory.handle
}


/// The two ways the process is started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Console {
        state_dir: PathBuf,
        spool: PathBuf,
    },
    Service {
        state_dir: PathBuf,
        spool: PathBuf,
    },
    Install {
        release_keys: Option<PathBuf>,
    },
    Isolation {
        action: IsolationAction,
        state_dir: PathBuf,
        spool: PathBuf,
    },
    ConsentPrompt {
        requester: String,
        minutes: String,
    },
}


/// The mode, decided before anything is opened: `service <state> <spool>`, or the two-argument console form when the first word is not a mode word.
pub fn parse_mode(arguments: &[String]) -> Result<Mode, ServeError> {
    match arguments {
        [word, state_dir, spool] if word == SERVICE_WORD => Ok(Mode::Service {
            state_dir: PathBuf::from(state_dir),
            spool: PathBuf::from(spool),
        }),
        [word] if word == INSTALL_WORD => Ok(Mode::Install { release_keys: None }),
        [word, flag, file] if word == INSTALL_WORD && flag == RELEASE_KEYS_FLAG => Ok(Mode::Install {
            release_keys: Some(PathBuf::from(file)),
        }),
        [word, action_word, state_dir, spool] if word == ISOLATION_WORD => parse_action(action_word)
            .map(|action| Mode::Isolation {
                action,
                state_dir: PathBuf::from(state_dir),
                spool: PathBuf::from(spool),
            })
            .ok_or(ServeError::Usage),
        [word, requester, minutes] if word == CONSENT_WORD => Ok(Mode::ConsentPrompt {
            requester: requester.clone(),
            minutes: minutes.clone(),
        }),
        [state_dir, spool] if !RESERVED_WORDS.contains(&state_dir.as_str()) => Ok(Mode::Console {
            state_dir: PathBuf::from(state_dir),
            spool: PathBuf::from(spool),
        }),
        _ => Err(ServeError::Usage),
    }
}


/// The error and its causes on one line; a cause whose text the previous message already holds (a `{0}` display over its own source) is not repeated.
pub fn error_line(error: &dyn Error) -> String {
    std::iter::successors(Some(error), |inner: &&dyn Error| (*inner).source())
        .map(ToString::to_string)
        .fold(Vec::<String>::new(), |mut kept, text| {
            if kept.last().is_none_or(|previous| !previous.contains(&text)) {
                kept.push(text);
            }
            kept
        })
        .join(": ")
}


pub fn install_logging() -> Result<(), ServeError> {
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(std::io::stderr).with_ansi(false).finish())
        .map_err(|error| ServeError::Logging(Box::new(error)))
}


pub fn reload_context() -> ReloadContext {
    ReloadContext {
        actor_id: ACTOR.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: ACTOR.to_owned(),
        target: AUDIT_TARGET.to_owned(),
        origin: AUDIT_REQUEST.to_owned(),
    }
}


pub fn boxed_reload_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let owned = Arc::clone(log);
    Box::new(move |entry| append_declared(&owned, entry, &RELOAD_DECLARED_KEYS))
}


/// Every fixed name the service opens, creates or renames into the state and spool directories: the settings file, the audit file, each cursor and its temporary, the spool and its claim files.
pub fn entry_paths(state_dir: &Path, spool: &Path, audit_file: &str) -> Vec<PathBuf> {
    let sending = suffixed(spool, SENDING_SUFFIX);
    let channels = KNOWN_CHANNELS
        .iter()
        .flat_map(|channel| [cursor_path(state_dir, channel), cursor_temporary_path(state_dir, channel)]);
    [
        settings_path(state_dir),
        agent_file_path(state_dir),
        state_dir.join(audit_file),
        lock_path(state_dir),
        spool.to_path_buf(),
    ]
    .into_iter()
    .chain(channels)
    .chain(log_paths(state_dir))
    .chain([suffixed(&sending, TEMPORARY_SUFFIX), suffixed(&sending, ASIDE_SUFFIX), sending])
    .collect()
}


/// Opens and judges the directory that holds `file` (the Windows judge walks the parent of the path it is given) and returns its handle.
pub fn judged_directory(file: &Path) -> Result<File, AppError> {
    open_parent(file).map(|(handle, _)| handle)
}


/// Judges the state directory (through the settings file path inside it) and keeps its handle.
pub fn judged_state_directory(state_dir: &Path) -> Result<JudgedDirectory, AppError> {
    judged_directory(&settings_path(state_dir)).map(|handle| JudgedDirectory {
        path: state_dir.to_path_buf(),
        handle,
    })
}


/// Judges both directories (by a file path in each), then the settings file alone, reads it once, judges every entry, opens the audit file the read names and the engine on that same read; every later read of the file judges the entries again.
pub fn start_site(state_dir: &Path, spool: &Path, judge: EntriesJudge) -> Result<Started, StartError> {
    start_site_with(state_dir, spool, judge, &platform_openers())
}


/// `start_site` with the judged opens injected: the agent file, then `keys_file`, `key`, `certificate` and `platform_ca`, then the channel directories, all before the audit file is made.
pub fn start_site_with(state_dir: &Path, spool: &Path, judge: EntriesJudge, openers: &Openers) -> Result<Started, StartError> {
    start_site_opening(state_dir, spool, judge, (openers, &CREATING_OPENS))
}


/// `start_site_with` with the lock and audit opens injected.
pub fn start_site_opening(state_dir: &Path, spool: &Path, judge: EntriesJudge, tools: (&Openers, &SiteOpens)) -> Result<Started, StartError> {
    start_site_locked(state_dir, spool, judge, tools, None)
}


/// `start_site_opening` with the agent lock already held (the service takes it in `prepare`, before its log); `None` takes it here.
pub fn start_site_locked(
    state_dir: &Path,
    spool: &Path,
    judge: EntriesJudge,
    tools: (&Openers, &SiteOpens),
    held: Option<File>,
) -> Result<Started, StartError> {
    let (openers, opens) = tools;
    let file = settings_path(state_dir);
    let state_handle = judged_directory(&file).map_err(StartError::StateDir)?;
    let spool_handle = judged_directory(spool).map_err(StartError::SpoolDir)?;
    let lock = held.map_or_else(|| take_lock_with(&lock_path(state_dir), opens.lock, try_lock_exclusive), Ok)?;
    let image = (opens.image)().map_err(StartError::Image)?;
    let observed = SharedObserved::default();
    let settings_only = EntryCheck {
        judge,
        paths: vec![file.clone()],
    };
    let (first, policy_word) = observed_start_load(&file, &observed, &settings_only).map_err(StartError::Read)?;
    validate_settings(&first)?;
    let audit_name = audit_file_of(&first)?;
    let check = EntryCheck {
        judge,
        paths: entry_paths(state_dir, spool, audit_name),
    };
    check_entries(&check).map_err(StartError::Entry)?;
    let agent = read_agent_file(state_dir, spool, openers)?;
    judge_files(&agent, openers)?;
    let spool_dirs = open_spool_dirs_judged(&agent, platform_acl_judge, judge).map_err(StartError::ChannelDirs)?;
    note_absent_state(&agent.state_file);
    let log = Arc::new((opens.audit)(&state_dir.join(audit_name))?);
    let engine = open_settings_from(file, first, boxed_reload_audit(&log), reload_context(), Arc::clone(&observed), check)?;
    let mut spool_line = |kind: OwnLine, fields: Map<String, Value>| {
        let line = own_line(kind, run_stamp((opens.now)()), fields);
        append_locked(once(Ok(line)), spool, LOCK_ATTEMPTS, &mut pause_between_lock_attempts)
    };
    policy_start(state_dir, policy_word, &reload_context(), &*boxed_reload_audit(&log), &mut spool_line);
    update_start((state_dir, opens.program), (openers.trusted, opens.protect), &image, &mut spool_line);
    (opens.sweep)(state_dir);
    reap_at_start(state_dir);
    Path::new(opens.program).parent().iter().for_each(|directory| {
        reap_program_temp(directory);
    });
    Ok(Started {
        engine,
        observed,
        guards: [state_handle, spool_handle],
        agent,
        spool_dirs,
        audit: log,
        lock,
        image: Arc::new(image),
    })
}


/// A stop (a message or the sender dropped) ends the wait at once.
pub fn wait_or_stop(stop: &Receiver<()>, pace: Pace, seconds: u64) -> bool {
    !matches!(stop.recv_timeout(pace(seconds)), Err(RecvTimeoutError::Timeout))
}


/// One round: reload, run, log. A failed round backs off for one poll interval itself (`run_round` returns an error without waiting).
pub fn one_round(
    started: &Started,
    env: &mut PollEnv<'_>,
    round: &mut RoundState,
    pauses: (&Receiver<()>, Pace, Option<&SharedGauge>),
    stopped: &mut bool,
) {
    let (stop, pace, lost) = pauses;
    reload_once_per_refusal(&started.engine, &started.observed);
    let mut wait = |seconds: u64| *stopped = wait_or_stop(stop, pace, seconds);
    match run_round(&started.engine, env, round, &mut wait) {
        Ok(report) => {
            let polled = report.polled.len();
            let defender = report.defender;
            let defender_spool_full = report.defender_spool_full;
            let winget = report.winget;
            let metrics = report.metrics;
            info!(polled, defender, defender_spool_full, winget, metrics, "round done");
        }
        Err(error) => {
            let category = error.to_string();
            warn!(category, "round failed, retrying after the pause");
            let seconds = current_config(&started.engine).poll_interval_seconds;
            *stopped = wait_or_stop(stop, pace, seconds);
        }
    }
    if !*stopped {
        report_log_loss(env, lost);
    }
}


/// The log writes lost since the last round, as one spool line (a failed append gives them back, so the next round reports them again).
pub fn report_log_loss(env: &PollEnv<'_>, gauge: Option<&SharedGauge>) {
    if let Some(shared) = gauge {
        let missed = unreported(&shared.lost, &shared.spooled);
        if missed > 0 {
            let line = log_lost_line(missed, (env.now)());
            let appended = append_locked(std::iter::once(Ok(line)), env.spool, env.lock_attempts, &mut pause_between_lock_attempts);
            if let Err(error) = appended {
                shared.spooled.fetch_sub(missed, Ordering::SeqCst);
                warn!(%error, missed, "cannot report the lost log writes");
            }
        }
    }
}


/// Once the stop flag is set no child is started (the run fails at once); a child in flight is killed and reaped by the runner.
pub fn stoppable_run(run_fn: RunFn, stopping: &AtomicBool, request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    if stopping.load(Ordering::SeqCst) {
        Ok(RunEnd::Failed(None))
    } else {
        let mut owned = request.clone();
        owned.stop = Some(stopping);
        run_fn(&owned, sink)
    }
}


/// Rounds until a stop arrives or `max_rounds` rounds ran; `metrics` gives the host-metrics hooks (production passes `production_metrics`, `None` off Windows), `winget` is the lock shared with the deploy thread.
pub fn serve_rounds(
    started: &Started,
    site: (&Path, &Path),
    limits: (u64, RunFn, Pace),
    stop: (&Receiver<()>, &AtomicBool),
    extras: (Option<&SharedGauge>, MetricsSource, &WingetLock),
) -> Stop {
    let (lost, metrics, winget) = extras;
    let (max_rounds, run_fn, pace) = limits;
    let (state_dir, spool) = site;
    let (stop_receiver, stopping) = stop;
    let mut seen = SeenIds::new();
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| stoppable_run(run_fn, stopping, request, sink);
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir,
        spool,
        line_limit: DEFAULT_MAX_MESSAGE_BYTES / LINE_LIMIT_DIVISOR,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: MAX_OUTPUT_BYTES,
        deadline_seconds: QUERY_DEADLINE_SECONDS,
        max_spool_bytes: DEFAULT_MAX_SPOOL_BYTES,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: OffsetDateTime::now_utc,
    };
    let mut round = RoundState {
        winget_lock: Arc::clone(winget),
        ..round_with(metrics())
    };
    let mut stopped = false;
    (0..max_rounds)
        .find_map(|_| {
            one_round(started, &mut env, &mut round, (stop_receiver, pace, lost), &mut stopped);
            stopped.then_some(Stop::Interrupted)
        })
        .unwrap_or(Stop::RoundCap)
}


/// What the production rounds start with: the winget hooks and, where the platform has readers, the host-metrics hooks.
pub fn production_round() -> RoundState {
    round_with(production_metrics())
}


/// The production winget hooks and the given host-metrics hooks.
pub fn round_with(metrics: Option<MetricsHooks>) -> RoundState {
    RoundState {
        winget: Some(production_winget()),
        metrics,
        ..RoundState::default()
    }
}


pub fn production_winget() -> WingetHooks {
    WingetHooks {
        locate: locate_winget,
        run_id: current_run_id,
    }
}


pub fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}


/// Completes on `SIGTERM` or `SIGINT`; both handlers are installed when this returns.
#[cfg(unix)]
pub fn stop_signals() -> std::io::Result<InterruptWait> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
        Ok(())
    }))
}


/// Completes on Ctrl-C, Ctrl-Break, console close or shutdown; the handlers are installed when this returns.
#[cfg(not(unix))]
pub fn stop_signals() -> std::io::Result<InterruptWait> {
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
    let mut close = tokio::signal::windows::ctrl_close()?;
    let mut shutdown = tokio::signal::windows::ctrl_shutdown()?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = ctrl_c.recv() => (),
            _ = ctrl_break.recv() => (),
            _ = close.recv() => (),
            _ = shutdown.recv() => (),
        }
        Ok(())
    }))
}


/// What the service reports to the Service Control Manager: RUNNING once the start checks passed, STOP_PENDING when the stop arrives.
pub struct Hooks<'a> {
    pub running: &'a dyn Fn() -> Result<(), ServeError>,
    pub stopping: &'a dyn Fn() -> Result<(), ServeError>,
}


pub fn no_report() -> Result<(), ServeError> {
    Ok(())
}


pub const NO_HOOKS: Hooks<'static> = Hooks {
    running: &no_report,
    stopping: &no_report,
};


/// Starts, then runs the rounds on a blocking thread and the channel session beside them until `interrupt` resolves or a cap is reached.
pub async fn start(
    state_dir: &Path,
    spool: &Path,
    limits: (u64, SessionConfig),
    run_fn: RunFn,
    pace: Pace,
    judge: EntriesJudge,
    interrupt: InterruptWait,
) -> Result<(), ServeError> {
    let (max_rounds, session) = limits;
    start_with(
        state_dir,
        spool,
        max_rounds,
        (run_fn, pace, judge),
        (interrupt, &NO_HOOKS, None, session, None),
        (keep_stage, no_metrics, unsupported_body),
    )
    .await
}


/// The stop: the flag is raised first (no child starts, the one in flight is killed), then the round loop's sender is dropped, then STOP_PENDING is reported.
pub fn begin_stop(stopping: &AtomicBool, round_sender: std::sync::mpsc::Sender<()>, hooks: &Hooks<'_>) {
    stopping.store(true, Ordering::SeqCst);
    drop(round_sender);
    if let Err(error) = (hooks.stopping)() {
        warn!(error = %error_line(&error), "cannot report the stop");
    }
}


/// The name of the site that runs the rounds, in `ServeError::Blocking`.
pub const ROUNDS_SITE: &str = "serve_rounds";


/// The thread name of the rounds.
pub const ROUNDS_THREAD: &str = "serve-rounds";


/// The rounds thread that could not start or was lost, as a named error.
pub fn rounds_failed(source: BlockingError) -> ServeError {
    ServeError::Blocking { site: ROUNDS_SITE, source }
}


/// The result of the body once the race is over and the session is gone: the rounds worker is joined here, never left running.
pub async fn conclude(
    ended: Ended,
    worker: impl Future<Output = Result<Stop, BlockingError>> + Unpin,
    stopping: &AtomicBool,
    round_sender: std::sync::mpsc::Sender<()>,
    hooks: &Hooks<'_>,
) -> Result<(), ServeError> {
    let stop = match ended {
        Ended::Interrupted(waited) => {
            begin_stop(stopping, round_sender, hooks);
            waited.map_err(ServeError::Interrupt)?;
            worker.await.map_err(rounds_failed)?
        }
        Ended::Rounds(done) => done.map_err(rounds_failed)?,
        Ended::SessionEnded(cycles) => {
            warn!(cycles, "the channel session reached its cycle cap");
            drop(round_sender);
            worker.await.map_err(rounds_failed)?;
            Stop::RoundCap
        }
    };
    match stop {
        Stop::Interrupted => {
            info!("stopped on request");
            Ok(())
        }
        Stop::RoundCap => Err(ServeError::RoundCap),
    }
}


/// The outcome sink of production: the spool the rounds append to, the cap read from the live settings at each append.
pub fn outcome_sink(started: &Arc<Started>, spool: &Path) -> OutcomeSink {
    let live = Arc::clone(started);
    OutcomeSink {
        spool: spool.to_path_buf(),
        limit: Arc::new(move || current_config(&live.engine).max_spool_bytes),
        lock_attempts: LOCK_ATTEMPTS,
        pause: Arc::new(pause_between_lock_attempts),
        now: OffsetDateTime::now_utc,
        failed: AtomicU64::new(0),
    }
}


/// The milliseconds since the first call: a monotonic clock.
pub fn monotonic_millis() -> u64 {
    static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);
    u64::try_from(ORIGIN.elapsed().as_millis()).unwrap_or(u64::MAX)
}


/// The pause between two polls of the policy confirmation.
pub fn pause_policy_poll() {
    std::thread::sleep(Duration::from_millis(POLICY_POLL_MILLIS));
}


/// The policy executor's environment: the live settings engine reloaded and read through the one `Started`.
pub fn policy_env(started: &Arc<Started>, state_dir: &Path) -> PolicyEnv {
    let reloading = Arc::clone(started);
    let observing = Arc::clone(started);
    PolicyEnv {
        state_dir: state_dir.to_path_buf(),
        open: platform_openers().trusted,
        replace: REPLACE_FN,
        reload: Arc::new(move || reload_once_per_refusal(&reloading.engine, &reloading.observed)),
        in_force: Arc::new(move || current_config(&observing.engine).policy_sha256.clone()),
        clock: Arc::new(monotonic_millis),
        pause: Arc::new(pause_policy_poll),
        stop: Arc::new(AtomicBool::new(false)),
        busy: AtomicBool::new(false),
        pending: std::sync::Mutex::new(VecDeque::new()),
    }
}


/// The deploy thread's environment: `stop` is the flag every other worker of the service watches, the winget lock is the one the rounds take.
pub fn deploy_env(state_dir: &Path, stop: &Arc<AtomicBool>) -> DeployEnv {
    DeployEnv {
        state_dir: state_dir.to_path_buf(),
        slot: AtomicBool::new(false),
        pending: std::sync::Mutex::new(VecDeque::new()),
        winget: WingetLock::default(),
        stop: Arc::clone(stop),
        clock: Arc::new(monotonic_millis),
        pause: Arc::new(pause_policy_poll),
        body: unsupported_body,
        run: deploy_step_fn(),
        locate: locate_winget,
        service: SERVICE_READ_FN,
        registry: registry_reader(),
        restart: restart_keys(),
        protect: PROTECT_FN,
        open: TRUSTED_OPEN,
        links: held_links,
    }
}


/// The admin worker's environment: the audit opened at start, the agent file's tenant.
pub fn admin_env(started: &Arc<Started>, state_dir: &Path, spool: &Path, judge: EntriesJudge, restart: Arc<Notify>) -> AdminEnv {
    let channel = endpoint_addresses(&started.agent).unwrap_or_else(|failure| {
        warn!(%failure, "the channel endpoints are unreadable, an isolation will be refused");
        Vec::new()
    });
    let policy = policy_env(started, state_dir);
    let deploy = deploy_env(state_dir, &policy.stop);
    AdminEnv {
        state_dir: state_dir.to_path_buf(),
        status: STATUS_FN,
        audit: Arc::clone(&started.audit),
        context: ReloadContext {
            actor_id: COMMAND_MODULE.to_owned(),
            tenant: started.agent.tenant.clone(),
            module: COMMAND_MODULE.to_owned(),
            target: AUDIT_TARGET.to_owned(),
            origin: AUDIT_REQUEST.to_owned(),
        },
        isolation: IsolationEnv {
            agent: started.agent.clone(),
            channel,
            judge,
            isolate: ISOLATE_FN,
            listing: LISTING_FN,
            range: RANGE_FN,
            workers: range_workers(MAX_RANGE_WORKERS),
            reads: range_workers(MAX_STATUS_READS),
            read_timeout: Duration::from_secs(ISOLATION_READ_SECONDS),
            spawn: spawn_named,
        },
        restart,
        last_isolate: Mutex::new(None),
        outcomes: Arc::new(outcome_sink(started, spool)),
        terminate: TERMINATE_FN,
        policy: Arc::new(policy),
        update: Arc::new(production_stage_env(
            state_dir,
            platform_openers().trusted,
            update_dial(&started.agent),
            Arc::clone(&started.image),
        )),
        deploy: Arc::new(deploy),
    }
}


/// `start` with the status hooks: `running` only after the start checks passed, `stopping` as soon as the stop arrives (a failed report is logged, the stop goes on). The session future is the only owner of the executors: when the race ends it is dropped, the flag is raised, the queue closes, and the admin worker settles the order in flight while the rounds worker is joined.
pub async fn start_with(
    state_dir: &Path,
    spool: &Path,
    max_rounds: u64,
    parts: (RunFn, Pace, EntriesJudge),
    wiring: (InterruptWait, &Hooks<'_>, Option<SharedGauge>, SessionConfig, Option<File>),
    extras: (StageHook, MetricsSource, DeployBodyFn),
) -> Result<(), ServeError> {
    let (stage, metrics, deploy) = extras;
    start_with_isolation(
        state_dir,
        spool,
        max_rounds,
        parts,
        wiring,
        (ISOLATE_FN, LISTING_FN, RANGE_FN, spawn_named, stage, metrics, deploy),
    )
    .await
}


/// The production update environment is kept as `admin_env` built it; a test passes a hook that replaces its pieces.
pub fn keep_stage(_stage: &mut StageEnv) {}


/// The interrupt, or the end the update thread asks for once its renames are done; a stop that is ready first wins.
pub async fn interrupt_or_update(interrupt: InterruptWait, update: &StageEnv, update_ended: &AtomicBool) -> std::io::Result<()> {
    tokio::select! {
        biased;
        waited = interrupt => waited,
        () = update.end.notified() => {
            update_ended.store(true, Ordering::SeqCst);
            Ok(())
        }
    }
}


/// A clean stop is `UpdateRestart` when the update asked for the end, so the service reports a service-specific error and the SCM restarts it.
pub fn update_exit(concluded: Result<(), ServeError>, update_ended: &AtomicBool) -> Result<(), ServeError> {
    concluded.and_then(|()| {
        if update_ended.load(Ordering::SeqCst) {
            Err(ServeError::UpdateRestart)
        } else {
            Ok(())
        }
    })
}


/// Tells the watch thread that the channel answered; a thread that is gone is a warning.
pub fn forward_healthy(sender: &std::sync::mpsc::Sender<()>) {
    if sender.send(()).is_err() {
        warn!("the update watch is gone, the heartbeat is not forwarded");
    }
}


/// Forwards the first answered heartbeat to the watch thread (a std channel: the thread must not depend on this runtime's polling).
pub fn spawn_relay(healthy: Arc<Notify>, sender: std::sync::mpsc::Sender<()>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        healthy.notified().await;
        forward_healthy(&sender);
    })
}


/// Claims the update slot and starts the watch thread of an installed update (none when this image has no marker to confirm); a refused start is a named error.
pub fn start_watch(stage: &Arc<StageEnv>, spool: &Path, spawn: SpawnFn, receiver: Receiver<()>) -> Result<(), ServeError> {
    let (stage_owned, spool_owned) = (Arc::clone(stage), spool.to_path_buf());
    watched_marker(stage)
        .map(|(held, marker)| {
            let guard = claim_watch(stage);
            agent_channel::blocking::started(spawn(
                WATCH_THREAD,
                Box::new(move || watch_job(stage_owned, spool_owned, held, marker, receiver, guard)),
            ))
            .map_err(|source| ServeError::Blocking { site: WATCH_THREAD, source })
        })
        .unwrap_or(Ok(()))
}


/// The ping, status, isolate, kill, change-policy, update, open-desktop, av-scan and deploy calls a session routes.
pub const SESSION_CALLS: usize = 9;


/// The executors a Windows session routes commands to, carrying the compiled agent version the heartbeats report.
pub fn session_executors<'a>(calls: [&'a ExecuteFn<'a>; SESSION_CALLS], restart: &'a Notify, healthy: &'a Notify) -> Executors<'a> {
    let [ping, status, isolate, kill, change_policy, update, desktop, av_scan, deploy] = calls;
    Executors {
        ping: Some(ping),
        collect_status: Some(status),
        isolate: Some(isolate),
        kill: Some(kill),
        change_policy: Some(change_policy),
        update: Some(update),
        desktop: Some(desktop),
        av_scan: Some(av_scan),
        deploy: Some(deploy),
        restart: Some(restart),
        healthy: Some(healthy),
        version: AGENT_WINDOWS_VERSION,
        ..Executors::default()
    }
}


/// `start_with` with the isolate and status calls and the metrics source given: production passes `ISOLATE_FN`, `LISTING_FN`, `RANGE_FN` and `production_metrics`, the last one is the deploy body, `deploy_body` in the service; a test passes fakes.
pub async fn start_with_isolation(
    state_dir: &Path,
    spool: &Path,
    max_rounds: u64,
    parts: (RunFn, Pace, EntriesJudge),
    wiring: (InterruptWait, &Hooks<'_>, Option<SharedGauge>, SessionConfig, Option<File>),
    calls: (IsolateWithFn, ListingFn, RangeReadFn, SpawnFn, StageHook, MetricsSource, DeployBodyFn),
) -> Result<(), ServeError> {
    let (run_fn, pace, judge) = parts;
    let (interrupt, hooks, lost, session, held_lock) = wiring;
    let started = Arc::new(start_site_locked(
        state_dir,
        spool,
        judge,
        (&platform_openers(), &CREATING_OPENS),
        held_lock,
    )?);
    let restart = Arc::new(Notify::new());
    let healthy = Arc::new(Notify::new());
    let mut env = admin_env(&started, state_dir, spool, judge, Arc::clone(&restart));
    env.isolation.isolate = calls.0;
    env.isolation.listing = calls.1;
    env.isolation.range = calls.2;
    env.isolation.spawn = calls.3;
    Arc::get_mut(&mut env.update).iter_mut().for_each(|stage| (calls.4)(stage));
    Arc::get_mut(&mut env.deploy).iter_mut().for_each(|deploy| deploy.body = calls.6);
    state_at_start(&env.isolation, &started.audit).await;
    info!(version = AGENT_WINDOWS_VERSION, "agent started");
    (hooks.running)()?;
    settle_interrupted(&env.deploy, (&env.audit, &env.context, &env.outcomes));
    let (health_sender, health_receiver) = std::sync::mpsc::channel::<()>();
    start_watch(&env.update, spool, calls.3, health_receiver)?;
    let relay = spawn_relay(Arc::clone(&healthy), health_sender);
    let stopping = Arc::clone(&env.policy.stop);
    let worker_flag = Arc::clone(&stopping);
    let (stop_sender, stop_receiver) = std::sync::mpsc::channel::<()>();
    let (state_owned, spool_owned) = (state_dir.to_path_buf(), spool.to_path_buf());
    let worker_started = Arc::clone(&started);
    let winget = Arc::clone(&env.deploy.winget);
    let mut worker = start_on_thread(calls.3, ROUNDS_THREAD, move || {
        serve_rounds(
            &worker_started,
            (&state_owned, &spool_owned),
            (max_rounds, run_fn, pace),
            (&stop_receiver, &worker_flag),
            (lost.as_ref(), calls.5, &winget),
        )
    })
    .map_err(rounds_failed)?;
    let (queue, orders) = admin_queue();
    let admin = run_admin_worker(orders, &env, &stopping, MAX_ORDER_POLLS);
    let (scan_sender, scan_jobs) = scan_queue();
    let scanning = run_scan_worker(scan_jobs, &env, run_fn, &stopping, MAX_ORDER_POLLS);
    let (desktop_sender, desktop_orders) = desktop_queue();
    let desktop_worker = tokio::spawn(run_desktop_worker(
        desktop_orders,
        Arc::new(production_desktop(&started, state_dir, calls.3, session.pause)),
        MAX_ORDER_POLLS,
    ));
    let sessions = async {
        let ping = admin_execute_fn(queue.clone(), AdminKind::Ping);
        let status = admin_execute_fn(queue.clone(), AdminKind::CollectStatus);
        let isolate = admin_execute_fn(queue.clone(), AdminKind::Isolate);
        let kill = kill_execute_fn(queue.clone());
        let policy = policy_execute_fn(queue.clone(), Arc::clone(&env.policy));
        let update = update_execute_fn(queue.clone(), Arc::clone(&env.update));
        let deploy = deploy_execute_fn(queue, Arc::clone(&env.deploy));
        let av_scan = av_scan_execute_fn(scan_permit(), scan_sender);
        let desktop = desktop_execute_fn(
            Arc::new(AtomicBool::new(false)),
            desktop_sender,
            Arc::new(std::sync::Mutex::new(VecDeque::new())),
        );
        let executors = session_executors(
            [
                ping.as_ref(),
                status.as_ref(),
                isolate.as_ref(),
                kill.as_ref(),
                policy.as_ref(),
                update.as_ref(),
                desktop.as_ref(),
                av_scan.as_ref(),
                deploy.as_ref(),
            ],
            restart.as_ref(),
            healthy.as_ref(),
        );
        (session.cycles)(&started.agent, &started.spool_dirs, &executors, &session).await
    };
    let update_ended = AtomicBool::new(false);
    let guarded = async {
        let ended = race(
            then_stop(interrupt_or_update(interrupt, &env.update, &update_ended), &stopping),
            then_stop(&mut worker, &stopping),
            then_stop(sessions, &stopping),
        )
        .await;
        conclude(ended, worker, &stopping, stop_sender, hooks).await
    };
    let concluded = tokio::join!(guarded, admin, scanning).0;
    relay.abort();
    desktop_worker.abort();
    update_exit(concluded, &update_ended)
}


pub async fn run(arguments: &[String], interrupt: InterruptWait) -> Result<(), ServeError> {
    let (state_dir, spool) = match parse_mode(arguments)? {
        Mode::Console { state_dir, spool } => Ok((state_dir, spool)),
        Mode::Service { .. } | Mode::Install { .. } | Mode::Isolation { .. } | Mode::ConsentPrompt { .. } => Err(ServeError::Usage),
    }?;
    install_logging()?;
    start(
        &state_dir,
        &spool,
        (
            MAX_ROUNDS,
            SessionConfig {
                pause: sleep_pause,
                max_cycles: MAX_ROUNDS,
                cycles: boxed_cycles,
            },
        ),
        crate::run::run_process,
        seconds,
        platform_entries_judge,
        interrupt,
    )
    .await
}


/// The console form: a runtime of its own, Ctrl-C and its kin stop it.
pub fn run_console(arguments: &[String]) -> Result<(), ServeError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ServeError::Runtime)?;
    runtime.block_on(async { run(arguments, stop_signals().map_err(ServeError::Interrupt)?).await })
}


/// The process entry: the mode first, then the console form or the service.
pub fn dispatch(arguments: &[String]) -> Result<(), ServeError> {
    match parse_mode(arguments)? {
        Mode::Console { .. } => run_console(arguments),
        Mode::Service { .. } => crate::service::run_service_mode(),
        Mode::Install { release_keys } => crate::install::run_install_mode(release_keys.as_deref()),
        Mode::Isolation { action, state_dir, spool } => crate::release::run_isolation_mode(action, &state_dir, &spool),
        Mode::ConsentPrompt { requester, minutes } => crate::desktop_consent::run_helper_mode(&requester, &minutes),
    }
}
