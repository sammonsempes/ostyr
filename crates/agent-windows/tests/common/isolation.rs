use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::spawn_named;
use agent_channel::relay::endpoint_addresses;
use agent_channel::spool_dirs::accept_any_entries;
use agent_windows::deploy_restart::RestartKeys;
use agent_windows::deploy_slot::{unsupported_body, DeployEnv};
use agent_windows::isolation::IsolationEnv;
use agent_windows::isolation::APPLY_THREAD;
use agent_windows::outcome::{OutcomeSink, OUTCOME_THREAD};
use agent_windows::policy_change::{PolicyEnv, REPLACE_FN};
use agent_windows::update_install::HeldImage;
use agent_windows::update_stage::{open_staged_file, StageEnv};
use agent_windows::update_swap::SwapEnv;
use core_config::parse::parse_document;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Duration;
use sys_windows::isolation_types::{IsolationError, IsolationPlan, IsolationStatus, ListedStatus, PortRange, PortRanges, RangeCheck, Verdict};
use sys_windows::range_workers::range_workers;
use sys_windows::types::{ProtectedDir, RangeWorkers, SysmonReadError, UpdateFileError};
use time::OffsetDateTime;


static LOGGING: LazyLock<bool> = LazyLock::new(|| {
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    )
    .is_ok()
});


pub const LISTED_SERVER: &str = "192.0.2.1:8443";


pub const RANGE_LOW: u16 = 40_000;


pub const RANGE_HIGH: u16 = 45_000;


pub const WORKER_CAP: usize = 2;


pub const READ_SECONDS: u64 = 30;


/// The machine range the fake read returns: the apply and its read-back must both be handed exactly this one.
pub fn machine_ranges() -> PortRanges {
    let range = PortRange {
        low: RANGE_LOW,
        high: RANGE_HIGH,
    };
    PortRanges { v4: range, v6: range }
}


pub fn ranged(_workers: &RangeWorkers) -> Result<PortRanges, IsolationError> {
    Ok(machine_ranges())
}


pub fn applied(_plan: &IsolationPlan, ranges: &PortRanges) -> Result<(), IsolationError> {
    if *ranges == machine_ranges() {
        Ok(())
    } else {
        Err(IsolationError::EmptyPlan)
    }
}


pub fn isolated(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Ok(IsolationStatus {
        verdict: Verdict::Isolated,
        findings: Vec::new(),
    })
}


/// A listing that is isolated and checked only when handed the machine range, unverified without one.
pub fn listed_isolated(plan: &IsolationPlan, ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    let range = match ranges {
        Some(given) if *given == machine_ranges() => Ok(RangeCheck::Checked),
        Some(_) => Err(IsolationError::EmptyPlan),
        None => Ok(RangeCheck::Unverified),
    }?;
    isolated(plan).map(|status| ListedStatus { status, range })
}


/// The agent file of a state directory with the given server text in place of the default loopback one.
pub fn agent_with(state: &Path, server: &str) -> Result<AgentFile, Box<dyn std::error::Error>> {
    let quoted = |name: &str| format!("{:?}", state.join(name).display().to_string());
    let text = format!(
        "server: {server}\nserver_name: ostyr.example\ncertificate: {0}\nkey: {0}\nplatform_ca: {0}\ntenant: lab\nagent_id: pc01\n\
         keys_file: {0}\nstate_file: {1}\naudit_file: {2}\nspool_file: {3}\nsequence_file: {4}\nexecuted_file: {5}\n",
        quoted("pki"),
        quoted("command.state"),
        quoted("channel-audit.log"),
        quoted("spool"),
        quoted("spool.sequence"),
        quoted("executed.log"),
    );
    Ok(parse_document::<AgentFile>(&text, "agent.yaml")?)
}


/// Installs the global subscriber before any tracing macro runs, so the argument lines are covered whatever the order.
pub fn force_logging() -> Result<(), Box<dyn std::error::Error>> {
    LOGGING.then_some(()).ok_or_else(|| "the global subscriber was taken".into())
}


/// An isolation environment on a listed server, both WFP calls succeeding and every entry judged good.
pub fn isolation_env(state: &Path) -> Result<IsolationEnv, Box<dyn std::error::Error>> {
    force_logging()?;
    let agent = agent_with(state, LISTED_SERVER)?;
    let channel = endpoint_addresses(&agent)?;
    Ok(IsolationEnv {
        agent,
        channel,
        judge: accept_any_entries,
        isolate: applied,
        listing: listed_isolated,
        range: ranged,
        workers: range_workers(WORKER_CAP),
        reads: range_workers(WORKER_CAP),
        read_timeout: Duration::from_secs(READ_SECONDS),
        spawn: spawn_named,
    })
}


pub const ZERO_BYTE: u8 = 0;


/// A thread start the operating system refuses: the job is dropped unrun.
pub fn refusing_spawn(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
}


/// A thread that starts and never runs its job: the box is dropped, so the result is lost.
pub fn dropping_spawn(_name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    drop(job);
    Ok(())
}


/// A start no code path may reach: it unwinds, so the test that reaches it fails.
pub fn forbidden_spawn(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == OUTCOME_THREAD {
        spawn_named(name, job)
    } else {
        std::panic::resume_unwind(Box::new(ZERO_BYTE))
    }
}


/// Refuses only the isolation apply thread; the outcome append thread starts.
pub fn apply_refusing_spawn(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == APPLY_THREAD {
        refusing_spawn(name, job)
    } else {
        spawn_named(name, job)
    }
}


/// Loses only the isolation apply thread; the outcome append thread starts.
pub fn apply_dropping_spawn(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == APPLY_THREAD {
        dropping_spawn(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub const SINK_LIMIT: u64 = 1_048_576;


pub const SINK_ATTEMPTS: u32 = 3;


pub fn fixed_now() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH
}


pub fn no_pause() {}


/// A sink on `spool` with a roomy cap, three lock attempts, no pause and a frozen clock.
pub fn sink_at(spool: &Path) -> Arc<OutcomeSink> {
    Arc::new(OutcomeSink {
        spool: spool.to_path_buf(),
        limit: Arc::new(|| SINK_LIMIT),
        lock_attempts: SINK_ATTEMPTS,
        pause: Arc::new(no_pause),
        now: fixed_now,
        failed: AtomicU64::new(0),
    })
}


/// An inert policy environment: no engine behind it, so a change never confirms.
pub fn policy_env(state: &Path) -> Arc<PolicyEnv> {
    Arc::new(PolicyEnv {
        state_dir: state.to_path_buf(),
        open: |path| {
            std::fs::File::open(path).map_err(|source| sys_windows::types::DirAclError::Open {
                path: path.to_path_buf(),
                kind: source.kind(),
            })
        },
        replace: REPLACE_FN,
        reload: Arc::new(|| ()),
        in_force: Arc::new(|| None),
        clock: Arc::new(|| 0),
        pause: Arc::new(|| ()),
        stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        busy: std::sync::atomic::AtomicBool::new(false),
        pending: std::sync::Mutex::new(std::collections::VecDeque::new()),
    })
}


/// A protect double: the directory is made and opened plainly (no DACL off Windows).
pub fn protect_plain(path: &Path) -> Result<sys_windows::types::ProtectedDir, sys_windows::types::ServiceError> {
    std::fs::create_dir_all(path).map_err(|_error| sys_windows::types::ServiceError::NotElevated)?;
    let handle = std::fs::File::open(path).map_err(|_error| sys_windows::types::ServiceError::NotElevated)?;
    Ok(sys_windows::types::ProtectedDir {
        path: path.to_path_buf(),
        handle,
    })
}


/// The plain judged-open double.
pub fn open_plain(path: &Path) -> Result<std::fs::File, sys_windows::types::DirAclError> {
    std::fs::File::open(path).map_err(|source| sys_windows::types::DirAclError::Open {
        path: path.to_path_buf(),
        kind: source.kind(),
    })
}


/// An inert update environment: every fetch fails at its dial, so an order ends `fetch_failed` after its checks.
pub fn update_env(state: &Path) -> Result<Arc<StageEnv>, Box<dyn std::error::Error>> {
    Ok(Arc::new(stage_base(state)?))
}


pub const PROGRAM_FILE_NAME: &str = "ostyr-agent-windows.exe";


pub const OLD_IMAGE: &[u8] = b"the running image";


/// The program directory of a fixture under `state`, holding the running image: everything real on a temporary directory.
pub fn fake_swap(state: &Path) -> Result<SwapEnv, Box<dyn std::error::Error>> {
    let program_dir = state.join("program");
    std::fs::create_dir_all(&program_dir)?;
    let program_path = program_dir.join(PROGRAM_FILE_NAME);
    std::fs::write(&program_path, OLD_IMAGE)?;
    Ok(SwapEnv {
        program_dir,
        image: Arc::new(HeldImage {
            file: std::fs::File::open(&program_path)?,
            path: program_path.clone(),
        }),
        program_path,
        judge: judge_plain,
        create: create_plain,
        rename: agent_windows::update_install::rename_in,
        free_bytes: free_plenty,
        reopen_temp: agent_windows::update_install::open_held,
        identity: agent_windows::update_install::held_identity,
        reopen_program: agent_windows::update_install::open_held,
    })
}


pub fn judge_plain(path: &Path) -> Result<ProtectedDir, UpdateFileError> {
    std::fs::File::open(path)
        .map(|handle| ProtectedDir {
            path: path.to_path_buf(),
            handle,
        })
        .map_err(|error| UpdateFileError::Io {
            operation: "judge",
            kind: error.kind(),
        })
}


pub fn create_plain(directory: &ProtectedDir, name: &str) -> Result<std::fs::File, UpdateFileError> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.path.join(name))
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => UpdateFileError::Exists,
            kind => UpdateFileError::Io { operation: "create", kind },
        })
}


pub fn free_plenty(_path: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}


pub fn stage_base(state: &Path) -> Result<StageEnv, Box<dyn std::error::Error>> {
    Ok(StageEnv {
        keys_path: state.join("release-keys.yaml"),
        state_dir: state.to_path_buf(),
        open: open_plain,
        protect: protect_plain,
        open_staged: open_staged_file,
        fetch: Box::new(|_runtime, _sha256, _size, _directory| Err(agent_channel::error::FetchError::Connect)),
        now: || 0,
        version: "0.1.0",
        slot: std::sync::atomic::AtomicBool::new(false),
        pending: std::sync::Mutex::new(std::collections::VecDeque::new()),
        swap: fake_swap(state)?,
        end: tokio::sync::Notify::new(),
        health_deadline: std::time::Duration::from_secs(agent_windows::update_confirm::HEALTH_DEADLINE_SECONDS),
    })
}


/// Where the deployment clocks start: far from zero, so a wait counted from zero is over at once.
pub const CLOCK_START: u64 = 10_000_000_000;


/// A deploy environment with the shipped body, a frozen clock and no pause.
pub fn deploy_env(state: &Path) -> Arc<DeployEnv> {
    Arc::new(deploy_base(state))
}


/// A key with no value: nothing waits for a restart.
pub fn empty_registry() -> sys_windows::types::RegistrySnapshot {
    sys_windows::types::RegistrySnapshot {
        last_write: 0,
        values: Vec::new(),
        subkeys: Vec::new(),
        refused: Vec::new(),
        descriptor: sys_windows::types::ParsedDescriptor {
            owner: String::new(),
            dacl: None,
        },
    }
}


/// How long one call on the restart key may take, in production.
pub const KEY_SECONDS: u64 = 5;


/// Restart keys in memory: as Windows keeps them until a restart, a second one of a name is refused, and so is another deadline.
pub fn keys_in_memory() -> RestartKeys {
    let held: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>> = Arc::default();
    let (looked, made, forgotten) = (Arc::clone(&held), Arc::clone(&held), held);
    let failure = || SysmonReadError::WorkerFailed;
    let in_time = move |wait: Duration| (wait == Duration::from_secs(KEY_SECONDS)).then_some(()).ok_or(failure());
    RestartKeys {
        exists: Arc::new(move |digest, wait| {
            in_time(wait)?;
            looked.lock().map(|keys| keys.contains(digest)).map_err(|_poisoned| failure())
        }),
        make: Arc::new(move |digest, wait| {
            in_time(wait)?;
            let is_new = made.lock().map_err(|_poisoned| failure())?.insert(digest.to_owned());
            is_new.then_some(()).ok_or(failure())
        }),
        forget: Arc::new(move |digest, wait| {
            in_time(wait)?;
            forgotten
                .lock()
                .map(|mut keys| keys.retain(|name| name != digest))
                .map_err(|_poisoned| failure())
        }),
    }
}


pub fn deploy_base(state: &Path) -> DeployEnv {
    DeployEnv {
        state_dir: state.to_path_buf(),
        slot: std::sync::atomic::AtomicBool::new(false),
        pending: std::sync::Mutex::new(std::collections::VecDeque::new()),
        winget: agent_windows::types::WingetLock::default(),
        stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        clock: Arc::new(|| CLOCK_START),
        pause: Arc::new(|| ()),
        body: unsupported_body,
        run: Arc::new(|_step, _mode, _stop| Err(agent_windows::error::DeployRunError::Deadline(0))),
        locate: || Err(agent_windows::winget_find::FindError::NotFound),
        service: |_name, _wait| Err(sys_windows::types::SysmonReadError::WorkerFailed),
        registry: Arc::new(|_subkey, _wait| Ok(empty_registry())),
        restart: keys_in_memory(),
        protect: protect_plain,
        open: open_plain,
        links: agent_windows::deploy_state::held_links,
    }
}
