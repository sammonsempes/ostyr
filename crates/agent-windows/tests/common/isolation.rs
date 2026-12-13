use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::spawn_named;
use agent_channel::relay::endpoint_addresses;
use agent_channel::spool_dirs::accept_any_entries;
use agent_windows::isolation::IsolationEnv;
use agent_windows::isolation::APPLY_THREAD;
use agent_windows::outcome::{OutcomeSink, OUTCOME_THREAD};
use agent_windows::policy_change::{PolicyEnv, REPLACE_FN};
use agent_windows::update_stage::{open_staged_file, StageEnv};
use core_config::parse::parse_document;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::Duration;
use sys_windows::isolation_types::{IsolationError, IsolationPlan, IsolationStatus, ListedStatus, PortRange, PortRanges, RangeCheck, Verdict};
use sys_windows::range_workers::range_workers;
use sys_windows::types::RangeWorkers;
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
pub fn update_env(state: &Path) -> Arc<StageEnv> {
    Arc::new(stage_base(state))
}


pub fn stage_base(state: &Path) -> StageEnv {
    StageEnv {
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
    }
}
