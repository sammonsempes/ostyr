use agent_channel::app::reload_context;
use agent_channel::model::CommandKind;
use agent_command::model::KeyClass;
use agent_linux::cursor::open_state_dir;
use agent_linux::follow::poll;
use agent_linux::model::{Follower, OutcomeSink, OutcomeTicket, Paths, Report, SourceSettings, StateDir};
use agent_linux::model::{LinuxFile, LINUX_MODULE};
use agent_linux::policy::load_with_policy;
use agent_linux::policy_change::{no_staged_step, production_policy_env, rename_in, PolicyEnv, PolicyHooks};
use agent_linux::settings::{settings_loader, settings_state};
use agent_linux::trusted::read_trusted_capped;
use agent_linux::types::SpoolLock;
use core_config::reload::{open_engine, ReloadEngine};
use core_config::types::SharedAuditFn;
use parking_lot::Mutex;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


pub const EXEC: &str = r#"{"process_exec":{"process":{"pid":42,"uid":1000,"cwd":"/home/alice","binary":"/usr/bin/curl","arguments":"-s"}},"node_name":"node-1","time":"2026-11-03T10:00:00Z"}"#;


pub const UNKNOWN: &str = r#"{"process_loader":{"process":{"pid":1,"binary":"/sbin/init"}},"node_name":"node-1","time":"2026-11-03T10:00:07Z"}"#;


pub const FOREIGN_TENANT: &str =
    r#"{"tenant":"other","process_exec":{"process":{"pid":43,"binary":"/bin/id"}},"node_name":"node-1","time":"2026-11-03T10:00:00Z"}"#;


pub const LINE_LIMIT: usize = 1_000_000;


pub struct Setup {
    pub dir: TempDir,
    pub paths: Paths,
    pub state: StateDir,
    pub follower: Follower,
}


pub fn setup() -> Result<Setup, Box<dyn Error>> {
    let dir = tempdir()?;
    let paths = Paths {
        spawn: agent_channel::blocking::spawn_named,
        export: dir.path().join("export.json"),
        cursor_file: dir.path().join("cursor"),
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        lock: SpoolLock::default(),
        host: None,
        monotonic: agent_linux::sensor::monotonic_seconds,
    };
    let state = open_state_dir(&paths.cursor_file)?;
    Ok(Setup {
        dir,
        paths,
        state,
        follower: Follower::default(),
    })
}


pub fn append(path: &Path, text: &str) -> std::io::Result<()> {
    OpenOptions::new().append(true).create(true).open(path)?.write_all(text.as_bytes())
}


pub fn lines(path: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(fs::read_to_string(path)?.lines().map(str::to_owned).collect())
}


pub fn poll_default(setup: &mut Setup) -> Result<Report, Box<dyn Error>> {
    Ok(poll(
        &mut setup.follower,
        &setup.state,
        &setup.paths,
        &SourceSettings::default(),
        LINE_LIMIT,
    )?)
}


pub fn poll_with(setup: &mut Setup, settings: &SourceSettings, limit: usize) -> Result<Report, Box<dyn Error>> {
    Ok(poll(&mut setup.follower, &setup.state, &setup.paths, settings, limit)?)
}


pub static ANCHOR: std::sync::LazyLock<tracing::Dispatch> =
    std::sync::LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


pub struct CaptureWriter(pub std::sync::Arc<std::sync::Mutex<Vec<u8>>>);


impl std::io::Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_poisoned| std::io::Error::other("capture poisoned"))
            .map(|mut held| {
                held.extend_from_slice(bytes);
                bytes.len()
            })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


/// Runs the work and returns what it logged, one anchor registered first so parallel tests cannot cache the callsites as never.
pub fn captured_logs(work: impl FnOnce()) -> Result<String, Box<dyn Error>> {
    captured_logs_at(tracing::Level::INFO, work)
}


pub fn captured_logs_at(level: tracing::Level, work: impl FnOnce()) -> Result<String, Box<dyn Error>> {
    std::sync::LazyLock::force(&ANCHOR);
    let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = std::sync::Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(move || CaptureWriter(std::sync::Arc::clone(&writer)))
        .finish();
    tracing::subscriber::with_default(subscriber, work);
    let bytes = buffer.lock().map_err(|_poisoned| "capture poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


pub fn scoped_logging() -> tracing::subscriber::DefaultGuard {
    std::sync::LazyLock::force(&ANCHOR);
    tracing::subscriber::set_default(tracing_subscriber::fmt().with_writer(std::io::sink).finish())
}


pub const TWO: u64 = 2;


pub const THREE: u64 = 3;


pub const LEN_TWO: usize = 2;


pub const LEN_THREE: usize = 3;


pub const LEN_FIVE: usize = 5;


pub const UNRELATED_OFFSET: u64 = 5_000;


pub const EXTRA_BYTES: usize = 50;


pub const SMALL_LINE_BYTES: u64 = 1_024;


pub const OVERLONG_BYTES: usize = 5_000;


pub const TINY_LINE_LIMIT: usize = 10;


pub const SETTING_COUNT: usize = 4;


pub const SENSOR_SETTING_COUNT: usize = 41;


pub const RELOADED_MILLIS: u64 = 7;


pub fn epoch_now() -> time::OffsetDateTime {
    time::OffsetDateTime::UNIX_EPOCH
}


/// A sink whose spool directory does not exist: every append fails, is counted and logged.
pub fn dead_sink() -> OutcomeSink {
    OutcomeSink {
        settings: Arc::new(arc_swap::ArcSwap::from_pointee(SourceSettings::default())),
        lock: SpoolLock::default(),
        spool: Path::new("/nonexistent-f083e/events").to_path_buf(),
        sending: Path::new("/nonexistent-f083e/events.sending").to_path_buf(),
        now: epoch_now,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    }
}


pub fn dead_ticket(sink: &OutcomeSink, command: CommandKind) -> OutcomeTicket<'_> {
    OutcomeTicket {
        sink,
        command,
        kind: "test",
        key_class: KeyClass::Sensitive,
        sequence: 1,
        issued_at: 1,
    }
}


pub const JOURNAL_TEST_LINE_CAP: usize = 1_048_576;


/// The entry the journal reader makes of these bytes followed by a newline.
pub fn line_entry(text: &[u8]) -> std::io::Result<agent_linux::model::JournalEntry> {
    let mut input = text.to_vec();
    input.push(b'\n');
    agent_linux::journal_scan::read_entry(&mut std::io::Cursor::new(input), JOURNAL_TEST_LINE_CAP)
        .and_then(|found| found.ok_or_else(|| std::io::Error::other("no line")))
}


pub fn same_sink(sink: &OutcomeSink) -> OutcomeSink {
    OutcomeSink {
        settings: Arc::clone(&sink.settings),
        lock: Arc::clone(&sink.lock),
        spool: sink.spool.clone(),
        sending: sink.sending.clone(),
        now: sink.now,
        failed: AtomicU64::new(0),
        spawn: sink.spawn,
    }
}


pub fn policy_engine(settings: &Path, audit: &Arc<SharedAuditFn>, frozen: bool) -> Result<Arc<ReloadEngine<LinuxFile>>, Box<dyn Error>> {
    let context = reload_context(settings, LINUX_MODULE, "t1", "agent-linux-reload");
    let engine_audit = Arc::clone(audit);
    let boxed: Box<SharedAuditFn> = Box::new(move |entry| engine_audit(entry));
    let engine = if frozen {
        let first = load_with_policy(settings, read_trusted_capped, true)?;
        open_engine(Box::new(move || Ok(first.clone())), settings_state, Vec::new(), boxed, context)?
    } else {
        open_engine(settings_loader(settings.to_path_buf()), settings_state, Vec::new(), boxed, context)?
    };
    Ok(Arc::new(engine))
}


pub fn policy_env_with(
    settings: &Path,
    state: &StateDir,
    sink: Arc<OutcomeSink>,
    audit: &Arc<SharedAuditFn>,
    frozen: bool,
    hooks: Option<PolicyHooks>,
) -> Result<PolicyEnv, Box<dyn Error>> {
    let base = production_policy_env(
        policy_engine(settings, audit, frozen)?,
        settings.to_path_buf(),
        Arc::new(StateDir {
            handle: state.handle.try_clone()?,
        }),
        "t1".to_owned(),
        Arc::clone(audit),
        sink,
    );
    Ok(match hooks {
        Some(custom) => PolicyEnv { hooks: custom, ..base },
        None => base,
    })
}


pub fn policy_env(settings: &Path, state: &StateDir, sink: Arc<OutcomeSink>, audit: &Arc<SharedAuditFn>) -> Result<Arc<PolicyEnv>, Box<dyn Error>> {
    Ok(Arc::new(policy_env_with(settings, state, sink, audit, false, None)?))
}


pub fn ticking_hooks(ticks: &Arc<AtomicU64>) -> PolicyHooks {
    let clock = Arc::clone(ticks);
    let sleeper = Arc::clone(ticks);
    PolicyHooks {
        clock: Box::new(move || clock.load(Ordering::SeqCst)),
        sleep: Box::new(move |pause| {
            sleeper.fetch_add(u64::try_from(pause.as_millis()).unwrap_or(0), Ordering::SeqCst);
        }),
        rename: Box::new(rename_in),
        staged: Box::new(no_staged_step),
    }
}


pub const GATE_GUARD_SECONDS: u64 = 20;


/// Hooks whose first pause announces itself and then waits for the release; the later pauses only advance the clock.
pub fn gated_hooks(ticks: &Arc<AtomicU64>) -> (PolicyHooks, Receiver<()>, Sender<()>) {
    let (entered_sender, entered) = channel();
    let (release, released) = channel::<()>();
    let entered_slot = Mutex::new(entered_sender);
    let released_slot = Mutex::new(released);
    let first = AtomicBool::new(true);
    let advance = Arc::clone(ticks);
    let base = ticking_hooks(ticks);
    let hooks = PolicyHooks {
        sleep: Box::new(move |pause| {
            if first.swap(false, Ordering::SeqCst) {
                entered_slot
                    .lock()
                    .send(())
                    .inspect_err(|error| tracing::warn!(%error, "gate signal lost"))
                    .ok();
                released_slot
                    .lock()
                    .recv_timeout(Duration::from_secs(GATE_GUARD_SECONDS))
                    .inspect_err(|error| tracing::warn!(%error, "gate not released"))
                    .ok();
            }
            advance.fetch_add(u64::try_from(pause.as_millis()).unwrap_or(0), Ordering::SeqCst);
        }),
        ..base
    };
    (hooks, entered, release)
}


/// Waits, with a hang guard, until the policy slot is free again.
pub fn slot_freed(slot: &AtomicBool) -> bool {
    (0..SLOT_POLLS).any(|_| {
        let free = !slot.load(Ordering::SeqCst);
        if !free {
            std::thread::sleep(Duration::from_millis(SLOT_POLL_MILLIS));
        }
        free
    })
}


pub const SLOT_POLLS: u64 = 2_000;


pub const SLOT_POLL_MILLIS: u64 = 10;


/// A runtime root that does not exist: the desktop sweep of a `run_linux_rooted` test finds nothing and never reads the host's `/run/user`.
pub fn unused_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("no-runtime-root")
}


/// A cgroup read that finds an empty file, so no event carries a container.
pub fn no_cgroup(_pid: rustix::process::Pid, _name: &str, _cap: usize) -> std::io::Result<Vec<u8>> {
    Ok(Vec::new())
}


pub fn zero_nanos(_root: &std::path::Path) -> u64 {
    0
}


/// A cgroup environment whose root does not exist, so no test of an older feature walks anything.
pub fn no_cgroup_env() -> agent_linux::cgroup_walk::CgroupEnv {
    agent_linux::cgroup_walk::CgroupEnv {
        root: std::path::PathBuf::from("/nonexistent-ostyr-cgroup-root"),
        fs_magic: agent_linux::cgroup_walk::CGROUP2_SUPER_MAGIC,
        trusted_uid: 0,
        now_ns: zero_nanos,
    }
}
