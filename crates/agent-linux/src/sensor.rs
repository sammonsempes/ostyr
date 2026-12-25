use crate::blocking::{on_thread, CREDENTIALS_SITE, CREDENTIALS_THREAD, SENSOR_EVENT_SITE, SENSOR_EVENT_THREAD};
use crate::error::{SensorError, SourceError};
use crate::exec_events::{now_text, with_host};
use crate::model::{CommandSpec, PackageList, SensorSettings};
use crate::packages::read_package_lines;
use crate::spool::append_locked;
use crate::types::{KillFn, PackageFuture, RunFn, RunFuture, SharedSensor, SharedSource, SpoolLock, UpdateFuture};
use crate::updates::child_environment;
use agent_channel::types::{ClockFn, PauseFn, SpawnFn};
use core_audit::ecs::ECS_VERSION;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::SharedAuditFn;
use rustix::process::{kill_process_group, Pid, Signal};
use rustix::time::{clock_gettime, ClockId};
use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::iter::once;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStdout, Command};


pub const SENSOR_NAME: &str = "tetragon";


pub const UNIT_NAME: &str = "tetragon.service";


pub const SENSOR_KIND: &str = "agent.sensor";


pub const SENSOR_DATASET: &str = "ostyr.sensor";


/// The word of a line about another daemon found at a later look; never a `SensorState`.
pub const STATE_RESTARTED: &str = "restarted";


pub const CREDENTIALS_CAP: u64 = 64;


pub const CREDENTIALS_TRUE: [&str; 6] = ["1", "t", "T", "TRUE", "true", "True"];


pub const CREDENTIALS_OFF: &str = "credentials_off";


/// The reason of the credentials event when the check itself could not run.
pub const FAULT_WORKER_UNAVAILABLE: &str = "worker_unavailable";


pub const AUDIT_MODULE: &str = "agent_linux_sensor";


pub const AUDIT_ACTION: &str = "sensor.restart";


pub const MAX_OUTPUT_BYTES: u64 = 4_096;


pub const COMMAND_DEADLINE_SECONDS: u64 = 10;


pub const MIN_RESTART_INTERVAL_SECONDS: u64 = 30;


pub const HOUR_SECONDS: u64 = 3_600;


pub const MAX_EVENTS_PER_HOUR: usize = 60;


/// Restart lines stop here, so that the last lines of the hour are left to the changes of state.
pub const MAX_EVENTS_BEFORE_RESTART: usize = 50;


pub const MAX_SUB_STATE_BYTES: usize = 32;


pub const RESULT_RESTARTED: &str = "restarted";


pub const RESULT_FAILED: &str = "failed";


pub const RESULT_TIMED_OUT: &str = "timed_out";


pub const SHOW_KEYS: [&str; 3] = ["ActiveState", "SubState", "ExecMainPID"];


#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SensorState {
    #[default]
    Unknown,
    Running,
    Stopped,
    Stalled,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveState {
    Active,
    Down,
    Transitional,
}


/// The strictly parsed answer of `systemctl show`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    pub active: ActiveState,
    pub sub_state: String,
    pub pid: u32,
}


/// What identifies a state of the export file: a rotation changes the inode, an append the size and the time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub ino: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
}


/// `Unknown` carries the pid of a readable answer about a unit between two states: the last dead daemon while systemd waits to start it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observation {
    Unknown(Option<u32>),
    Down,
    Up(u32, Option<Progress>),
}


/// Memory between ticks: times are monotonic seconds except `since` (wall); `reported` is what the server was last told, `pid` the last daemon seen, `restarted_owed` a restart not told yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Supervisor {
    pub state: SensorState,
    pub known: SensorState,
    pub reported: SensorState,
    pub loud_unknown: bool,
    pub since: u64,
    pub progress: Option<Progress>,
    pub progress_at: Option<u64>,
    pub unknown_at: Option<u64>,
    pub restart_due: bool,
    pub restarts: Vec<u64>,
    pub events: Vec<u64>,
    pub suppressed: u64,
    pub pid: Option<u32>,
    pub restarted_owed: bool,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorEvent {
    pub state: SensorState,
    pub previous: SensorState,
    pub since: u64,
    pub suppressed: u64,
    pub restarted: bool,
}


/// What a tick decides: at most one event, one restart attempt, and whether an event was cut by the hourly cap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Action {
    pub event: Option<SensorEvent>,
    pub restart: bool,
    pub suppressed: bool,
}


/// Where the supervisor reads and writes; `run` is injected.
#[derive(Clone, Debug)]
pub struct SensorEnv {
    pub systemctl: PathBuf,
    pub export: PathBuf,
    pub spool: PathBuf,
    pub lock: SpoolLock,
    pub tenant: String,
    pub credentials_file: PathBuf,
    pub run: RunFn,
    pub spawn: SpawnFn,
    pub host: Option<String>,
    pub source: SharedSource,
}


pub fn state_name(state: SensorState) -> &'static str {
    match state {
        SensorState::Unknown => "unknown",
        SensorState::Running => "running",
        SensorState::Stopped => "stopped",
        SensorState::Stalled => "stalled",
    }
}


pub fn is_bad(state: SensorState) -> bool {
    matches!(state, SensorState::Stopped | SensorState::Stalled)
}


pub fn active_state(value: &str) -> Result<ActiveState, SensorError> {
    match value {
        "active" => Ok(ActiveState::Active),
        "inactive" | "failed" | "deactivating" => Ok(ActiveState::Down),
        "activating" | "reloading" | "maintenance" | "refreshing" => Ok(ActiveState::Transitional),
        _ => Err(SensorError::Parse),
    }
}


pub fn valid_sub_state(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_SUB_STATE_BYTES && value.chars().all(|character| character.is_ascii_alphanumeric() || character == '-')
}


/// Exactly the three requested keys, each once, each value checked; nothing from the output is copied into an error.
pub fn parse_show(text: &str) -> Result<Unit, SensorError> {
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    text.lines().try_for_each(|line| {
        let (key, value) = line
            .split_once('=')
            .filter(|(key, _)| SHOW_KEYS.contains(key))
            .ok_or(SensorError::Parse)?;
        match seen.insert(key, value) {
            Some(_) => Err(SensorError::Parse),
            None => Ok(()),
        }
    })?;
    let active = active_state(seen.get("ActiveState").ok_or(SensorError::Parse)?)?;
    let sub_state = seen.get("SubState").filter(|value| valid_sub_state(value)).ok_or(SensorError::Parse)?;
    let pid = seen
        .get("ExecMainPID")
        .ok_or(SensorError::Parse)?
        .parse::<u32>()
        .map_err(|_| SensorError::Parse)?;
    Ok(Unit {
        active,
        sub_state: (*sub_state).to_owned(),
        pid,
    })
}


/// An active unit without a main process counts as down.
pub fn classify(unit: &Unit, progress: Option<Progress>) -> Observation {
    match unit.active {
        ActiveState::Transitional => Observation::Unknown((unit.pid != 0).then_some(unit.pid)),
        ActiveState::Down => Observation::Down,
        ActiveState::Active if unit.pid == 0 => Observation::Down,
        ActiveState::Active => Observation::Up(unit.pid, progress),
    }
}


/// The export file's identity, size and time; a file that cannot be read counts as no progress and is logged.
pub fn export_progress(path: &Path) -> Option<Progress> {
    std::fs::symlink_metadata(path)
        .inspect_err(|error| tracing::warn!(%error, "export file not readable for the sensor check"))
        .ok()
        .map(|metadata| Progress {
            ino: metadata.ino(),
            size: metadata.len(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
        })
}


pub fn show_arguments() -> Vec<String> {
    ["show", "-p", "ActiveState,SubState,ExecMainPID", UNIT_NAME].map(str::to_owned).to_vec()
}


pub fn restart_arguments() -> Vec<String> {
    ["restart", UNIT_NAME].map(str::to_owned).to_vec()
}


/// Kills the whole process group of a command when dropped unless disarmed: a deadline, abort or oversized output leaves no grandchild behind.
#[derive(Debug)]
pub struct GroupKill {
    pub group: Option<Pid>,
    pub kill: KillFn,
}


impl Drop for GroupKill {
    fn drop(&mut self) {
        self.group.into_iter().for_each(|group| {
            (self.kill)(group)
                .inspect_err(|error| tracing::debug!(%error, "no process left in the command group"))
                .ok();
        });
    }
}


pub fn kill_group(group: Pid) -> rustix::io::Result<()> {
    kill_process_group(group, Signal::KILL)
}


pub async fn run_bounded(program: PathBuf, arguments: Vec<String>) -> Result<String, SensorError> {
    run_bounded_with(program, arguments, kill_group).await
}


/// Runs the command in its own process group with at most `MAX_OUTPUT_BYTES` of standard output read, a deadline, and the child killed when dropped.
pub async fn run_bounded_with(program: PathBuf, arguments: Vec<String>, kill: KillFn) -> Result<String, SensorError> {
    let spec = CommandSpec {
        program,
        arguments: arguments.into_iter().map(OsString::from).collect(),
        environment: None,
        accepted_codes: vec![0],
        max_output: MAX_OUTPUT_BYTES,
    };
    let output = run_spec_with(spec, kill).await?;
    String::from_utf8(output).map_err(|error| SensorError::Utf8(error.utf8_error()))
}


/// A started command: the child, the guard that kills its group, and its standard output.
#[derive(Debug)]
pub struct Spawned {
    pub child: Child,
    pub guard: GroupKill,
    pub stdout: Option<ChildStdout>,
}


/// Starts the command in its own process group, stdin and stderr null, the environment always cleared: the spec's own, or `child_environment` when it sets none.
pub fn spawn_spec(spec: &CommandSpec, kill: KillFn) -> io::Result<Spawned> {
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .process_group(0);
    command.env_clear().envs(spec.environment.clone().unwrap_or_else(child_environment));
    let mut child = command.spawn()?;
    let guard = GroupKill {
        group: child.id().and_then(|id| Pid::from_raw(id as i32)),
        kill,
    };
    let stdout = child.stdout.take();
    Ok(Spawned { child, guard, stdout })
}


/// Waits for the child, disarms the group kill (the child is reaped), and succeeds only on an accepted exit code.
pub async fn finish(mut child: Child, mut guard: GroupKill, accepted_codes: &[i32]) -> Result<(), SensorError> {
    let status = child.wait().await?;
    guard.group = None;
    if status.code().is_some_and(|code| accepted_codes.contains(&code)) {
        Ok(())
    } else {
        Err(SensorError::Exit(status.code()))
    }
}


/// The generalised runner: standard output read at most `max_output` bytes, success only on an accepted exit code.
pub async fn run_spec_with(spec: CommandSpec, kill: KillFn) -> Result<Vec<u8>, SensorError> {
    let Spawned { child, guard, stdout } = spawn_spec(&spec, kill)?;
    let mut output = Vec::new();
    for pipe in stdout.into_iter() {
        pipe.take(spec.max_output + 1).read_to_end(&mut output).await?;
    }
    if output.len() as u64 > spec.max_output {
        Err(SensorError::TooLarge(spec.max_output))
    } else {
        finish(child, guard, &spec.accepted_codes).await?;
        Ok(output)
    }
}


/// The listing runner: standard output read as a stream of lines (one oversized line is refused alone), at most `max_output` bytes in all; the list is returned only after a clean accepted exit.
pub async fn run_spec_lines_with(spec: CommandSpec, kill: KillFn, max_events: usize) -> Result<PackageList, SensorError> {
    let Spawned { child, guard, stdout } = spawn_spec(&spec, kill)?;
    let mut list = PackageList::default();
    for pipe in stdout.into_iter() {
        let mut reader = BufReader::new(pipe);
        list = read_package_lines(&mut reader, spec.max_output, max_events).await?;
    }
    finish(child, guard, &spec.accepted_codes).await?;
    Ok(list)
}


/// The generalised runner under a deadline: when it passes the future is dropped, which kills the whole process group.
pub async fn run_spec_deadline(spec: CommandSpec, deadline: Duration) -> Result<Vec<u8>, SensorError> {
    tokio::time::timeout(deadline, run_spec_with(spec, kill_group))
        .await
        .map_err(|_| SensorError::Timeout)?
}


/// The listing runner under a deadline covering spawn, read and wait: when it passes the future is dropped, which kills the whole process group.
pub async fn run_lines_deadline(spec: CommandSpec, deadline: Duration, max_events: usize) -> Result<PackageList, SensorError> {
    tokio::time::timeout(deadline, run_spec_lines_with(spec, kill_group, max_events))
        .await
        .map_err(|_| SensorError::Timeout)?
}


/// The production `PackageRunFn`.
pub fn run_package_command(spec: CommandSpec, deadline: Duration, max_events: usize) -> PackageFuture {
    Box::pin(run_lines_deadline(spec, deadline, max_events))
}


/// The production `UpdateRunFn`.
pub fn run_update_command(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    Box::pin(run_spec_deadline(spec, deadline))
}


pub async fn run_with_deadline(program: PathBuf, arguments: Vec<String>, deadline: Duration) -> Result<String, SensorError> {
    tokio::time::timeout(deadline, run_bounded(program, arguments))
        .await
        .map_err(|_| SensorError::Timeout)?
}


/// Monotonic seconds (`CLOCK_MONOTONIC`): a wall clock stepped by an administrator or an attacker cannot hide a stall or freeze the windows.
pub fn monotonic_seconds() -> u64 {
    clock_gettime(ClockId::Monotonic).tv_sec.unsigned_abs()
}


/// The production runner.
pub fn run_command(program: PathBuf, arguments: Vec<String>) -> RunFuture {
    Box::pin(run_with_deadline(program, arguments, Duration::from_secs(COMMAND_DEADLINE_SECONDS)))
}


/// One look at the unit and, when it is active, at the export file; a failed command is logged and the answer is `Unknown`.
pub async fn observe(env: &SensorEnv) -> Observation {
    let answer = (env.run)(env.systemctl.clone(), show_arguments())
        .await
        .and_then(|text| parse_show(&text));
    match answer {
        Ok(unit) => {
            let progress = (unit.active == ActiveState::Active).then(|| export_progress(&env.export)).flatten();
            let sub_state = unit.sub_state.clone();
            tracing::debug!(sub_state = %sub_state, pid = unit.pid, "sensor unit read");
            classify(&unit, progress)
        }
        Err(error) => {
            tracing::warn!(%error, "sensor state unknown, the unit could not be read");
            Observation::Unknown(None)
        }
    }
}


/// Whether the daemon seen is another than the last one, while the state was and is known as running and the server was told no other: any other state is ended by its own `running` line.
pub fn is_replaced(supervisor: &Supervisor, pid: Option<u32>, known: SensorState) -> bool {
    supervisor.reported == SensorState::Running && supervisor.known == SensorState::Running && known == SensorState::Running && pid != supervisor.pid
}


/// The pure core of a tick: `now` is monotonic seconds, `wall` only fills `since`; events and restarts follow the crate rules; a restart of the daemon is owed a line only when `watched`.
pub fn step(
    supervisor: &Supervisor,
    observation: &Observation,
    now: u64,
    wall: u64,
    settings: &SensorSettings,
    watched: bool,
) -> (Supervisor, Action) {
    let (state, progress, progress_at, pid) = match observation {
        Observation::Unknown(found) => (
            SensorState::Unknown,
            supervisor.progress,
            supervisor.progress_at,
            found.or(supervisor.pid),
        ),
        Observation::Down => (SensorState::Stopped, None, None, supervisor.pid),
        Observation::Up(found, current) => {
            let moved = supervisor.progress != *current;
            let at = if moved { now } else { supervisor.progress_at.unwrap_or(now) };
            let stalled = now.saturating_sub(at) >= settings.window_seconds;
            (
                if stalled { SensorState::Stalled } else { SensorState::Running },
                *current,
                Some(at),
                Some(*found),
            )
        }
    };
    let known = if state == SensorState::Unknown { supervisor.known } else { state };
    let changed = known != supervisor.known;
    let unknown_at = (state == SensorState::Unknown).then(|| supervisor.unknown_at.unwrap_or(now));
    let unknown_due = !supervisor.loud_unknown && unknown_at.is_some_and(|at| now.saturating_sub(at) >= settings.window_seconds);
    let readable = state != SensorState::Unknown;
    let owed = readable && known != supervisor.reported && (is_bad(known) || is_bad(supervisor.reported) || supervisor.loud_unknown);
    let report = if owed {
        Some(known)
    } else {
        unknown_due.then_some(SensorState::Unknown)
    };
    let recent = |times: &[u64]| {
        times
            .iter()
            .copied()
            .filter(|time| now.saturating_sub(*time) < HOUR_SECONDS)
            .collect::<Vec<u64>>()
    };
    let events = recent(&supervisor.events);
    let restarts = recent(&supervisor.restarts);
    let room = events.len() < MAX_EVENTS_PER_HOUR;
    let restart_room = events.len() < MAX_EVENTS_BEFORE_RESTART;
    let state_sent = report.filter(|_| room);
    let replaced = watched && is_replaced(supervisor, pid, known);
    let restarted_owed = replaced || (watched && supervisor.restarted_owed);
    let restarted_sent = restarted_owed && restart_room;
    let emit = state_sent.is_some() || restarted_sent;
    let cut = !emit && (replaced || (report.is_some() && changed));
    let synced = readable && !owed && known != supervisor.reported;
    let spaced = restarts
        .last()
        .is_none_or(|last| now.saturating_sub(*last) >= MIN_RESTART_INTERVAL_SECONDS);
    let due = (supervisor.restart_due || changed) && is_bad(known);
    let restart = due && spaced && (restarts.len() as u64) < settings.max_restarts_per_hour;
    let since = if state == supervisor.state && supervisor.since != 0 {
        supervisor.since
    } else {
        wall
    };
    let state_event = state_sent.map(|sent| SensorEvent {
        state: sent,
        previous: supervisor.reported,
        since,
        suppressed: supervisor.suppressed,
        restarted: false,
    });
    let restarted_event = restarted_sent.then_some(SensorEvent {
        state: SensorState::Running,
        previous: SensorState::Running,
        since: wall,
        suppressed: supervisor.suppressed,
        restarted: true,
    });
    let reported = match (state_sent, synced) {
        (Some(sent), _) => sent,
        (None, true) => known,
        (None, false) => supervisor.reported,
    };
    let next = Supervisor {
        state,
        known,
        reported,
        loud_unknown: match (state_sent, synced) {
            (Some(sent), _) => sent == SensorState::Unknown,
            (None, true) => false,
            (None, false) => supervisor.loud_unknown,
        },
        since,
        progress,
        progress_at,
        unknown_at,
        restart_due: due && !restart,
        restarts: restarts.into_iter().chain(restart.then_some(now)).collect(),
        events: events.into_iter().chain(emit.then_some(now)).collect(),
        suppressed: if emit { 0 } else { supervisor.suppressed + u64::from(cut) },
        pid,
        restarted_owed: restarted_owed && !restarted_sent && reported == SensorState::Running,
    };
    (
        next,
        Action {
            event: state_event.or(restarted_event),
            restart,
            suppressed: cut,
        },
    )
}


/// Why Tetragon does not export `process_credentials`: its `enable-process-cred` file is absent, holds anything but `true`, or cannot be read; `None` when it holds `true`.
pub fn credentials_fault(path: &Path) -> Option<&'static str> {
    match read_credentials(path) {
        Ok(Some(bytes)) if is_go_true(bytes.trim_ascii()) => None,
        Ok(Some(_)) => Some("disabled"),
        Ok(None) => Some("absent"),
        Err(error) => {
            tracing::warn!(%error, "tetragon credentials setting unreadable");
            Some("unreadable")
        }
    }
}


/// The true forms of Go's `strconv.ParseBool`, which Tetragon applies to the file; the flag and `tetragon.yaml` forms of the setting are not seen.
pub fn is_go_true(text: &[u8]) -> bool {
    CREDENTIALS_TRUE.iter().any(|form| form.as_bytes() == text)
}


/// Opened without following a symlink or blocking on a FIFO; absent is `None`, anything but a regular file of at most `CREDENTIALS_CAP` bytes is an error.
pub fn read_credentials(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(path) {
        Ok(file) if file.metadata()?.is_file() => {
            let mut bytes = Vec::new();
            file.take(CREDENTIALS_CAP + 1).read_to_end(&mut bytes)?;
            (bytes.len() as u64 <= CREDENTIALS_CAP)
                .then_some(Some(bytes))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "credentials setting too large"))
        }
        Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "credentials setting is not a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}


pub fn credentials_event_line(reason: &str, timestamp: &str, host: Option<&str>) -> String {
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": SENSOR_KIND},
            "agent": {"sensor": {"name": SENSOR_NAME, "state": CREDENTIALS_OFF, "reason": reason}},
        }),
        host,
    )
    .to_string()
}


/// At start: spools one `credentials_off` sensor event when Tetragon is not set to export process credentials (the agent never writes Tetragon's configuration).
pub async fn check_credentials(env: &SensorEnv) -> Result<(), SourceError> {
    let path = env.credentials_file.clone();
    let fault = on_thread(env.spawn, CREDENTIALS_SITE, CREDENTIALS_THREAD, move || credentials_fault(&path))
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "credentials check could not run, reported as unavailable");
            Some(FAULT_WORKER_UNAVAILABLE)
        });
    match fault {
        Some(reason) => {
            tracing::warn!(reason, "tetragon does not export process credentials, the honeytoken rule is blind");
            let line = credentials_event_line(reason, &now_text(), env.host.as_deref());
            append_line(env, line)
                .await
                .inspect_err(|error| tracing::error!(%error, "credentials event not spooled, the agent stops"))?;
            Ok(())
        }
        None => Ok(()),
    }
}


/// The ECS event of a transition or a restart (kind `agent.sensor`), with the fields a rule reads only when `watched`; the tenant is the channel identity's.
pub fn sensor_event_line(event: &SensorEvent, timestamp: &str, host: Option<&str>, watched: bool) -> String {
    let word = if event.restarted { STATE_RESTARTED } else { state_name(event.state) };
    let fields = if watched {
        json!({"kind": SENSOR_KIND, "category": ["host"], "type": ["info"], "dataset": SENSOR_DATASET, "action": format!("sensor_{word}")})
    } else {
        json!({"kind": SENSOR_KIND})
    };
    with_host(
        json!({
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": fields,
            "agent": {"sensor": {
                "name": SENSOR_NAME,
                "state": word,
                "previous": state_name(event.previous),
                "since": event.since,
                "suppressed": event.suppressed,
            }},
        }),
        host,
    )
    .to_string()
}


pub fn restart_entry(tenant: &str, reason: SensorState, result: &str) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: AUDIT_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: AUDIT_MODULE.to_owned(),
        action: AUDIT_ACTION.to_owned(),
        target: UNIT_NAME.to_owned(),
        outcome: if result == RESULT_RESTARTED {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        request_id: format!("sensor-restart-{}", state_name(reason)),
        justification: None,
        parameters: [("result", result), ("reason", state_name(reason))]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    }
}


/// One restart attempt, audited; a failure of the command or of the audit is logged and never stops the supervisor.
pub async fn restart(env: &SensorEnv, audit: &SharedAuditFn, reason: SensorState) {
    let restarted = (env.run)(env.systemctl.clone(), restart_arguments())
        .await
        .inspect_err(|error| tracing::warn!(%error, "sensor restart failed"));
    let result = match &restarted {
        Ok(_) => RESULT_RESTARTED,
        Err(SensorError::Timeout) => RESULT_TIMED_OUT,
        Err(_) => RESULT_FAILED,
    };
    tracing::warn!(reason = state_name(reason), result, "sensor restart attempted");
    audit(restart_entry(&env.tenant, reason, result))
        .inspect_err(|error| tracing::error!(%error, "sensor restart audit failed"))
        .ok();
}


/// The line appended on its own thread (the lock and the fsync stay off the async worker); `false` when the thread could not run and the line is lost, logged.
pub async fn append_line(env: &SensorEnv, line: String) -> io::Result<bool> {
    let (lock, spool) = (env.lock.clone(), env.spool.clone());
    let appended = on_thread(env.spawn, SENSOR_EVENT_SITE, SENSOR_EVENT_THREAD, move || {
        append_locked(&lock, once(Ok(line)), &spool)
    })
    .await;
    match appended {
        Ok(written) => written.map(|_| true),
        Err(error) => {
            tracing::warn!(%error, "sensor line not spooled, the thread could not run");
            Ok(false)
        }
    }
}


/// One tick: observe, decide, spool the event of a transition or a restart, restart while a restart is due; one snapshot says whether a `fim` plan is there.
pub async fn tick(
    env: &SensorEnv,
    audit: &SharedAuditFn,
    settings: &SensorSettings,
    supervisor: Supervisor,
    now: u64,
    wall: u64,
) -> Result<Supervisor, SourceError> {
    let watched = env.source.load().fim.is_some();
    let observation = observe(env).await;
    let (next, action) = step(&supervisor, &observation, now, wall, settings, watched);
    let spooled = match &action.event {
        Some(event) => append_line(env, sensor_event_line(event, &now_text(), env.host.as_deref(), watched))
            .await
            .inspect_err(|error| tracing::error!(%error, "sensor event not spooled, the agent stops"))?,
        None => true,
    };
    if spooled {
        if next.state != supervisor.state {
            let (state, previous) = (state_name(next.state), state_name(supervisor.state));
            tracing::info!(state, previous, "sensor state changed");
        }
        if action.suppressed {
            tracing::warn!("sensor event cut by the hourly cap and counted");
        }
        if action.restart {
            restart(env, audit, next.known).await;
        }
    }
    Ok(if spooled { next } else { supervisor })
}


/// Ticks `max_ticks` times, reading the settings afresh each time; the monotonic clock, the wall clock and the pause are injected. Returns the final memory.
pub async fn run_sensor(
    shared: &SharedSensor,
    env: &SensorEnv,
    audit: &SharedAuditFn,
    max_ticks: u64,
    pause: &PauseFn,
    monotonic: &ClockFn,
    wall: &ClockFn,
) -> Result<Supervisor, SourceError> {
    check_credentials(env).await?;
    let mut supervisor = Supervisor::default();
    for _ in 0..max_ticks {
        let settings = shared.load_full();
        supervisor = tick(env, audit, &settings, supervisor, monotonic(), wall()).await?;
        pause(Duration::from_secs(settings.interval_seconds)).await;
    }
    Ok(supervisor)
}
