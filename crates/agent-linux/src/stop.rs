use crate::cursor::{open_state_file, read_state_text, remove_stale, set_aside, write_state_text};
use crate::dispatch::publish_outcome;
use crate::error::SourceError;
use crate::exec_events::with_host;
use crate::model::{CommandSpec, EndReason, OutcomeTicket, StateDir, AGENT_UNIT_NAME, SYSTEMCTL_PATH};
use crate::reboot::{is_systemd, wall_seconds, MAX_SHUTDOWN_OUTPUT_BYTES};
use crate::sensor::run_spec_deadline;
use crate::spool::append_locked;
use crate::types::{RebootRunFn, SpoolLock, StampFn, UpdateFuture, WallClockFn};
use core_audit::ecs::ECS_VERSION;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::SharedAuditFn;
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::ffi::OsString;
use std::fs::Metadata;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Notify;


pub const STOP_MODULE: &str = "agent_linux_command";


pub const SYSTEMD_RUN_PATH: &str = "/usr/bin/systemd-run";


pub const STOP_MARKER: &str = "stop-authorised";


pub const RESUME_UNIT_PREFIX: &str = "ostyr-agent-resume-";


pub const RESUME_TIMER_SUFFIX: &str = ".timer";


pub const STOP_DEADLINE_SECONDS: u64 = 10;


pub const CHILD_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";


pub const ACTIVE_STATE_LINE: &str = "ActiveState=active\n";


pub const MARKER_MODE: u32 = 0o600;


pub const MODE_MASK: u32 = 0o7777;


pub const TAMPER_KIND: &str = "agent.tamper";


/// What keeps these lines apart from the others of category `host` in a rule.
pub const TAMPER_DATASET: &str = "ostyr.tamper";


pub const TAMPER_STOP_AUTHORISED: &str = "stop_authorised";


pub const TAMPER_STOP_REFUSED: &str = "stop_refused";


pub const TAMPER_RESUMED: &str = "resumed";


pub const TAMPER_RESUMED_EARLY: &str = "resumed_early";


pub const TAMPER_MARKER_INVALID: &str = "marker_invalid";


pub const WORD_AUTHORISED: &str = "authorised";


pub const WORD_FAILED: &str = "failed";


pub const WORD_NOT_SYSTEMD: &str = "not_systemd";


pub const WORD_CLOCK_INVALID: &str = "clock_invalid";


pub const WORD_RESUME_NOT_SCHEDULED: &str = "resume_not_scheduled";


pub const WORD_RESUME_UNVERIFIED: &str = "resume_unverified";


pub const WORD_MARKER_NOT_WRITTEN: &str = "marker_not_written";


pub const WORD_AUDIT_FAILED: &str = "audit_failed";


pub const WORD_SPOOL_FAILED: &str = "spool_failed";


/// The injected clock, runner, stamp, host name and spool, plus the three flags that end the agent; production values come from `production_stop_env`.
pub struct StopEnv {
    pub now: WallClockFn,
    pub run: RebootRunFn,
    pub stamp: StampFn,
    pub host: Option<String>,
    pub systemd_dir: PathBuf,
    pub systemd_run: PathBuf,
    pub systemctl: PathBuf,
    pub spool: PathBuf,
    pub lock: SpoolLock,
    pub latch: Arc<AtomicBool>,
    pub end_requested: Arc<Notify>,
    pub end_reason: Arc<Mutex<EndReason>>,
}


/// What the start finds in the marker file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    Absent,
    Valid { sequence: u64, resume_at: u64 },
    Invalid,
}


pub fn run_stop_command(spec: CommandSpec) -> UpdateFuture {
    Box::pin(run_spec_deadline(spec, Duration::from_secs(STOP_DEADLINE_SECONDS)))
}


pub fn production_stop_env(spool: PathBuf, lock: SpoolLock, stamp: StampFn, host: Option<String>) -> StopEnv {
    StopEnv {
        now: Box::new(wall_seconds),
        run: Box::new(run_stop_command),
        stamp,
        host,
        systemd_dir: PathBuf::from(crate::reboot::SYSTEMD_DIR),
        systemd_run: PathBuf::from(SYSTEMD_RUN_PATH),
        systemctl: PathBuf::from(SYSTEMCTL_PATH),
        spool,
        lock,
        latch: Arc::new(AtomicBool::new(false)),
        end_requested: Arc::new(Notify::new()),
        end_reason: Arc::new(Mutex::new(EndReason::None)),
    }
}


/// Records why the agent ends (the stronger reason wins: a Stop outranks an Update) and wakes the main loop.
pub fn request_end(end_reason: &Mutex<EndReason>, end_requested: &Notify, reason: EndReason) {
    {
        let mut current = end_reason.lock();
        *current = (*current).max(reason);
    }
    end_requested.notify_one();
}


/// The reason recorded so far.
pub fn end_reason_of(end_reason: &Mutex<EndReason>) -> EndReason {
    *end_reason.lock()
}


pub fn resume_unit(sequence: u64) -> String {
    format!("{RESUME_UNIT_PREFIX}{sequence}")
}


fn child_environment() -> Option<Vec<(String, String)>> {
    Some(vec![("LC_ALL".to_owned(), "C".to_owned()), ("PATH".to_owned(), CHILD_PATH.to_owned())])
}


/// The one `systemd-run` command that arms the resume: every argument is a constant or a number, the unit name holds digits only.
pub fn arm_spec(env: &StopEnv, sequence: u64, resume_after_seconds: u32) -> CommandSpec {
    CommandSpec {
        program: env.systemd_run.clone(),
        arguments: [
            format!("--unit={}", resume_unit(sequence)),
            format!("--on-active={resume_after_seconds}s"),
            "--collect".to_owned(),
            "--quiet".to_owned(),
            "--".to_owned(),
            env.systemctl.display().to_string(),
            "start".to_owned(),
            AGENT_UNIT_NAME.to_owned(),
        ]
        .map(OsString::from)
        .to_vec(),
        environment: child_environment(),
        accepted_codes: vec![0],
        max_output: MAX_SHUTDOWN_OUTPUT_BYTES,
    }
}


/// The read-back of the armed timer.
pub fn show_spec(env: &StopEnv, sequence: u64) -> CommandSpec {
    CommandSpec {
        program: env.systemctl.clone(),
        arguments: [
            "show".to_owned(),
            "-p".to_owned(),
            "ActiveState".to_owned(),
            format!("{}{RESUME_TIMER_SUFFIX}", resume_unit(sequence)),
        ]
        .map(OsString::from)
        .to_vec(),
        environment: child_environment(),
        accepted_codes: vec![0],
        max_output: MAX_SHUTDOWN_OUTPUT_BYTES,
    }
}


/// `<sequence> <resume unix time>` and a newline, digits only.
pub fn marker_text(sequence: u64, resume_at: u64) -> String {
    format!("{sequence} {resume_at}\n")
}


fn digits(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}


/// Exactly `<digits> <digits>\n`.
pub fn parse_marker(text: &str) -> Option<(u64, u64)> {
    let (first, second) = text.strip_suffix('\n')?.split_once(' ')?;
    Some((digits(first)?, digits(second)?))
}


/// A regular file of the agent's user, mode exactly 0600, one link.
pub fn marker_trusted(metadata: &Metadata, process_uid: u32) -> bool {
    metadata.is_file() && metadata.uid() == process_uid && metadata.mode() & MODE_MASK == MARKER_MODE && metadata.nlink() == 1
}


fn judge_marker(state: &StateDir, process_uid: u32) -> Marker {
    let path = Path::new(STOP_MARKER);
    match open_state_file(state, path) {
        Ok(None) => Marker::Absent,
        Ok(Some(file)) => {
            let trusted = file.metadata().is_ok_and(|metadata| marker_trusted(&metadata, process_uid));
            let text = trusted.then(|| read_state_text(file, path, SourceError::Cursor).ok()).flatten();
            text.and_then(|content| parse_marker(&content))
                .map_or(Marker::Invalid, |(sequence, resume_at)| Marker::Valid { sequence, resume_at })
        }
        Err(error) => {
            tracing::warn!(%error, "stop marker cannot be opened");
            Marker::Invalid
        }
    }
}


/// One `agent.tamper` ECS line: the envelope, the fields a rule matches, fixed words, the sequence and the host name when it is known; `event.action` is the state.
pub fn tamper_line(state: &str, sequence: Option<u64>, reason: Option<&str>, timestamp: &str, host: Option<&str>) -> String {
    let fields: Map<String, Value> = std::iter::once(("state", json!(state)))
        .chain(sequence.map(|number| ("sequence", json!(number))))
        .chain(reason.map(|word| ("reason", json!(word))))
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    let event = json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": TAMPER_KIND, "category": ["host"], "type": ["change"], "dataset": TAMPER_DATASET, "action": state},
        "agent": {"tamper": fields},
    });
    with_host(event, host).to_string()
}


pub fn spool_tamper(env: &StopEnv, state: &str, sequence: Option<u64>, reason: Option<&str>) -> io::Result<()> {
    let line = tamper_line(state, sequence, reason, &(env.stamp)(), env.host.as_deref());
    append_locked(&env.lock, std::iter::once(Ok(line)), &env.spool).map(|_| ())
}


/// Removes the marker; a failure is logged, never silent.
pub fn remove_marker(state: &StateDir) {
    remove_stale(state, Path::new(STOP_MARKER)).unwrap_or_else(|error| tracing::error!(%error, "stop marker not removed"));
}


/// At start: a valid marker is consumed (`resumed`, plus `resumed_early` before its resume time), a malformed or foreign one is set aside and spooled `marker_invalid`.
pub fn consume_marker(env: &StopEnv, state: &StateDir, process_uid: u32) -> io::Result<()> {
    let now = (env.now)();
    match judge_marker(state, process_uid) {
        Marker::Absent => Ok(()),
        Marker::Valid { sequence, resume_at } => {
            remove_marker(state);
            spool_tamper(env, TAMPER_RESUMED, Some(sequence), None)?;
            if now.is_some_and(|seconds| seconds < resume_at) {
                spool_tamper(env, TAMPER_RESUMED_EARLY, Some(sequence), None)
            } else {
                Ok(())
            }
        }
        Marker::Invalid => {
            set_aside(state, Path::new(STOP_MARKER), now.unwrap_or(0))
                .inspect_err(|error| tracing::error!(%error, "stop marker not set aside"))
                .ok();
            spool_tamper(env, TAMPER_MARKER_INVALID, None, None)
        }
    }
}


/// The steps up to the marker, in order, each required: refusal words only.
pub async fn prepare_stop(env: &StopEnv, state: &StateDir, sequence: u64, resume_after_seconds: u32) -> Result<(), &'static str> {
    is_systemd(&env.systemd_dir).then_some(()).ok_or(WORD_NOT_SYSTEMD)?;
    let now = (env.now)().ok_or(WORD_CLOCK_INVALID)?;
    (env.run)(arm_spec(env, sequence, resume_after_seconds)).await.map_err(|error| {
        tracing::warn!(%error, "resume not scheduled");
        WORD_RESUME_NOT_SCHEDULED
    })?;
    let shown = (env.run)(show_spec(env, sequence)).await.map_err(|error| {
        tracing::warn!(%error, "resume read-back failed");
        WORD_RESUME_UNVERIFIED
    })?;
    (shown == ACTIVE_STATE_LINE.as_bytes()).then_some(()).ok_or(WORD_RESUME_UNVERIFIED)?;
    let resume_at = now.saturating_add(u64::from(resume_after_seconds));
    write_state_text(state, Path::new(STOP_MARKER), &marker_text(sequence, resume_at)).map_err(|error| {
        tracing::warn!(%error, "stop marker not written");
        WORD_MARKER_NOT_WRITTEN
    })
}


/// The audit record: success only when authorised, fixed words only.
pub fn stop_entry(tenant: &str, sequence: u64, result: &Result<(), &'static str>) -> NewEntry {
    let (outcome, result_word, reason) = match result {
        Ok(()) => (Outcome::Success, WORD_AUTHORISED, None),
        Err(word) => (Outcome::Failure, WORD_FAILED, Some(*word)),
    };
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: STOP_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: STOP_MODULE.to_owned(),
        action: "command.stop".to_owned(),
        target: format!("sequence {sequence}"),
        outcome,
        request_id: format!("command-stop-{sequence}"),
        justification: None,
        parameters: std::iter::once(("result", result_word))
            .chain(reason.map(|fixed| ("reason", fixed)))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    }
}


/// The whole Stop up to the exit: arm, read back, marker, audit `authorised`, spool `stop_authorised`.
pub async fn authorise_stop(
    env: &StopEnv,
    state: &StateDir,
    tenant: &str,
    audit: &SharedAuditFn,
    sequence: u64,
    resume_after_seconds: u32,
) -> Result<(), &'static str> {
    prepare_stop(env, state, sequence, resume_after_seconds).await?;
    audit(stop_entry(tenant, sequence, &Ok(()))).map_err(|error| {
        tracing::error!(%error, "stop audit failed");
        WORD_AUDIT_FAILED
    })?;
    spool_tamper(env, TAMPER_STOP_AUTHORISED, Some(sequence), None).map_err(|error| {
        tracing::error!(%error, "stop event not spooled");
        WORD_SPOOL_FAILED
    })
}


/// Settles a Stop on the admin worker: on success the agent ends (flag first, then the notification); on any failure the marker is removed, the refusal audited and spooled, and the latch released so later orders run.
pub async fn settle_stop(
    env: &StopEnv,
    state: &StateDir,
    tenant: &str,
    audit: &SharedAuditFn,
    sequence: u64,
    resume_after_seconds: u32,
    ticket: &OutcomeTicket<'_>,
) {
    let result = authorise_stop(env, state, tenant, audit, sequence, resume_after_seconds).await;
    tracing::info!(sequence, authorised = result.is_ok(), "stop settled");
    match result {
        Ok(()) => {
            publish_outcome(ticket, Ok(())).await;
            request_end(&env.end_reason, &env.end_requested, EndReason::Stop);
        }
        Err(word) => {
            remove_marker(state);
            audit(stop_entry(tenant, sequence, &Err(word)))
                .inspect_err(|error| tracing::error!(%error, "stop audit failed"))
                .ok();
            publish_outcome(ticket, Err(word)).await;
            spool_tamper(env, TAMPER_STOP_REFUSED, Some(sequence), Some(word))
                .inspect_err(|error| tracing::error!(%error, "stop refusal not spooled"))
                .ok();
            env.latch.store(false, Ordering::SeqCst);
        }
    }
}
