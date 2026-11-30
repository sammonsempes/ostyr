use crate::kill::read_capped;
use crate::model::CommandSpec;
use crate::sensor::run_spec_deadline;
use crate::types::{ReadScheduledFn, RebootRunFn, UpdateFuture, WallClockFn};
use agent_command::model::{CLOCK_SKEW_SECONDS, MAX_LIFETIME_SECONDS};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;


pub const REBOOT_MODULE: &str = "agent_linux_command";


pub const SHUTDOWN_PATH: &str = "/usr/sbin/shutdown";


pub const SYSTEMD_DIR: &str = "/run/systemd/system";


pub const SCHEDULED_PATH: &str = "/run/systemd/shutdown/scheduled";


/// The longest patch window the platform signs (patch-rollout `MAX_WINDOW_SECONDS`, pinned by a test): one week.
pub const MAX_PATCH_WINDOW_SECONDS: u64 = 604_800;


/// The latest deadline accepted: the command lifetime, the longest patch window and the clock skew.
pub const MAX_REBOOT_HORIZON_SECONDS: u64 = MAX_LIFETIME_SECONDS + MAX_PATCH_WINDOW_SECONDS + CLOCK_SKEW_SECONDS;


pub const SECONDS_PER_MINUTE: u64 = 60;


pub const MICROS_PER_SECOND: u64 = 1_000_000;


/// How far the scheduled time may differ from the computed one, in seconds.
pub const READBACK_TOLERANCE_SECONDS: u64 = 60;


pub const REBOOT_DEADLINE_SECONDS: u64 = 10;


pub const MAX_SHUTDOWN_OUTPUT_BYTES: u64 = 4096;


pub const MAX_SCHEDULED_BYTES: usize = 1024;


pub const WALL_TEXT: &str = "Ostyr: this host will reboot as ordered by an administrator";


pub const NO_WALL_FLAG: &str = "--no-wall";


pub const REBOOT_FLAG: &str = "-r";


pub const SHUTDOWN_PATH_VALUE: &str = "/usr/sbin:/usr/bin:/sbin:/bin";


pub const MODE_KEY: &str = "MODE=";


pub const USEC_KEY: &str = "USEC=";


pub const MODE_REBOOT: &str = "reboot";


pub const WORD_SCHEDULED: &str = "scheduled";


pub const WORD_FAILED: &str = "failed";


pub const WORD_CLOCK_INVALID: &str = "clock_invalid";


pub const WORD_BEFORE_ISSUE: &str = "deadline_before_issue";


pub const WORD_TOO_FAR: &str = "deadline_too_far";


pub const WORD_NOT_SYSTEMD: &str = "not_systemd";


pub const WORD_SHUTDOWN_FAILED: &str = "shutdown_failed";


pub const WORD_NOT_SCHEDULED: &str = "not_scheduled";


/// The injected clock, runner and files; production values come from `production_reboot_env`.
pub struct RebootEnv {
    pub now: WallClockFn,
    pub run: RebootRunFn,
    pub read: ReadScheduledFn,
    pub shutdown: PathBuf,
    pub systemd_dir: PathBuf,
    pub scheduled: PathBuf,
}


/// What a verified reboot command carries, with the command's issue time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebootTarget {
    pub prompt_user: bool,
    pub deadline: u64,
    pub issued_at: u64,
}


pub fn wall_seconds() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|elapsed| elapsed.as_secs())
}


pub fn run_shutdown(spec: CommandSpec) -> UpdateFuture {
    Box::pin(run_spec_deadline(spec, Duration::from_secs(REBOOT_DEADLINE_SECONDS)))
}


pub fn production_reboot_env() -> RebootEnv {
    RebootEnv {
        now: Box::new(wall_seconds),
        run: Box::new(run_shutdown),
        read: read_capped,
        shutdown: PathBuf::from(SHUTDOWN_PATH),
        systemd_dir: PathBuf::from(SYSTEMD_DIR),
        scheduled: PathBuf::from(SCHEDULED_PATH),
    }
}


/// True when the path is a real directory, a symlink never counting.
pub fn is_systemd(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir).is_ok_and(|metadata| metadata.file_type().is_dir())
}


/// Whole minutes to the deadline, at least one: a deadline at or before now reboots in a minute.
pub fn reboot_minutes(now: u64, deadline: u64) -> u64 {
    (deadline.saturating_sub(now) / SECONDS_PER_MINUTE).max(1)
}


pub fn check_deadline(issued_at: u64, deadline: u64, now: u64) -> Result<(), &'static str> {
    if deadline < issued_at {
        Err(WORD_BEFORE_ISSUE)
    } else if deadline > now.saturating_add(MAX_REBOOT_HORIZON_SECONDS) {
        Err(WORD_TOO_FAR)
    } else {
        Ok(())
    }
}


/// The one `shutdown` command: every argument is a constant or a number, the environment is cleared to `LC_ALL` and `PATH`.
pub fn shutdown_spec(program: &Path, minutes: u64, prompt_user: bool) -> CommandSpec {
    let last = if prompt_user { WALL_TEXT } else { NO_WALL_FLAG };
    CommandSpec {
        program: program.to_path_buf(),
        arguments: [REBOOT_FLAG.to_owned(), format!("+{minutes}"), last.to_owned()]
            .map(OsString::from)
            .to_vec(),
        environment: Some(vec![
            ("LC_ALL".to_owned(), "C".to_owned()),
            ("PATH".to_owned(), SHUTDOWN_PATH_VALUE.to_owned()),
        ]),
        accepted_codes: vec![0],
        max_output: MAX_SHUTDOWN_OUTPUT_BYTES,
    }
}


/// The value of the one line `key=...`; none when the key is absent or repeated.
pub fn single_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut found = text.lines().filter_map(|line| line.strip_prefix(key));
    let first = found.next();
    first.filter(|_| found.next().is_none())
}


/// True when the scheduled file says `MODE=reboot` and a time within the tolerance of the expected one.
pub fn scheduled_matches(bytes: &[u8], expected_seconds: u64) -> bool {
    let text = std::str::from_utf8(bytes).ok();
    let mode = text.and_then(|content| single_value(content, MODE_KEY));
    let micros = text
        .and_then(|content| single_value(content, USEC_KEY))
        .and_then(|value| value.parse::<u64>().ok());
    mode == Some(MODE_REBOOT) && micros.is_some_and(|value| (value / MICROS_PER_SECOND).abs_diff(expected_seconds) <= READBACK_TOLERANCE_SECONDS)
}


/// A read-back over the cap is refused with one warning.
pub fn check_scheduled_size(length: usize) -> Result<(), &'static str> {
    if length > MAX_SCHEDULED_BYTES {
        tracing::warn!(cap = MAX_SCHEDULED_BYTES, "schedule over the cap");
        Err(WORD_NOT_SCHEDULED)
    } else {
        Ok(())
    }
}


/// The whole reboot: refusals first, then `shutdown`, then the read-back; returns the minutes scheduled or a fixed word.
pub async fn schedule(env: &RebootEnv, target: &RebootTarget) -> Result<u64, &'static str> {
    let now = (env.now)().ok_or(WORD_CLOCK_INVALID)?;
    check_deadline(target.issued_at, target.deadline, now)?;
    is_systemd(&env.systemd_dir).then_some(()).ok_or(WORD_NOT_SYSTEMD)?;
    let minutes = reboot_minutes(now, target.deadline);
    (env.run)(shutdown_spec(&env.shutdown, minutes, target.prompt_user))
        .await
        .map_err(|error| {
            tracing::warn!(%error, "shutdown failed");
            WORD_SHUTDOWN_FAILED
        })?;
    let expected = now.saturating_add(minutes.saturating_mul(SECONDS_PER_MINUTE));
    let bytes = (env.read)(&env.scheduled, MAX_SCHEDULED_BYTES).map_err(|error| {
        let category = error.kind();
        tracing::warn!(%category, "schedule read failed");
        WORD_NOT_SCHEDULED
    })?;
    check_scheduled_size(bytes.len())?;
    if scheduled_matches(&bytes, expected) {
        Ok(minutes)
    } else {
        Err(WORD_NOT_SCHEDULED)
    }
}


/// The audit record: success only when scheduled, the minutes as justification, fixed words only.
pub fn reboot_entry(tenant: &str, sequence: u64, result: &Result<u64, &'static str>) -> NewEntry {
    let (outcome, result_word, reason, justification) = match result {
        Ok(minutes) => (Outcome::Success, WORD_SCHEDULED, None, Some(minutes.to_string())),
        Err(word) => (Outcome::Failure, WORD_FAILED, Some(*word), None),
    };
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: REBOOT_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: REBOOT_MODULE.to_owned(),
        action: "command.reboot".to_owned(),
        target: format!("sequence {sequence}"),
        outcome,
        request_id: format!("command-reboot-{sequence}"),
        justification,
        parameters: std::iter::once(("result", result_word))
            .chain(reason.map(|fixed| ("reason", fixed)))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    }
}
