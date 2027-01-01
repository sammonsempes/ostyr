//! The local isolation commands and the start-time state: `isolation release` (lock, release, read-back, audit), `isolation status` (read only), `isolation.state_at_start`.

use crate::agent_file::{platform_openers, read_agent_file, Openers};
use crate::desktop_handoff::SWEEP_FN;
use crate::dispatch::{COMMAND_DECLARED_KEYS, COMMAND_MODULE, STARTED_RESULT};
use crate::install::PROGRAM_PATH;
use crate::isolation::{
    counts_text, head_text, isolation_read, read_listing, reason_of, state_word, IsolationEnv, FILTERS_ABSENT, FILTERS_UNKNOWN, LISTING_FN,
    MAX_RANGE_WORKERS, RANGE_FN, REASON_MISMATCH, RELEASE_FN, STATE_ABSENT, STATE_ACTIVE, STATE_ACTIVE_OVERRIDABLE, STATE_MISMATCH,
};
use crate::lock::{open_existing_lock_file, LockError};
use crate::serve::{judged_state_directory, start_site_opening, ServeError, SiteOpens, StartError, Started};
use crate::types::{ListingFn, RangeReadFn, ReleaseFn};
use crate::update_install::open_current_image;
use crate::update_stage::{wall_seconds, PROTECT_FN};
use agent_channel::agent_app::AgentFile;
use agent_channel::error::AppError;
use agent_channel::relay::endpoint_addresses;
use agent_channel::spool_dirs::platform_entries_judge;
use agent_channel::types::EntriesJudge;
use core_audit::error::AuditError;
#[cfg(not(unix))]
use core_audit::log::open_existing_log;
use core_audit::log::{append_declared, AuditLog};
#[cfg(unix)]
use core_audit::log::{continue_log, restrict_sharing};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{reload_entry, ReloadContext};
use std::fs::File;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::Path;
use sys_windows::isolation_types::{IsolationError, IsolationPlan, ListedStatus, ReleaseOutcome, Verdict};
use sys_windows::range_workers::range_workers;
use tracing::{error, info, warn};


pub const AUDIT_RELEASE: &str = "isolation.release";


pub const AUDIT_RELEASE_STARTED: &str = "isolation.release.started";


pub const RELEASE_REQUEST_ID: &str = "isolation-release";


pub const AUDIT_STATE_AT_START: &str = "isolation.state_at_start";


pub const AUDIT_TARGET_LOCAL: &str = "local";


pub const RESULT_OK: &str = "ok";


pub const RESULT_ABSENT: &str = "absent";


pub const RESULT_FAILED: &str = "failed";


pub const WORD_RELEASE: &str = "release";


pub const WORD_STATUS: &str = "status";


/// The two local isolation commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationAction {
    Release,
    Status,
}


/// The WFP calls the local commands make, injected so Linux covers every branch.
#[derive(Clone, Copy)]
pub struct IsolationOps {
    pub release: ReleaseFn,
    pub listing: ListingFn,
    pub range: RangeReadFn,
}


pub const PRODUCTION_OPS: IsolationOps = IsolationOps {
    release: RELEASE_FN,
    listing: LISTING_FN,
    range: RANGE_FN,
};


/// What one local audit record holds: fixed words and an optional status line, never an error text.
pub struct LocalRecord {
    pub action: &'static str,
    pub request_id: &'static str,
    pub outcome: Outcome,
    pub result: &'static str,
    pub reason: Option<&'static str>,
    pub filters: Option<&'static str>,
    pub status: Option<String>,
}


/// The action word of the command line.
pub fn parse_action(word: &str) -> Option<IsolationAction> {
    match word {
        WORD_RELEASE => Some(IsolationAction::Release),
        WORD_STATUS => Some(IsolationAction::Status),
        _ => None,
    }
}


pub fn local_context(agent: &AgentFile) -> ReloadContext {
    ReloadContext {
        actor_id: COMMAND_MODULE.to_owned(),
        tenant: agent.tenant.clone(),
        module: COMMAND_MODULE.to_owned(),
        target: AUDIT_TARGET_LOCAL.to_owned(),
        origin: AUDIT_TARGET_LOCAL.to_owned(),
    }
}


/// The audit entry of a local record: the keys are the declared command keys, so `filters` is kept.
pub fn local_entry(context: &ReloadContext, record: LocalRecord) -> NewEntry {
    let base = reload_entry(
        context,
        record.outcome,
        [
            ("result", record.result.to_owned()),
            ("reason", record.reason.map_or_else(String::new, str::to_owned)),
        ],
    );
    NewEntry {
        action: record.action.to_owned(),
        target: AUDIT_TARGET_LOCAL.to_owned(),
        request_id: record.request_id.to_owned(),
        justification: record.status,
        parameters: std::iter::once(("result", record.result))
            .chain(record.reason.map(|fixed| ("reason", fixed)))
            .chain(record.filters.map(|state| ("filters", state)))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
        ..base
    }
}


/// What the filters look like after a release: absent only when one listing says so, else unknown.
pub fn filters_after(agent: &AgentFile, listing: ListingFn) -> &'static str {
    let plan = endpoint_addresses(agent)
        .inspect_err(|failure| warn!(%failure, "the agent file endpoints are refused, the filters cannot be read back"))
        .ok()
        .map(|endpoints| IsolationPlan { endpoints });
    match plan.map(|rendered| listing(&rendered, None)) {
        Some(Ok(listed)) if matches!(listed.status.verdict, Verdict::Absent) => FILTERS_ABSENT,
        _ => FILTERS_UNKNOWN,
    }
}


/// `ok` or `absent` only when the read-back agrees that nothing of ours is left; any other pair is a fixed failure reason.
pub fn release_result(released: Result<ReleaseOutcome, IsolationError>, filters: &'static str) -> Result<&'static str, &'static str> {
    match (released, filters) {
        (Ok(ReleaseOutcome::Released), FILTERS_ABSENT) => Ok(RESULT_OK),
        (Ok(ReleaseOutcome::Absent), FILTERS_ABSENT) => Ok(RESULT_ABSENT),
        (Ok(_), _) => Err(REASON_MISMATCH),
        (Err(failure), _) => Err(reason_of(&failure)),
    }
}


pub fn release_record(outcome: &Result<&'static str, &'static str>, filters: &'static str) -> LocalRecord {
    LocalRecord {
        action: AUDIT_RELEASE,
        request_id: RELEASE_REQUEST_ID,
        outcome: if outcome.is_ok() { Outcome::Success } else { Outcome::Failure },
        result: outcome.as_ref().copied().unwrap_or(RESULT_FAILED),
        reason: outcome.as_ref().err().copied(),
        filters: Some(filters),
        status: None,
    }
}


/// The write-ahead record of a release: it says only that the filters are about to be lifted.
pub fn release_started_record() -> LocalRecord {
    LocalRecord {
        action: AUDIT_RELEASE_STARTED,
        request_id: RELEASE_REQUEST_ID,
        outcome: Outcome::Success,
        result: STARTED_RESULT,
        reason: None,
        filters: None,
        status: None,
    }
}


/// Audits `isolation.release.started`, and only then releases, reads back, audits `isolation.release` once and reports the outcome.
pub fn release_audited(started: &Started, ops: &IsolationOps) -> Result<&'static str, ServeError> {
    let context = local_context(&started.agent);
    append_declared(&started.audit, local_entry(&context, release_started_record()), &COMMAND_DECLARED_KEYS).map_err(ServeError::ReleaseAudit)?;
    let released = (ops.release)();
    let filters = filters_after(&started.agent, ops.listing);
    let outcome = release_result(released, filters);
    let entry = local_entry(&context, release_record(&outcome, filters));
    append_declared(&started.audit, entry, &COMMAND_DECLARED_KEYS).map_err(ServeError::ReleaseAudit)?;
    outcome.map_err(ServeError::ReleaseFailed)
}


/// The release open of the audit file: never created; a cut last line is repaired when nobody else can write the file.
#[cfg(not(unix))]
pub fn open_existing_audit_file(path: &Path) -> Result<AuditLog<File>, AuditError> {
    open_existing_log(path)
}


/// The release open of the audit file: read and append, never created, continued on that same handle.
#[cfg(unix)]
pub fn open_existing_audit_file(path: &Path) -> Result<AuditLog<File>, AuditError> {
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(false);
    restrict_sharing(&mut options);
    continue_log(options.open(path)?)
}


/// `isolation release` never creates a file of the state directory.
pub const RELEASE_OPENS: SiteOpens = SiteOpens {
    lock: open_existing_lock_file,
    audit: open_existing_audit_file,
    image: open_current_image,
    protect: PROTECT_FN,
    program: PROGRAM_PATH,
    sweep: SWEEP_FN,
    now: wall_seconds,
};


/// A refusal of the state directory or of the lock file for lack of rights is `NotElevated` (the directory is writable by SYSTEM and Administrators only); anything else keeps its own error.
pub fn named_start_error(failure: StartError) -> ServeError {
    match &failure {
        StartError::StateDir(AppError::Io(denied)) if denied.kind() == ErrorKind::PermissionDenied => ServeError::NotElevated,
        StartError::Lock(LockError::NotElevated(_)) => ServeError::NotElevated,
        StartError::Lock(LockError::Io(missing)) if missing.kind() == ErrorKind::NotFound => ServeError::SiteNotStarted,
        StartError::Audit(AuditError::Io(missing)) if missing.kind() == ErrorKind::NotFound => ServeError::SiteNotStarted,
        _ => ServeError::Start(failure),
    }
}


/// The command: `release` takes the agent lock first (refused while the service runs), `status` reads only and writes no audit.
pub fn run_isolation_with(
    action: IsolationAction,
    site: (&Path, &Path),
    tools: (EntriesJudge, &Openers, &IsolationOps),
    out: &mut dyn Write,
) -> Result<(), ServeError> {
    let (state_dir, spool) = site;
    let (judge, openers, ops) = tools;
    match action {
        IsolationAction::Release => {
            let started = start_site_opening(state_dir, spool, judge, (openers, &RELEASE_OPENS)).map_err(named_start_error)?;
            let word = release_audited(&started, ops)?;
            writeln!(out, "isolation release {word}").map_err(ServeError::Report)
        }
        IsolationAction::Status => {
            let _directory = judged_state_directory(state_dir).map_err(|failure| named_start_error(StartError::StateDir(failure)))?;
            let agent = read_agent_file(state_dir, spool, openers).map_err(|failure| ServeError::Start(StartError::AgentFile(failure)))?;
            let line = head_text(&read_listing(&agent, (ops.listing, ops.range), &range_workers(MAX_RANGE_WORKERS)));
            writeln!(out, "{line}").map_err(ServeError::Report)
        }
    }
}


/// The production command.
pub fn run_isolation_mode(action: IsolationAction, state_dir: &Path, spool: &Path) -> Result<(), ServeError> {
    run_isolation_with(
        action,
        (state_dir, spool),
        (platform_entries_judge, &platform_openers(), &PRODUCTION_OPS),
        &mut std::io::stdout(),
    )
}


/// The state word, the read word of a failed read and the counts of a read.
pub fn start_state(answer: &Result<ListedStatus, &'static str>) -> (&'static str, Option<&'static str>, Option<String>) {
    match answer {
        Ok(listed) => (state_word(&listed.status), None, Some(counts_text(&listed.status))),
        Err(word) => ("unknown", Some(*word), None),
    }
}


/// The record of a state other than `absent` found at start.
pub fn start_record(state: &'static str, reason: Option<&'static str>, counts: Option<String>) -> LocalRecord {
    LocalRecord {
        action: AUDIT_STATE_AT_START,
        request_id: "isolation-state-at-start",
        outcome: if matches!(state, STATE_ACTIVE | STATE_ACTIVE_OVERRIDABLE) {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        result: state,
        reason,
        filters: None,
        status: counts,
    }
}


/// After the start checks and before RUNNING: one capped read, audited when the filters are not absent; a mismatch is logged as needing a local release.
pub async fn state_at_start(env: &IsolationEnv, audit: &AuditLog<File>) {
    let answer = isolation_read(env).await;
    let (state, reason, counts) = start_state(&answer);
    if state == STATE_MISMATCH {
        error!("isolation filters found at start do not match the plan, local release required");
    }
    if state == STATE_ABSENT {
        info!("no isolation found at start");
    } else {
        let entry = local_entry(&local_context(&env.agent), start_record(state, reason, counts));
        append_declared(audit, entry, &COMMAND_DECLARED_KEYS)
            .inspect_err(|failure| error!(%failure, "state at start audit failed"))
            .ok();
    }
}
