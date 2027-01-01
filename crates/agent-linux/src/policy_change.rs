//! The `ChangePolicy` executor: stage, validate, rename, confirm the reload carried the digest, then raise the version.

use crate::cursor::{open_state_file, read_state_text_capped, state_dir_fault, write_state_text};
use crate::dispatch::{note_lost_outcome, publish_outcome, COMMAND_MODULE};
use crate::error::SourceError;
use crate::exec_events::now_text;
use crate::model::{LinuxFile, OutcomeSink, OutcomeTicket, StateDir};
use crate::policy::{
    apply_policy, check_charset, policy_refused_event, MAX_POLICY_BYTES, POLICY_FILE, POLICY_NEW_FILE, POLICY_PREV_FILE, WORD_STATE_UNREADABLE,
    WORD_TOO_LARGE,
};
use crate::spool::append_within;
use crate::types::{PolicyClockFn, PolicyRenameFn, PolicySleepFn, PolicyStagedFn};
use agent_channel::model::CommandKind;
use agent_channel::outcome::outcome_line;
use agent_command::model::KeyClass;
use core_audit::ecs::ECS_VERSION;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome};
use core_config::trusted_dir::open_trusted_dir;
use core_config::types::SharedAuditFn;
use rustix::fs::{linkat, mkdirat, openat, renameat, unlinkat, AtFlags, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use rustix::time::{clock_gettime, ClockId};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;


pub const POLICY_CONFIRM_SECONDS: u64 = 30;


pub const POLICY_POLL_MILLIS: u64 = 100;


pub const MILLIS_PER_SECOND: u64 = 1000;


pub const NANOS_PER_MILLI: u64 = 1_000_000;


pub const CONFIRM_MILLIS: u64 = POLICY_CONFIRM_SECONDS * MILLIS_PER_SECOND;


pub const MAX_CONFIRM_POLLS: u64 = CONFIRM_MILLIS / POLICY_POLL_MILLIS + 1;


pub const POLICY_STATE_DIR: &str = "policy";


pub const POLICY_VERSION_FILE: &str = "version";


pub const MAX_VERSION_BYTES: usize = 32;


pub const POLICY_THREAD: &str = "policy-change";


pub const WORD_STALE_VERSION: &str = "stale_version";


pub const WORD_APPLY_FAILED: &str = "apply_failed";


pub const WORD_UNCONFIRMED: &str = "unconfirmed";


pub const WORD_BUSY: &str = "busy";


pub const KIND_WORD: &str = "change_policy";


pub const STATE_APPLIED: &str = "policy_applied";


/// The monotonic clock, in milliseconds.
pub fn monotonic_millis() -> u64 {
    let now = clock_gettime(ClockId::Monotonic);
    now.tv_sec
        .unsigned_abs()
        .saturating_mul(MILLIS_PER_SECOND)
        .saturating_add(now.tv_nsec.unsigned_abs() / NANOS_PER_MILLI)
}


/// The production rename: one `renameat` inside the held directory.
pub fn rename_in(handle: &OwnedFd, from: &str, to: &str) -> io::Result<()> {
    renameat(handle, from, handle, to).map_err(io::Error::from)
}


pub fn no_staged_step(_directory: &Path) {}


/// The injected steps of a change: the clock and pause of the confirmation, the rename, and the step between staging and renaming.
pub struct PolicyHooks {
    pub clock: PolicyClockFn,
    pub sleep: PolicySleepFn,
    pub rename: PolicyRenameFn,
    pub staged: PolicyStagedFn,
}


/// What the policy thread needs; every handle is shared, so the thread outlives the admin worker's borrow.
pub struct PolicyEnv {
    pub engine: Arc<ReloadEngine<LinuxFile>>,
    pub settings_file: PathBuf,
    pub state: Arc<StateDir>,
    pub tenant: String,
    pub audit: Arc<SharedAuditFn>,
    pub sink: Arc<OutcomeSink>,
    pub slot: Arc<AtomicBool>,
    pub hooks: PolicyHooks,
}


/// The identity of one order and the version it carries; never the policy text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyOrder {
    pub sequence: u64,
    pub key_class: KeyClass,
    pub issued_at: u64,
    pub version: u64,
}


/// What a confirmed change reports: the version read back from the state and the digest of the live snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    pub version: u64,
    pub sha256: String,
}


/// Holds the single slot; dropping it, on any end of the thread, frees it.
pub struct SlotGuard(pub Arc<AtomicBool>);


impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}


pub fn production_policy_env(
    engine: Arc<ReloadEngine<LinuxFile>>,
    settings_file: PathBuf,
    state: Arc<StateDir>,
    tenant: String,
    audit: Arc<SharedAuditFn>,
    sink: Arc<OutcomeSink>,
) -> PolicyEnv {
    PolicyEnv {
        engine,
        settings_file,
        state,
        tenant,
        audit,
        sink,
        slot: Arc::new(AtomicBool::new(false)),
        hooks: PolicyHooks {
            clock: Box::new(monotonic_millis),
            sleep: Box::new(std::thread::sleep),
            rename: Box::new(rename_in),
            staged: Box::new(no_staged_step),
        },
    }
}


/// Exactly `<digits>\n`.
pub fn parse_version(text: &str) -> Option<u64> {
    let digits = text.strip_suffix('\n')?;
    (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}


fn open_policy_dir(state: &StateDir) -> io::Result<StateDir> {
    openat(
        &state.handle,
        POLICY_STATE_DIR,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
    .and_then(|fd| {
        let directory = StateDir { handle: File::from(fd) };
        directory.handle.metadata().map(|metadata| (directory, metadata))
    })
    .and_then(
        |(directory, metadata)| match state_dir_fault(metadata.uid(), geteuid().as_raw(), metadata.permissions().mode()) {
            None => Ok(directory),
            Some(_) => Err(io::Error::other("policy state directory is not trusted")),
        },
    )
}


/// The `policy` directory of the state, `None` when it does not exist yet.
pub fn policy_dir_if_present(state: &StateDir) -> io::Result<Option<StateDir>> {
    match open_policy_dir(state) {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}


/// The `policy` directory of the state, created (0700) when missing, never followed through a link.
pub fn policy_dir_created(state: &StateDir) -> io::Result<StateDir> {
    match mkdirat(&state.handle, POLICY_STATE_DIR, Mode::RWXU) {
        Err(Errno::EXIST) => Ok(()),
        other => other.map_err(io::Error::from),
    }
    .and_then(|()| open_policy_dir(state))
}


fn stored_version(state: &StateDir) -> Result<u64, SourceError> {
    let path = Path::new(POLICY_VERSION_FILE);
    match policy_dir_if_present(state)? {
        None => Ok(0),
        Some(directory) => match open_state_file(&directory, path)? {
            None => Ok(0),
            Some(file) => parse_version(&read_state_text_capped(file, path, MAX_VERSION_BYTES, SourceError::Cursor)?)
                .ok_or_else(|| SourceError::Cursor(path.to_path_buf())),
        },
    }
}


/// The version of the last confirmed change, zero before any; a corrupt, oversized, linked or foreign state is `state_unreadable`.
pub fn read_version(state: &StateDir) -> Result<u64, &'static str> {
    stored_version(state).map_err(|error| {
        tracing::warn!(%error, "policy version state unreadable");
        WORD_STATE_UNREADABLE
    })
}


/// Writes the version through the state directory handle (temporary file, fsync, rename).
pub fn write_version(state: &StateDir, version: u64) -> Result<(), SourceError> {
    policy_dir_created(state)
        .map_err(SourceError::from)
        .and_then(|directory| write_state_text(&directory, Path::new(POLICY_VERSION_FILE), &format!("{version}\n")))
}


/// Unlinks a name of the held directory; a missing one is fine.
pub fn remove_name(handle: &OwnedFd, name: &str) -> io::Result<()> {
    match unlinkat(handle, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(io::Error::from(errno)),
    }
}


/// Writes the new overlay to a fresh `policy.yaml.new` (a stale one is removed first, never followed): `O_EXCL`, 0600, synced.
pub fn stage(handle: &OwnedFd, bytes: &[u8]) -> io::Result<()> {
    remove_name(handle, POLICY_NEW_FILE)
        .and_then(|()| {
            openat(
                handle,
                POLICY_NEW_FILE,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(io::Error::from)
        })
        .and_then(|fd| {
            let mut file = File::from(fd);
            file.write_all(bytes).and_then(|()| file.sync_all())
        })
}


/// Keeps the current overlay as `policy.yaml.prev` by a hard link; false when there is none.
pub fn keep_previous(handle: &OwnedFd) -> io::Result<bool> {
    remove_name(handle, POLICY_PREV_FILE)?;
    match linkat(handle, POLICY_FILE, handle, POLICY_PREV_FILE, AtFlags::empty()) {
        Ok(()) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(errno) => Err(io::Error::from(errno)),
    }
}


fn swap_in(env: &PolicyEnv, handle: &OwnedFd, directory: &Path, bytes: &[u8]) -> io::Result<bool> {
    stage(handle, bytes)?;
    (env.hooks.staged)(directory);
    let had_previous = keep_previous(handle)?;
    (env.hooks.rename)(handle, POLICY_NEW_FILE, POLICY_FILE)?;
    Ok(had_previous)
}


/// After a failed install: drops the staged file and the kept copy, each failure logged.
pub fn discard(handle: &OwnedFd) {
    [POLICY_NEW_FILE, POLICY_PREV_FILE].iter().for_each(|name| {
        remove_name(handle, name)
            .inspect_err(|error| tracing::error!(%error, "policy staging file not removed"))
            .ok();
    });
}


/// Puts the previous overlay back (the kept copy renamed over the file, or the file removed when there was none), then forces a reload; failures are logged.
pub fn revert(env: &PolicyEnv, handle: &OwnedFd, had_previous: bool) {
    let restored = if had_previous {
        (env.hooks.rename)(handle, POLICY_PREV_FILE, POLICY_FILE)
    } else {
        remove_name(handle, POLICY_FILE)
    };
    restored
        .inspect_err(|error| tracing::error!(%error, "previous policy overlay not restored"))
        .ok();
    let applied = matches!(reload(&env.engine), ReloadOutcome::Applied { .. });
    tracing::info!(applied, "policy reload forced after a revert");
}


/// Forces a reload, then polls the live snapshot every `POLICY_POLL_MILLIS` for the digest until `CONFIRM_MILLIS` on the monotonic clock; the live digest, or none.
pub fn confirm(env: &PolicyEnv, digest: &str) -> Option<String> {
    let applied = matches!(reload(&env.engine), ReloadOutcome::Applied { .. });
    tracing::info!(applied, "policy reload forced");
    let started = (env.hooks.clock)();
    (0..MAX_CONFIRM_POLLS)
        .find_map(|_| {
            let live = current_config(&env.engine).policy_sha256.clone().filter(|loaded| loaded == digest);
            let expired = (env.hooks.clock)().saturating_sub(started) >= CONFIRM_MILLIS;
            if live.is_none() && !expired {
                (env.hooks.sleep)(Duration::from_millis(POLICY_POLL_MILLIS));
            }
            live.map(Some).or_else(|| expired.then_some(None))
        })
        .flatten()
}


fn raise_version(env: &PolicyEnv, version: u64) -> Result<u64, &'static str> {
    write_version(&env.state, version).map_err(|error| {
        tracing::error!(%error, "policy version not written");
        WORD_APPLY_FAILED
    })?;
    read_version(&env.state)
}


/// The whole change on the policy thread, in order; every refusal is a closed word and leaves the old overlay loaded.
pub fn change_policy(env: &PolicyEnv, order: &PolicyOrder, text: &str) -> Result<Applied, &'static str> {
    let bytes = text.as_bytes();
    (u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_POLICY_BYTES)
        .then_some(())
        .ok_or(WORD_TOO_LARGE)?;
    check_charset(bytes)?;
    (order.version > read_version(&env.state)?).then_some(()).ok_or(WORD_STALE_VERSION)?;
    apply_policy(current_config(&env.engine).as_ref().clone(), bytes)?;
    let digest = format!("{:x}", Sha256::digest(bytes));
    let directory = env.settings_file.parent().unwrap_or(&env.settings_file);
    let handle = open_trusted_dir(directory, geteuid().as_raw()).map_err(|error| {
        tracing::error!(%error, "policy directory refused");
        WORD_APPLY_FAILED
    })?;
    let had_previous = swap_in(env, &handle, directory, bytes).map_err(|error| {
        tracing::error!(%error, "policy overlay not installed");
        discard(&handle);
        WORD_APPLY_FAILED
    })?;
    let confirmed = confirm(env, &digest).ok_or_else(|| {
        revert(env, &handle, had_previous);
        WORD_UNCONFIRMED
    })?;
    let version = raise_version(env, order.version).inspect_err(|_word| revert(env, &handle, had_previous))?;
    Ok(Applied { version, sha256: confirmed })
}


fn entry(env: &PolicyEnv, order: &PolicyOrder, action: &str, outcome: Outcome, parameters: Vec<(&str, String)>) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: COMMAND_MODULE.to_owned(),
        },
        tenant: env.tenant.clone(),
        module: COMMAND_MODULE.to_owned(),
        action: action.to_owned(),
        target: format!("sequence {}", order.sequence),
        outcome,
        request_id: format!("command-{KIND_WORD}-{}", order.sequence),
        justification: None,
        parameters: parameters.into_iter().map(|(key, value)| (key.to_owned(), value)).collect(),
    }
}


/// The intent record, written before anything else: the version only, never the text.
pub fn started_entry(env: &PolicyEnv, order: &PolicyOrder) -> NewEntry {
    entry(
        env,
        order,
        "policy.change_started",
        Outcome::Success,
        vec![("version", order.version.to_string())],
    )
}


/// The settled record: fixed words, the version and the digest, never the text.
pub fn settled_entry(env: &PolicyEnv, order: &PolicyOrder, result: &Result<Applied, &'static str>) -> NewEntry {
    match result {
        Ok(applied) => entry(
            env,
            order,
            "command.change_policy",
            Outcome::Success,
            vec![
                ("result", "ok".to_owned()),
                ("version", applied.version.to_string()),
                ("sha256", applied.sha256.clone()),
            ],
        ),
        Err(word) => entry(
            env,
            order,
            "command.change_policy",
            Outcome::Failure,
            vec![
                ("result", "failed".to_owned()),
                ("reason", (*word).to_owned()),
                ("version", order.version.to_string()),
            ],
        ),
    }
}


/// The agent-channel event of a confirmed change (kind `agent.policy`).
pub fn policy_applied_event(version: u64, sha256: &str, timestamp: &str) -> String {
    json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "agent.policy"},
        "agent": {"policy": {"state": STATE_APPLIED, "version": version, "sha256": sha256}},
    })
    .to_string()
}


fn audit_logged(env: &PolicyEnv, record: NewEntry) {
    (env.audit)(record)
        .inspect_err(|error| tracing::error!(%error, "policy audit failed"))
        .ok();
}


/// Appends the outcome line and the policy event in one write; a full spool or a failed append is counted and logged.
pub fn spool_result(env: &PolicyEnv, order: &PolicyOrder, result: &Result<Applied, &'static str>) {
    let sink = &env.sink;
    let stamp = now_text();
    let verdict = result.as_ref().map(|_applied| ()).map_err(|word| *word);
    let event = match result {
        Ok(applied) => policy_applied_event(applied.version, &applied.sha256, &stamp),
        Err(word) => policy_refused_event(word, &stamp),
    };
    let lines = [
        outcome_line(
            CommandKind::ChangePolicy,
            order.key_class,
            order.sequence,
            order.issued_at,
            verdict,
            (sink.now)(),
        ),
        event,
    ];
    let max_bytes = sink.settings.load().max_spool_bytes;
    let lost = match append_within(&sink.lock, &sink.spool, &sink.sending, max_bytes, &lines) {
        Ok(true) => None,
        Ok(false) => Some("spool_full"),
        Err(_) => Some("append_failed"),
    };
    lost.iter().for_each(|why| note_lost_outcome(sink, KIND_WORD, order.sequence, why));
}


/// What the policy thread runs: intent audit, the change, the settled audit, the spool lines.
pub fn run_policy_order(env: &PolicyEnv, order: &PolicyOrder, text: &str) {
    audit_logged(env, started_entry(env, order));
    let result = change_policy(env, order, text);
    let applied = result.is_ok();
    tracing::info!(sequence = order.sequence, applied, "change_policy settled");
    audit_logged(env, settled_entry(env, order, &result));
    spool_result(env, order, &result);
}


/// The worker's part: claims the single slot and starts the policy thread, then returns at once; a busy slot or a refused thread start is settled here.
pub async fn settle_policy(env: &Arc<PolicyEnv>, order: PolicyOrder, text: String, ticket: &OutcomeTicket<'_>) {
    let claimed = env.slot.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok();
    let refusal = if claimed {
        let guard = SlotGuard(Arc::clone(&env.slot));
        let worker = Arc::clone(env);
        (env.sink.spawn)(
            POLICY_THREAD,
            Box::new(move || {
                run_policy_order(&worker, &order, &text);
                drop(guard);
            }),
        )
        .err()
        .map(|error| {
            tracing::error!(%error, "policy thread not started");
            WORD_APPLY_FAILED
        })
    } else {
        Some(WORD_BUSY)
    };
    if let Some(word) = refusal {
        audit_logged(env, settled_entry(env, &order, &Err(word)));
        publish_outcome(ticket, Err(word)).await;
    }
}
