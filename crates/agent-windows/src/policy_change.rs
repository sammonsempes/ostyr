//! The `ChangePolicy` executor: the admin worker queues and settles, a dedicated named thread stages, replaces and confirms (U6, AC5B2).

use crate::dispatch::{queue_order, AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE, COMMAND_DECLARED_KEYS};
use crate::install::hex_text;
use crate::isolation::joined;
use crate::policy::{apply_policy, policy_text, reap, ABSENT_DIGEST, MAX_POLICY_BYTES, POLICY_FILE, POLICY_NEW_FILE, POLICY_PREV_FILE};
use crate::policy::{WORD_STATE_UNREADABLE, WORD_TOO_LARGE};
use crate::settings::{alphabet_text, parse_settings, settings_path, Settings, MAX_SETTINGS_BYTES};
use crate::types::{ClockFn, HookFn, ObserveFn, OpenFn, PolicyDone, PolicyRun, ReplaceFn};
use agent_channel::blocking::start_on_thread;
use agent_channel::model::ExecuteRefusal;
use agent_channel::types::ExecuteFn;
use agent_command::model::{Action, Command};
use core_audit::log::append_declared;
use core_audit::model::{NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::parse::read_bytes_capped;
use core_config::reload::{reload_entry, ReloadContext};
use serde_json::json;
use std::collections::VecDeque;
use std::fs::{create_dir, hard_link, remove_file, symlink_metadata, OpenOptions};
use std::future::ready;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use sys_windows::service_plan::executable_digest;
use tokio::sync::mpsc::Sender;
use tracing::{error, warn};


/// How long the new overlay may take to show in the live settings.
pub const POLICY_CONFIRM_SECONDS: u64 = 30;


pub const POLICY_POLL_MILLIS: u64 = 100;


pub const MILLIS_PER_SECOND: u64 = 1_000;


/// The cap of the confirm loop, whatever the clock says.
pub const MAX_CONFIRM_POLLS: u64 = POLICY_CONFIRM_SECONDS * MILLIS_PER_SECOND / POLICY_POLL_MILLIS + 1;


/// The thread name of one policy change.
pub const POLICY_THREAD: &str = "policy-change";


pub const POLICY_DIR: &str = "policy";


pub const VERSION_FILE: &str = "version";


pub const VERSION_NEW_FILE: &str = "version.new";


pub const MAX_VERSION_BYTES: u64 = 32;


pub const WORD_STALE_VERSION: &str = "stale_version";


pub const WORD_APPLY_FAILED: &str = "apply_failed";


pub const WORD_UNCONFIRMED: &str = "unconfirmed";


pub const WORD_BUSY: &str = "busy";


pub const STARTED_POLICY_ACTION: &str = "policy.change_started";


pub const POLICY_DATASET: &str = "ostyr.agent.policy";


pub const STATE_APPLIED: &str = "policy_applied";


pub const STATE_REFUSED: &str = "policy_refused";


/// One verified `ChangePolicy` command: its sequence, the version and the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRequest {
    pub sequence: u64,
    pub version: u64,
    pub policy: String,
}


/// What was applied: the version read back from the version file and the digest read back from the live settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub version: u64,
    pub sha256: String,
}


/// Everything the policy executor needs; the closures are the settings engine of production or a test double.
pub struct PolicyEnv {
    pub state_dir: PathBuf,
    pub open: OpenFn,
    pub replace: ReplaceFn,
    pub reload: HookFn,
    pub in_force: ObserveFn,
    pub clock: ClockFn,
    pub pause: HookFn,
    pub stop: Arc<AtomicBool>,
    pub busy: AtomicBool,
    pub pending: Mutex<VecDeque<PolicyRequest>>,
}


/// `MoveFileExW` with replace and write-through inside the judged directory (reparse points refused on the directory and on both entries).
#[cfg(windows)]
pub fn replace_write_through(directory: &Path, from: &str, to: &str) -> io::Result<()> {
    let protected = sys_windows::update_files::judge_program_directory(directory).map_err(io::Error::other)?;
    sys_windows::update_files::rename_replace_write_through(&protected, from, to).map_err(io::Error::other)
}


/// Off Windows: a plain rename inside the directory.
#[cfg(not(windows))]
pub fn replace_write_through(directory: &Path, from: &str, to: &str) -> io::Result<()> {
    std::fs::rename(directory.join(from), directory.join(to))
}


pub const REPLACE_FN: ReplaceFn = replace_write_through;


/// The version file: `<state>\policy\version`.
pub fn version_path(state_dir: &Path) -> PathBuf {
    state_dir.join(POLICY_DIR).join(VERSION_FILE)
}


/// Plain decimal digits and one optional final LF.
pub fn parse_version(bytes: &[u8]) -> Result<u64, &'static str> {
    let text = std::str::from_utf8(bytes).ok().map(|found| found.strip_suffix('\n').unwrap_or(found));
    text.filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) && (*digits == "0" || !digits.starts_with('0')))
        .and_then(|digits| digits.parse::<u64>().ok())
        .ok_or(WORD_STATE_UNREADABLE)
}


/// The last applied version: none yet is 0, a corrupt or oversized file is `state_unreadable`, never 0.
pub fn read_version(state_dir: &Path) -> Result<u64, &'static str> {
    match read_bytes_capped(&version_path(state_dir), MAX_VERSION_BYTES) {
        Ok(bytes) => parse_version(&bytes),
        Err(ConfigError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => {
            warn!(%error, "policy version file unreadable");
            Err(WORD_STATE_UNREADABLE)
        }
    }
}


/// A new file, never an existing one, written and synced.
pub fn stage_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
}


/// Creates the version directory; one that exists is fine.
pub fn make_directory(path: &Path) -> io::Result<()> {
    match create_dir(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}


/// Writes the version beside its final name, replaces, and reads the file back.
pub fn store_version(env: &PolicyEnv, version: u64) -> io::Result<u64> {
    let directory = env.state_dir.join(POLICY_DIR);
    let staged = directory.join(VERSION_NEW_FILE);
    make_directory(&directory)
        .and_then(|()| {
            reap(&staged);
            stage_file(&staged, format!("{version}\n").as_bytes())
        })
        .and_then(|()| (env.replace)(&directory, VERSION_NEW_FILE, VERSION_FILE).inspect_err(|_| reap(&staged)))
        .and_then(|()| read_version(&env.state_dir).map_err(io::Error::other))
}


/// The settings file alone, through the judged open and one capped read; anything wrong is `state_unreadable`.
pub fn read_base(env: &PolicyEnv) -> Result<Settings, &'static str> {
    let path = settings_path(&env.state_dir);
    let name = path.display().to_string();
    let handle = (env.open)(&path).map_err(|error| {
        warn!(%error, "settings file refused for a policy change");
        WORD_STATE_UNREADABLE
    })?;
    let mut bytes = Vec::new();
    handle.take(MAX_SETTINGS_BYTES + 1).read_to_end(&mut bytes).map_err(|error| {
        warn!(%error, "settings file unreadable for a policy change");
        WORD_STATE_UNREADABLE
    })?;
    let within = bytes.len() as u64 <= MAX_SETTINGS_BYTES;
    let parsed = alphabet_text(&bytes, &name).and_then(|text| parse_settings(&text, &name));
    parsed.ok().filter(|_| within).ok_or(WORD_STATE_UNREADABLE)
}


/// Bound, alphabet, version, merge with the settings file, validation: the digest of the very bytes that will be written.
pub fn validated(env: &PolicyEnv, request: &PolicyRequest) -> Result<String, &'static str> {
    let bytes = request.policy.as_bytes();
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        Err(WORD_TOO_LARGE)
    } else {
        policy_text(bytes)?;
        let current = read_version(&env.state_dir)?;
        if request.version <= current {
            Err(WORD_STALE_VERSION)
        } else {
            apply_policy(read_base(env)?, bytes)?;
            Ok(hex_text(&executable_digest(bytes)))
        }
    }
}


/// An overlay that exists must be a regular file, never a link or a directory.
pub fn check_target(path: &Path) -> Result<(), &'static str> {
    match symlink_metadata(path) {
        Ok(found) if found.is_file() => Ok(()),
        Ok(_) => Err(WORD_STATE_UNREADABLE),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            warn!(%error, "policy overlay cannot be inspected");
            Err(WORD_STATE_UNREADABLE)
        }
    }
}


/// Stages `policy.yaml.new`, keeps the previous overlay as `policy.yaml.prev` (a link, taken before the replace), then replaces.
pub fn install(env: &PolicyEnv, request: &PolicyRequest) -> Result<(), &'static str> {
    let policy = env.state_dir.join(POLICY_FILE);
    let staged = env.state_dir.join(POLICY_NEW_FILE);
    let previous = env.state_dir.join(POLICY_PREV_FILE);
    check_target(&policy)?;
    reap(&staged);
    stage_file(&staged, request.policy.as_bytes()).map_err(|error| {
        warn!(%error, "policy overlay not staged");
        WORD_APPLY_FAILED
    })?;
    reap(&previous);
    let kept = match symlink_metadata(&policy) {
        Ok(_) => hard_link(&policy, &previous),
        Err(_) => Ok(()),
    };
    kept.and_then(|()| (env.replace)(&env.state_dir, POLICY_NEW_FILE, POLICY_FILE))
        .map_err(|error| {
            warn!(%error, "policy overlay not replaced");
            reap(&staged);
            WORD_APPLY_FAILED
        })
}


/// Reloads until the live settings carry the digest, the stop flag is raised or the deadline passes on the monotonic clock.
pub fn confirmed(env: &PolicyEnv, digest: &str) -> bool {
    let started = (env.clock)();
    let limit = POLICY_CONFIRM_SECONDS * MILLIS_PER_SECOND;
    (0..MAX_CONFIRM_POLLS)
        .find_map(|_| {
            (env.reload)();
            if (env.in_force)().as_deref() == Some(digest) {
                Some(true)
            } else if env.stop.load(Ordering::SeqCst) || (env.clock)().saturating_sub(started) >= limit {
                Some(false)
            } else {
                (env.pause)();
                None
            }
        })
        .unwrap_or(false)
}


/// Puts the previous overlay back by rename, or removes the file when there was none.
pub fn restore(env: &PolicyEnv) -> io::Result<()> {
    match symlink_metadata(env.state_dir.join(POLICY_PREV_FILE)) {
        Ok(_) => (env.replace)(&env.state_dir, POLICY_PREV_FILE, POLICY_FILE),
        Err(error) if error.kind() == io::ErrorKind::NotFound => match remove_file(env.state_dir.join(POLICY_FILE)) {
            Err(failure) if failure.kind() != io::ErrorKind::NotFound => Err(failure),
            _ => Ok(()),
        },
        Err(error) => Err(error),
    }
}


/// Restores the previous overlay (a failure is logged) and reloads once so the live settings follow.
pub fn undo(env: &PolicyEnv) {
    if let Err(error) = restore(env) {
        error!(%error, "previous policy overlay not restored");
    }
    (env.reload)();
}


/// Raises the version after the confirmation; the digest is read back from the live settings.
pub fn raise(env: &PolicyEnv, request: &PolicyRequest) -> Result<Applied, &'static str> {
    match store_version(env, request.version) {
        Ok(version) => Ok(Applied {
            version,
            sha256: (env.in_force)().unwrap_or_else(|| {
                warn!("no policy digest in the live settings after the confirmation");
                ABSENT_DIGEST.to_owned()
            }),
        }),
        Err(error) => {
            warn!(%error, "policy version not raised, the previous overlay is restored");
            undo(env);
            Err(WORD_APPLY_FAILED)
        }
    }
}


/// The whole change, on the policy thread.
pub fn change_policy(env: &PolicyEnv, request: &PolicyRequest) -> Result<Applied, &'static str> {
    let digest = validated(env, request)?;
    install(env, request)?;
    if confirmed(env, &digest) {
        raise(env, request)
    } else {
        undo(env);
        Err(WORD_UNCONFIRMED)
    }
}


/// The command's request, or `Invalid` for any other action.
pub fn policy_request(command: Command) -> Result<PolicyRequest, ExecuteRefusal> {
    let sequence = command.sequence;
    match command.action {
        Action::ChangePolicy { version, policy } => Ok(PolicyRequest { sequence, version, policy }),
        _ => {
            warn!(kind = "change_policy", sequence, "policy command refused at admission");
            Err(ExecuteRefusal::Invalid)
        }
    }
}


/// Keeps the text until the worker takes it; at most as many as the admin queue holds.
pub fn keep_request(env: &PolicyEnv, request: PolicyRequest) -> Result<(), ExecuteRefusal> {
    let mut pending = env.pending.lock().unwrap_or_else(PoisonError::into_inner);
    if pending.len() >= ADMIN_QUEUE {
        let sequence = request.sequence;
        warn!(kind = "change_policy", sequence, "policy command refused, too many waiting");
        Err(ExecuteRefusal::Busy)
    } else {
        pending.push_back(request);
        Ok(())
    }
}


/// The text of the order with this sequence, once.
pub fn take_request(env: &PolicyEnv, sequence: u64) -> Option<PolicyRequest> {
    let mut pending = env.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let position = pending.iter().position(|request| request.sequence == sequence);
    position.and_then(|index| pending.remove(index))
}


/// The executor of `ChangePolicy`: keeps the text, queues the order (kind and sequence only) and returns at once.
pub fn policy_execute_fn(queue: Sender<AdminOrder>, env: Arc<PolicyEnv>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| {
        let (key_class, sequence, issued_at) = (command.key_class, command.sequence, command.issued_at);
        keep_request(&env, policy_request(command)?)?;
        queue_order(
            &queue,
            AdminOrder {
                kind: AdminKind::ChangePolicy,
                key_class,
                sequence,
                issued_at,
            },
        )
        .inspect_err(|_| {
            take_request(&env, sequence);
        })
    })
}


/// The intent record: the version only, never the text.
pub fn started_policy_entry(context: &ReloadContext, order: AdminOrder, version: u64) -> NewEntry {
    let base = reload_entry(context, Outcome::Success, [("result", "started".to_owned()), ("reason", String::new())]);
    NewEntry {
        action: STARTED_POLICY_ACTION.to_owned(),
        target: format!("version {version}"),
        request_id: format!("command-change_policy-{}", order.sequence),
        parameters: std::iter::once(("result".to_owned(), "started".to_owned())).collect(),
        ..base
    }
}


/// A run that is already over.
pub fn refused_run(order: AdminOrder, version: u64, word: &'static str) -> PolicyRun {
    Box::pin(ready((order, version, Err(word))))
}


/// The single slot, then the intent record; a record that cannot be written means nothing is touched.
pub fn claim(env: &AdminEnv, order: AdminOrder, version: u64) -> Result<(), &'static str> {
    if env.policy.busy.swap(true, Ordering::SeqCst) {
        Err(WORD_BUSY)
    } else {
        append_declared(&env.audit, started_policy_entry(&env.context, order, version), &COMMAND_DECLARED_KEYS)
            .map(|_| ())
            .map_err(|failure| {
                error!(%failure, "policy change not started, its audit record could not be written");
                env.policy.busy.store(false, Ordering::SeqCst);
                WORD_APPLY_FAILED
            })
    }
}


/// Starts the policy thread at once; the future ends when it does, frees the slot and gives the result.
pub fn run_policy(env: &AdminEnv, order: AdminOrder, request: PolicyRequest) -> PolicyRun {
    let version = request.version;
    let worker = Arc::clone(&env.policy);
    let slot = Arc::clone(&env.policy);
    let started = start_on_thread(env.isolation.spawn, POLICY_THREAD, move || change_policy(&worker, &request));
    Box::pin(async move {
        let result = joined(started).await.unwrap_or_else(|failure| {
            error!(%failure, "the policy change did not finish");
            Err(WORD_APPLY_FAILED)
        });
        slot.busy.store(false, Ordering::SeqCst);
        (order, version, result)
    })
}


/// Takes the text, claims the slot and starts the change; a refusal is a run that is already over.
pub fn begin_policy(env: &AdminEnv, order: AdminOrder) -> PolicyRun {
    match take_request(&env.policy, order.sequence) {
        None => refused_run(order, 0, WORD_STATE_UNREADABLE),
        Some(request) => match claim(env, order, request.version) {
            Ok(()) => run_policy(env, order, request),
            Err(word) => refused_run(order, request.version, word),
        },
    }
}


/// The status text of an applied change: version and digest.
pub fn applied_text(applied: &Applied) -> String {
    format!("version={} sha256={}", applied.version, applied.sha256)
}


/// The spool line of the end of a change: `policy_applied` with the read-back version and digest, or `policy_refused` with the closed word.
pub fn policy_line(done: &PolicyDone) -> String {
    let (_, version, result) = done;
    match result {
        Ok(applied) => json!({
            "event": {"kind": "state", "dataset": POLICY_DATASET},
            "agent": {"policy": {"state": STATE_APPLIED, "version": applied.version, "sha256": applied.sha256}},
        }),
        Err(word) => json!({
            "event": {"kind": "state", "dataset": POLICY_DATASET},
            "agent": {"policy": {"state": STATE_REFUSED, "reason": word, "version": version}},
        }),
    }
    .to_string()
}
