//! The `Update` executor: release signature, version order, fetch, second hash, then the install (`update_swap`) and the authorised end.

use crate::cursor::{open_state_file, read_state_text_capped, state_dir_fault};
use crate::deploy_slot::{claim_slot, keep_until_end, DeploySlot, DeploySlotGuard};
use crate::dispatch::{note_lost_outcome, publish_outcome, COMMAND_MODULE};
use crate::error::SourceError;
use crate::model::{EndHandles, EndReason, OutcomeSink, OutcomeTicket, StateDir};
use crate::policy::WORD_STATE_UNREADABLE;
use crate::policy_change::WORD_BUSY;
use crate::spool::append_within;
use crate::stop::request_end;
use crate::types::StageFetchFn;
use crate::update_install::{take_update_lock_with, PRODUCTION_INSTALL_ROOT};
use crate::update_swap::{install_locked, production_hooks, InstallHooks, WORD_INSTALLING};
use agent_channel::error::FetchError;
use agent_channel::fetch::fetch_package;
use agent_channel::fetch_unix::unix_platform;
use agent_channel::model::CommandKind;
use agent_channel::outcome::{outcome_line, timestamp_text};
use agent_channel::types::DialFn;
use agent_command::action::valid_release_version;
use agent_command::model::{KeyClass, RELEASE_SIGNATURE_BYTES};
use agent_command::release::{parse_release_keys, verify_release, ReleaseError, MAX_RELEASE_KEYS_BYTES};
use core_audit::ecs::ECS_VERSION;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::SharedAuditFn;
use rustix::fs::{mkdirat, openat, statat, unlinkat, AtFlags, Dir, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::IntoRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::time::Instant;


pub const RELEASE_KEYS_PATH: &str = "/etc/ostyr/release-keys.yaml";


pub const RELEASE_OS: &str = "linux";


pub const UPDATE_DIR: &str = "update";


pub const STAGE_DIR: &str = "stage";


pub const HIGHEST_FILE: &str = "highest";


pub const ROLLED_BACK_FILE: &str = "rolled_back";


pub const PENDING_FILE: &str = "pending";


pub const UPDATE_THREAD: &str = "ostyr-update";


pub const KIND_WORD: &str = "update";


pub const MAX_VERSION_FILE_BYTES: usize = 32;


pub const MAX_ROLLED_BACK: usize = 16;


pub const MAX_ROLLED_BACK_BYTES: usize = MAX_ROLLED_BACK * MAX_VERSION_FILE_BYTES;


pub const MAX_STAGE_ENTRIES: usize = 64;


pub const WORD_BAD_SIGNATURE: &str = "bad_signature";


pub const WORD_KEY_REVOKED: &str = "key_revoked";


pub const WORD_KEY_NOT_LIVE: &str = "key_not_live";


pub const WORD_KEYS_INVALID: &str = "release_keys_invalid";


pub const WORD_ROLLED_BACK: &str = "rolled_back_before";


pub const WORD_NOT_NEWER: &str = "not_newer";


pub const WORD_NO_SPACE: &str = "no_space";


pub const WORD_FETCH_FAILED: &str = "fetch_failed";


pub const WORD_SIZE_MISMATCH: &str = "size_mismatch";


pub const WORD_DIGEST_MISMATCH: &str = "digest_mismatch";


/// What the update thread needs; every handle is shared, so the thread outlives the admin worker's borrow. In production `slot` is the deployments' own.
pub struct StageEnv {
    pub keys_path: PathBuf,
    pub state_path: PathBuf,
    pub state: Arc<StateDir>,
    pub tenant: String,
    pub audit: Arc<SharedAuditFn>,
    pub sink: Arc<OutcomeSink>,
    pub slot: DeploySlot,
    pub fetch: StageFetchFn,
    pub now: fn() -> u64,
    pub version: &'static str,
    pub end: EndHandles,
    pub install_root: PathBuf,
    pub hooks: InstallHooks,
}


/// One verified `Update` command: its identity and the signed release tuple.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOrder {
    pub sequence: u64,
    pub key_class: KeyClass,
    pub issued_at: u64,
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub signature: [u8; RELEASE_SIGNATURE_BYTES],
}


/// The wall clock in unix seconds; a clock before the epoch is zero (no key is live then, so every order is refused).
pub fn wall_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


/// The production fetch: `fetch_package` on the runtime the worker captured, over the dial built once at start.
pub fn production_fetch(dial: Arc<DialFn>) -> StageFetchFn {
    Box::new(move |runtime, sha256, size, directory| {
        runtime.block_on(fetch_package(dial.as_ref(), &unix_platform(), sha256, size, directory, Instant::now()))
    })
}


pub fn production_stage_env(
    state_path: PathBuf,
    state: Arc<StateDir>,
    tenant: String,
    audit: Arc<SharedAuditFn>,
    sink: Arc<OutcomeSink>,
    dial: Arc<DialFn>,
    end: EndHandles,
) -> StageEnv {
    StageEnv {
        keys_path: PathBuf::from(RELEASE_KEYS_PATH),
        state_path,
        state,
        tenant,
        audit,
        sink,
        slot: DeploySlot::default(),
        fetch: production_fetch(dial),
        now: wall_seconds,
        version: crate::dispatch::AGENT_LINUX_VERSION,
        end,
        install_root: PathBuf::from(PRODUCTION_INSTALL_ROOT),
        hooks: production_hooks(),
    }
}


/// The numeric key of a release version, only for what `valid_release_version` accepts; keys compare as numbers, never as text.
pub fn release_version_key(text: &str) -> Option<(u64, u64, u64)> {
    let numbers: Vec<u64> = text.split('.').filter_map(|part| part.parse().ok()).collect();
    match numbers.as_slice() {
        [major, minor, patch] if valid_release_version(text) => Some((*major, *minor, *patch)),
        _ => None,
    }
}


/// The closed word of a refused release check; one arm per variant, so a new variant must be given its word.
pub fn signature_word(error: &ReleaseError) -> &'static str {
    match error {
        ReleaseError::BadSignature => WORD_BAD_SIGNATURE,
        ReleaseError::KeyRevoked => WORD_KEY_REVOKED,
        ReleaseError::KeyNotLive => WORD_KEY_NOT_LIVE,
        ReleaseError::KeyUnknown | ReleaseError::KeysInvalid | ReleaseError::KeysFile(_) => WORD_KEYS_INVALID,
        ReleaseError::BadField
        | ReleaseError::SeedInvalid
        | ReleaseError::SeedFile(_)
        | ReleaseError::SeedRead(_)
        | ReleaseError::Usage(_)
        | ReleaseError::Number
        | ReleaseError::Hex
        | ReleaseError::Io(_) => WORD_BAD_SIGNATURE,
    }
}


/// The closed word of a failed fetch; one arm per variant.
pub fn fetch_word(error: &FetchError) -> &'static str {
    match error {
        FetchError::FreeSpace { .. } => WORD_NO_SPACE,
        FetchError::Short { .. } | FetchError::Oversize | FetchError::TooLarge => WORD_SIZE_MISMATCH,
        FetchError::DigestMismatch => WORD_DIGEST_MISMATCH,
        FetchError::StagingDir(_) => WORD_STATE_UNREADABLE,
        FetchError::Exists => WORD_BUSY,
        FetchError::BadDigest
        | FetchError::Connect
        | FetchError::Refused(_)
        | FetchError::FrameTooLarge
        | FetchError::EmptyFrame
        | FetchError::Idle
        | FetchError::Deadline
        | FetchError::Io(_) => WORD_FETCH_FAILED,
    }
}


/// The release signature, checked before any state read or fetch: the keys file through the trusted reader, then the tuple.
pub fn check_signature(env: &StageEnv, order: &UpdateOrder) -> Result<(), &'static str> {
    let bytes = crate::trusted::read_trusted_capped(&env.keys_path, MAX_RELEASE_KEYS_BYTES).map_err(|error| {
        tracing::warn!(%error, "release keys file refused");
        WORD_KEYS_INVALID
    })?;
    let keys = parse_release_keys(&bytes).map_err(|error| signature_word(&error))?;
    verify_release(
        &keys,
        (env.now)(),
        RELEASE_OS,
        &order.version,
        &order.sha256,
        order.size,
        &order.signature,
    )
    .map(|_key_id| ())
    .map_err(|error| signature_word(&error))
}


fn judged(handle: File) -> io::Result<StateDir> {
    let metadata = handle.metadata()?;
    match state_dir_fault(metadata.uid(), geteuid().as_raw(), metadata.mode()) {
        None => Ok(StateDir { handle }),
        Some(_) => Err(io::Error::other("update state directory is not trusted")),
    }
}


/// A subdirectory of a held directory, never followed through a link and judged on the handle.
pub fn open_sub(parent: &StateDir, name: &str) -> io::Result<StateDir> {
    openat(
        &parent.handle,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
    .and_then(|descriptor| judged(File::from(descriptor)))
}


/// The subdirectory, `None` when it does not exist yet.
pub fn sub_if_present(parent: &StateDir, name: &str) -> io::Result<Option<StateDir>> {
    match open_sub(parent, name) {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}


/// The subdirectory, created 0700 when missing.
pub fn sub_created(parent: &StateDir, name: &str) -> io::Result<StateDir> {
    match mkdirat(&parent.handle, name, Mode::RWXU) {
        Err(Errno::EXIST) => Ok(()),
        other => other.map_err(io::Error::from),
    }
    .and_then(|()| open_sub(parent, name))
}


/// True when the name exists in the directory, a link counted as itself.
pub fn entry_exists(directory: &StateDir, name: &str) -> io::Result<bool> {
    match statat(&directory.handle, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_status) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(errno) => Err(io::Error::from(errno)),
    }
}


/// The names of the directory, at most `MAX_STAGE_ENTRIES` entries read through the handle, `.` and `..` left out.
pub fn entry_names(directory: &StateDir) -> io::Result<Vec<CString>> {
    let found = Dir::read_from(&directory.handle)?
        .take(MAX_STAGE_ENTRIES)
        .map(|entry| entry.map(|item| item.file_name().to_owned()))
        .collect::<Result<Vec<CString>, Errno>>()
        .map_err(io::Error::from)?;
    Ok(found.into_iter().filter(|name| !matches!(name.to_bytes(), b"." | b"..")).collect())
}


/// Unlinks a name of the held directory; a missing one is fine.
pub fn remove_in(directory: &StateDir, name: &str) -> io::Result<()> {
    match unlinkat(&directory.handle, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(io::Error::from(errno)),
    }
}


pub fn unreadable(error: &dyn std::fmt::Display) -> &'static str {
    tracing::warn!(%error, "update state unreadable");
    WORD_STATE_UNREADABLE
}


/// `state_unreadable` for an I/O failure on the state, logged.
pub fn io_word(error: io::Error) -> &'static str {
    unreadable(&error)
}


/// `state_unreadable` for a state file refusal, logged.
pub fn source_word(error: SourceError) -> &'static str {
    unreadable(&error)
}


/// The text of a state file of the update directory, `None` when absent; a link, a foreign owner, a non-regular file or an oversized one is `state_unreadable`.
pub fn read_floor(update: Option<&StateDir>, name: &str, cap: usize) -> Result<Option<String>, &'static str> {
    match update {
        None => Ok(None),
        Some(directory) => {
            let path = Path::new(name);
            let opened = open_state_file(directory, path).map_err(source_word)?;
            match opened {
                None => Ok(None),
                Some(file) => {
                    let owner = file.metadata().map_err(io_word)?.uid();
                    (owner == geteuid().as_raw()).then_some(()).ok_or_else(|| unreadable(&"foreign owner"))?;
                    read_state_text_capped(file, path, cap, SourceError::Cursor)
                        .map(Some)
                        .map_err(source_word)
                }
            }
        }
    }
}


/// `update/highest`: exactly `<version>\n`; absent is no floor, a corrupt file is `state_unreadable`, never zero.
pub fn read_highest(update: Option<&StateDir>) -> Result<Option<(u64, u64, u64)>, &'static str> {
    read_floor(update, HIGHEST_FILE, MAX_VERSION_FILE_BYTES)?
        .map(|text| {
            text.strip_suffix('\n')
                .and_then(release_version_key)
                .ok_or_else(|| unreadable(&"highest is not a version line"))
        })
        .transpose()
}


/// The lines of a `rolled_back` text: at most `MAX_ROLLED_BACK`, each a release version ending in a newline.
pub fn parse_rolled_back(text: &str) -> Result<Vec<String>, &'static str> {
    let lines: Vec<&str> = text.split_terminator('\n').collect();
    let well_formed =
        (text.is_empty() || text.ends_with('\n')) && lines.len() <= MAX_ROLLED_BACK && lines.iter().all(|line| release_version_key(line).is_some());
    well_formed
        .then(|| lines.iter().map(|line| (*line).to_owned()).collect())
        .ok_or_else(|| unreadable(&"rolled_back is not a version list"))
}


/// `update/rolled_back`: absent is an empty list, anything corrupt is `state_unreadable`.
pub fn read_rolled_back(update: Option<&StateDir>) -> Result<Vec<String>, &'static str> {
    read_floor(update, ROLLED_BACK_FILE, MAX_ROLLED_BACK_BYTES)?.map_or_else(|| Ok(Vec::new()), |text| parse_rolled_back(&text))
}


/// The rolled-back list first (B8), then the order: the candidate must be strictly above the greater of the running version and `highest`.
pub fn check_version(env: &StageEnv, order: &UpdateOrder, update: Option<&StateDir>) -> Result<(), &'static str> {
    let candidate = release_version_key(&order.version).ok_or(WORD_BAD_SIGNATURE)?;
    let blocked = read_rolled_back(update)?;
    if blocked.contains(&order.version) {
        Err(WORD_ROLLED_BACK)
    } else {
        let running = release_version_key(env.version).ok_or_else(|| unreadable(&"running version"))?;
        let floor = read_highest(update)?.map_or(running, |highest| highest.max(running));
        (candidate > floor).then_some(()).ok_or(WORD_NOT_NEWER)
    }
}


/// The file at `<sha256>` opened relative to the stage handle (never through a link, never a controlling terminal) and judged on the handle: regular, ours, one link, exactly `size` bytes; `None` when the judgement fails.
pub fn open_staged(stage: &StateDir, sha256: &str, size: u64) -> io::Result<Option<File>> {
    let descriptor = openat(
        &stage.handle,
        sha256,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let file = File::from(descriptor);
    let metadata = file.metadata()?;
    let judged_ok = metadata.is_file() && metadata.uid() == geteuid().as_raw() && metadata.nlink() == 1 && metadata.len() == size;
    Ok(judged_ok.then_some(file))
}


/// True when the file at `<sha256>` holds exactly `size` bytes of that digest, judged on the opened handle (regular, ours, one link).
pub fn staged_matches(stage: &StateDir, sha256: &str, size: u64) -> io::Result<bool> {
    match open_staged(stage, sha256, size)? {
        None => Ok(false),
        Some(file) => {
            let mut hasher = Sha256::new();
            io::copy(&mut file.take(size.saturating_add(1)), &mut hasher)?;
            Ok(format!("{:x}", hasher.finalize()) == sha256)
        }
    }
}


/// After the fetch: the file is opened again relative to our own stage handle and hashed again; any mismatch removes it.
pub fn verify_staged(stage: &StateDir, sha256: &str, size: u64) -> Result<(), &'static str> {
    match staged_matches(stage, sha256, size) {
        Ok(true) => Ok(()),
        Ok(false) => {
            remove_in(stage, sha256)
                .inspect_err(|error| tracing::error!(%error, "staged update not removed"))
                .ok();
            Err(WORD_DIGEST_MISMATCH)
        }
        Err(error) => {
            tracing::warn!(%error, "staged update not readable");
            Err(WORD_FETCH_FAILED)
        }
    }
}


/// The fetch into the stage directory and the second check; a failed fetch other than `Exists` leaves no file.
pub fn fetch_staged(env: &StageEnv, runtime: &Handle, order: &UpdateOrder, stage: &StateDir) -> Result<(), &'static str> {
    let directory = env.state_path.join(UPDATE_DIR).join(STAGE_DIR);
    match (env.fetch)(runtime, &order.sha256, order.size, &directory) {
        Ok(_staged) => verify_staged(stage, &order.sha256, order.size),
        Err(error) => {
            let word = fetch_word(&error);
            tracing::warn!(word, "update fetch refused");
            if !matches!(error, FetchError::Exists) {
                remove_in(stage, &order.sha256)
                    .inspect_err(|failure| tracing::error!(%failure, "partial update not removed"))
                    .ok();
            }
            Err(word)
        }
    }
}


/// The state-dependent part of the stage, under the update lock: version order, the busy check, the fetch.
pub fn stage_locked(env: &StageEnv, order: &UpdateOrder, runtime: &Handle, update: &StateDir) -> Result<(), &'static str> {
    check_version(env, order, Some(update))?;
    let stage = sub_created(update, STAGE_DIR).map_err(io_word)?;
    let pending = entry_exists(update, PENDING_FILE).map_err(io_word)?;
    let occupied = !entry_names(&stage).map_err(io_word)?.is_empty();
    if pending || occupied {
        Err(WORD_BUSY)
    } else {
        fetch_staged(env, runtime, order, &stage)
    }
}


/// The stage alone, in order; every refusal is a closed word and leaves no staged file. The update lock is taken before the version checks and released on return.
pub fn stage_update(env: &StageEnv, order: &UpdateOrder, runtime: &Handle) -> Result<(), &'static str> {
    check_signature(env, order)?;
    let update = sub_created(&env.state, UPDATE_DIR).map_err(io_word)?;
    let _lock = take_update_lock_with(&update, env.hooks.lock)?;
    stage_locked(env, order, runtime, &update)
}


/// The stage then the install under one update lock; on success the lock is kept open until the process ends (the end is requested next).
pub fn stage_and_install(env: &StageEnv, order: &UpdateOrder, runtime: &Handle) -> Result<(), &'static str> {
    check_signature(env, order)?;
    let update = sub_created(&env.state, UPDATE_DIR).map_err(io_word)?;
    let lock = take_update_lock_with(&update, env.hooks.lock)?;
    stage_locked(env, order, runtime, &update)?;
    install_locked(&env.hooks, &env.install_root, order, &update, (env.now)())?;
    let held = lock.into_raw_fd();
    tracing::info!(held, "update lock kept until the process ends");
    Ok(())
}


/// At start, with no marker, the stage directory is emptied; the count removed.
pub fn reap_stage(state: &StateDir) -> io::Result<usize> {
    match sub_if_present(state, UPDATE_DIR)? {
        None => Ok(0),
        Some(update) => {
            if entry_exists(&update, PENDING_FILE)? {
                Ok(0)
            } else {
                match sub_if_present(&update, STAGE_DIR)? {
                    None => Ok(0),
                    Some(stage) => {
                        let names = entry_names(&stage)?;
                        names
                            .iter()
                            .try_for_each(|name| unlinkat(&stage.handle, name.as_c_str(), AtFlags::empty()).map_err(io::Error::from))?;
                        Ok(names.len())
                    }
                }
            }
        }
    }
}


fn entry(env: &StageEnv, order: &UpdateOrder, action: &str, outcome: Outcome, parameters: Vec<(&str, String)>) -> NewEntry {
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


/// The intent record, written before anything else: the signed tuple, which is public.
pub fn started_entry(env: &StageEnv, order: &UpdateOrder) -> NewEntry {
    entry(
        env,
        order,
        "update.stage_started",
        Outcome::Success,
        vec![
            ("version", order.version.clone()),
            ("sha256", order.sha256.clone()),
            ("size", order.size.to_string()),
        ],
    )
}


/// The settled record: `staged`, or the closed word.
pub fn settled_entry(env: &StageEnv, order: &UpdateOrder, result: &Result<(), &'static str>) -> NewEntry {
    match result {
        Ok(()) => entry(
            env,
            order,
            "command.update",
            Outcome::Success,
            vec![("result", WORD_INSTALLING.to_owned()), ("version", order.version.clone())],
        ),
        Err(word) => entry(
            env,
            order,
            "command.update",
            Outcome::Failure,
            vec![
                ("result", "failed".to_owned()),
                ("reason", (*word).to_owned()),
                ("version", order.version.clone()),
            ],
        ),
    }
}


fn audit_logged(env: &StageEnv, record: NewEntry) {
    (env.audit)(record)
        .inspect_err(|error| tracing::error!(%error, "update audit failed"))
        .ok();
}


/// The `update_installing` event: version and digest are the signed tuple, public.
pub fn update_installing_line(order: &UpdateOrder, timestamp: &str) -> String {
    json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "agent.update"},
        "agent": {"update": {"state": WORD_INSTALLING, "version": order.version, "sha256": order.sha256}},
    })
    .to_string()
}


/// Appends the outcome line, preceded by the `update_installing` event on a success, in one write; a full spool or a failed append is counted and logged.
pub fn spool_result(env: &StageEnv, order: &UpdateOrder, result: &Result<(), &'static str>) {
    let sink = &env.sink;
    let line = outcome_line(
        CommandKind::Update,
        order.key_class,
        order.sequence,
        order.issued_at,
        *result,
        (sink.now)(),
    );
    let stamp = timestamp_text((sink.now)());
    let event = result.iter().map(|()| update_installing_line(order, &stamp));
    let lines: Vec<String> = event.chain(std::iter::once(line)).collect();
    let max_bytes = sink.settings.load().max_spool_bytes;
    let lost = match append_within(&sink.lock, &sink.spool, &sink.sending, max_bytes, &lines) {
        Ok(true) => None,
        Ok(false) => Some("spool_full"),
        Err(_) => Some("append_failed"),
    };
    lost.iter().for_each(|why| note_lost_outcome(sink, KIND_WORD, order.sequence, why));
}


/// What the update thread runs: intent audit, stage and install, the settled audit, the spool lines, then (after an install) the authorised end. True after an install.
pub fn run_update_order(env: &StageEnv, order: &UpdateOrder, runtime: &Handle) -> bool {
    audit_logged(env, started_entry(env, order));
    let result = stage_and_install(env, order, runtime);
    let installing = result.is_ok();
    tracing::info!(sequence = order.sequence, installing, "update settled");
    audit_logged(env, settled_entry(env, order, &result));
    spool_result(env, order, &result);
    if installing {
        request_end(&env.end.reason, &env.end.requested, EndReason::Update);
    }
    installing
}


/// The worker's part: claims the slot, starts the `ostyr-update` thread and returns at once; a busy slot or a refused thread start is settled here.
pub async fn settle_update(env: &Arc<StageEnv>, order: UpdateOrder, ticket: &OutcomeTicket<'_>) {
    let refusal = match claim_slot(&env.slot) {
        Some(guard) => start_update(env, order.clone(), guard).err(),
        None => Some(WORD_BUSY),
    };
    if let Some(word) = refusal {
        audit_logged(env, settled_entry(env, &order, &Err(word)));
        publish_outcome(ticket, Err(word)).await;
    }
}


/// Moves the order and the slot guard into the named thread; the slot is kept after an install and freed by every other end.
fn start_update(env: &Arc<StageEnv>, order: UpdateOrder, guard: DeploySlotGuard) -> Result<(), &'static str> {
    let worker = Arc::clone(env);
    let runtime = Handle::current();
    let job = Box::new(move || {
        if run_update_order(&worker, &order, &runtime) {
            keep_until_end(guard);
        }
    });
    (env.sink.spawn)(UPDATE_THREAD, job).map_err(|error| {
        tracing::error!(%error, "update thread not started");
        WORD_FETCH_FAILED
    })
}
