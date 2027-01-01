//! The `Update` executor, stage only: release signature, version order, fetch, second hash and PE version check; nothing is installed (W13A).

use crate::dispatch::{
    command_entry, finish_order, queue_order, AdminEnv, AdminKind, AdminOrder, ADMIN_QUEUE, AGENT_WINDOWS_VERSION, COMMAND_DECLARED_KEYS,
};
use crate::envelope::{own_line, OwnLine};
use crate::install::hex_text;
use crate::isolation::{REASON_AUDIT_UNAVAILABLE, REASON_WORKER_UNAVAILABLE};
use crate::outcome::{append_line, line_of, note_loss, OutcomeSink};
use crate::policy::WORD_STATE_UNREADABLE;
use crate::policy_change::WORD_BUSY;
use crate::types::{OpenFn, OpenStagedFn, ProtectFn, StageFetchFn};
use crate::update_install::{update_fields, HeldImage};
use crate::update_swap::{
    install_staged, production_swap, Sinks, SwapEnv, INSTALLING_ACTION, WORD_INSTALLING, WORD_INSTALL_BROKEN, WORD_SPOOL_UNAVAILABLE,
    WORD_UPDATE_INSTALLING,
};
use agent_channel::error::{AppError, ChannelError, FetchError};
use agent_channel::fetch::fetch_package;
use agent_channel::model::{ClientTlsPaths, ExecuteRefusal, FetchPlatform};
use agent_channel::packages::valid_digest;
use agent_channel::tls::{client_config_with, platform_readers};
use agent_channel::types::{DialFn, ExecuteFn};
use agent_command::action::valid_release_version;
use agent_command::model::{Action, Command, KeyClass, RELEASE_SIGNATURE_BYTES};
use agent_command::release::{parse_release_keys, verify_release, ReleaseError, MAX_RELEASE_KEYS_BYTES};
use core_audit::log::{append_declared, AuditLog};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{reload_entry, ReloadContext};
use std::collections::VecDeque;
use std::fs::{read_dir, remove_file, symlink_metadata, File, OpenOptions};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use sys_windows::pe_version::{parse_version, MAX_FILE_BYTES};
use sys_windows::service_plan::executable_digest;
use sys_windows::types::{DirAclError, ProtectedDir, VersionParts};
use tokio::runtime::Handle;
use tokio::sync::mpsc::Sender;
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};


pub const RELEASE_KEYS_FILE: &str = "release-keys.yaml";


pub const RELEASE_OS: &str = "windows";


pub const UPDATE_DIR: &str = "update";


pub const STAGE_DIR: &str = "stage";


pub const HIGHEST_FILE: &str = "highest";


pub const ROLLED_BACK_FILE: &str = "rolled_back";


pub const PENDING_FILE: &str = "pending";


pub const STAGED_EXTENSION: &str = ".exe";


pub const UPDATE_THREAD: &str = "ostyr-update";


pub const STARTED_UPDATE_ACTION: &str = "update.stage_started";


pub const MAX_VERSION_FILE_BYTES: u64 = 32;


pub const MAX_ROLLED_BACK: u64 = 16;


pub const MAX_ROLLED_BACK_BYTES: u64 = MAX_ROLLED_BACK * MAX_VERSION_FILE_BYTES;


pub const MAX_STAGE_ENTRIES: usize = 64;


pub const WORD_STAGED: &str = "staged";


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


pub const WORD_VERSION_MISMATCH: &str = "version_mismatch";


/// What the update thread needs; the slot and the queue of orders are shared with the executor.
pub struct StageEnv {
    pub keys_path: PathBuf,
    pub state_dir: PathBuf,
    pub open: OpenFn,
    pub protect: ProtectFn,
    pub open_staged: OpenStagedFn,
    pub fetch: StageFetchFn,
    pub now: fn() -> u64,
    pub version: &'static str,
    pub slot: AtomicBool,
    pub pending: Mutex<VecDeque<UpdateOrder>>,
    pub swap: SwapEnv,
    pub end: Notify,
    pub health_deadline: std::time::Duration,
}


/// One verified `Update` command: its identity and the signed release tuple.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOrder {
    pub sequence: u64,
    pub version: String,
    pub sha256: String,
    pub size: u64,
    pub signature: [u8; RELEASE_SIGNATURE_BYTES],
}


/// Frees the single update slot at any end of the update thread or of the watch; only `keep_until_end` keeps it.
pub struct SlotGuard(pub Arc<StageEnv>);


impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.slot.store(false, Ordering::SeqCst);
    }
}


/// The slot of an installed update that waits for its verdict; taken before the admin worker exists, so nothing else can hold it.
pub fn claim_watch(env: &Arc<StageEnv>) -> SlotGuard {
    env.slot.store(true, Ordering::SeqCst);
    SlotGuard(Arc::clone(env))
}


/// The slot is never freed again: the previous image is back and the process is about to end.
pub fn keep_until_end(guard: SlotGuard) {
    std::mem::forget(guard);
}


/// The wall clock in unix seconds; a clock before the epoch is zero (no key is live then, so every order is refused).
pub fn wall_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


/// The name of a staged file: the digest only, never the version text.
pub fn staged_file_name(sha256: &str) -> Option<String> {
    valid_digest(sha256).then(|| format!("{sha256}{STAGED_EXTENSION}"))
}


#[cfg(windows)]
pub fn harden_create(options: &mut OpenOptions) -> &mut OpenOptions {
    use std::os::windows::fs::OpenOptionsExt;
    options.share_mode(SHARE_READ | SHARE_DELETE).custom_flags(OPEN_REPARSE_POINT)
}


#[cfg(not(windows))]
pub fn harden_create(options: &mut OpenOptions) -> &mut OpenOptions {
    options
}


#[cfg(windows)]
pub const SHARE_READ: u32 = 0x1;


#[cfg(windows)]
pub const SHARE_DELETE: u32 = 0x4;


#[cfg(windows)]
pub const OPEN_REPARSE_POINT: u32 = 0x0020_0000;


#[cfg(windows)]
pub const ATTRIBUTE_REFUSED: u32 = 0x10 | 0x400;


/// A staged file opened for reading without following a reparse point; a directory or a reparse point is refused on the handle.
#[cfg(windows)]
pub fn open_staged_file(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_attributes() & ATTRIBUTE_REFUSED == 0 {
        Ok(file)
    } else {
        Err(io::Error::other("the staged file is a directory or a reparse point"))
    }
}


#[cfg(not(windows))]
pub fn open_staged_file(path: &Path) -> io::Result<File> {
    File::open(path)
}


/// A new file named after a digest in the staging directory: `CREATE_NEW`, no reparse point followed, deletable while open.
pub fn create_staged_file(directory: &agent_channel::model::StagingDir, name: &str) -> Result<File, FetchError> {
    let file_name = staged_file_name(name).ok_or(FetchError::BadDigest)?;
    let mut options = OpenOptions::new();
    harden_create(options.write(true).create_new(true))
        .open(directory.path.join(file_name))
        .map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                FetchError::Exists
            } else {
                FetchError::Io(error)
            }
        })
}


/// Removes the staged file of a digest by name.
pub fn remove_staged_file(directory: &agent_channel::model::StagingDir, name: &str) -> io::Result<()> {
    let file_name = staged_file_name(name).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a digest"))?;
    remove_file(directory.path.join(file_name))
}


#[cfg(windows)]
pub fn open_stage_directory(path: &Path) -> Result<agent_channel::model::StagingDir, FetchError> {
    use agent_channel::model::{StagingDir, StagingFault};
    use sys_windows::types::UpdateFileError;
    sys_windows::update_files::judge_program_directory(path)
        .map(|held| StagingDir {
            handle: held.handle,
            path: held.path,
        })
        .map_err(|error| match error {
            UpdateFileError::DirectoryRefused { .. } => FetchError::StagingDir(StagingFault::TooOpen),
            UpdateFileError::Io {
                kind: io::ErrorKind::NotFound,
                ..
            } => FetchError::StagingDir(StagingFault::Missing),
            other => FetchError::Io(io::Error::other(other)),
        })
}


#[cfg(windows)]
pub fn stage_free_bytes(directory: &agent_channel::model::StagingDir) -> io::Result<u64> {
    sys_windows::update_files::available_bytes(&directory.path).map_err(io::Error::other)
}


/// The fetch platform of production: the judged directory and the volume's free space on Windows.
#[cfg(windows)]
pub fn fetch_platform() -> FetchPlatform {
    FetchPlatform {
        open_dir: open_stage_directory,
        create_file: create_staged_file,
        free_bytes: stage_free_bytes,
        remove_file: remove_staged_file,
    }
}


/// Off Windows the service never runs: the Unix directory judge stands in, so the same fetch code runs in tests.
#[cfg(not(windows))]
pub fn fetch_platform() -> FetchPlatform {
    FetchPlatform {
        open_dir: agent_channel::fetch_unix::open_staging_dir,
        create_file: create_staged_file,
        free_bytes: agent_channel::fetch_unix::free_bytes_of,
        remove_file: remove_staged_file,
    }
}


/// The production fetch: `fetch_package` on the runtime the worker captured, over the dial built once at start.
pub fn production_fetch(dial: Arc<DialFn>) -> StageFetchFn {
    Box::new(move |runtime, sha256, size, directory| {
        runtime.block_on(fetch_package(dial.as_ref(), &fetch_platform(), sha256, size, directory, Instant::now()))
    })
}


#[cfg(windows)]
pub const PROTECT_FN: ProtectFn = sys_windows::service_native::create_protected_directory;


/// Off Windows no directory can be made protected: a fixed refusal.
#[cfg(not(windows))]
pub fn protection_missing(_path: &Path) -> Result<ProtectedDir, sys_windows::types::ServiceError> {
    Err(sys_windows::types::ServiceError::NotElevated)
}


#[cfg(not(windows))]
pub const PROTECT_FN: ProtectFn = protection_missing;


/// The dial of the fetch, built from the agent file with the judged readers; a rotated certificate needs a restart.
pub fn prepared_dial(agent: &agent_channel::agent_app::AgentFile) -> Result<Box<DialFn>, AppError> {
    let address: SocketAddr = agent.server.parse()?;
    let config = client_config_with(
        &ClientTlsPaths {
            certificate: agent.certificate.clone(),
            key: agent.key.clone(),
            platform_ca: agent.platform_ca.clone(),
        },
        &platform_readers(),
    )?;
    Ok(agent_channel::agent_app::dialer(address, config, agent.server_name.clone()))
}


/// A dial that fails with a fixed error: the dial could not be prepared at start.
pub fn broken_dial(agent: &agent_channel::agent_app::AgentFile) -> Box<DialFn> {
    let path = agent.certificate.clone();
    Box::new(move || {
        let refused = ChannelError::Io {
            path: path.clone(),
            source: io::Error::other("the update dial was not prepared at start"),
        };
        Box::pin(async move { Err(refused) })
    })
}


/// The update dial, built once; a failure is logged and every fetch then fails at its dial.
pub fn update_dial(agent: &agent_channel::agent_app::AgentFile) -> Arc<DialFn> {
    let dial = prepared_dial(agent).unwrap_or_else(|failure| {
        warn!(%failure, "the update dial could not be prepared, updates will fail");
        broken_dial(agent)
    });
    Arc::from(dial)
}


pub fn production_stage_env(state_dir: &Path, open: OpenFn, dial: Arc<DialFn>, image: Arc<HeldImage>) -> StageEnv {
    StageEnv {
        keys_path: state_dir.join(RELEASE_KEYS_FILE),
        state_dir: state_dir.to_path_buf(),
        open,
        protect: PROTECT_FN,
        open_staged: open_staged_file,
        fetch: production_fetch(dial),
        now: wall_seconds,
        version: AGENT_WINDOWS_VERSION,
        slot: AtomicBool::new(false),
        pending: Mutex::new(VecDeque::new()),
        swap: production_swap(image),
        end: Notify::new(),
        health_deadline: std::time::Duration::from_secs(crate::update_confirm::HEALTH_DEADLINE_SECONDS),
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


/// The PE file version a release version must carry: the three parts and a zero, each within 16 bits.
pub fn expected_parts(key: (u64, u64, u64)) -> Option<VersionParts> {
    let (major, minor, patch) = key;
    Some([u16::try_from(major).ok()?, u16::try_from(minor).ok()?, u16::try_from(patch).ok()?, 0])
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


fn unreadable(error: &dyn std::fmt::Display) -> &'static str {
    warn!(%error, "update state unreadable");
    WORD_STATE_UNREADABLE
}


/// True when a judged open failed only because the file is not there.
pub fn is_absent(error: &DirAclError) -> bool {
    matches!(error, DirAclError::Open { kind, .. } | DirAclError::FileOpen { kind, .. } if *kind == io::ErrorKind::NotFound)
}


/// The bytes of a judged file, at most `cap`; `None` when absent, anything else wrong is `state_unreadable`.
pub fn read_capped(open: OpenFn, path: &Path, cap: u64) -> Result<Option<Vec<u8>>, &'static str> {
    match open(path) {
        Ok(handle) => {
            let mut bytes = Vec::new();
            handle
                .take(cap.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|error| unreadable(&error))?;
            if u64::try_from(bytes.len()).is_ok_and(|length| length <= cap) {
                Ok(Some(bytes))
            } else {
                Err(unreadable(&"state file over its cap"))
            }
        }
        Err(error) if is_absent(&error) => Ok(None),
        Err(error) => Err(unreadable(&error)),
    }
}


/// The release signature, checked before any state read or fetch: the keys file through the judged open, then the tuple.
pub fn check_signature(env: &StageEnv, order: &UpdateOrder) -> Result<(), &'static str> {
    let bytes = read_capped(env.open, &env.keys_path, MAX_RELEASE_KEYS_BYTES)
        .map_err(|_word| WORD_KEYS_INVALID)?
        .ok_or(WORD_KEYS_INVALID)?;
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


/// `update\highest`: exactly `<version>\n`; absent is no floor, a corrupt file is `state_unreadable`, never zero.
pub fn read_highest(env: &StageEnv, update: &Path) -> Result<Option<(u64, u64, u64)>, &'static str> {
    read_capped(env.open, &update.join(HIGHEST_FILE), MAX_VERSION_FILE_BYTES)?
        .map(|bytes| {
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| text.strip_suffix('\n'))
                .and_then(release_version_key)
                .ok_or_else(|| unreadable(&"highest is not a version line"))
        })
        .transpose()
}


/// The lines of a `rolled_back` text: at most `MAX_ROLLED_BACK`, each a release version ending in a newline.
pub fn parse_rolled_back(text: &str) -> Result<Vec<String>, &'static str> {
    let lines: Vec<&str> = text.split_terminator('\n').collect();
    let counted = u64::try_from(lines.len()).is_ok_and(|count| count <= MAX_ROLLED_BACK);
    let well_formed = (text.is_empty() || text.ends_with('\n')) && counted && lines.iter().all(|line| release_version_key(line).is_some());
    well_formed
        .then(|| lines.iter().map(|line| (*line).to_owned()).collect())
        .ok_or_else(|| unreadable(&"rolled_back is not a version list"))
}


/// `update\rolled_back`: absent is an empty list, anything corrupt is `state_unreadable`.
pub fn read_rolled_back(env: &StageEnv, update: &Path) -> Result<Vec<String>, &'static str> {
    match read_capped(env.open, &update.join(ROLLED_BACK_FILE), MAX_ROLLED_BACK_BYTES)? {
        None => Ok(Vec::new()),
        Some(bytes) => String::from_utf8(bytes)
            .map_err(|error| unreadable(&error))
            .and_then(|text| parse_rolled_back(&text)),
    }
}


/// The rolled-back list first (B8), then the order: the candidate must be strictly above the greater of the running version and `highest`.
pub fn check_version(env: &StageEnv, order: &UpdateOrder, update: &Path) -> Result<(), &'static str> {
    let candidate = release_version_key(&order.version).ok_or(WORD_BAD_SIGNATURE)?;
    let blocked = read_rolled_back(env, update)?;
    if blocked.contains(&order.version) {
        Err(WORD_ROLLED_BACK)
    } else {
        let running = release_version_key(env.version).ok_or_else(|| unreadable(&"running version"))?;
        let floor = read_highest(env, update)?.map_or(running, |highest| highest.max(running));
        (candidate > floor).then_some(()).ok_or(WORD_NOT_NEWER)
    }
}


/// True when the entry exists, a link counted as itself.
pub fn entry_exists(path: &Path) -> io::Result<bool> {
    match symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}


/// The names of a directory, at most `MAX_STAGE_ENTRIES` read.
pub fn directory_entries(directory: &Path) -> io::Result<Vec<PathBuf>> {
    read_dir(directory)?
        .take(MAX_STAGE_ENTRIES)
        .map(|entry| entry.map(|found| found.path()))
        .collect()
}


/// The two protected directories, made one level at a time and held open (no delete share) for the whole stage.
pub fn protected_directories(env: &StageEnv) -> Result<(ProtectedDir, ProtectedDir), &'static str> {
    let update = (env.protect)(&env.state_dir.join(UPDATE_DIR)).map_err(|error| unreadable(&error))?;
    let stage = (env.protect)(&update.path.join(STAGE_DIR)).map_err(|error| unreadable(&error))?;
    Ok((update, stage))
}


/// The hash again, from the handle the staged file is read through: size, digest, then the PE file version; nothing is trusted from the fetch.
pub fn inspect_staged(env: &StageEnv, path: &Path, order: &UpdateOrder) -> Result<(), &'static str> {
    let file = (env.open_staged)(path).map_err(|error| unreadable_fetch(&error))?;
    let mut bytes = Vec::new();
    file.take(order.size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| unreadable_fetch(&error))?;
    let digest = hex_text(&executable_digest(&bytes));
    let expected = release_version_key(&order.version).and_then(expected_parts);
    let found = parse_version(&bytes).ok().map(|info| info.file_version);
    if u64::try_from(bytes.len()).ok() != Some(order.size) || digest != order.sha256 {
        Err(WORD_DIGEST_MISMATCH)
    } else if expected.is_none() || found != expected {
        Err(WORD_VERSION_MISMATCH)
    } else {
        Ok(())
    }
}


pub fn unreadable_fetch(error: &io::Error) -> &'static str {
    warn!(kind = ?error.kind(), "staged update not readable");
    WORD_FETCH_FAILED
}


/// Removes a file of the stage directory; a failure is logged, never silent.
pub fn remove_logged(path: &Path) {
    if let Err(error) = remove_file(path) {
        if error.kind() != io::ErrorKind::NotFound {
            error!(kind = ?error.kind(), "staged update not removed");
        }
    }
}


/// After the fetch: the file is opened again and inspected; any refusal removes it.
pub fn verify_staged(env: &StageEnv, stage: &Path, order: &UpdateOrder) -> Result<(), &'static str> {
    let path = stage.join(staged_file_name(&order.sha256).ok_or(WORD_DIGEST_MISMATCH)?);
    let verdict = inspect_staged(env, &path, order);
    if verdict.is_err() {
        remove_logged(&path);
    }
    verdict
}


/// The fetch into the stage directory and the second check; a failed fetch other than `Exists` leaves no file.
pub fn fetch_staged(env: &StageEnv, runtime: &Handle, order: &UpdateOrder, stage: &Path) -> Result<(), &'static str> {
    match (env.fetch)(runtime, &order.sha256, order.size, stage) {
        Ok(_staged) => verify_staged(env, stage, order),
        Err(error) => {
            let word = fetch_word(&error);
            warn!(word, "update fetch refused");
            if !matches!(error, FetchError::Exists) {
                staged_file_name(&order.sha256).iter().for_each(|name| remove_logged(&stage.join(name)));
            }
            Err(word)
        }
    }
}


/// Removes what an earlier order left in the stage directory, under the slot of this one; what cannot be removed is logged and `busy`, tried again at the next order.
pub fn clear_stage(stage: &Path) -> Result<(), &'static str> {
    let leftovers = entries_if_present(stage).map_err(|error| unreadable(&error))?;
    leftovers.iter().try_for_each(remove_file).map_err(|error| {
        error!(kind = ?error.kind(), "a leftover staged update was not removed");
        WORD_BUSY
    })
}


/// The whole stage, in order; every refusal is a closed word and leaves no staged file. The two directories stay open for the install.
pub fn stage_checked(env: &StageEnv, order: &UpdateOrder, runtime: &Handle) -> Result<(ProtectedDir, ProtectedDir), &'static str> {
    check_signature(env, order)?;
    let (update, stage) = protected_directories(env)?;
    check_version(env, order, &update.path)?;
    if order.size > MAX_FILE_BYTES {
        Err(WORD_SIZE_MISMATCH)?;
    }
    let pending = entry_exists(&update.path.join(PENDING_FILE)).map_err(|error| unreadable(&error))?;
    if pending {
        Err(WORD_BUSY)
    } else {
        clear_stage(&stage.path)?;
        fetch_staged(env, runtime, order, &stage.path).map(|()| (update, stage))
    }
}


/// The stage alone: the directories are closed again.
pub fn stage_update(env: &StageEnv, order: &UpdateOrder, runtime: &Handle) -> Result<(), &'static str> {
    stage_checked(env, order, runtime).map(|_directories| ())
}


/// Removes a file by name; a missing one is fine, anything else (a directory at that name included) is an error.
pub fn remove_if_present(path: &Path) -> io::Result<bool> {
    match remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}


/// The names of a directory, none when it does not exist.
pub fn entries_if_present(directory: &Path) -> io::Result<Vec<PathBuf>> {
    match directory_entries(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        other => other,
    }
}


/// Empties the stage directory when no marker exists; the count removed.
pub fn reap_stage(state_dir: &Path) -> io::Result<usize> {
    let update = state_dir.join(UPDATE_DIR);
    if !entry_exists(&update)? || entry_exists(&update.join(PENDING_FILE))? {
        Ok(0)
    } else {
        let names = entries_if_present(&update.join(STAGE_DIR))?;
        names.iter().try_for_each(remove_file)?;
        Ok(names.len())
    }
}


/// The start reaper: failures are logged and never stop the agent.
pub fn reap_at_start(state_dir: &Path) -> usize {
    match reap_stage(state_dir) {
        Ok(removed) => {
            if removed > 0 {
                info!(removed, "stale staged update files removed at start");
            }
            removed
        }
        Err(error) => {
            warn!(kind = ?error.kind(), "stale staged update files not removed at start");
            0
        }
    }
}


/// The command's order, or `Invalid` for any other action.
pub fn update_order(command: Command) -> Result<UpdateOrder, ExecuteRefusal> {
    let sequence = command.sequence;
    match command.action {
        Action::Update {
            version,
            sha256,
            size,
            release_signature,
        } => Ok(UpdateOrder {
            sequence,
            version,
            sha256,
            size,
            signature: release_signature,
        }),
        _ => {
            warn!(kind = "update", sequence, "update command refused at admission");
            Err(ExecuteRefusal::Invalid)
        }
    }
}


/// Keeps the tuple until the worker takes it; at most as many as the admin queue holds.
pub fn keep_order(env: &StageEnv, order: UpdateOrder) -> Result<(), ExecuteRefusal> {
    let mut pending = env.pending.lock().unwrap_or_else(PoisonError::into_inner);
    if pending.len() >= ADMIN_QUEUE {
        let sequence = order.sequence;
        warn!(kind = "update", sequence, "update command refused, too many waiting");
        Err(ExecuteRefusal::Busy)
    } else {
        pending.push_back(order);
        Ok(())
    }
}


/// The order with this sequence, once.
pub fn take_order(env: &StageEnv, sequence: u64) -> Option<UpdateOrder> {
    let mut pending = env.pending.lock().unwrap_or_else(PoisonError::into_inner);
    let position = pending.iter().position(|order| order.sequence == sequence);
    position.and_then(|index| pending.remove(index))
}


/// The executor of `Update`: keeps the tuple, queues the order (kind and sequence only) and returns at once.
pub fn update_execute_fn(queue: Sender<AdminOrder>, env: Arc<StageEnv>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| {
        let (key_class, sequence, issued_at): (KeyClass, u64, u64) = (command.key_class, command.sequence, command.issued_at);
        keep_order(&env, update_order(command)?)?;
        queue_order(
            &queue,
            AdminOrder {
                kind: AdminKind::Update,
                key_class,
                sequence,
                issued_at,
            },
        )
        .inspect_err(|_| {
            take_order(&env, sequence);
        })
    })
}


/// The intent record, written before anything else: the signed tuple, which is public.
pub fn started_update_entry(context: &ReloadContext, order: AdminOrder, update: &UpdateOrder) -> NewEntry {
    let base = reload_entry(context, Outcome::Success, [("result", "started".to_owned()), ("reason", String::new())]);
    NewEntry {
        action: STARTED_UPDATE_ACTION.to_owned(),
        target: format!("sequence {}", order.sequence),
        request_id: format!("command-update-{}", order.sequence),
        justification: Some(format!("version={} sha256={} size={}", update.version, update.sha256, update.size)),
        parameters: std::iter::once(("result".to_owned(), "started".to_owned())).collect(),
        ..base
    }
}


/// Appends an audit record; a failure is logged and the answer says whether it was written.
pub fn audit_logged(audit: &AuditLog<File>, entry: NewEntry) -> bool {
    append_declared(audit, entry, &COMMAND_DECLARED_KEYS)
        .inspect_err(|failure| error!(%failure, "command audit failed"))
        .is_ok()
}


/// The intent record, written before the first rename: the signed tuple again.
pub fn installing_entry(context: &ReloadContext, order: AdminOrder, update: &UpdateOrder) -> NewEntry {
    NewEntry {
        action: INSTALLING_ACTION.to_owned(),
        parameters: std::iter::once(("result".to_owned(), "installing".to_owned())).collect(),
        ..started_update_entry(context, order, update)
    }
}


/// The intent: the audit record, then the state line, both on disk before the first rename; either failing refuses the install.
pub fn record_intent(sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink), order: AdminOrder, update: &UpdateOrder) -> Result<(), &'static str> {
    let (audit, context, outcomes) = sinks;
    if audit_logged(audit, installing_entry(context, order, update)) {
        let line = own_line(OwnLine::AgentUpdate, (outcomes.now)(), update_fields(WORD_UPDATE_INSTALLING));
        append_line(outcomes, line).map_err(|loss| {
            note_loss(outcomes, order, &loss);
            WORD_SPOOL_UNAVAILABLE
        })
    } else {
        Err(REASON_AUDIT_UNAVAILABLE)
    }
}


/// The report of a broken install: one state line; a lost one is counted.
pub fn report_broken(outcomes: &OutcomeSink, order: AdminOrder) {
    let line = own_line(OwnLine::AgentUpdate, (outcomes.now)(), update_fields(WORD_INSTALL_BROKEN));
    if let Err(loss) = append_line(outcomes, line) {
        note_loss(outcomes, order, &loss);
    }
}


/// The settled audit record, then the outcome line, of an order a thread of its own ran; a lost one is logged and changes nothing else.
pub fn settle_records(sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink), order: AdminOrder, outcome: &Result<String, &'static str>) {
    let result = outcome.as_ref().map(|_text| ()).map_err(|word| *word);
    settle_with(sinks, order, command_entry(sinks.1, order, outcome, None), result);
}


/// `settle_records` with the audit record given by the caller; true when the outcome line is in the spool.
pub fn settle_with(
    sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink),
    order: AdminOrder,
    entry: NewEntry,
    result: Result<(), &'static str>,
) -> bool {
    let (audit, _context, outcomes) = sinks;
    let written = audit_logged(audit, entry);
    let line = line_of(outcomes, order, result);
    let appended = append_line(outcomes, line).inspect_err(|loss| note_loss(outcomes, order, loss)).is_ok();
    debug!(written, appended, "order records settled");
    appended
}


/// What the update thread runs: the stage, the install, the settled audit record, the outcome line, then the end of the service.
pub fn run_update(env: &StageEnv, sinks: (&AuditLog<File>, &ReloadContext, &OutcomeSink), order: AdminOrder, update: &UpdateOrder, runtime: &Handle) {
    let outcomes = sinks.2;
    let intent = || record_intent(sinks, order, update);
    let broken = || report_broken(outcomes, order);
    let result = stage_checked(env, update, runtime).and_then(|(update_dir, stage_dir)| {
        install_staged(
            env,
            update,
            (&update_dir, &stage_dir),
            &Sinks {
                intent: &intent,
                broken: &broken,
            },
        )
    });
    let installed = result.is_ok();
    let sequence = order.sequence;
    info!(sequence, installed, "update settled");
    let outcome = result.map(|()| WORD_INSTALLING.to_owned());
    settle_records(sinks, order, &outcome);
    if installed {
        env.end.notify_one();
    }
}


/// The worker's part: claims the single slot, refuses while a deploy runs (the end of the service would cut its install), writes the intent record and starts the `ostyr-update` thread, then returns at once.
pub fn begin_update(env: &AdminEnv, order: AdminOrder, update: UpdateOrder, runtime: Handle) -> Result<(), &'static str> {
    if env.update.slot.swap(true, Ordering::SeqCst) {
        Err(WORD_BUSY)
    } else {
        let guard = SlotGuard(Arc::clone(&env.update));
        (!env.deploy.slot.load(Ordering::SeqCst)).then_some(()).ok_or(WORD_BUSY)?;
        append_declared(&env.audit, started_update_entry(&env.context, order, &update), &COMMAND_DECLARED_KEYS).map_err(|failure| {
            error!(%failure, "update not started, its audit record could not be written");
            REASON_AUDIT_UNAVAILABLE
        })?;
        let worker = Arc::clone(&env.update);
        let audit = Arc::clone(&env.audit);
        let context = env.context.clone();
        let outcomes = Arc::clone(&env.outcomes);
        (env.isolation.spawn)(
            UPDATE_THREAD,
            Box::new(move || {
                run_update(&worker, (&audit, &context, &outcomes), order, &update, &runtime);
                drop(guard);
            }),
        )
        .map_err(|failure| {
            error!(%failure, "update thread not started");
            REASON_WORKER_UNAVAILABLE
        })
    }
}


/// Settles an `Update` order on the admin worker: a refusal before the thread is audited and spooled here, otherwise the thread does it.
pub async fn settle_update(env: &AdminEnv, order: AdminOrder) {
    let refusal = match take_order(&env.update, order.sequence) {
        None => Some(WORD_STATE_UNREADABLE),
        Some(update) => begin_update(env, order, update, Handle::current()).err(),
    };
    if let Some(word) = refusal {
        finish_order(env, order, (Err(word), None)).await;
    }
}
