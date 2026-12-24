use crate::types::Behaviour;
use agent_channel::error::FetchError;
use agent_channel::model::Staged;
use agent_command::model::KeyClass;
use agent_linux::model::{OutcomeSink, StateDir};
use agent_linux::types::StageFetchFn;
use agent_linux::update_stage::{StageEnv, UpdateOrder};
use agent_linux::update_swap::{production_hooks, InstallHooks};
use core_config::types::SharedAuditFn;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;


pub const STAGE_SEED: u8 = 1;


pub const OTHER_SEED: u8 = 2;


pub const SEED_BYTES: usize = 32;


pub const STAGE_PUBLIC_KEY: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";


pub const STAGE_NOW: u64 = 1_000;


pub const STAGE_FAR: u64 = u64::MAX / 2;


pub const STAGE_RUNNING: &str = "0.1.0";


pub const STAGE_CONTENT: &[u8] = b"ostyr-agent-update-bytes";


pub const OTHER_CONTENT: &[u8] = b"ostyr-agent-update-BYTES";


pub const SHORT_CONTENT: &[u8] = b"ostyr";


pub const KEYS_MODE: u32 = 0o644;


pub const FILE_MODE: u32 = 0o600;


pub fn stage_keys_text(revoked: bool, not_after: u64) -> String {
    format!("keys:\n  - id: release-1\n    public_key: {STAGE_PUBLIC_KEY}\n    not_before: 0\n    not_after: {not_after}\n    revoked: {revoked}\n")
}


pub fn stage_now() -> u64 {
    STAGE_NOW
}


pub fn stage_sha256(content: &[u8]) -> String {
    format!("{:x}", Sha256::digest(content))
}


pub fn stage_order(version: &str, seed: u8, sequence: u64) -> Result<UpdateOrder, Box<dyn Error>> {
    let sha256 = stage_sha256(STAGE_CONTENT);
    let size = u64::try_from(STAGE_CONTENT.len())?;
    let signature = agent_command::release::sign_release(&[seed; SEED_BYTES], "linux", version, &sha256, size)?;
    Ok(UpdateOrder {
        sequence,
        key_class: KeyClass::Routine,
        issued_at: 0,
        version: version.to_owned(),
        sha256,
        size,
        signature,
    })
}


pub fn write_keys(path: &Path, text: &str) -> Result<(), Box<dyn Error>> {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(KEYS_MODE))?;
    Ok(())
}


pub fn put(directory: &Path, sha256: &str, content: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(directory.join(sha256))?;
    file.write_all(content)?;
    Ok(())
}


pub fn staged_of(sha256: &str, size: u64, directory: &Path) -> Staged {
    Staged {
        path: directory.join(sha256),
        sha256: sha256.to_owned(),
        size,
    }
}


pub fn counting(calls: &Arc<AtomicUsize>, behaviour: Behaviour) -> StageFetchFn {
    let counter = Arc::clone(calls);
    Box::new(move |_runtime, sha256, size, directory| {
        counter.fetch_add(1, Ordering::SeqCst);
        behaviour(sha256, size, directory)
    })
}


pub fn good(sha256: &str, size: u64, directory: &Path) -> Result<Staged, FetchError> {
    put(directory, sha256, STAGE_CONTENT).map_err(|_error| FetchError::Connect)?;
    Ok(staged_of(sha256, size, directory))
}


pub fn lying(sha256: &str, size: u64, directory: &Path) -> Result<Staged, FetchError> {
    put(directory, sha256, OTHER_CONTENT).map_err(|_error| FetchError::Connect)?;
    Ok(staged_of(sha256, size, directory))
}


pub fn short_file(sha256: &str, size: u64, directory: &Path) -> Result<Staged, FetchError> {
    put(directory, sha256, SHORT_CONTENT).map_err(|_error| FetchError::Connect)?;
    Ok(staged_of(sha256, size, directory))
}


pub fn linked(sha256: &str, size: u64, directory: &Path) -> Result<Staged, FetchError> {
    put(directory, sha256, STAGE_CONTENT).map_err(|_error| FetchError::Connect)?;
    fs::hard_link(directory.join(sha256), directory.join("second-name")).map_err(FetchError::Io)?;
    Ok(staged_of(sha256, size, directory))
}


pub fn absent(sha256: &str, size: u64, directory: &Path) -> Result<Staged, FetchError> {
    Ok(staged_of(sha256, size, directory))
}


pub fn digest_left_behind(sha256: &str, _size: u64, directory: &Path) -> Result<Staged, FetchError> {
    put(directory, sha256, OTHER_CONTENT).map_err(|_error| FetchError::Connect)?;
    Err(FetchError::DigestMismatch)
}


pub fn short_left_behind(sha256: &str, _size: u64, directory: &Path) -> Result<Staged, FetchError> {
    put(directory, sha256, SHORT_CONTENT).map_err(|_error| FetchError::Connect)?;
    Err(FetchError::Short { received: 1 })
}


pub fn oversize(_sha256: &str, _size: u64, _directory: &Path) -> Result<Staged, FetchError> {
    Err(FetchError::Oversize)
}


pub fn exists(_sha256: &str, _size: u64, _directory: &Path) -> Result<Staged, FetchError> {
    Err(FetchError::Exists)
}


pub fn no_space(_sha256: &str, _size: u64, _directory: &Path) -> Result<Staged, FetchError> {
    Err(FetchError::FreeSpace { available: 0, needed: 1 })
}


pub fn connect(_sha256: &str, _size: u64, _directory: &Path) -> Result<Staged, FetchError> {
    Err(FetchError::Connect)
}


pub fn staging_missing(_sha256: &str, _size: u64, _directory: &Path) -> Result<Staged, FetchError> {
    Err(FetchError::StagingDir(agent_channel::model::StagingFault::Missing))
}


pub fn stage_env(
    dir: &Path,
    state: &StateDir,
    sink: Arc<OutcomeSink>,
    audit: &Arc<SharedAuditFn>,
    fetch: StageFetchFn,
) -> Result<StageEnv, Box<dyn Error>> {
    let keys_path = dir.join("release-keys.yaml");
    write_keys(&keys_path, &stage_keys_text(false, STAGE_FAR))?;
    Ok(StageEnv {
        keys_path,
        state_path: dir.to_path_buf(),
        state: Arc::new(StateDir {
            handle: state.handle.try_clone()?,
        }),
        tenant: "t1".to_owned(),
        audit: Arc::clone(audit),
        sink,
        slot: agent_linux::deploy_slot::DeploySlot::default(),
        fetch,
        now: stage_now,
        version: STAGE_RUNNING,
        end: agent_linux::model::EndHandles {
            reason: Arc::new(parking_lot::Mutex::new(agent_linux::model::EndReason::None)),
            requested: Arc::new(tokio::sync::Notify::new()),
        },
        install_root: fake_root(dir)?,
        hooks: fake_hooks(),
    })
}


pub const RUNNING_CONTENT: &[u8] = b"the-running-executable";


pub fn fake_root(dir: &Path) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let root = dir.join("root");
    let bin = root.join("usr/local/bin");
    let previous = root.join("usr/local/lib/ostyr");
    fs::create_dir_all(&bin)?;
    fs::create_dir_all(&previous)?;
    fs::write(bin.join("ostyr-agent-linux"), RUNNING_CONTENT)?;
    Ok(root)
}


pub fn open_fake_exe(root: &Path) -> std::io::Result<fs::File> {
    fs::File::open(root.join("usr/local/bin/ostyr-agent-linux"))
}


pub fn fake_hooks() -> InstallHooks {
    InstallHooks {
        open_exe: open_fake_exe,
        ..production_hooks()
    }
}


pub fn refusing_fetch() -> StageFetchFn {
    Box::new(|_runtime, _sha256, _size, _directory| Err(FetchError::Connect))
}


pub const GATE_GUARD_SECONDS: u64 = 20;


pub fn gated_fetch() -> (StageFetchFn, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (entered_sender, entered) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let entered_slot = parking_lot::Mutex::new(entered_sender);
    let released_slot = parking_lot::Mutex::new(released);
    let fetch: StageFetchFn = Box::new(move |_runtime, sha256, size, directory| {
        entered_slot
            .lock()
            .send(())
            .inspect_err(|error| tracing::warn!(%error, "gate signal lost"))
            .ok();
        released_slot
            .lock()
            .recv_timeout(std::time::Duration::from_secs(GATE_GUARD_SECONDS))
            .inspect_err(|error| tracing::warn!(%error, "gate not released"))
            .ok();
        good(sha256, size, directory)
    });
    (fetch, entered, release)
}


pub fn directory_reported_staged(sha256: &str, size: u64, directory: &Path) -> Result<Staged, FetchError> {
    fs::create_dir(directory.join(sha256)).map_err(FetchError::Io)?;
    Ok(staged_of(sha256, size, directory))
}


pub fn directory_then_connect(sha256: &str, _size: u64, directory: &Path) -> Result<Staged, FetchError> {
    fs::create_dir(directory.join(sha256)).map_err(FetchError::Io)?;
    Err(FetchError::Connect)
}


pub const FOREIGN_UID: u32 = 65_534;


pub fn foreign_owned(sha256: &str, size: u64, directory: &Path) -> Result<Staged, FetchError> {
    put(directory, sha256, STAGE_CONTENT).map_err(|_error| FetchError::Connect)?;
    fs::set_permissions(directory.join(sha256), fs::Permissions::from_mode(KEYS_MODE)).map_err(FetchError::Io)?;
    std::os::unix::fs::chown(directory.join(sha256), Some(FOREIGN_UID), None).map_err(FetchError::Io)?;
    Ok(staged_of(sha256, size, directory))
}
