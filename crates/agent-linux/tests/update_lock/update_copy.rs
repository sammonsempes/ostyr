use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_channel::app::shared_log_audit;
use agent_channel::model::Staged;
use agent_command::model::KeyClass;
use agent_linux::cursor::{open_state_dir, write_state_text};
use agent_linux::error::SourceError;
use agent_linux::model::{EndHandles, EndReason, OutcomeSink, SourceSettings, StateDir};
use agent_linux::types::StageFetchFn;
use agent_linux::update_install::{render_pending, take_update_lock, PendingMarker, INSTALL_TEMP_NAME, PREVIOUS_TEMP_NAME};
use agent_linux::update_rollback::{roll_back_with_lock, RollbackOutcome, RollbackReason};
use agent_linux::update_stage::{open_sub, stage_and_install, StageEnv, UpdateOrder, HIGHEST_FILE, PENDING_FILE, ROLLED_BACK_FILE, UPDATE_DIR};
use agent_linux::update_swap::{available_bytes, production_hooks, rename_in, sync_directory, write_chunk, InstallHooks, EXE_NAME, PREVIOUS_NAME};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::types::SharedAuditFn;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::runtime::Handle;


const BIN: &str = "root/usr/local/bin";


const LIB: &str = "root/usr/local/lib/ostyr";


const TRACE: &str = "lock-at-each-step";


const RUNNING: &[u8] = b"the-running-executable";


const STAGED: &[u8] = b"the-staged-executable";


const PREVIOUS: &[u8] = b"the-previous-executable";


const PRIVATE: u32 = 0o700;


const KEYS_MODE: u32 = 0o644;


const SEED: u8 = 1;


const SEED_BYTES: usize = 32;


const PUBLIC_KEY: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";


const NOW: u64 = 1_000;


const FAR: u64 = u64::MAX / 2;


const VERSION: &str = "0.2.0";


fn sha_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}


/// The one check: appends `<step> held` or `<step> free` to the trace of the machine that holds `path`.
fn note(path: &Path, step: &str) -> io::Result<()> {
    let base = path
        .ancestors()
        .find(|directory| directory.join(UPDATE_DIR).is_dir())
        .ok_or_else(|| io::Error::other("no update directory above the step"))?;
    let update = StateDir {
        handle: fs::File::open(base.join(UPDATE_DIR))?,
    };
    let state = match take_update_lock(&update).err() {
        Some("busy") => Ok("held"),
        None => Ok("free"),
        Some(other) => Err(io::Error::other(format!("lock not probed: {other}"))),
    }?;
    let mut trace = fs::OpenOptions::new().create(true).append(true).open(base.join(TRACE))?;
    writeln!(trace, "{step} {state}")
}


fn path_of(handle: &fs::File) -> io::Result<PathBuf> {
    fs::read_link(format!("/proc/self/fd/{}", handle.as_raw_fd()))
}


fn name_of(path: &Path) -> io::Result<String> {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| io::Error::other("a step on a path with no name"))
}


fn noted_chunk(file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
    let path = path_of(file)?;
    note(&path, &format!("chunk {}", name_of(&path)?))?;
    write_chunk(file, bytes)
}


fn noted_write(state: &StateDir, path: &Path, text: &str) -> Result<(), SourceError> {
    note(&path_of(&state.handle)?, &format!("write {}", name_of(path)?))?;
    write_state_text(state, path, text)
}


fn noted_open_exe(root: &Path) -> io::Result<fs::File> {
    note(root, "open_exe")?;
    open_exe_in_root(root)
}


fn noted_space(directory: &StateDir) -> io::Result<u64> {
    let path = path_of(&directory.handle)?;
    note(&path, &format!("space {}", name_of(&path)?))?;
    available_bytes(directory)
}


fn noted_rename(from_directory: &StateDir, from: &str, to_directory: &StateDir, to: &str) -> io::Result<()> {
    note(&path_of(&to_directory.handle)?, &format!("rename {from} {to}"))?;
    rename_in(from_directory, from, to_directory, to)
}


fn noted_sync_dir(directory: &StateDir) -> io::Result<()> {
    let path = path_of(&directory.handle)?;
    note(&path, &format!("sync {}", name_of(&path)?))?;
    sync_directory(directory)
}


/// Every hook of an install or a rollback but `lock`, which is the taking itself.
fn noted_hooks() -> InstallHooks {
    InstallHooks {
        lock: production_hooks().lock,
        write: noted_write,
        open_exe: noted_open_exe,
        space: noted_space,
        chunk: noted_chunk,
        rename: noted_rename,
        sync_dir: noted_sync_dir,
        uptime: production_hooks().uptime,
    }
}


fn held(steps: &[String]) -> String {
    steps.iter().map(|step| format!("{step} held\n")).collect()
}


fn open_exe_in_root(root: &Path) -> io::Result<fs::File> {
    fs::File::open(root.join("usr/local/bin").join(EXE_NAME))
}


fn machine(running: &[u8]) -> Result<TempDir, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::create_dir_all(dir.path().join(BIN))?;
    fs::create_dir_all(dir.path().join(LIB))?;
    fs::write(dir.path().join(BIN).join(EXE_NAME), running)?;
    fs::create_dir(dir.path().join(UPDATE_DIR))?;
    fs::set_permissions(dir.path().join(UPDATE_DIR), fs::Permissions::from_mode(PRIVATE))?;
    Ok(dir)
}


#[test]
fn a_rollback_holds_the_lock_at_every_step_whether_it_took_it_or_was_given_it() -> TestResult {
    let _logging = scoped_logging();
    for given in [false, true] {
        let dir = machine(STAGED)?;
        fs::write(dir.path().join(LIB).join(PREVIOUS_NAME), PREVIOUS)?;
        let update = open_sub(&open_state_dir(&dir.path().join("cursor"))?, UPDATE_DIR)?;
        let marker = PendingMarker {
            version: VERSION.to_owned(),
            previous_sha256: sha_hex(PREVIOUS),
            new_sha256: sha_hex(STAGED),
            starts: 1,
            created: NOW,
            prior_highest: None,
        };
        fs::write(dir.path().join(UPDATE_DIR).join(PENDING_FILE), render_pending(&marker))?;
        let lock = given.then(|| take_update_lock(&update)).transpose()?;
        let outcome = roll_back_with_lock(
            &noted_hooks(),
            &dir.path().join("root"),
            &update,
            &marker,
            RollbackReason::Starts { booted: false },
            lock,
        );
        assert_eq!(outcome, RollbackOutcome::RolledBack, "given: {given}");
        let expected = held(&[
            format!("chunk {INSTALL_TEMP_NAME}"),
            format!("write {ROLLED_BACK_FILE}"),
            format!("sync {UPDATE_DIR}"),
            format!("rename {INSTALL_TEMP_NAME} {EXE_NAME}"),
            "sync bin".to_owned(),
            format!("sync {UPDATE_DIR}"),
        ]);
        assert_eq!(fs::read_to_string(dir.path().join(TRACE))?, expected, "given: {given}");
    }
    Ok(())
}


fn staged_fetch() -> StageFetchFn {
    Box::new(|_runtime, sha256, size, directory| {
        note(directory, "fetch").map_err(agent_channel::error::FetchError::Io)?;
        let path: PathBuf = directory.join(sha256);
        fs::write(&path, STAGED)
            .and_then(|()| fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE)))
            .map_err(agent_channel::error::FetchError::Io)?;
        Ok(Staged {
            path,
            sha256: sha256.to_owned(),
            size,
        })
    })
}


/// The machine `noted_now` probes: the clock hook takes no argument.
static CLOCK_MACHINE: OnceLock<PathBuf> = OnceLock::new();


fn noted_now() -> u64 {
    CLOCK_MACHINE
        .get()
        .ok_or_else(|| io::Error::other("no machine for the clock"))
        .and_then(|machine| note(machine, "now"))
        .map_or_else(
            |error| {
                tracing::error!(%error, "clock step not noted");
                0
            },
            |()| NOW,
        )
}


fn epoch() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH
}


fn stage_env(dir: &Path) -> Result<StageEnv, Box<dyn std::error::Error>> {
    let keys_path = dir.join("release-keys.yaml");
    let keys = format!("keys:\n  - id: release-1\n    public_key: {PUBLIC_KEY}\n    not_before: 0\n    not_after: {FAR}\n    revoked: false\n");
    fs::write(&keys_path, keys)?;
    fs::set_permissions(&keys_path, fs::Permissions::from_mode(KEYS_MODE))?;
    let log = Arc::new(open_file_log(&dir.join("audit"))?);
    let audit: Arc<SharedAuditFn> = Arc::from(shared_log_audit(&log));
    let sink = Arc::new(OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: Arc::default(),
        spool: dir.join("events"),
        sending: dir.join("events.sending"),
        now: epoch,
        failed: Default::default(),
        spawn: agent_channel::blocking::spawn_named,
    });
    Ok(StageEnv {
        keys_path,
        state_path: dir.to_path_buf(),
        state: Arc::new(open_state_dir(&dir.join("cursor"))?),
        tenant: "t1".to_owned(),
        audit,
        sink,
        slot: agent_linux::deploy_slot::DeploySlot::default(),
        fetch: staged_fetch(),
        now: noted_now,
        version: "0.1.0",
        end: EndHandles {
            reason: Arc::new(parking_lot::Mutex::new(EndReason::None)),
            requested: Arc::new(tokio::sync::Notify::new()),
        },
        install_root: dir.join("root"),
        hooks: noted_hooks(),
    })
}


#[tokio::test]
async fn an_installation_holds_the_lock_at_every_step_and_keeps_it() -> TestResult {
    let _logging = scoped_logging();
    let dir = machine(RUNNING)?;
    CLOCK_MACHINE.get_or_init(|| dir.path().to_path_buf());
    let sha256 = sha_hex(STAGED);
    let size = u64::try_from(STAGED.len())?;
    let order = UpdateOrder {
        sequence: 1,
        key_class: KeyClass::Routine,
        issued_at: 0,
        version: VERSION.to_owned(),
        signature: agent_command::release::sign_release(&[SEED; SEED_BYTES], "linux", VERSION, &sha256, size)?,
        sha256,
        size,
    };
    assert_eq!(stage_and_install(&stage_env(dir.path())?, &order, &Handle::current()), Ok(()));
    let before_the_lock = "now free\n";
    let under_the_lock = held(&[
        "fetch".to_owned(),
        "now".to_owned(),
        "open_exe".to_owned(),
        "space bin".to_owned(),
        "space ostyr".to_owned(),
        format!("chunk {PREVIOUS_TEMP_NAME}"),
        format!("rename {PREVIOUS_TEMP_NAME} {PREVIOUS_NAME}"),
        "sync ostyr".to_owned(),
        format!("chunk {INSTALL_TEMP_NAME}"),
        format!("write {PENDING_FILE}"),
        format!("write {HIGHEST_FILE}"),
        format!("sync {UPDATE_DIR}"),
        format!("rename {INSTALL_TEMP_NAME} {EXE_NAME}"),
        "sync bin".to_owned(),
    ]);
    note(dir.path(), "returned")?;
    assert_eq!(
        fs::read_to_string(dir.path().join(TRACE))?,
        format!("{before_the_lock}{under_the_lock}returned held\n")
    );
    Ok(())
}
