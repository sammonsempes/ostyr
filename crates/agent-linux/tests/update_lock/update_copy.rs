use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_channel::app::shared_log_audit;
use agent_channel::model::Staged;
use agent_command::model::KeyClass;
use agent_linux::cursor::open_state_dir;
use agent_linux::model::{EndHandles, EndReason, OutcomeSink, SourceSettings, StateDir};
use agent_linux::types::StageFetchFn;
use agent_linux::update_install::{render_pending, take_update_lock, PendingMarker, INSTALL_TEMP_NAME, PREVIOUS_TEMP_NAME};
use agent_linux::update_rollback::{roll_back_with_lock, RollbackOutcome};
use agent_linux::update_stage::{open_sub, stage_and_install, StageEnv, UpdateOrder, PENDING_FILE, UPDATE_DIR};
use agent_linux::update_swap::{production_hooks, write_chunk, InstallHooks, EXE_NAME, PREVIOUS_NAME};
use arc_swap::ArcSwap;
use core_audit::log::open_file_log;
use core_config::types::SharedAuditFn;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::runtime::Handle;


const BIN: &str = "root/usr/local/bin";


const LIB: &str = "root/usr/local/lib/ostyr";


const COPIES: &str = "copied-under-the-lock";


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


fn copy_only_under_the_lock(file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
    let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let base = path
        .ancestors()
        .find(|directory| directory.join(UPDATE_DIR).is_dir())
        .ok_or_else(|| io::Error::other("no update directory above the copy"))?;
    let update = StateDir {
        handle: fs::File::open(base.join(UPDATE_DIR))?,
    };
    match take_update_lock(&update).err() {
        Some("busy") => {
            let name = path.file_name().ok_or_else(|| io::Error::other("a copy with no name"))?;
            let mut copies = fs::OpenOptions::new().create(true).append(true).open(base.join(COPIES))?;
            writeln!(copies, "{}", name.to_string_lossy())?;
            write_chunk(file, bytes)
        }
        other => Err(io::Error::other(format!("a copy without the lock: {other:?}"))),
    }
}


fn checking_hooks() -> InstallHooks {
    InstallHooks {
        chunk: copy_only_under_the_lock,
        open_exe: open_exe_in_root,
        ..production_hooks()
    }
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
fn a_rollback_holds_the_lock_while_it_copies_whether_it_took_it_or_was_given_it() -> TestResult {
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
        let held = given.then(|| take_update_lock(&update)).transpose()?;
        let outcome = roll_back_with_lock(&checking_hooks(), &dir.path().join("root"), &update, &marker, held);
        assert_eq!(outcome, RollbackOutcome::RolledBack, "given: {given}");
        assert_eq!(fs::read_to_string(dir.path().join(COPIES))?, format!("{INSTALL_TEMP_NAME}\n"));
    }
    Ok(())
}


fn staged_fetch() -> StageFetchFn {
    Box::new(|_runtime, sha256, size, directory| {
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


fn now() -> u64 {
    NOW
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
        now,
        version: "0.1.0",
        end: EndHandles {
            reason: Arc::new(parking_lot::Mutex::new(EndReason::None)),
            requested: Arc::new(tokio::sync::Notify::new()),
        },
        install_root: dir.join("root"),
        hooks: checking_hooks(),
    })
}


#[tokio::test]
async fn an_installation_holds_the_lock_while_it_makes_both_of_its_copies() -> TestResult {
    let _logging = scoped_logging();
    let dir = machine(RUNNING)?;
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
    assert_eq!(
        fs::read_to_string(dir.path().join(COPIES))?,
        format!("{PREVIOUS_TEMP_NAME}\n{INSTALL_TEMP_NAME}\n")
    );
    Ok(())
}
