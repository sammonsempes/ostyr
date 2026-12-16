#![cfg(windows)]

#[path = "common/types.rs"]
mod types;


use agent_channel::error::FetchError;
use agent_channel::model::{StagingDir, StagingFault};
use agent_windows::update_install::open_current_image;
use agent_windows::update_stage::{
    create_staged_file, fetch_platform, inspect_staged, open_stage_directory, open_staged_file, remove_staged_file, stage_free_bytes, StageEnv,
    UpdateOrder, PROTECT_FN, WORD_DIGEST_MISMATCH, WORD_VERSION_MISMATCH,
};
use agent_windows::update_swap::production_swap;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::sync::Mutex;
use sys_windows::service_plan::executable_digest;
use types::TestResult;


const BACKUP_SEMANTICS: u32 = 0x0200_0000;


const ZERO_SIGNATURE: [u8; 64] = [0; 64];


const SEQUENCE: u64 = 1;


fn staging_of(directory: &std::path::Path) -> Result<StagingDir, Box<dyn std::error::Error>> {
    Ok(StagingDir {
        handle: OpenOptions::new().read(true).custom_flags(BACKUP_SEMANTICS).open(directory)?,
        path: directory.to_path_buf(),
    })
}


fn digest_text(bytes: &[u8]) -> String {
    agent_windows::install::hex_text(&executable_digest(bytes))
}


fn environment(state: &std::path::Path) -> Result<StageEnv, Box<dyn std::error::Error>> {
    Ok(StageEnv {
        keys_path: state.join("release-keys.yaml"),
        state_dir: state.to_path_buf(),
        open: sys_windows::native::open_judged_trusted,
        protect: PROTECT_FN,
        open_staged: open_staged_file,
        fetch: Box::new(|_runtime, _sha256, _size, _directory| Err(FetchError::Connect)),
        now: || 0,
        version: "0.0.1",
        slot: AtomicBool::new(false),
        pending: Mutex::new(VecDeque::new()),
        swap: production_swap(Arc::new(open_current_image()?)),
        end: tokio::sync::Notify::new(),
        health_deadline: std::time::Duration::from_secs(agent_windows::update_confirm::HEALTH_DEADLINE_SECONDS),
    })
}


fn order_of(bytes: &[u8], version: &str) -> Result<UpdateOrder, Box<dyn std::error::Error>> {
    Ok(UpdateOrder {
        sequence: SEQUENCE,
        version: version.to_owned(),
        sha256: digest_text(bytes),
        size: u64::try_from(bytes.len())?,
        signature: ZERO_SIGNATURE,
    })
}


#[test]
fn a_staged_file_is_created_new_and_can_be_removed_by_name_while_its_handle_is_open() -> TestResult {
    let root = tempfile::tempdir()?;
    let directory = staging_of(root.path())?;
    let digest = digest_text(b"x");
    let held = create_staged_file(&directory, &digest)?;
    let path = root.path().join(format!("{digest}.exe"));
    assert!(path.is_file());
    assert!(matches!(create_staged_file(&directory, &digest), Err(FetchError::Exists)));
    assert!(matches!(create_staged_file(&directory, "../x"), Err(FetchError::BadDigest)));
    remove_staged_file(&directory, &digest)?;
    drop(held);
    assert!(!path.exists());
    Ok(())
}


#[test]
fn the_free_space_of_the_volume_is_read_and_a_missing_directory_is_named() -> TestResult {
    let root = tempfile::tempdir()?;
    let directory = staging_of(root.path())?;
    assert!(stage_free_bytes(&directory)? > 0);
    let missing = root.path().join("missing");
    assert!(matches!(
        open_stage_directory(&missing),
        Err(FetchError::StagingDir(StagingFault::Missing))
    ));
    let platform = fetch_platform();
    assert!((platform.open_dir)(&missing).is_err());
    Ok(())
}


#[test]
fn a_directory_or_a_missing_file_is_not_opened_as_a_staged_file() -> TestResult {
    let root = tempfile::tempdir()?;
    assert!(open_staged_file(root.path()).is_err());
    assert!(open_staged_file(&root.path().join("none")).is_err());
    let file = root.path().join("file");
    fs::write(&file, "x")?;
    let opened: File = open_staged_file(&file)?;
    assert_eq!(opened.metadata()?.len(), 1);
    Ok(())
}


#[test]
fn the_built_agent_is_inspected_by_its_own_pe_file_version() -> TestResult {
    let root = tempfile::tempdir()?;
    let bytes = fs::read(env!("CARGO_BIN_EXE_ostyr-agent-windows"))?;
    let order = order_of(&bytes, env!("CARGO_PKG_VERSION"))?;
    let path = root.path().join(format!("{}.exe", order.sha256));
    fs::write(&path, &bytes)?;
    let env = environment(root.path())?;
    assert_eq!(inspect_staged(&env, &path, &order), Ok(()));
    let other = UpdateOrder {
        version: "65535.0.0".to_owned(),
        ..order.clone()
    };
    assert_eq!(inspect_staged(&env, &path, &other), Err(WORD_VERSION_MISMATCH));
    let wrong_size = UpdateOrder {
        size: order.size + 1,
        ..order
    };
    assert_eq!(inspect_staged(&env, &path, &wrong_size), Err(WORD_DIGEST_MISMATCH));
    Ok(())
}
