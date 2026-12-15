#![cfg(windows)]


#[path = "common/types.rs"]
mod types;


use agent_windows::desktop_handoff::{sweep_production, HANDOFF_DIRECTORY, HANDOFF_NAME};
use std::path::Path;
use sys_windows::service_native::create_protected_directory;
use types::TestResult;


const PARENT_DIRECTORY: &str = "C:\\ProgramData\\Ostyr";


const STALE_LINES: &str = "0123456789abcdef0123456789abcdef\ntoken\n00112233445566778899aabbccddeeff\n";


struct Planted;


impl Drop for Planted {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(HANDOFF_DIRECTORY) {
            tracing::warn!(%error, "directory cleanup failed");
        }
    }
}


#[test]
fn the_production_sweep_removes_a_stale_handoff_in_the_production_directory() -> TestResult {
    let directory = Path::new(HANDOFF_DIRECTORY);
    assert!(!directory.exists(), "a live handoff directory is present, run on a scratch machine");
    std::fs::create_dir_all(PARENT_DIRECTORY)?;
    let planted = Planted;
    create_protected_directory(directory)?;
    let file = directory.join(HANDOFF_NAME);
    std::fs::write(&file, STALE_LINES)?;
    sweep_production(Path::new(PARENT_DIRECTORY));
    assert!(!file.exists(), "the stale handoff survived the production sweep");
    drop(planted);
    Ok(())
}
