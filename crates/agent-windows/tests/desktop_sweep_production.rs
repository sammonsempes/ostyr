#![cfg(windows)]


#[path = "common/types.rs"]
mod types;


use agent_command::desktop_claim::Grant;
use agent_windows::desktop_handoff::{sweep_production, write_handoff, HANDOFF_DIRECTORY, HANDOFF_NAME};
use agent_windows::install::STATE_DIRECTORY;
use std::path::Path;
use sys_windows::service_native::create_protected_directory;
use types::TestResult;


const PARENT_DIRECTORY: &str = "C:\\ProgramData\\Ostyr";


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const TOKEN: &str = "tokenAbc-123_xyz";


const PASSWORD: &str = "00112233445566778899aabbccddeeff";


struct Planted {
    parent_created: bool,
}


impl Drop for Planted {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(HANDOFF_DIRECTORY) {
            tracing::warn!(%error, "directory cleanup failed");
        }
        if self.parent_created {
            if let Err(error) = std::fs::remove_dir(PARENT_DIRECTORY) {
                tracing::warn!(%error, "parent cleanup failed");
            }
        }
    }
}


fn grant() -> Grant {
    Grant {
        device_token: TOKEN.to_owned().into(),
        password: PASSWORD.to_owned().into(),
    }
}


#[test]
fn the_production_sweep_removes_a_stale_handoff_in_the_production_directory() -> TestResult {
    let directory = Path::new(HANDOFF_DIRECTORY);
    assert!(
        std::fs::symlink_metadata(directory).is_err(),
        "an entry exists at the handoff directory, run on a scratch machine"
    );
    let parent_created = std::fs::symlink_metadata(PARENT_DIRECTORY).is_err();
    let planted = Planted { parent_created };
    if parent_created {
        create_protected_directory(Path::new(PARENT_DIRECTORY))?;
    }
    create_protected_directory(directory)?;
    write_handoff(directory, SESSION, &grant())?;
    let file = directory.join(HANDOFF_NAME);
    assert!(file.exists(), "the plant failed");
    sweep_production(Path::new(STATE_DIRECTORY));
    assert!(!file.exists(), "the stale handoff survived the production sweep");
    drop(planted);
    Ok(())
}
