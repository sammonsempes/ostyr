#![cfg(windows)]

#[path = "common/types.rs"]
mod types;


use agent_windows::release_words::version_words;
use sys_windows::pe_version::parse_version;
use types::TestResult;


#[test]
fn the_built_exe_carries_the_workspace_version() -> TestResult {
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_ostyr-agent-windows"))?;
    let info = parse_version(&bytes)?;
    let words = version_words(env!("CARGO_PKG_VERSION"))?;
    assert_eq!(info.file_version, words);
    assert_eq!(info.file_version_text.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    Ok(())
}
