#![cfg(windows)]


use agent_windows::deploy_state::held_links;
use std::fs::{self, File};
use tempfile::tempdir;


const BOTH_NAMES: u64 = 2;


#[test]
fn the_names_of_an_open_state_file_are_counted_on_its_handle() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let path = root.path().join("deploy-state");
    fs::write(&path, b"7 sensitive 21 GitHub.cli 2.107.0 wix -\n")?;
    assert_eq!(held_links(&File::open(&path)?)?, 1);
    fs::hard_link(&path, root.path().join("another-name"))?;
    assert_eq!(held_links(&File::open(&path)?)?, BOTH_NAMES);
    Ok(())
}
