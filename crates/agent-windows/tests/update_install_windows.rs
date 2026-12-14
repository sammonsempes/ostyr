#![cfg(windows)]


use agent_windows::install::hex_text;
use agent_windows::update_install::{check_same_image, held_identity, image_digest, open_held, HeldImage};
use std::fs;
use sys_windows::service_plan::executable_digest;
use tempfile::tempdir;


#[test]
fn a_held_image_can_be_renamed_while_running_and_still_hashes_its_own_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempdir()?;
    let path = root.path().join("image.exe");
    fs::write(&path, b"old image bytes")?;
    let held = HeldImage {
        path: path.clone(),
        file: open_held(&path)?,
    };
    fs::rename(&path, root.path().join("previous.exe"))?;
    fs::write(&path, b"new image bytes")?;
    assert_eq!(image_digest(&held.file), Ok(hex_text(&executable_digest(b"old image bytes"))));
    assert!(check_same_image(&held, &path, (held_identity, open_held)).is_err());
    assert_eq!(
        check_same_image(&held, &root.path().join("previous.exe"), (held_identity, open_held)),
        Ok(())
    );
    Ok(())
}
