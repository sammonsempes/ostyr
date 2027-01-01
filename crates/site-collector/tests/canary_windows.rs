#![cfg(windows)]


use std::process::Command;


#[test]
fn the_binary_fails_on_windows() -> Result<(), Box<dyn std::error::Error>> {
    let outcome = Command::new(env!("CARGO_BIN_EXE_ostyr-site-canary")).arg("settings.yaml").output()?;
    assert!(!outcome.status.success(), "{outcome:?}");
    Ok(())
}
