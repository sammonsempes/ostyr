//! The Windows loader of the keys file: the digest is that of the bytes read from the judged handle. The accepted case needs `icacls` and an administrator (the lab, the `windows` job).
use crate::common::types::TestResult;
use crate::common::{keys_text, KEY_COUNT, LIFETIME, NOW};
use agent_command::keys::{keys_loader_judged, seen_digest, set_seen};
use agent_command::types::SeenDigest;
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;


const PROGRAM_DATA: &str = "C:\\ProgramData";


const ADMINISTRATORS: &str = "*S-1-5-32-544";


const DIRECTORY_GRANTS: [&str; 2] = ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];


const USERS_WRITE_GRANT: &str = "*S-1-5-32-545:W";


fn icacls(target: &Path, arguments: &[&str]) -> TestResult {
    let status = Command::new("icacls").arg(target).args(arguments).status()?;
    assert!(status.success(), "icacls {arguments:?} failed: {status}");
    Ok(())
}


/// A keys file as `install.ps1` leaves it: only SYSTEM and the administrators can write it and its directory.
fn installed_file(text: &str) -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let parent = tempfile::Builder::new().prefix("ostyr-judged-keys-").tempdir_in(PROGRAM_DATA)?;
    let [system, administrators] = DIRECTORY_GRANTS;
    icacls(parent.path(), &["/inheritance:r", "/grant:r", system, administrators])?;
    icacls(parent.path(), &["/setowner", ADMINISTRATORS])?;
    let file = parent.path().join("command-keys.yaml");
    std::fs::write(&file, text)?;
    icacls(&file, &["/setowner", ADMINISTRATORS])?;
    Ok((parent, file))
}


#[test]
fn a_judged_load_notes_the_digest_until_users_can_write_the_file() -> TestResult {
    let text = keys_text(false, NOW + LIFETIME);
    let (_parent, file) = installed_file(&text)?;
    let seen = SeenDigest::default();
    let loader = keys_loader_judged(file.clone(), Arc::clone(&seen));
    assert_eq!(loader()?.keys.len(), KEY_COUNT);
    assert_eq!(seen_digest(&seen), Some(HEXLOWER.encode(&Sha256::digest(text.as_bytes()))));
    icacls(&file, &["/grant", USERS_WRITE_GRANT])?;
    assert!(loader().is_err());
    assert_eq!(seen_digest(&seen), None);
    Ok(())
}


#[test]
fn a_judged_load_of_a_file_in_a_user_directory_empties_the_digest() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("command-keys.yaml");
    std::fs::write(&file, keys_text(false, NOW + LIFETIME))?;
    let seen = SeenDigest::default();
    set_seen(&seen, Some("ab".to_owned()));
    assert!(keys_loader_judged(file, Arc::clone(&seen))().is_err());
    assert_eq!(seen_digest(&seen), None);
    Ok(())
}
