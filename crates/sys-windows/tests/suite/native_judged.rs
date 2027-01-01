use crate::types::TestResult;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use sys_windows::native::{open_judged_secret, open_judged_trusted, read_judged_secret, read_judged_trusted, token_user_sid};
use sys_windows::types::DirAclError;
use tempfile::TempDir;


const PROGRAM_DATA: &str = "C:\\ProgramData";


const ICACLS_HOST: &str = "icacls";


const SYSTEM_GRANT: &str = "SYSTEM:F";


const ADMINISTRATORS_GRANT: &str = "Administrators:F";


const DIRECTORY_SYSTEM_GRANT: &str = "SYSTEM:(OI)(CI)F";


const DIRECTORY_ADMINISTRATORS_GRANT: &str = "Administrators:(OI)(CI)F";


const ADMINISTRATORS_OWNER: &str = "*S-1-5-32-544";


const MKLINK_HOST: &str = "cmd";


const MKLINK_RUN: &str = "/c";


const DELETE_RIGHT: u32 = 0x0001_0000;


const KEY_BYTES: &[u8] = b"-----BEGIN PRIVATE KEY-----\n";


const MAX_BYTES: u64 = 1_048_576;


fn icacls(target: &Path, arguments: &[&str]) -> TestResult {
    let status = Command::new(ICACLS_HOST).arg(target).args(arguments).status()?;
    assert!(status.success(), "icacls {arguments:?} failed: {status}");
    Ok(())
}


fn lock_directory(directory: &Path) -> TestResult {
    icacls(
        directory,
        &["/inheritance:r", "/grant:r", DIRECTORY_SYSTEM_GRANT, DIRECTORY_ADMINISTRATORS_GRANT],
    )?;
    icacls(directory, &["/setowner", ADMINISTRATORS_OWNER])
}


fn lock_file(file: &Path) -> TestResult {
    icacls(file, &["/inheritance:r", "/grant:r", SYSTEM_GRANT, ADMINISTRATORS_GRANT])?;
    icacls(file, &["/setowner", ADMINISTRATORS_OWNER])
}


fn locked_directory() -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let parent = tempfile::Builder::new().prefix("ostyr-judged-").tempdir_in(PROGRAM_DATA)?;
    lock_directory(parent.path())?;
    let leaf = parent.path().join("keys");
    std::fs::create_dir(&leaf)?;
    lock_directory(&leaf)?;
    Ok((parent, leaf))
}


fn locked_file(leaf: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let file = leaf.join(name);
    std::fs::write(&file, KEY_BYTES)?;
    lock_file(&file)?;
    Ok(file)
}


#[test]
fn an_installer_shaped_key_and_trusted_file_are_read_through_their_judged_handle() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let file = locked_file(&leaf, "agent.key")?;
    assert_eq!(read_judged_secret(&file, MAX_BYTES)?, KEY_BYTES);
    assert_eq!(read_judged_trusted(&file, MAX_BYTES)?, KEY_BYTES);
    let mut handle = open_judged_secret(&file)?;
    let mut text = Vec::new();
    handle.read_to_end(&mut text)?;
    assert_eq!(text, KEY_BYTES);
    Ok(())
}


#[test]
fn a_key_one_byte_over_the_cap_is_refused_by_name() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let file = locked_file(&leaf, "agent.key")?;
    let verdict = read_judged_secret(&file, 1);
    assert!(matches!(verdict, Err(DirAclError::TooLarge { max: 1, .. })), "{verdict:?}");
    Ok(())
}


fn key_with_grant(grant: &str) -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let (parent, leaf) = locked_directory()?;
    let file = locked_file(&leaf, "agent.key")?;
    icacls(&file, &["/grant", grant])?;
    Ok((parent, file))
}


#[test]
fn a_key_readable_by_users_everyone_or_authenticated_users_is_refused_as_a_read() -> TestResult {
    ["*S-1-5-32-545:R", "*S-1-1-0:(GR)", "*S-1-5-11:R", "*S-1-5-32-545:(RX)"]
        .iter()
        .try_for_each(|grant| {
            let (_parent, file) = key_with_grant(grant)?;
            let verdict = open_judged_secret(&file).map(drop);
            assert!(matches!(verdict, Err(DirAclError::UntrustedRead { .. })), "{grant}: {verdict:?}");
            Ok::<(), Box<dyn std::error::Error>>(())
        })
}


#[test]
fn a_key_an_untrusted_principal_can_write_or_take_is_refused_as_an_entry() -> TestResult {
    ["*S-1-5-32-545:W", "*S-1-5-32-545:(WD)", "*S-1-5-32-545:(DE)"]
        .iter()
        .try_for_each(|grant| {
            let (_parent, file) = key_with_grant(grant)?;
            let verdict = open_judged_secret(&file).map(drop);
            assert!(matches!(verdict, Err(DirAclError::UntrustedAce { .. })), "{grant}: {verdict:?}");
            Ok::<(), Box<dyn std::error::Error>>(())
        })
}


#[test]
fn a_key_that_inherits_a_users_read_from_its_directory_is_refused_as_a_read() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    icacls(&leaf, &["/grant", "*S-1-5-32-545:(OI)(CI)R"])?;
    let file = leaf.join("agent.key");
    std::fs::write(&file, KEY_BYTES)?;
    let verdict = open_judged_secret(&file).map(drop);
    assert!(matches!(verdict, Err(DirAclError::UntrustedRead { .. })), "{verdict:?}");
    Ok(())
}


#[test]
fn a_key_owned_by_the_process_user_is_refused_by_name() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let file = locked_file(&leaf, "agent.key")?;
    icacls(&file, &["/setowner", &format!("*{}", token_user_sid()?)])?;
    let verdict = open_judged_secret(&file).map(drop);
    assert!(matches!(verdict, Err(DirAclError::UntrustedOwner { .. })), "{verdict:?}");
    Ok(())
}


#[test]
fn a_trusted_file_a_user_can_write_or_own_is_refused_but_a_read_grant_is_accepted() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let file = locked_file(&leaf, "keys.yaml")?;
    icacls(&file, &["/grant", "*S-1-5-32-545:R"])?;
    open_judged_trusted(&file)?;
    icacls(&file, &["/grant", "*S-1-5-32-545:W"])?;
    let written = open_judged_trusted(&file).map(drop);
    assert!(matches!(written, Err(DirAclError::UntrustedAce { .. })), "{written:?}");
    let owned = locked_file(&leaf, "agent.yaml")?;
    icacls(&owned, &["/setowner", &format!("*{}", token_user_sid()?)])?;
    let owner = open_judged_trusted(&owned).map(drop);
    assert!(matches!(owner, Err(DirAclError::UntrustedOwner { .. })), "{owner:?}");
    Ok(())
}


#[test]
fn a_symlink_to_a_good_key_is_refused_as_a_reparse_point() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let target = locked_file(&leaf, "agent.key")?;
    let link = leaf.join("link.key");
    let status = Command::new(MKLINK_HOST).args([MKLINK_RUN, "mklink"]).arg(&link).arg(&target).status()?;
    assert!(status.success(), "mklink failed: {status}");
    let verdict = open_judged_secret(&link).map(drop);
    assert!(matches!(verdict, Err(DirAclError::ReparsePoint { .. })), "{verdict:?}");
    Ok(())
}


#[test]
fn a_key_reached_through_a_junction_is_refused_at_the_junction() -> TestResult {
    let (parent, leaf) = locked_directory()?;
    locked_file(&leaf, "agent.key")?;
    let junction = parent.path().join("junction");
    let status = Command::new(MKLINK_HOST)
        .args([MKLINK_RUN, "mklink", "/J"])
        .arg(&junction)
        .arg(&leaf)
        .status()?;
    assert!(status.success(), "mklink /J failed: {status}");
    let verdict = open_judged_secret(&junction.join("agent.key")).map(drop);
    assert!(matches!(verdict, Err(DirAclError::ReparsePoint { .. })), "{verdict:?}");
    Ok(())
}


#[test]
fn a_key_in_a_directory_a_user_can_rename_is_refused_by_the_walk() -> TestResult {
    let parent = tempfile::Builder::new().prefix("ostyr-judged-").tempdir_in(PROGRAM_DATA)?;
    icacls(parent.path(), &["/grant", "*S-1-5-32-545:(OI)(CI)(DE)"])?;
    let file = parent.path().join("agent.key");
    std::fs::write(&file, KEY_BYTES)?;
    lock_file(&file)?;
    icacls(&file, &["/remove:g", "*S-1-5-32-545"])?;
    let verdict = open_judged_secret(&file).map(drop);
    assert!(
        matches!(&verdict, Err(DirAclError::UntrustedAce { sid, bits, .. }) if sid == "S-1-5-32-545" && bits & DELETE_RIGHT != 0),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn a_device_name_or_a_stream_as_the_leaf_is_refused_before_any_open() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let device = open_judged_secret(&leaf.join("CON.key")).map(drop);
    assert!(matches!(device, Err(DirAclError::BadPath { .. })), "{device:?}");
    let stream = open_judged_secret(&leaf.join("agent.key:stream")).map(drop);
    assert!(matches!(stream, Err(DirAclError::BadPath { .. })), "{stream:?}");
    Ok(())
}


#[test]
fn the_returned_handle_is_the_judged_one_and_blocks_a_writer_while_it_is_held() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let file = locked_file(&leaf, "agent.key")?;
    let handle = open_judged_secret(&file)?;
    let writer = OpenOptions::new().write(true).open(&file);
    assert!(writer.is_err(), "a writer opened the file under the judged handle");
    drop(handle);
    assert!(OpenOptions::new().write(true).open(&file).is_ok());
    Ok(())
}


#[test]
fn a_directory_is_refused_as_a_file() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let directory = leaf.join("inner");
    std::fs::create_dir(&directory)?;
    lock_directory(&directory)?;
    let verdict = open_judged_secret(&directory).map(drop);
    assert!(
        matches!(verdict, Err(DirAclError::NotRegularFile { .. }) | Err(DirAclError::FileOpen { .. })),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn a_file_held_open_for_writing_is_in_use_and_a_missing_one_is_an_open_failure() -> TestResult {
    let (_parent, leaf) = locked_directory()?;
    let file = locked_file(&leaf, "agent.key")?;
    let writer = OpenOptions::new().write(true).open(&file)?;
    let verdict = open_judged_secret(&file).map(drop);
    assert!(matches!(verdict, Err(DirAclError::InUse { .. })), "{verdict:?}");
    drop(writer);
    open_judged_secret(&file)?;
    let missing = open_judged_secret(&leaf.join("absent.key")).map(drop);
    assert!(matches!(missing, Err(DirAclError::FileOpen { .. })), "{missing:?}");
    Ok(())
}
