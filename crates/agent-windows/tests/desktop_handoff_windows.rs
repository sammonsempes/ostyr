#![cfg(windows)]


#[path = "common/types.rs"]
mod types;


use agent_command::desktop_claim::Grant;
use agent_windows::desktop_handoff::{expire_handoff, write_handoff, Expiry, HANDOFF_NAME};
use agent_windows::error::HandoffError;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use sys_windows::native::read_descriptor;
use sys_windows::service_native::create_protected_directory;
use tempfile::tempdir;
use types::TestResult;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const NEWER_SESSION: &str = "fedcba9876543210fedcba9876543210";


const PASSWORD: &str = "00112233445566778899aabbccddeeff";


const TOKEN: &str = "tokenAbc-123_xyz";


const PROGRAM_FILES: &str = "C:\\Program Files";


const SYSTEM_SID: &str = "S-1-5-18";


const ADMINISTRATORS_SID: &str = "S-1-5-32-544";


const FULL_CONTROL: u32 = 0x001f_01ff;


const ALLOW_ACE: u8 = 0;


const READ_CONTROL: u32 = 0x0002_0000;


const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;


const TWO: usize = 2;


const MKLINK_HOST: &str = "cmd";


const MKLINK_RUN: &str = "/c";


struct Staged {
    directory: PathBuf,
}


impl Drop for Staged {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.directory) {
            tracing::warn!(%error, "directory cleanup failed");
        }
    }
}


fn staged(prefix: &str) -> Result<Staged, Box<dyn std::error::Error>> {
    let path = Path::new(PROGRAM_FILES).join(format!("{prefix}{}", std::process::id()));
    let cleanup = Staged { directory: path.clone() };
    create_protected_directory(&path)?;
    Ok(cleanup)
}


fn grant() -> Grant {
    Grant {
        device_token: TOKEN.to_owned().into(),
        password: PASSWORD.to_owned().into(),
    }
}


fn icacls(directory: &Path, rule: &str) -> TestResult {
    let status = Command::new("icacls").arg(directory).args(["/grant", rule]).output()?.status;
    assert!(status.success(), "icacls failed: {status}");
    Ok(())
}


fn mklink(kind: &str, link: &Path, target: &Path) -> TestResult {
    let status = Command::new(MKLINK_HOST)
        .args([MKLINK_RUN, "mklink", kind])
        .arg(link)
        .arg(target)
        .output()?
        .status;
    assert!(status.success(), "mklink failed: {status}");
    Ok(())
}


fn descriptor_pin(directory: &Path) -> TestResult {
    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL)
        .share_mode(SHARE_ALL)
        .open(directory.join(HANDOFF_NAME))?;
    let descriptor = read_descriptor(&file)?;
    assert_eq!(descriptor.owner, ADMINISTRATORS_SID);
    let entries = descriptor.dacl.ok_or("NULL DACL")?;
    let found: Vec<(u8, u8, &str, u32)> = entries.iter().map(|ace| (ace.kind, ace.flags, ace.sid.as_str(), ace.mask)).collect();
    assert_eq!(
        found,
        [(ALLOW_ACE, 0, SYSTEM_SID, FULL_CONTROL), (ALLOW_ACE, 0, ADMINISTRATORS_SID, FULL_CONTROL)]
    );
    Ok(())
}


#[test]
fn a_written_handoff_holds_the_fixed_descriptor_and_its_three_lines() -> TestResult {
    let staged = staged("OstyrRd4aWrite")?;
    write_handoff(&staged.directory, SESSION, &grant())?;
    assert_eq!(
        std::fs::read_to_string(staged.directory.join(HANDOFF_NAME))?,
        format!("{SESSION}\n{TOKEN}\n{PASSWORD}\n")
    );
    descriptor_pin(&staged.directory)
}


#[test]
fn an_inheritable_users_read_entry_on_the_directory_never_reaches_the_handoff() -> TestResult {
    let staged = staged("OstyrRd4aUsersRead")?;
    icacls(&staged.directory, "Users:(OI)(CI)(R)")?;
    write_handoff(&staged.directory, SESSION, &grant())?;
    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL)
        .share_mode(SHARE_ALL)
        .open(staged.directory.join(HANDOFF_NAME))?;
    assert_eq!(read_descriptor(&file)?.dacl.ok_or("NULL DACL")?.len(), TWO);
    descriptor_pin(&staged.directory)
}


#[test]
fn a_directory_that_users_can_write_is_refused_and_nothing_is_written() -> TestResult {
    let staged = staged("OstyrRd4aUsersWrite")?;
    icacls(&staged.directory, "Users:(OI)(CI)(W)")?;
    assert!(matches!(
        write_handoff(&staged.directory, SESSION, &grant()),
        Err(HandoffError::Update(_))
    ));
    assert!(matches!(expire_handoff(&staged.directory, SESSION), Err(HandoffError::Update(_))));
    assert!(!staged.directory.join(HANDOFF_NAME).exists());
    Ok(())
}


#[test]
fn an_absent_directory_is_named() -> TestResult {
    let root = tempdir()?;
    let missing = root.path().join("absent");
    assert!(matches!(write_handoff(&missing, SESSION, &grant()), Err(HandoffError::NoDirectory)));
    assert!(matches!(expire_handoff(&missing, SESSION), Err(HandoffError::NoDirectory)));
    Ok(())
}


#[test]
fn a_second_write_is_busy_and_expiry_removes_only_its_own_session() -> TestResult {
    let staged = staged("OstyrRd4aExpiry")?;
    assert_eq!(expire_handoff(&staged.directory, SESSION)?, Expiry::Absent);
    write_handoff(&staged.directory, SESSION, &grant())?;
    assert!(matches!(
        write_handoff(&staged.directory, NEWER_SESSION, &grant()),
        Err(HandoffError::Busy)
    ));
    assert_eq!(expire_handoff(&staged.directory, NEWER_SESSION)?, Expiry::OtherSession);
    assert!(staged.directory.join(HANDOFF_NAME).exists());
    assert_eq!(expire_handoff(&staged.directory, SESSION)?, Expiry::Removed);
    assert!(!staged.directory.join(HANDOFF_NAME).exists());
    Ok(())
}


#[test]
fn a_file_the_reader_holds_is_in_use() -> TestResult {
    let staged = staged("OstyrRd4aInUse")?;
    write_handoff(&staged.directory, SESSION, &grant())?;
    let reader = OpenOptions::new()
        .read(true)
        .share_mode(SHARE_ALL)
        .open(staged.directory.join(HANDOFF_NAME))?;
    assert_eq!(expire_handoff(&staged.directory, SESSION)?, Expiry::InUse);
    drop(reader);
    assert_eq!(expire_handoff(&staged.directory, SESSION)?, Expiry::Removed);
    Ok(())
}


#[test]
fn a_junction_at_the_name_is_never_followed_written_through_or_expired() -> TestResult {
    let staged = staged("OstyrRd4aJunction")?;
    let target = staged.directory.join("target");
    std::fs::create_dir(&target)?;
    mklink("/J", &staged.directory.join(HANDOFF_NAME), &target)?;
    assert!(matches!(write_handoff(&staged.directory, SESSION, &grant()), Err(HandoffError::Busy)));
    assert!(matches!(
        expire_handoff(&staged.directory, SESSION),
        Err(HandoffError::Refused | HandoffError::Update(_))
    ));
    assert_eq!(std::fs::read_dir(&target)?.count(), 0);
    Ok(())
}


#[test]
fn a_second_hard_link_makes_the_file_not_ours() -> TestResult {
    let staged = staged("OstyrRd4aHardLink")?;
    write_handoff(&staged.directory, SESSION, &grant())?;
    mklink("/H", &staged.directory.join("link"), &staged.directory.join(HANDOFF_NAME))?;
    assert!(matches!(expire_handoff(&staged.directory, SESSION), Err(HandoffError::NotOurs)));
    assert!(staged.directory.join(HANDOFF_NAME).exists());
    Ok(())
}
