use crate::types::TestResult;
use crate::update_files::{grant_users_write, names, staged};
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use sys_windows::native::read_descriptor;
use sys_windows::secret_file::{create_new_secret, delete_by_handle, file_standard, link_count, open_for_expiry, set_delete_disposition};
use sys_windows::types::UpdateFileError;


const SYSTEM_SID: &str = "S-1-5-18";


const ADMINISTRATORS_SID: &str = "S-1-5-32-544";


const FULL_CONTROL: u32 = 0x001f_01ff;


const ALLOW_ACE: u8 = 0;


const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;


const DELETE_ACCESS: u32 = 0x0001_0000;


const WRITE_ACCESS: u32 = 0x4000_0000;


const TWO: usize = 2;


const ACCESS_DENIED: u32 = 5;


const MKLINK_HOST: &str = "cmd";


const MKLINK_RUN: &str = "/c";


const SECRET: &str = "handoff.secret";


const ANOTHER: &str = "handoff.other";


fn exists(directory: &Path, name: &str) -> bool {
    directory.join(name).exists()
}


fn share_all_handle(path: &Path) -> Result<File, std::io::Error> {
    OpenOptions::new()
        .write(true)
        .access_mode(DELETE_ACCESS | WRITE_ACCESS)
        .share_mode(SHARE_ALL)
        .open(path)
}


#[test]
fn the_created_file_holds_the_fixed_descriptor() -> TestResult {
    let staged = staged("OstyrRd4a0Descriptor")?;
    let file = create_new_secret(&staged.directory, SECRET)?;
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
fn an_inheritable_users_read_entry_on_the_directory_never_reaches_the_file() -> TestResult {
    let staged = staged("OstyrRd4a0UsersRead")?;
    let status = Command::new("icacls")
        .arg(&staged.directory.path)
        .args(["/grant", "Users:(OI)(CI)(R)"])
        .output()?
        .status;
    assert!(status.success());
    let file = create_new_secret(&staged.directory, SECRET)?;
    let entries = read_descriptor(&file)?.dacl.ok_or("NULL DACL")?;
    assert_eq!(entries.len(), TWO);
    assert!(entries
        .iter()
        .all(|ace| ace.flags == 0 && (ace.sid == SYSTEM_SID || ace.sid == ADMINISTRATORS_SID)));
    Ok(())
}


#[test]
fn a_directory_that_users_can_write_is_refused() -> TestResult {
    let staged = staged("OstyrRd4a0UsersWrite")?;
    grant_users_write(&staged.directory.path)?;
    assert!(matches!(
        create_new_secret(&staged.directory, SECRET),
        Err(UpdateFileError::DirectoryRefused { .. })
    ));
    Ok(())
}


#[test]
fn a_second_create_is_refused_and_the_first_file_is_kept() -> TestResult {
    let staged = staged("OstyrRd4a0Twice")?;
    let first = create_new_secret(&staged.directory, SECRET)?;
    assert!(matches!(create_new_secret(&staged.directory, SECRET), Err(UpdateFileError::Exists)));
    drop(first);
    assert!(matches!(create_new_secret(&staged.directory, SECRET), Err(UpdateFileError::Exists)));
    assert_eq!(names(&staged.directory.path)?, [SECRET]);
    Ok(())
}


#[test]
fn a_bad_name_is_refused_before_any_io() -> TestResult {
    let staged = staged("OstyrRd4a0Names")?;
    ["a\0b", "a\\b", "a/b", "..", "a:stream", "NUL", "CON.txt", "dot.", "space ", "*", ""]
        .iter()
        .try_for_each(|name| {
            assert!(
                matches!(create_new_secret(&staged.directory, name), Err(UpdateFileError::BadName { .. })),
                "{name:?}"
            );
            assert!(
                matches!(open_for_expiry(&staged.directory, name), Err(UpdateFileError::BadName { .. })),
                "{name:?}"
            );
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
    assert!(names(&staged.directory.path)?.is_empty());
    Ok(())
}


#[test]
fn a_disposition_set_removes_the_file_when_the_handle_drops() -> TestResult {
    let staged = staged("OstyrRd4a0Dispose")?;
    let file = create_new_secret(&staged.directory, SECRET)?;
    set_delete_disposition(&file, true)?;
    assert!(file_standard(&file)?.delete_pending);
    drop(file);
    assert!(!exists(&staged.directory.path, SECRET));
    Ok(())
}


#[test]
fn a_disposition_cleared_keeps_the_file() -> TestResult {
    let staged = staged("OstyrRd4a0Cleared")?;
    let file = create_new_secret(&staged.directory, SECRET)?;
    set_delete_disposition(&file, true)?;
    set_delete_disposition(&file, false)?;
    assert!(!file_standard(&file)?.delete_pending);
    drop(file);
    assert!(exists(&staged.directory.path, SECRET));
    Ok(())
}


#[test]
fn a_delete_by_handle_leaves_no_name_when_it_returns() -> TestResult {
    let staged = staged("OstyrRd4a0Delete")?;
    let file = create_new_secret(&staged.directory, SECRET)?;
    delete_by_handle(file)?;
    assert!(!exists(&staged.directory.path, SECRET));
    assert!(names(&staged.directory.path)?.is_empty());
    Ok(())
}


#[test]
fn the_link_count_follows_a_hard_link() -> TestResult {
    let staged = staged("OstyrRd4a0Links")?;
    let root = &staged.directory.path;
    let file = create_new_secret(&staged.directory, SECRET)?;
    assert_eq!(link_count(&file)?, 1);
    drop(file);
    std::fs::hard_link(root.join(SECRET), root.join(ANOTHER))?;
    let expiry = open_for_expiry(&staged.directory, SECRET)?;
    assert_eq!(link_count(&expiry)?, TWO as u32);
    assert!(!file_standard(&expiry)?.directory);
    Ok(())
}


#[test]
fn an_expiry_open_of_a_held_file_is_in_use() -> TestResult {
    let staged = staged("OstyrRd4a0InUse")?;
    let held = create_new_secret(&staged.directory, SECRET)?;
    assert!(matches!(open_for_expiry(&staged.directory, SECRET), Err(UpdateFileError::InUse)));
    drop(held);
    let expiry = open_for_expiry(&staged.directory, SECRET)?;
    assert!(matches!(open_for_expiry(&staged.directory, SECRET), Err(UpdateFileError::InUse)));
    delete_by_handle(expiry)?;
    assert!(!exists(&staged.directory.path, SECRET));
    Ok(())
}


#[test]
fn an_expiry_open_of_a_missing_name_is_absent() -> TestResult {
    let staged = staged("OstyrRd4a0Absent")?;
    assert!(matches!(open_for_expiry(&staged.directory, SECRET), Err(UpdateFileError::Absent)));
    Ok(())
}


#[test]
fn an_expiry_open_of_a_file_symlink_is_refused_and_its_target_kept() -> TestResult {
    let staged = staged("OstyrRd4a0Symlink")?;
    let root = &staged.directory.path;
    std::fs::write(root.join(ANOTHER), b"target")?;
    std::os::windows::fs::symlink_file(root.join(ANOTHER), root.join(SECRET))?;
    assert!(matches!(
        open_for_expiry(&staged.directory, SECRET),
        Err(UpdateFileError::ReparsePoint { .. })
    ));
    assert_eq!(std::fs::read(root.join(ANOTHER))?, b"target");
    Ok(())
}


#[test]
fn an_expiry_open_of_a_directory_is_refused() -> TestResult {
    let staged = staged("OstyrRd4a0Folder")?;
    std::fs::create_dir(staged.directory.path.join(SECRET))?;
    let refused = open_for_expiry(&staged.directory, SECRET);
    assert!(refused.is_err(), "{refused:?}");
    Ok(())
}


#[test]
fn a_create_over_a_dangling_symlink_makes_no_target_file() -> TestResult {
    let staged = staged("OstyrRd4a0Dangling")?;
    let root = &staged.directory.path;
    let outside = root.with_file_name(format!("{}-outside.bin", root.file_name().and_then(|name| name.to_str()).unwrap_or("x")));
    std::os::windows::fs::symlink_file(&outside, root.join(SECRET))?;
    let refused = create_new_secret(&staged.directory, SECRET);
    assert!(matches!(refused, Err(UpdateFileError::Exists)), "{refused:?}");
    assert!(!outside.exists());
    Ok(())
}


#[test]
fn a_file_marked_for_deletion_is_denied_by_name() -> TestResult {
    let staged = staged("OstyrRd4a0Pending")?;
    let path = staged.directory.path.join(SECRET);
    drop(File::create(&path)?);
    let sharing = share_all_handle(&path)?;
    set_delete_disposition(&sharing, true)?;
    let refused = open_for_expiry(&staged.directory, SECRET);
    assert!(matches!(refused, Err(UpdateFileError::AccessDenied)), "{refused:?}");
    Ok(())
}


#[test]
fn a_junction_or_a_directory_at_the_name_is_never_followed_or_replaced() -> TestResult {
    let staged = staged("OstyrRd4a0Junction")?;
    let root = &staged.directory.path;
    let elsewhere = root.with_file_name(format!("{}-target", root.file_name().and_then(|name| name.to_str()).unwrap_or("x")));
    std::fs::create_dir(&elsewhere)?;
    let status = Command::new(MKLINK_HOST)
        .args([MKLINK_RUN, "mklink", "/J"])
        .arg(root.join(SECRET))
        .arg(&elsewhere)
        .output()?
        .status;
    assert!(status.success());
    let created = create_new_secret(&staged.directory, SECRET);
    assert!(
        matches!(created, Err(UpdateFileError::Windows { code: ACCESS_DENIED, .. })),
        "{created:?}"
    );
    assert!(open_for_expiry(&staged.directory, SECRET).is_err());
    assert!(names(&elsewhere)?.is_empty());
    std::fs::remove_dir(root.join(SECRET))?;
    std::fs::remove_dir(&elsewhere)?;
    Ok(())
}


#[test]
fn the_held_directory_cannot_be_renamed_away_and_replaced_by_a_junction() -> TestResult {
    let staged = staged("OstyrRd4a0Swap")?;
    let root = &staged.directory.path;
    let moved = root.with_file_name(format!("{}-moved", root.file_name().and_then(|name| name.to_str()).unwrap_or("x")));
    assert!(std::fs::rename(root, &moved).is_err());
    assert!(create_new_secret(&staged.directory, SECRET).is_ok());
    Ok(())
}
