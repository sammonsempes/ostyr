use crate::types::TestResult;
use std::fs::OpenOptions;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use sys_windows::judge::principals_from_token_user;
use sys_windows::native::{file_identity, judge_directory_handle, judge_spool_entries, judge_spool_path, read_descriptor, token_user_sid};
use sys_windows::types::DirAclError;
use tempfile::{tempdir, TempDir};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::IO::DeviceIoControl;


const BACKUP_SEMANTICS: u32 = 0x0200_0000;


const OPEN_REPARSE_POINT: u32 = 0x0020_0000;


const READ_ATTRIBUTES: u32 = 0x0080;


const SHARE_READ_WRITE: u32 = 0x1 | 0x2;


const SHARING_VIOLATION: i32 = 32;


const PROGRAM_DATA: &str = "C:\\ProgramData";


const ICACLS_HOST: &str = "icacls";


const SYSTEM_GRANT: &str = "SYSTEM:(OI)(CI)F";


const ADMINISTRATORS_GRANT: &str = "Administrators:(OI)(CI)F";


const ADMINISTRATORS_OWNER: &str = "*S-1-5-32-544";


const SETOWNER_FLAG: &str = "/setowner";


const MKLINK_HOST: &str = "cmd";


const MKLINK_RUN: &str = "/c";


const MOUNTVOL_HOST: &str = "mountvol";


const SUBST_HOST: &str = "subst";


const SYSTEM_VOLUME: &str = "C:\\";


const FREE_LETTERS: &str = "ZYXWVUTSRQP";


const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;


const WRITE_ATTRIBUTES: u32 = 0x0100;


const DELETE_ACCESS: u32 = 0x0001_0000;


const SET_REPARSE_POINT: u32 = 0x0009_00A4;


const DELETE_REPARSE_POINT: u32 = 0x0009_00AC;


const REPARSE_ATTRIBUTE: u32 = 0x400;


const CONTAINER_MARK: u32 = 0x9000_1018;


const FREE_MARK: u32 = 0x9000_0123;


const MARK_DATA_BYTES: u8 = 8;


const TAG_BYTES: usize = 4;


fn open_directory(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    OpenOptions::new().read(true).custom_flags(BACKUP_SEMANTICS).open(path)
}


fn open_itself(path: &Path, share: u32) -> std::io::Result<std::fs::File> {
    OpenOptions::new()
        .read(true)
        .share_mode(share)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)
}


fn hold_unshared(path: &Path) -> std::io::Result<std::fs::File> {
    let held = open_itself(path, 0)?;
    let second = open_itself(path, SHARE_READ_WRITE);
    assert_eq!(second.map(drop).map_err(|error| error.raw_os_error()), Err(Some(SHARING_VIOLATION)));
    Ok(held)
}


#[test]
fn an_ancestor_held_with_nothing_shared_does_not_stop_the_walk() -> TestResult {
    let dir = tempdir()?;
    let middle = dir.path().join("middle");
    let spool = middle.join("spool");
    std::fs::create_dir_all(&spool)?;
    let handle = open_directory(&spool)?;
    let file = spool.join("spool.jsonl");
    let free = judge_spool_path(&handle, &file);
    let _held = (hold_unshared(dir.path())?, hold_unshared(&middle)?);
    let verdict = judge_spool_path(&handle, &file);
    assert!(!matches!(verdict, Err(DirAclError::Open { .. })), "{verdict:?}");
    assert_eq!(format!("{verdict:?}"), format!("{free:?}"));
    Ok(())
}


#[test]
fn the_directory_itself_is_still_opened_for_reading_and_refused_when_it_is_held() -> TestResult {
    let dir = tempdir()?;
    let spool = dir.path().join("spool");
    std::fs::create_dir(&spool)?;
    let handle = OpenOptions::new()
        .access_mode(READ_ATTRIBUTES)
        .custom_flags(BACKUP_SEMANTICS)
        .open(&spool)?;
    let _held = hold_unshared(&spool)?;
    let verdict = judge_spool_path(&handle, &spool.join("spool.jsonl"));
    assert!(matches!(&verdict, Err(DirAclError::Open { path, .. }) if path == &spool), "{verdict:?}");
    Ok(())
}


#[test]
fn a_directory_identity_is_stable_and_differs_between_directories() -> TestResult {
    let first = tempdir()?;
    let second = tempdir()?;
    assert_eq!(
        file_identity(&open_directory(first.path())?)?,
        file_identity(&open_directory(first.path())?)?
    );
    assert_ne!(
        file_identity(&open_directory(first.path())?)?,
        file_identity(&open_directory(second.path())?)?
    );
    Ok(())
}


#[test]
fn a_handle_that_is_not_the_walked_directory_is_refused() -> TestResult {
    let first = tempdir()?;
    let second = tempdir()?;
    let verdict = judge_spool_path(&open_directory(first.path())?, &second.path().join("spool.jsonl"));
    assert!(matches!(verdict, Err(DirAclError::IdentityMismatch { .. })), "{verdict:?}");
    Ok(())
}


#[test]
fn a_missing_or_relative_directory_is_refused_by_the_walk() -> TestResult {
    let dir = tempdir()?;
    let handle = open_directory(dir.path())?;
    let missing = judge_spool_path(&handle, &dir.path().join("absent").join("spool.jsonl"));
    assert!(matches!(missing, Err(DirAclError::Open { .. })), "{missing:?}");
    let relative = judge_spool_path(&handle, std::path::Path::new("spool\\spool.jsonl"));
    assert!(matches!(relative, Err(DirAclError::BadPath { .. })), "{relative:?}");
    Ok(())
}


fn link_directory(link: &std::path::Path, target: &std::path::Path, flag: &str) -> TestResult {
    let status = std::process::Command::new(MKLINK_HOST)
        .args([MKLINK_RUN, "mklink", flag])
        .arg(link)
        .arg(target)
        .status()?;
    assert!(status.success(), "junction creation unavailable: mklink {flag} failed: {status}");
    Ok(())
}


#[test]
fn a_junction_in_the_path_is_refused_at_its_component() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("real");
    std::fs::create_dir(&target)?;
    let handle = open_directory(&target)?;
    let junction = dir.path().join("junction");
    link_directory(&junction, &target, "/J")?;
    let through_junction = judge_spool_path(&handle, &junction.join("spool.jsonl"));
    assert!(
        matches!(&through_junction, Err(DirAclError::ReparsePoint { path }) if path == &junction),
        "{through_junction:?}"
    );
    let above = target.join("below");
    std::fs::create_dir(&above)?;
    let _held = hold_unshared(&junction)?;
    let through_held = judge_spool_path(&open_directory(&above)?, &junction.join("below").join("spool.jsonl"));
    assert!(
        matches!(&through_held, Err(DirAclError::ReparsePoint { path }) if path == &junction),
        "{through_held:?}"
    );
    let inner = dir.path().join("inner");
    std::fs::create_dir(&inner)?;
    link_directory(&inner.join("junction"), &target, "/J")?;
    let deeper = judge_spool_path(&handle, &inner.join("junction").join("spool.jsonl"));
    assert!(
        matches!(&deeper, Err(DirAclError::ReparsePoint { path }) if path == &inner.join("junction")),
        "{deeper:?}"
    );
    Ok(())
}


#[test]
fn an_ancestor_the_user_controls_is_refused_by_name_before_the_spool_directory() -> TestResult {
    let dir = tempdir()?;
    let spool = dir.path().join("spool");
    std::fs::create_dir(&spool)?;
    let file = spool.join("spool.jsonl");
    let verdict = judge_spool_path(&open_directory(&spool)?, &file);
    let refused = match &verdict {
        Err(DirAclError::UntrustedAce { path, .. } | DirAclError::UntrustedOwner { path, .. }) => Some(path.clone()),
        _ => None,
    };
    let named = refused.ok_or("the verdict is not an untrusted ancestor")?;
    assert!(!is_volume_root(&named), "{verdict:?}");
    assert!(named != Path::new(PROGRAM_DATA), "{verdict:?}");
    assert_ne!(named, file, "{verdict:?}");
    Ok(())
}


fn is_volume_root(path: &Path) -> bool {
    path.parent().is_none()
}


fn lock_down(directory: &Path) -> TestResult {
    let status = std::process::Command::new(ICACLS_HOST)
        .arg(directory)
        .args(["/inheritance:r", "/grant:r", SYSTEM_GRANT, ADMINISTRATORS_GRANT])
        .status()?;
    assert!(status.success(), "icacls failed: {status}");
    set_owner(directory, ADMINISTRATORS_OWNER)
}


fn set_owner(directory: &Path, owner: &str) -> TestResult {
    let status = std::process::Command::new(ICACLS_HOST)
        .arg(directory)
        .args([SETOWNER_FLAG, owner])
        .status()?;
    assert!(status.success(), "icacls setowner failed: {status}");
    Ok(())
}


#[test]
fn a_locked_parent_owned_by_the_process_user_is_refused_by_name() -> TestResult {
    let parent = tempfile::Builder::new().prefix("ostyr-spool-").tempdir_in(PROGRAM_DATA)?;
    lock_down(parent.path())?;
    set_owner(parent.path(), &format!("*{}", token_user_sid()?))?;
    let leaf = parent.path().join("spool");
    std::fs::create_dir(&leaf)?;
    lock_down(&leaf)?;
    let _held = hold_unshared(parent.path())?;
    let verdict = judge_spool_path(&open_directory(&leaf)?, &leaf.join("spool.jsonl"));
    assert!(
        matches!(&verdict, Err(DirAclError::UntrustedOwner { path, .. }) if path == parent.path()),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn a_protected_leaf_under_the_default_ancestors_is_accepted() -> TestResult {
    let parent = tempfile::Builder::new().prefix("ostyr-spool-").tempdir_in(PROGRAM_DATA)?;
    lock_down(parent.path())?;
    let leaf = parent.path().join("spool");
    std::fs::create_dir(&leaf)?;
    lock_down(&leaf)?;
    let _held = hold_unshared(parent.path())?;
    let verdict = judge_spool_path(&open_directory(&leaf)?, &leaf.join("spool.jsonl"));
    assert!(verdict.is_ok(), "{verdict:?}");
    Ok(())
}


#[test]
fn a_parent_keeping_its_inherited_creator_owner_grant_is_refused_by_name() -> TestResult {
    let parent = tempfile::Builder::new().prefix("ostyr-spool-").tempdir_in(PROGRAM_DATA)?;
    let own_grant = format!("*{}:(OI)(CI)F", token_user_sid()?);
    let status = std::process::Command::new(ICACLS_HOST)
        .arg(parent.path())
        .args(["/grant", &own_grant])
        .status()?;
    assert!(status.success(), "icacls failed: {status}");
    let leaf = parent.path().join("spool");
    std::fs::create_dir(&leaf)?;
    lock_down(&leaf)?;
    let verdict = judge_spool_path(&open_directory(&leaf)?, &leaf.join("spool.jsonl"));
    assert!(
        matches!(&verdict, Err(DirAclError::UntrustedAce { path, .. }) if path == parent.path()),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn a_user_temporary_directory_is_judged_from_the_root_without_failing_to_read() -> TestResult {
    let dir = tempdir()?;
    let verdict = judge_spool_path(&open_directory(dir.path())?, &dir.path().join("spool.jsonl"));
    let expected = matches!(
        verdict,
        Ok(()) | Err(DirAclError::UntrustedAce { .. } | DirAclError::UntrustedOwner { .. } | DirAclError::ReparsePoint { .. })
    );
    assert!(expected, "{verdict:?}");
    Ok(())
}


#[test]
fn the_process_account_is_a_sid_string() -> TestResult {
    let sid = token_user_sid()?;
    assert!(sid.starts_with("S-1-"), "{sid}");
    principals_from_token_user(&sid)?;
    Ok(())
}


#[test]
fn a_directory_descriptor_is_read_from_its_handle() -> TestResult {
    let dir = tempdir()?;
    let handle = OpenOptions::new().read(true).custom_flags(BACKUP_SEMANTICS).open(dir.path())?;
    let descriptor = read_descriptor(&handle)?;
    assert!(descriptor.owner.starts_with("S-1-"), "{}", descriptor.owner);
    assert!(descriptor.dacl.is_some());
    Ok(())
}


#[test]
fn a_temporary_directory_is_judged_without_failing_to_read() -> TestResult {
    let dir = tempdir()?;
    let handle = OpenOptions::new().read(true).custom_flags(BACKUP_SEMANTICS).open(dir.path())?;
    let verdict = judge_directory_handle(&handle, dir.path());
    assert!(verdict.is_ok() || matches!(verdict, Err(DirAclError::UntrustedAce { .. } | DirAclError::UntrustedOwner { .. })));
    Ok(())
}


#[test]
fn an_absent_entry_is_accepted() -> TestResult {
    let dir = tempdir()?;
    judge_spool_entries(&[dir.path().join("spool.sending")])?;
    judge_spool_entries(&[])?;
    Ok(())
}


#[test]
fn a_directory_at_an_entry_name_is_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    let entry = dir.path().join("spool.sending");
    std::fs::create_dir(&entry)?;
    let verdict = judge_spool_entries(&[dir.path().join("absent"), entry.clone()]);
    assert!(
        matches!(&verdict, Err(DirAclError::NotRegularFile { path }) if path == &entry),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn a_junction_at_an_entry_name_is_refused_as_a_reparse_point() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("real");
    std::fs::create_dir(&target)?;
    let entry = dir.path().join("spool.sending");
    link_directory(&entry, &target, "/J")?;
    let verdict = judge_spool_entries(std::slice::from_ref(&entry));
    assert!(
        matches!(&verdict, Err(DirAclError::ReparsePoint { path }) if path == &entry),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn a_regular_entry_is_judged_on_its_descriptor() -> TestResult {
    let dir = tempdir()?;
    let entry = dir.path().join("spool");
    std::fs::write(&entry, b"x")?;
    let verdict = judge_spool_entries(&[entry]);
    let expected = matches!(
        verdict,
        Ok(()) | Err(DirAclError::UntrustedAce { .. } | DirAclError::UntrustedOwner { .. })
    );
    assert!(expected, "{verdict:?}");
    Ok(())
}


fn control(path: &Path, code: u32, input: &[u8]) -> TestResult {
    let handle = OpenOptions::new()
        .access_mode(WRITE_ATTRIBUTES)
        .share_mode(SHARE_ALL)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)?;
    let length = u32::try_from(input.len())?;
    let mut returned = 0;
    // SAFETY: the handle is open for the whole call, `input` holds `length` readable bytes, there is no output buffer and `returned` is a valid out pointer.
    unsafe {
        DeviceIoControl(
            HANDLE(handle.as_raw_handle()),
            code,
            Some(input.as_ptr().cast()),
            length,
            None,
            0,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|error| error.message())?;
    Ok(())
}


fn mark(path: &Path, tag: u32) -> TestResult {
    let header = [tag.to_le_bytes(), [MARK_DATA_BYTES, 0, 0, 0]].concat();
    let data = vec![0; usize::from(MARK_DATA_BYTES)];
    control(path, SET_REPARSE_POINT, &[header, data].concat())?;
    assert_ne!(
        std::fs::symlink_metadata(path)?.file_attributes() & REPARSE_ATTRIBUTE,
        0,
        "{tag:#x} is not set"
    );
    Ok(())
}


fn unmark(path: &Path, tag: u32) -> TestResult {
    control(path, DELETE_REPARSE_POINT, &[tag.to_le_bytes(), [0; TAG_BYTES]].concat())
}


fn protected_leaf() -> Result<(TempDir, PathBuf), Box<dyn std::error::Error>> {
    let parent = tempfile::Builder::new().prefix("ostyr-spool-").tempdir_in(PROGRAM_DATA)?;
    lock_down(parent.path())?;
    let leaf = parent.path().join("spool");
    std::fs::create_dir(&leaf)?;
    lock_down(&leaf)?;
    Ok((parent, leaf))
}


#[test]
fn an_ancestor_that_only_carries_a_mark_is_accepted() -> TestResult {
    [CONTAINER_MARK, FREE_MARK].iter().try_for_each(|tag| {
        let (parent, leaf) = protected_leaf()?;
        mark(parent.path(), *tag)?;
        let verdict = judge_spool_path(&open_directory(&leaf)?, &leaf.join("spool.jsonl"));
        unmark(parent.path(), *tag)?;
        assert!(verdict.is_ok(), "{tag:#x}: {verdict:?}");
        Ok(())
    })
}


#[test]
fn a_marked_ancestor_the_user_owns_is_still_judged() -> TestResult {
    let (parent, leaf) = protected_leaf()?;
    set_owner(parent.path(), &format!("*{}", token_user_sid()?))?;
    mark(parent.path(), CONTAINER_MARK)?;
    let verdict = judge_spool_path(&open_directory(&leaf)?, &leaf.join("spool.jsonl"));
    unmark(parent.path(), CONTAINER_MARK)?;
    assert!(
        matches!(&verdict, Err(DirAclError::UntrustedOwner { path, .. }) if path == parent.path()),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn a_marked_directory_of_the_file_is_refused() -> TestResult {
    [CONTAINER_MARK, FREE_MARK].iter().try_for_each(|tag| {
        let (_parent, leaf) = protected_leaf()?;
        mark(&leaf, *tag)?;
        let verdict = open_itself(&leaf, SHARE_READ_WRITE).map(|handle| judge_spool_path(&handle, &leaf.join("spool.jsonl")));
        unmark(&leaf, *tag)?;
        assert!(
            matches!(&verdict, Ok(Err(DirAclError::ReparsePoint { path })) if path == &leaf),
            "{tag:#x}: {verdict:?}"
        );
        Ok(())
    })
}


#[test]
fn an_ancestor_that_is_a_link_a_junction_or_a_mounted_volume_is_refused() -> TestResult {
    let (parent, leaf) = protected_leaf()?;
    let handle = open_directory(&leaf)?;
    ["/J", "/D"].iter().try_for_each(|flag| {
        let holder = tempdir()?;
        let link = holder.path().join("link");
        link_directory(&link, parent.path(), flag)?;
        let verdict = judge_spool_path(&handle, &link.join("spool").join("spool.jsonl"));
        assert!(
            matches!(&verdict, Err(DirAclError::ReparsePoint { path }) if path == &link),
            "{flag}: {verdict:?}"
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let holder = tempdir()?;
    let mount = holder.path().join("mount");
    std::fs::create_dir(&mount)?;
    let volume = std::process::Command::new(MOUNTVOL_HOST).args([SYSTEM_VOLUME, "/L"]).output()?;
    let mounted = std::process::Command::new(MOUNTVOL_HOST)
        .arg(&mount)
        .arg(String::from_utf8(volume.stdout)?.trim())
        .status()?;
    assert!(mounted.success(), "mountvol failed: {mounted}");
    let below = mount.join(leaf.strip_prefix(SYSTEM_VOLUME)?);
    let verdict = judge_spool_path(&handle, &below.join("spool.jsonl"));
    let removed = std::process::Command::new(MOUNTVOL_HOST).arg(&mount).arg("/D").status()?;
    assert!(removed.success(), "mountvol /D failed: {removed}");
    assert!(
        matches!(&verdict, Err(DirAclError::ReparsePoint { path }) if path == &mount),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn the_root_of_the_volume_is_judged_too() -> TestResult {
    let (parent, leaf) = protected_leaf()?;
    set_owner(parent.path(), &format!("*{}", token_user_sid()?))?;
    let letter = FREE_LETTERS
        .chars()
        .find(|letter| !Path::new(&format!("{letter}:\\")).exists())
        .ok_or("no free drive letter")?;
    let drive = format!("{letter}:");
    let made = std::process::Command::new(SUBST_HOST).arg(&drive).arg(parent.path()).status()?;
    assert!(made.success(), "subst failed: {made}");
    let root = PathBuf::from(format!("{drive}\\"));
    let verdict = judge_spool_path(&open_directory(&leaf)?, &root.join("spool").join("spool.jsonl"));
    let removed = std::process::Command::new(SUBST_HOST).arg(&drive).arg("/D").status()?;
    assert!(removed.success(), "subst /D failed: {removed}");
    assert!(
        matches!(&verdict, Err(DirAclError::UntrustedOwner { path, .. }) if path == &root),
        "{verdict:?}"
    );
    Ok(())
}


#[test]
fn the_directory_opened_for_deletion_by_another_is_refused() -> TestResult {
    let (_parent, leaf) = protected_leaf()?;
    let handle = open_directory(&leaf)?;
    let deleting = OpenOptions::new()
        .access_mode(DELETE_ACCESS)
        .share_mode(SHARE_ALL)
        .custom_flags(BACKUP_SEMANTICS)
        .open(&leaf)?;
    let verdict = judge_spool_path(&handle, &leaf.join("spool.jsonl"));
    assert!(matches!(&verdict, Err(DirAclError::Open { path, .. }) if path == &leaf), "{verdict:?}");
    drop(deleting);
    let free = judge_spool_path(&handle, &leaf.join("spool.jsonl"));
    assert!(free.is_ok(), "{free:?}");
    Ok(())
}
