#![cfg(unix)]
#[path = "common/types.rs"]
mod types;


use core_config::trusted_dir::{open_readable_dir, open_trusted_dir, TrustedDirError};
use core_config::trusted_file::{
    judge_trusted_file, open_failure, read_capped, read_trusted_file, read_trusted_in, read_trusted_utf8, utf8_text, TrustedFileError,
};
use rustix::fs::{FileType, Mode};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::Path;
use tempfile::tempdir;
use types::TestResult;


const REGULAR: u32 = 0o100_644;


const GROUP_WRITABLE: u32 = 0o100_664;


const OTHER_WRITABLE: u32 = 0o100_602;


const DIRECTORY: u32 = 0o040_755;


const USER: u32 = 1_000;


const OTHER_USER: u32 = 2_000;


const MAX: u64 = 8;


const TWO_LINKS: u64 = 2;


const ONE_LINK: u64 = 1;


const NO_LINK: u64 = 0;


const OPEN_DIRECTORY: u32 = 0o777;


const PRIVATE_DIRECTORY: u32 = 0o700;


const WORLD_WRITABLE: u32 = 0o666;


const READABLE: u32 = 0o644;


const FIFO_MODE: u32 = 0o600;


const NOT_UTF8: [u8; 2] = [0xff, 0xfe];


const NOBODY: u32 = 65_534;


const ROOT_DIRECTORY: u32 = 0o755;


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("boom"))
    }
}


#[test]
fn the_judgement_names_the_first_check_that_fails() -> TestResult {
    assert!(judge_trusted_file(REGULAR, USER, ONE_LINK, USER).is_ok());
    assert!(judge_trusted_file(REGULAR, 0, ONE_LINK, USER).is_ok());
    assert!(matches!(
        judge_trusted_file(DIRECTORY, USER, ONE_LINK, USER),
        Err(TrustedFileError::NotRegular)
    ));
    assert!(matches!(
        judge_trusted_file(REGULAR, OTHER_USER, ONE_LINK, USER),
        Err(TrustedFileError::Owner)
    ));
    assert!(matches!(
        judge_trusted_file(GROUP_WRITABLE, USER, ONE_LINK, USER),
        Err(TrustedFileError::Mode)
    ));
    assert!(matches!(
        judge_trusted_file(OTHER_WRITABLE, 0, ONE_LINK, USER),
        Err(TrustedFileError::Mode)
    ));
    assert!(matches!(judge_trusted_file(REGULAR, USER, TWO_LINKS, USER), Err(TrustedFileError::Links)));
    assert!(matches!(judge_trusted_file(REGULAR, USER, NO_LINK, USER), Err(TrustedFileError::Links)));
    Ok(())
}


#[test]
fn a_judged_file_is_read_whole_and_text_must_be_utf8() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("ca.pem");
    fs::write(&file, "PEM")?;
    assert_eq!(read_trusted_file(&file, MAX)?, b"PEM");
    assert_eq!(read_trusted_utf8(&file, MAX)?, "PEM");
    fs::write(&file, NOT_UTF8)?;
    assert!(matches!(read_trusted_utf8(&file, MAX), Err(TrustedFileError::NotUtf8 { valid_up_to: 0 })));
    assert_eq!(read_trusted_file(&file, MAX)?, NOT_UTF8);
    Ok(())
}


#[test]
fn one_byte_over_the_cap_is_too_large_and_the_cap_itself_passes() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("big.pem");
    fs::write(&file, vec![b'a'; usize::try_from(MAX)?])?;
    assert_eq!(read_trusted_file(&file, MAX)?.len(), usize::try_from(MAX)?);
    fs::write(&file, vec![b'a'; usize::try_from(MAX)? + 1])?;
    assert!(matches!(read_trusted_file(&file, MAX), Err(TrustedFileError::TooLarge)));
    Ok(())
}


#[test]
fn a_symlink_is_refused_as_symlink_and_a_missing_file_keeps_its_errno() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("ca.pem");
    fs::write(&file, "PEM")?;
    let link = dir.path().join("link.pem");
    symlink(&file, &link)?;
    assert!(matches!(read_trusted_file(&link, MAX), Err(TrustedFileError::Symlink)));
    let missing = read_trusted_file(&dir.path().join("absent"), MAX);
    assert!(matches!(missing, Err(TrustedFileError::Io(ref source)) if source.kind() == io::ErrorKind::NotFound));
    Ok(())
}


#[test]
fn a_fifo_is_refused_without_blocking_and_a_directory_is_not_regular() -> TestResult {
    let dir = tempdir()?;
    let fifo = dir.path().join("fifo.pem");
    rustix::fs::mknodat(rustix::fs::CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    assert!(matches!(read_trusted_file(&fifo, MAX), Err(TrustedFileError::NotRegular)));
    fs::create_dir(dir.path().join("sub"))?;
    assert!(matches!(
        read_trusted_file(&dir.path().join("sub"), MAX),
        Err(TrustedFileError::NotRegular)
    ));
    Ok(())
}


#[test]
fn a_file_open_to_group_or_other_writes_is_refused_as_mode() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("ca.pem");
    fs::write(&file, "PEM")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(WORLD_WRITABLE))?;
    assert!(matches!(read_trusted_file(&file, MAX), Err(TrustedFileError::Mode)));
    fs::set_permissions(&file, fs::Permissions::from_mode(READABLE))?;
    assert!(read_trusted_file(&file, MAX).is_ok());
    Ok(())
}


#[test]
fn a_file_of_another_user_is_refused_as_owner() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("ca.pem");
    fs::write(&file, "PEM")?;
    chown(&file, Some(NOBODY), None)?;
    let outcome = read_trusted_file(&file, MAX);
    assert!(matches!(outcome, Err(TrustedFileError::Owner)) || rustix::process::geteuid().as_raw() == NOBODY);
    Ok(())
}


#[test]
fn a_second_hard_link_is_refused_as_links() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("ca.pem");
    fs::write(&file, "PEM")?;
    fs::hard_link(&file, dir.path().join("second.pem"))?;
    assert!(matches!(read_trusted_file(&file, MAX), Err(TrustedFileError::Links)));
    Ok(())
}


#[test]
fn a_directory_that_others_can_write_or_a_bad_path_is_refused_as_directory() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("ca.pem");
    fs::write(&file, "PEM")?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(OPEN_DIRECTORY))?;
    let refused = read_trusted_file(&file, MAX);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    assert!(matches!(refused, Err(TrustedFileError::Directory(TrustedDirError::Refused(_)))));
    assert!(matches!(
        read_trusted_file(Path::new("relative.pem"), MAX),
        Err(TrustedFileError::Directory(_))
    ));
    assert!(matches!(read_trusted_file(Path::new("/"), MAX), Err(TrustedFileError::Directory(_))));
    Ok(())
}


#[test]
fn the_categories_are_fixed_text_and_a_read_error_keeps_its_cause() -> TestResult {
    assert_eq!(TrustedFileError::Symlink.to_string(), "symlink");
    assert_eq!(TrustedFileError::NotRegular.to_string(), "not_regular");
    assert_eq!(TrustedFileError::Owner.to_string(), "owner");
    assert_eq!(TrustedFileError::Mode.to_string(), "mode");
    assert_eq!(TrustedFileError::Links.to_string(), "links");
    assert_eq!(TrustedFileError::TooLarge.to_string(), "too_large");
    assert_eq!(TrustedFileError::NotUtf8 { valid_up_to: 0 }.to_string(), "not_utf8");
    assert!(matches!(read_capped(&mut Failing, MAX), Err(TrustedFileError::Io(_))));
    assert!(matches!(open_failure(Errno::LOOP), TrustedFileError::Symlink));
    assert!(matches!(open_failure(Errno::NOENT), TrustedFileError::Io(_)));
    Ok(())
}


#[test]
fn a_root_owned_directory_is_read_for_a_service_user_and_a_writable_one_is_not() -> TestResult {
    let dir = tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(ROOT_DIRECTORY))?;
    let euid = rustix::process::geteuid().as_raw();
    assert!(open_readable_dir(dir.path(), euid).is_ok());
    if euid == 0 {
        assert!(open_readable_dir(dir.path(), NOBODY).is_ok());
        assert!(matches!(open_trusted_dir(dir.path(), NOBODY), Err(TrustedDirError::Refused(_))));
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(OPEN_DIRECTORY))?;
    let refused = open_readable_dir(dir.path(), euid);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    assert!(matches!(refused, Err(TrustedDirError::Refused(_))));
    Ok(())
}


const STICKY_DIRECTORY: u32 = 0o1_777;


const STICKY_CLOSED_DIRECTORY: u32 = 0o1_755;


#[test]
fn a_sticky_file_directory_is_refused_but_a_sticky_ancestor_is_accepted() -> TestResult {
    let dir = tempdir()?;
    let inner = dir.path().join("inner");
    fs::create_dir(&inner)?;
    let file = inner.join("ca.pem");
    fs::write(&file, "PEM")?;
    fs::set_permissions(&inner, fs::Permissions::from_mode(STICKY_DIRECTORY))?;
    let open_sticky = read_trusted_file(&file, MAX);
    fs::set_permissions(&inner, fs::Permissions::from_mode(STICKY_CLOSED_DIRECTORY))?;
    let closed_sticky = read_trusted_file(&file, MAX);
    fs::set_permissions(&inner, fs::Permissions::from_mode(ROOT_DIRECTORY))?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(STICKY_DIRECTORY))?;
    let sticky_ancestor = read_trusted_file(&file, MAX);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    assert!(matches!(open_sticky, Err(TrustedFileError::Directory(TrustedDirError::Refused(_)))));
    assert!(matches!(closed_sticky, Err(TrustedFileError::Directory(TrustedDirError::Refused(reason))) if reason.contains("sticky")));
    assert_eq!(sticky_ancestor?, b"PEM");
    Ok(())
}


#[test]
fn a_file_of_a_directory_the_caller_judged_is_read_by_name() -> TestResult {
    let dir = tempdir()?;
    fs::write(dir.path().join("ca.pem"), "PEM")?;
    let handle = open_trusted_dir(dir.path(), rustix::process::geteuid().as_raw())?;
    assert_eq!(read_trusted_in(&handle, OsStr::new("ca.pem"), MAX)?, b"PEM");
    assert!(matches!(
        read_trusted_in(&handle, OsStr::new("absent"), MAX),
        Err(TrustedFileError::Io(_))
    ));
    assert_eq!(utf8_text(b"x".to_vec())?, "x");
    Ok(())
}


#[test]
fn a_file_directory_of_another_user_is_refused_as_owner() -> TestResult {
    let dir = tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(ROOT_DIRECTORY))?;
    chown(dir.path(), Some(NOBODY), None)?;
    let euid = rustix::process::geteuid().as_raw();
    let outcome = open_readable_dir(dir.path(), euid);
    assert!(matches!(outcome, Err(TrustedDirError::Refused(reason)) if reason.contains("not owned")) || euid == NOBODY);
    Ok(())
}
