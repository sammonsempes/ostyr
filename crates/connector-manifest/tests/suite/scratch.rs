use crate::common::types::{Failure, TestResult};
use crate::pool_support::{env, pool_of, set_mode, OPEN};
use crate::support::run_base;
use connector_manifest::error::ConnectorError;
use connector_manifest::pool::Lease;
use connector_manifest::scratch::{create_scratch, mkdir_error, no_hook, remove_empty, scratch_is_sound, SCRATCH_MODE, TMPFS_MAGIC};
use rustix::fs::{symlinkat, unlinkat, AtFlags};
use rustix::io::Errno;
use std::fs;
use std::fs::File;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;


const BASE_OFFSET: u32 = 300;


fn base_uid() -> u32 {
    run_base(BASE_OFFSET)
}


const CANARY: &str = "canary";


const TWO_UIDS: u32 = 2;


const MODE_BITS: u32 = 0o7777;


const PINNED_SCRATCH_MODE: u32 = 0o701;


const PINNED_TMPFS_MAGIC: u64 = 0x0102_1994;


fn lease(uid: u32) -> Result<Lease, Failure> {
    Ok(Lease {
        uid,
        gid: uid,
        file: OwnedFd::from(File::open("/dev/null")?),
    })
}


fn swap_for_symlink(root: BorrowedFd<'_>, name: &str) {
    if let Err(errno) = unlinkat(root, name, AtFlags::REMOVEDIR).and_then(|()| symlinkat(CANARY, root, name)) {
        log::warn!("the test could not swap the scratch name: {errno}");
    }
}


fn remove_it(root: BorrowedFd<'_>, name: &str) {
    if let Err(errno) = unlinkat(root, name, AtFlags::REMOVEDIR) {
        log::warn!("the test could not remove the scratch name: {errno}");
    }
}


#[test]
fn a_scratch_directory_is_made_through_its_handle_owned_by_the_run_uid_with_the_pinned_mode() -> TestResult {
    let environment = env(base_uid(), TWO_UIDS)?;
    let pool = pool_of(&environment)?;
    let scratch = create_scratch(&pool, &lease(base_uid())?, no_hook)?;
    assert_eq!(scratch.path, environment.work.path().join(format!("scratch-{base}", base = base_uid())));
    let stat = fs::metadata(&scratch.path)?;
    assert_eq!((stat.uid(), stat.gid(), stat.mode() & MODE_BITS), (base_uid(), base_uid(), SCRATCH_MODE));
    assert_eq!(SCRATCH_MODE, PINNED_SCRATCH_MODE);
    assert_eq!(TMPFS_MAGIC, PINNED_TMPFS_MAGIC);
    Ok(())
}


#[test]
fn an_existing_scratch_name_is_a_leftover_that_is_never_reused() -> TestResult {
    let environment = env(base_uid(), TWO_UIDS)?;
    let pool = pool_of(&environment)?;
    let leftover = environment.work.path().join(format!("scratch-{base}", base = base_uid()));
    fs::create_dir(&leftover)?;
    fs::write(leftover.join("old"), "old")?;
    assert!(matches!(create_scratch(&pool, &lease(base_uid())?, no_hook), Err(ConnectorError::ScratchLeftover { uid }) if uid == base_uid()));
    assert_eq!(fs::read_to_string(leftover.join("old"))?, "old", "the leftover is untouched");
    Ok(())
}


#[test]
fn a_full_work_root_and_other_failures_are_told_apart() -> TestResult {
    assert!(matches!(mkdir_error(base_uid(), "x")(Errno::EXIST), ConnectorError::ScratchLeftover { uid } if uid == base_uid()));
    assert!(matches!(mkdir_error(base_uid(), "x")(Errno::NOSPC), ConnectorError::ScratchFull));
    assert!(matches!(mkdir_error(base_uid(), "x")(Errno::DQUOT), ConnectorError::ScratchFull));
    assert!(matches!(mkdir_error(base_uid(), "x")(Errno::ACCESS), ConnectorError::Io { .. }));
    Ok(())
}


#[test]
fn a_name_swapped_for_a_symlink_after_the_mkdir_is_never_chowned_through() -> TestResult {
    let environment = env(base_uid(), TWO_UIDS)?;
    let pool = pool_of(&environment)?;
    let canary = environment.work.path().join(CANARY);
    fs::create_dir(&canary)?;
    set_mode(&canary, OPEN)?;
    let before = fs::metadata(&canary)?;
    let verdict = create_scratch(&pool, &lease(base_uid())?, swap_for_symlink);
    assert!(matches!(verdict, Err(ConnectorError::Io { .. })), "{verdict:?}");
    let after = fs::metadata(&canary)?;
    assert_eq!(
        (after.uid(), after.gid(), after.mode()),
        (before.uid(), before.gid(), before.mode()),
        "the target was not touched"
    );
    assert!(fs::symlink_metadata(environment.work.path().join(format!("scratch-{base}", base = base_uid())))?.is_symlink());
    Ok(())
}


#[test]
fn a_scratch_that_vanishes_after_the_mkdir_is_refused_and_the_failed_removal_is_logged() -> TestResult {
    let environment = env(base_uid(), TWO_UIDS)?;
    let pool = pool_of(&environment)?;
    assert!(matches!(
        create_scratch(&pool, &lease(base_uid())?, remove_it),
        Err(ConnectorError::Io { .. })
    ));
    Ok(())
}


#[test]
fn an_empty_directory_of_the_run_is_removed_and_a_missing_one_is_only_logged() -> TestResult {
    let environment = env(base_uid(), TWO_UIDS)?;
    let pool = pool_of(&environment)?;
    fs::create_dir(environment.work.path().join("gone"))?;
    remove_empty(&pool, "gone");
    assert!(!environment.work.path().join("gone").exists());
    remove_empty(&pool, "gone");
    Ok(())
}


#[test]
fn a_wait_that_failed_is_logged_by_kind_and_keeps_its_error() -> TestResult {
    let error = connector_manifest::scratch::wait_failed(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    Ok(())
}


#[test]
fn a_scratch_is_sound_only_as_a_directory_of_the_run_uid_and_gid_with_the_pinned_mode() -> TestResult {
    let environment = env(base_uid(), TWO_UIDS)?;
    let pool = pool_of(&environment)?;
    let scratch = create_scratch(&pool, &lease(base_uid())?, no_hook)?;
    let own = rustix::fs::fstat(&scratch.handle)?;
    assert!(scratch_is_sound(&own, base_uid(), base_uid()));
    assert!(!scratch_is_sound(&own, base_uid() + 1, base_uid()), "another uid");
    assert!(!scratch_is_sound(&own, base_uid(), base_uid() + 1), "another gid");
    let device = rustix::fs::stat("/dev/null")?;
    assert!(!scratch_is_sound(&device, device.st_uid, device.st_gid), "not a directory");
    let wide = rustix::fs::stat(environment.work.path())?;
    assert!(!scratch_is_sound(&wide, wide.st_uid, wide.st_gid), "another mode");
    Ok(())
}
