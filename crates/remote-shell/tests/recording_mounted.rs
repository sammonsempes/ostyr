#![cfg(target_os = "linux")]


mod common;


use common::types::TestResult;
use remote_shell::recording_files::{ask_mount, open_recording_dir, recordings_mounted, recordings_mounted_with};
use remote_shell::recording_files_model::{FilesError, RecordingDir};
use rustix::fs::{fstat, AtFlags, Statx, StatxAttributes};
use seccompiler::{apply_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule};
use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::thread;
use tempfile::TempDir;


const PRIVATE: u32 = 0o700;


const MOUNT_ROOT_OF_EVERY_HOST: &str = "/proc";


const FLAGS_ARGUMENT: u8 = 2;


const MASK_ARGUMENT: u8 = 3;


static HELD_IDENTITY: OnceLock<(u64, u64)> = OnceLock::new();


fn private_dir(parent: &Path, name: &str) -> io::Result<PathBuf> {
    let path = parent.join(name);
    fs::create_dir(&path)?;
    fs::set_permissions(&path, Permissions::from_mode(PRIVATE))?;
    Ok(path)
}


fn answer_of(handle: &File, known: StatxAttributes, set: StatxAttributes) -> io::Result<Statx> {
    let mut answer = ask_mount(handle)?;
    answer.stx_attributes_mask = known;
    answer.stx_attributes = set;
    Ok(answer)
}


fn known_and_set(handle: &File) -> io::Result<Statx> {
    answer_of(handle, StatxAttributes::MOUNT_ROOT, StatxAttributes::MOUNT_ROOT)
}


fn known_and_only_others_set(handle: &File) -> io::Result<Statx> {
    answer_of(
        handle,
        StatxAttributes::all(),
        StatxAttributes::all().difference(StatxAttributes::MOUNT_ROOT),
    )
}


fn old_kernel_with_the_bit_set(handle: &File) -> io::Result<Statx> {
    answer_of(
        handle,
        StatxAttributes::all().difference(StatxAttributes::MOUNT_ROOT),
        StatxAttributes::MOUNT_ROOT,
    )
}


fn old_kernel_with_no_bit(handle: &File) -> io::Result<Statx> {
    answer_of(handle, StatxAttributes::empty(), StatxAttributes::empty())
}


fn refused_by_the_kernel(_handle: &File) -> io::Result<Statx> {
    Err(ErrorKind::PermissionDenied.into())
}


/// Says mount root for the directory of the test and for no other handle.
fn root_only_for_the_held_directory(handle: &File) -> io::Result<Statx> {
    let stat = fstat(handle)?;
    if HELD_IDENTITY.get() == Some(&(stat.st_dev, stat.st_ino)) {
        known_and_set(handle)
    } else {
        old_kernel_with_no_bit(handle)
    }
}


#[test]
fn the_kernel_names_a_real_mount_root_and_no_ordinary_directory() -> TestResult {
    let root = TempDir::new()?;
    let on_a_mount = ask_mount(&File::open(MOUNT_ROOT_OF_EVERY_HOST)?)?;
    let ordinary = ask_mount(&File::open(root.path())?)?;
    assert!(on_a_mount.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT));
    assert!(on_a_mount.stx_attributes.contains(StatxAttributes::MOUNT_ROOT));
    assert!(!ordinary.stx_attributes.contains(StatxAttributes::MOUNT_ROOT));
    let dir = open_recording_dir(&private_dir(root.path(), "rec")?)?;
    assert_eq!(recordings_mounted(&dir), Ok(false));
    Ok(())
}


#[test]
fn only_a_known_and_set_attribute_is_a_mount_and_an_old_kernel_is_an_error() -> TestResult {
    let root = TempDir::new()?;
    let dir = open_recording_dir(&private_dir(root.path(), "rec")?)?;
    assert_eq!(recordings_mounted_with(known_and_set, &dir), Ok(true));
    assert_eq!(recordings_mounted_with(known_and_only_others_set, &dir), Ok(false));
    for old in [old_kernel_with_the_bit_set, old_kernel_with_no_bit] {
        assert_eq!(recordings_mounted_with(old, &dir), Err(FilesError::MountUnknown));
    }
    assert_eq!(
        recordings_mounted_with(refused_by_the_kernel, &dir),
        Err(FilesError::Mount(ErrorKind::PermissionDenied))
    );
    assert_eq!(
        FilesError::MountUnknown.to_string(),
        "the kernel does not say whether the recordings directory is a mount"
    );
    assert_eq!(
        FilesError::Mount(ErrorKind::PermissionDenied).to_string(),
        "the recordings directory cannot be asked for its mount: PermissionDenied"
    );
    Ok(())
}


#[test]
fn the_held_handle_is_asked_when_its_path_now_leads_to_a_mount_root() -> TestResult {
    let root = TempDir::new()?;
    let path = private_dir(root.path(), "rec")?;
    let metadata = fs::metadata(&path)?;
    HELD_IDENTITY
        .set((metadata.dev(), metadata.ino()))
        .map_err(|_taken| "identity set twice")?;
    let dir = open_recording_dir(&path)?;
    fs::rename(&path, root.path().join("moved"))?;
    symlink(MOUNT_ROOT_OF_EVERY_HOST, &path)?;
    assert_eq!(recordings_mounted_with(root_only_for_the_held_directory, &dir), Ok(true));
    assert_eq!(recordings_mounted(&dir), Ok(false));
    Ok(())
}


/// Refuses `statx` for the exact question alone: the empty path of the handle, no wait for a remote disk, no field wanted.
fn refuse_the_question() -> Result<BpfProgram, Box<dyn std::error::Error>> {
    let flags = u64::from((AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC).bits());
    let asked = [(FLAGS_ARGUMENT, flags), (MASK_ARGUMENT, 0)]
        .into_iter()
        .map(|(argument, value)| SeccompCondition::new(argument, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, value))
        .collect::<Result<Vec<_>, _>>()?;
    let rules = [(libc::SYS_statx, vec![SeccompRule::new(asked)?])].into_iter().collect();
    let refusal = SeccompAction::Errno(libc::ENOSPC.unsigned_abs());
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, refusal, std::env::consts::ARCH.try_into()?)?;
    Ok(filter.try_into()?)
}


fn mounted_under(program: &BpfProgram, dir: &RecordingDir) -> Option<Result<bool, FilesError>> {
    apply_filter(program).is_ok().then(|| recordings_mounted(dir))
}


#[test]
fn the_real_question_waits_for_no_remote_disk_and_its_refusal_keeps_its_cause() -> TestResult {
    let root = TempDir::new()?;
    let dir = open_recording_dir(&private_dir(root.path(), "rec")?)?;
    let program = refuse_the_question()?;
    let refused = thread::scope(|scope| scope.spawn(|| mounted_under(&program, &dir)).join()).map_err(|_panicked| "the thread panicked")?;
    assert_eq!(refused, Some(Err(FilesError::Mount(ErrorKind::StorageFull))));
    Ok(())
}
