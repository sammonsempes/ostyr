#![cfg(target_os = "linux")]

use ebpf_probes::decoy::MAX_DECOYS;
use ebpf_probes::decoy_fs::{
    keys_of, real_read, real_statfs, reason_word, resolve_all, resolve_one, walk_decoy, DecoyError, Host, MAX_MOUNTINFO_BYTES, OVERLAYFS_MAGIC,
    PATH_FLAGS, REAL_HOST,
};
use ebpf_probes::object::{real_open, Meta, ObjectError};
use ebpf_probes::types::{Opened, ReadFn};
use rustix::fs::{FileType, OFlags};
use rustix::io::Errno;
use std::error::Error;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;


const SECOND_DEPTH: usize = 2;


const LAST_WORD: usize = 3;


const SOME_INDEX: usize = 3;


const TEST_MAJOR: u32 = 253;


const KERNEL_MINOR_SHIFT: u32 = 20;


const TEST_MINOR: u32 = 2;


const SOME_ERRNO: i32 = 5;


const CASES: usize = 5;


const PROC_MAGIC: i64 = 0x9fa0;


const TARGET: &str = "/etc/passwd";


const DIRECTORY_MODE: u32 = 0o040_755;


const FILE_MODE: u32 = 0o100_644;


const SOME_USER: u32 = 1000;


const FDINFO_TEXT: &[u8] = b"pos:\t0\nflags:\t010000000\nmnt_id:\t77\nino:\t5\n";


const MOUNTINFO_TEXT: &[u8] = b"77 1 253:2 / / rw - ext4 /dev/vda1 rw\n";


const WRONG_PATH_FLAGS: OFlags = OFlags::PATH.union(OFlags::CLOEXEC);


fn root_directories(meta: Meta) -> Meta {
    Meta {
        mode: DIRECTORY_MODE,
        uid: 0,
        ..meta
    }
}


fn open_with_last(parent: BorrowedFd<'_>, name: &OsStr, flags: OFlags, last: fn(Meta) -> Meta) -> Result<Opened, Errno> {
    real_open(parent, name, flags).map(|(handle, meta)| {
        (
            handle,
            if flags.contains(OFlags::PATH) {
                last(meta)
            } else {
                root_directories(meta)
            },
        )
    })
}


fn plain_last(meta: Meta) -> Meta {
    meta
}


fn user_last(meta: Meta) -> Meta {
    Meta {
        uid: SOME_USER,
        mode: FILE_MODE,
        ..meta
    }
}


fn open_exact_flags(parent: BorrowedFd<'_>, name: &OsStr, flags: OFlags) -> Result<Opened, Errno> {
    let expected = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    if flags.contains(OFlags::PATH) && flags != expected {
        Err(Errno::INVAL)
    } else {
        open_with_last(parent, name, flags, plain_last)
    }
}


fn open_user_owned(parent: BorrowedFd<'_>, name: &OsStr, flags: OFlags) -> Result<Opened, Errno> {
    open_with_last(parent, name, flags, user_last)
}


fn open_directory_last(parent: BorrowedFd<'_>, name: &OsStr, flags: OFlags) -> Result<Opened, Errno> {
    open_with_last(parent, name, flags, root_directories)
}


fn open_missing(parent: BorrowedFd<'_>, name: &OsStr, flags: OFlags) -> Result<Opened, Errno> {
    if flags.contains(OFlags::PATH) {
        Err(Errno::NOENT)
    } else {
        real_open(parent, name, flags)
    }
}


fn statfs_overlay(_handle: BorrowedFd<'_>) -> Result<i64, Errno> {
    Ok(OVERLAYFS_MAGIC)
}


fn statfs_refused(_handle: BorrowedFd<'_>) -> Result<i64, Errno> {
    Err(Errno::IO)
}


fn read_fake(path: &str, _max: u64) -> io::Result<Vec<u8>> {
    if path.starts_with("/proc/self/fdinfo/") {
        Ok(FDINFO_TEXT.to_vec())
    } else {
        Ok(MOUNTINFO_TEXT.to_vec())
    }
}


fn read_without_mount_id(path: &str, max: u64) -> io::Result<Vec<u8>> {
    if path.starts_with("/proc/self/fdinfo/") {
        Ok(b"pos:\t0\n".to_vec())
    } else {
        read_fake(path, max)
    }
}


fn read_failing_fdinfo(path: &str, max: u64) -> io::Result<Vec<u8>> {
    if path.starts_with("/proc/self/fdinfo/") {
        Err(io::Error::from(io::ErrorKind::NotFound))
    } else {
        read_fake(path, max)
    }
}


fn read_failing_mountinfo(path: &str, max: u64) -> io::Result<Vec<u8>> {
    if path.starts_with("/proc/self/fdinfo/") {
        read_fake(path, max)
    } else {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}


fn read_other_mount(path: &str, max: u64) -> io::Result<Vec<u8>> {
    if path.starts_with("/proc/self/fdinfo/") {
        read_fake(path, max)
    } else {
        Ok(b"78 1 253:2 / / rw - ext4 /dev/vda1 rw\n".to_vec())
    }
}


fn read_huge_device(path: &str, max: u64) -> io::Result<Vec<u8>> {
    if path.starts_with("/proc/self/fdinfo/") {
        read_fake(path, max)
    } else {
        Ok(b"77 1 5000:2 / / rw - ext4 /dev/vda1 rw\n".to_vec())
    }
}


const fn host(open: ebpf_probes::types::OpenFn) -> Host {
    Host {
        open,
        statfs: statfs_proc,
        read: read_fake,
    }
}


fn statfs_proc(_handle: BorrowedFd<'_>) -> Result<i64, Errno> {
    Ok(PROC_MAGIC)
}


fn fresh_directory(directory: &Path) -> io::Result<()> {
    if directory.exists() {
        fs::remove_dir_all(directory)?;
    }
    fs::create_dir_all(directory)
}


#[test]
fn a_decoy_resolves_to_the_kernel_device_encoding_and_the_inode_of_the_very_handle() -> Result<(), Box<dyn Error>> {
    let file = resolve_one(SOME_INDEX, TARGET, &host(open_exact_flags))?;
    let expected_device = (TEST_MAJOR << KERNEL_MINOR_SHIFT) | TEST_MINOR;
    assert_eq!(
        (file.index, file.key),
        (SOME_INDEX, [expected_device, u32::try_from(fs::metadata(TARGET)?.ino())?, 0, 0])
    );
    assert_eq!(rustix::fs::fstat(&file.handle)?.st_ino, fs::metadata(TARGET)?.ino());
    Ok(())
}


#[test]
fn the_last_name_is_opened_o_path_nofollow_and_the_flags_are_exactly_those() -> Result<(), Box<dyn Error>> {
    assert_eq!(PATH_FLAGS, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC);
    assert!(resolve_one(0, TARGET, &host(open_exact_flags)).is_ok());
    let wrong = Host {
        open: |parent, name, flags| open_exact_flags(parent, name, if flags == PATH_FLAGS { WRONG_PATH_FLAGS } else { flags }),
        ..host(open_exact_flags)
    };
    assert_eq!(
        resolve_one(0, TARGET, &wrong).err(),
        Some(DecoyError::Walk(ObjectError::Open {
            depth: SECOND_DEPTH,
            errno: Errno::INVAL.raw_os_error()
        }))
    );
    Ok(())
}


#[test]
fn a_symlink_as_the_last_name_is_judged_as_the_link_and_refused() -> Result<(), Box<dyn Error>> {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("decoy-link-{}", std::process::id()));
    fresh_directory(&directory)?;
    let link = directory.join("credentials");
    std::os::unix::fs::symlink(TARGET, &link)?;
    let text = link.to_str().ok_or("path")?;
    let refused = resolve_one(0, text, &host(open_directory_last_real));
    assert_eq!(refused.err(), Some(DecoyError::NotRegular));
    Ok(())
}


fn open_directory_last_real(parent: BorrowedFd<'_>, name: &OsStr, flags: OFlags) -> Result<Opened, Errno> {
    real_open(parent, name, flags).map(|(handle, meta)| {
        if flags.contains(OFlags::PATH) {
            (handle, meta)
        } else {
            (handle, root_directories(meta))
        }
    })
}


#[test]
fn a_directory_a_non_root_owner_a_missing_name_and_a_bad_grammar_are_each_refused_by_name() -> Result<(), Box<dyn Error>> {
    assert_eq!(resolve_one(0, "/etc", &host(open_directory_last)).err(), Some(DecoyError::NotRegular));
    assert_eq!(resolve_one(0, TARGET, &host(open_user_owned)).err(), Some(DecoyError::NotRoot));
    let missing = resolve_one(0, "/etc/nonexistent", &host(open_missing)).err();
    assert_eq!(missing.as_ref().map(reason_word), Some("missing"));
    ["relative", "/a/../b", "/a b", ""].iter().try_for_each(|path| {
        assert_eq!(resolve_one(0, path, &REAL_HOST).err(), Some(DecoyError::Grammar), "{path:?}");
        Ok::<(), Box<dyn Error>>(())
    })?;
    Ok(())
}


#[test]
fn a_symlinked_ancestor_and_an_unsafe_ancestor_are_refused_through_the_exec_object_walk() -> Result<(), Box<dyn Error>> {
    let through_link = walk_decoy(Path::new("/proc/self/exe"), real_open);
    assert!(matches!(through_link.err(), Some(DecoyError::Walk(ObjectError::NotDirectory { .. }))));
    let tmp = walk_decoy(Path::new("/tmp/x"), real_open);
    assert!(matches!(
        tmp.err(),
        Some(DecoyError::Walk(ObjectError::AncestorWritable { .. } | ObjectError::Open { .. }))
    ));
    Ok(())
}


#[test]
fn an_overlay_a_failed_statfs_and_each_failed_mount_lookup_are_refused_by_name() -> Result<(), Box<dyn Error>> {
    let overlay = Host {
        statfs: statfs_overlay,
        ..host(open_exact_flags)
    };
    assert_eq!(resolve_one(0, TARGET, &overlay).err(), Some(DecoyError::Overlay));
    let refused = Host {
        statfs: statfs_refused,
        ..host(open_exact_flags)
    };
    assert_eq!(
        resolve_one(0, TARGET, &refused).err(),
        Some(DecoyError::Statfs {
            errno: Errno::IO.raw_os_error()
        })
    );
    let cases: [(ReadFn, DecoyError); CASES] = [
        (read_without_mount_id, DecoyError::MountId),
        (read_failing_fdinfo, DecoyError::MountId),
        (read_failing_mountinfo, DecoyError::MountInfo),
        (read_other_mount, DecoyError::MountInfo),
        (read_huge_device, DecoyError::Device),
    ];
    cases.iter().try_for_each(|(read, expected)| {
        let broken = Host {
            read: *read,
            ..host(open_exact_flags)
        };
        assert_eq!(resolve_one(0, TARGET, &broken).err(), Some(*expected));
        Ok::<(), Box<dyn Error>>(())
    })?;
    Ok(())
}


#[test]
fn the_real_host_resolves_a_root_owned_file_and_reads_its_own_mount() -> Result<(), Box<dyn Error>> {
    let file = resolve_one(0, TARGET, &REAL_HOST)?;
    assert_eq!(file.key.get(1).copied(), Some(u32::try_from(fs::metadata(TARGET)?.ino())?));
    assert_eq!(file.key.get(LAST_WORD).copied(), Some(0));
    Ok(())
}


#[test]
fn a_snapshot_over_the_cap_is_refused_whole_and_exactly_the_cap_is_accepted() -> Result<(), Box<dyn Error>> {
    let at_cap = vec![TARGET.to_owned(); MAX_DECOYS];
    let set = resolve_all(&at_cap, &host(open_exact_flags))?;
    assert_eq!((set.files.len(), set.duplicates), (1, MAX_DECOYS - 1));
    let over = vec![TARGET.to_owned(); MAX_DECOYS + 1];
    assert_eq!(resolve_all(&over, &host(open_exact_flags)).err(), Some(DecoyError::TooMany));
    Ok(())
}


#[test]
fn a_refused_entry_is_skipped_with_its_index_and_the_others_load_and_a_hardlink_counts_once() -> Result<(), Box<dyn Error>> {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("decoy-hard-{}", std::process::id()));
    fresh_directory(&directory)?;
    let (first, second) = (directory.join("one"), directory.join("two"));
    fs::write(&first, b"x")?;
    fs::hard_link(&first, &second)?;
    let paths = vec![
        TARGET.to_owned(),
        "/nonexistent/x".to_owned(),
        first.to_str().ok_or("path")?.to_owned(),
        "relative".to_owned(),
        second.to_str().ok_or("path")?.to_owned(),
    ];
    let set = resolve_all(
        &paths,
        &Host {
            open: open_directory_last_real,
            ..host(open_exact_flags)
        },
    )?;
    let indexes: Vec<usize> = set.files.iter().map(|file| file.index).collect();
    let refused: Vec<(usize, &str)> = set.refused.iter().map(|(index, error)| (*index, reason_word(error))).collect();
    assert_eq!(indexes, [0, SECOND_DEPTH]);
    assert_eq!(refused, [(1, "missing"), (SOME_INDEX, "grammar")]);
    assert_eq!(set.duplicates, 1);
    assert_eq!(keys_of(&set).len(), SECOND_DEPTH);
    Ok(())
}


#[test]
fn every_refusal_has_a_fixed_word_and_text_that_holds_no_path() -> Result<(), Box<dyn Error>> {
    let walk = DecoyError::from(ObjectError::PathNotAbsolute);
    let all = [
        (DecoyError::TooMany, "too_many"),
        (DecoyError::Grammar, "grammar"),
        (walk, "walk"),
        (
            DecoyError::Walk(ObjectError::Open {
                depth: 1,
                errno: Errno::NOENT.raw_os_error(),
            }),
            "missing",
        ),
        (
            DecoyError::Walk(ObjectError::Open {
                depth: 1,
                errno: Errno::ACCESS.raw_os_error(),
            }),
            "walk",
        ),
        (DecoyError::NotRegular, "not_regular"),
        (DecoyError::NotRoot, "not_root"),
        (DecoyError::Overlay, "overlay"),
        (DecoyError::Statfs { errno: SOME_ERRNO }, "statfs"),
        (DecoyError::MountId, "mount_id"),
        (DecoyError::MountInfo, "mount_info"),
        (DecoyError::Device, "device"),
    ];
    all.iter().for_each(|(error, word)| {
        assert_eq!(reason_word(error), *word);
        assert!(!error.to_string().is_empty());
    });
    assert!(std::error::Error::source(&DecoyError::Overlay).is_none());
    Ok(())
}


#[test]
fn the_real_helpers_read_bounded_text_and_a_filesystem_magic() -> Result<(), Box<dyn Error>> {
    assert!(real_read("/proc/self/mountinfo", MAX_MOUNTINFO_BYTES).is_ok());
    assert_eq!(real_read(TARGET, 1).err().map(|error| error.kind()), Some(io::ErrorKind::InvalidData));
    assert_eq!(
        real_read("/nonexistent/x", 1).err().map(|error| error.kind()),
        Some(io::ErrorKind::NotFound)
    );
    let proc_directory = File::open("/proc")?;
    assert_eq!(real_statfs(proc_directory.as_fd())?, PROC_MAGIC);
    assert_eq!(FileType::from_raw_mode(DIRECTORY_MODE), FileType::Directory);
    Ok(())
}
