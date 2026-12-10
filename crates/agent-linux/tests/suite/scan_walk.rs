use crate::support::ANCHOR;
use crate::types::{TestResult, WalkSeen};
use agent_linux::scan_walk::{
    default_limits, filesystem_magic, next_name, open_directory, open_regular, production_ops, scan_walk, split_root, stat_below, stat_handle, Bound,
    ScanFile, WalkError, WalkLimits, WalkOps, WalkReport, DIRECTORY_FLAGS, FILE_FLAGS, MAX_SCAN_BYTES, MAX_SCAN_DEPTH, MAX_SCAN_ENTRIES,
    MAX_SCAN_FILES, MAX_SCAN_FILE_BYTES, SCAN_TOTAL_SECONDS, STAT_FLAGS,
};
use parking_lot::Mutex;
use rustix::fs::{fstat, mknodat, AtFlags, Dir, FileType, Mode, OFlags, Stat, CWD};
use rustix::io::{fcntl_getfd, Errno, FdFlags};
use std::cell::Cell;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use tempfile::{tempdir, TempDir};


const HELLO: &[u8] = b"hello";


const ONE_BYTE: &[u8] = b"x";


const TREE_ENTRIES: u64 = 8;


const TREE_FILES: u64 = 3;


const TREE_BYTES: u64 = 11;


const TREE_SHARED: u64 = 2;


const TREE_LINKS: u64 = 2;


const TREE_OPEN: usize = 2;


const CHAIN_LENGTH: usize = 40;


const DEEPEST_FILE_LEVEL: usize = 32;


const OPEN_AT_DEPTH_LIMIT: usize = 33;


const WIDE_DIRECTORIES: usize = 1_000;


const WIDE_OPEN: usize = 7;


const SMALL_ENTRIES: u64 = 5;


const MANY_FILES: usize = 10;


const SMALL_FILES: u64 = 3;


const SMALL_BYTES: u64 = 25;


const TEN_BYTES: &[u8] = b"0123456789";


const TEN: u64 = 10;


const FIVE: u64 = 5;


const TWO: u64 = 2;


const THREE: u64 = 3;


const TEBIBYTE: u64 = 1_099_511_627_776;


const UNLISTED_MAGIC: u64 = 0x1234;


const FIFO_MODE: u32 = 0o600;


const FIFO_TYPE_BITS: u32 = 0o010_600;


const MARK_MASK: u32 = 0o777;


const MARK_MODE: u32 = 0o701;


const SHALLOW_DEPTH: usize = 2;


const SHALLOW_OPEN: usize = 3;


const DEFAULT_ENTRIES: u64 = 100_000;


const DEFAULT_FILES: u64 = 10_000;


const DEFAULT_BYTES: u64 = 4_294_967_296;


const DEFAULT_FILE_BYTES: u64 = 67_108_864;


const DEFAULT_SECONDS: u64 = 1_800;


const DEFAULT_DEPTH: usize = 32;


const STEP_BOUND_ENTRIES: u64 = 2;


fn root_of(directory: &TempDir) -> io::Result<PathBuf> {
    fs::canonicalize(directory.path())
}


fn touch(path: &Path, content: &[u8]) -> io::Result<()> {
    fs::write(path, content)
}


fn zero_clock() -> u64 {
    0
}


fn text_of(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}


fn walk_with(
    ops: &WalkOps,
    limits: &WalkLimits,
    root: &Path,
    protected: &[(u64, u64)],
    clock: &dyn Fn() -> u64,
) -> Result<(WalkReport, WalkSeen), WalkError> {
    let mut seen: WalkSeen = Vec::new();
    let report = scan_walk(ops, limits, root, protected, clock, &mut |file: ScanFile| {
        seen.push((file.path, file.size, file.shared));
    })?;
    seen.sort();
    Ok((report, seen))
}


fn walk(root: &Path) -> Result<(WalkReport, WalkSeen), WalkError> {
    walk_with(&production_ops(), &default_limits(), root, &[], &zero_clock)
}


fn identity_at(path: &Path) -> io::Result<(u64, u64)> {
    let found = fs::metadata(path)?;
    Ok((found.dev(), found.ino()))
}


fn starts(name: &CStr, prefix: &[u8]) -> bool {
    name.to_bytes().starts_with(prefix)
}


fn other_device_stat(directory: BorrowedFd<'_>, name: &CStr) -> Result<Stat, Errno> {
    let mut found = stat_below(directory, name)?;
    if starts(name, b"dev") {
        found.st_dev += 1;
    }
    Ok(found)
}


fn fault_stat(directory: BorrowedFd<'_>, name: &CStr) -> Result<Stat, Errno> {
    if starts(name, b"bads") {
        Err(Errno::IO)
    } else {
        stat_below(directory, name)
    }
}


fn fault_open_directory(directory: BorrowedFd<'_>, name: &CStr) -> Result<Dir, Errno> {
    if starts(name, b"badd") {
        Err(Errno::ACCESS)
    } else {
        open_directory(directory, name)
    }
}


fn fault_open_regular(directory: BorrowedFd<'_>, name: &CStr, noatime: bool) -> Result<OwnedFd, Errno> {
    if starts(name, b"badopen") {
        Err(Errno::IO)
    } else if starts(name, b"permfail") || (starts(name, b"perm") && noatime) {
        Err(Errno::PERM)
    } else {
        open_regular(directory, name, noatime)
    }
}


fn root_open_fails(directory: BorrowedFd<'_>, name: &CStr) -> Result<Dir, Errno> {
    if name.to_bytes() == b"/" {
        Err(Errno::IO)
    } else {
        open_directory(directory, name)
    }
}


fn regular_fails_stat(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let found = fstat(handle)?;
    if FileType::from_raw_mode(found.st_mode) == FileType::RegularFile {
        Err(Errno::IO)
    } else {
        Ok(found)
    }
}


fn regular_other_device(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if FileType::from_raw_mode(found.st_mode) == FileType::RegularFile {
        found.st_dev += 1;
    }
    Ok(found)
}


fn regular_looks_like_a_fifo(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if FileType::from_raw_mode(found.st_mode) == FileType::RegularFile {
        found.st_mode = FIFO_TYPE_BITS;
    }
    Ok(found)
}


fn regular_other_inode(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if FileType::from_raw_mode(found.st_mode) == FileType::RegularFile {
        found.st_ino += 1;
    }
    Ok(found)
}


fn directory_other_inode(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if FileType::from_raw_mode(found.st_mode) == FileType::Directory {
        found.st_ino += 1;
    }
    Ok(found)
}


fn marked_directory_fails_stat(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let found = fstat(handle)?;
    if FileType::from_raw_mode(found.st_mode) == FileType::Directory && found.st_mode & MARK_MASK == MARK_MODE {
        Err(Errno::IO)
    } else {
        Ok(found)
    }
}


fn empty_stream(_directory: &mut Dir) -> Option<Result<CString, Errno>> {
    None
}


#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn all_fail_stat(_handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    Err(Errno::IO)
}


fn unlisted_magic(_handle: BorrowedFd<'_>) -> Result<u64, Errno> {
    Ok(UNLISTED_MAGIC)
}


fn failing_magic(_handle: BorrowedFd<'_>) -> Result<u64, Errno> {
    Err(Errno::IO)
}


fn endless_dots(_directory: &mut Dir) -> Option<Result<CString, Errno>> {
    Some(Ok(CString::from(c".")))
}


fn failing_read(_directory: &mut Dir) -> Option<Result<CString, Errno>> {
    Some(Err(Errno::IO))
}


fn build_tree(root: &Path) -> TestResult {
    touch(&root.join("a"), HELLO)?;
    fs::create_dir(root.join("sub"))?;
    touch(&root.join("sub").join("b"), ONE_BYTE)?;
    fs::create_dir(root.join("emptydir"))?;
    symlink(root.join("a"), root.join("link_file"))?;
    symlink(root.join("sub"), root.join("link_dir"))?;
    mknodat(CWD, root.join("fifo"), FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    fs::hard_link(root.join("a"), root.join("hard"))?;
    Ok(())
}


#[test]
fn a_tree_is_walked_without_following_a_link_and_every_refusal_is_counted() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    build_tree(&root)?;
    let (report, seen) = walk(&root)?;
    let expected = vec![
        (text_of(&root.join("a")), FIVE, true),
        (text_of(&root.join("hard")), FIVE, true),
        (text_of(&root.join("sub").join("b")), 1, false),
    ];
    assert_eq!(seen, expected);
    assert_eq!(
        report,
        WalkReport {
            entries: TREE_ENTRIES,
            files: TREE_FILES,
            bytes: TREE_BYTES,
            offered: TREE_FILES,
            shared: TREE_SHARED,
            symlink_skipped: TREE_LINKS,
            not_regular: 1,
            max_open_directories: TREE_OPEN,
            ..WalkReport::default()
        }
    );
    Ok(())
}


#[test]
fn a_link_loop_is_skipped_and_never_entered() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("loop"))?;
    symlink(&root, root.join("loop").join("up"))?;
    symlink("self", root.join("self"))?;
    let (report, seen) = walk(&root)?;
    assert!(seen.is_empty());
    assert_eq!(report.symlink_skipped, TWO);
    assert_eq!(report.max_open_directories, TREE_OPEN);
    Ok(())
}


#[test]
fn a_directory_chain_past_the_depth_bound_is_skipped_with_at_most_33_handles() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let chain = (0..CHAIN_LENGTH).fold(root.clone(), |path, _| path.join("d"));
    fs::create_dir_all(&chain)?;
    let deepest = (0..DEEPEST_FILE_LEVEL).fold(root.clone(), |path, _| path.join("d"));
    touch(&deepest.join("f"), ONE_BYTE)?;
    let (report, seen) = walk(&root)?;
    assert_eq!(seen.len(), 1);
    assert_eq!(report.too_deep, 1);
    assert_eq!(report.max_open_directories, OPEN_AT_DEPTH_LIMIT);
    assert_eq!(MAX_SCAN_DEPTH, DEFAULT_DEPTH);
    Ok(())
}


#[test]
fn a_custom_depth_bound_skips_the_directory_below_it() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir_all(root.join("a").join("b").join("c"))?;
    let limits = WalkLimits {
        max_depth: SHALLOW_DEPTH,
        ..default_limits()
    };
    let (report, _seen) = walk_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
    assert_eq!(report.too_deep, 1);
    assert_eq!(report.max_open_directories, SHALLOW_OPEN);
    Ok(())
}


#[test]
fn a_thousand_directories_at_depth_five_never_hold_more_than_seven_handles() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let base = root.join("a").join("b").join("c").join("d").join("e");
    fs::create_dir_all(&base)?;
    (0..WIDE_DIRECTORIES).try_for_each(|i| -> io::Result<()> {
        let sub = base.join(format!("n{i}"));
        fs::create_dir(&sub)?;
        touch(&sub.join("f"), ONE_BYTE)
    })?;
    let (report, seen) = walk(&root)?;
    assert_eq!(seen.len(), WIDE_DIRECTORIES);
    assert_eq!(report.max_open_directories, WIDE_OPEN);
    assert!(report.max_open_directories <= OPEN_AT_DEPTH_LIMIT);
    Ok(())
}


#[test]
fn the_entry_bound_ends_the_walk_truncated_and_names_it() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    (0..MANY_FILES).try_for_each(|i| touch(&root.join(format!("f{i}")), ONE_BYTE))?;
    let limits = WalkLimits {
        max_entries: SMALL_ENTRIES,
        ..default_limits()
    };
    let (report, seen) = walk_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
    assert_eq!(report.truncated, Some(Bound::Entries));
    assert_eq!(report.entries, SMALL_ENTRIES + 1);
    assert_eq!(seen.len(), usize::try_from(SMALL_ENTRIES)?);
    assert_eq!(Bound::Entries.to_string(), "entries");
    Ok(())
}


#[test]
fn the_file_bound_ends_the_walk_truncated_and_names_it() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    (0..MANY_FILES).try_for_each(|i| touch(&root.join(format!("f{i}")), ONE_BYTE))?;
    let limits = WalkLimits {
        max_files: SMALL_FILES,
        ..default_limits()
    };
    let (report, seen) = walk_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
    assert_eq!(report.truncated, Some(Bound::Files));
    assert_eq!(seen.len(), usize::try_from(SMALL_FILES)?);
    assert_eq!(Bound::Files.to_string(), "files");
    Ok(())
}


#[test]
fn the_byte_bound_ends_the_walk_truncated_and_names_it() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    (0..MANY_FILES).try_for_each(|i| touch(&root.join(format!("f{i}")), TEN_BYTES))?;
    let limits = WalkLimits {
        max_bytes: SMALL_BYTES,
        ..default_limits()
    };
    let (report, seen) = walk_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
    assert_eq!(report.truncated, Some(Bound::Bytes));
    assert_eq!(seen.len(), usize::try_from(TWO)?);
    assert_eq!(report.bytes, TEN * TWO);
    assert_eq!(Bound::Bytes.to_string(), "bytes");
    Ok(())
}


#[test]
fn a_file_over_the_per_file_bound_is_too_large_and_never_offered() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("big"), TEN_BYTES)?;
    touch(&root.join("small"), ONE_BYTE)?;
    let limits = WalkLimits {
        max_file_bytes: FIVE,
        ..default_limits()
    };
    let (report, seen) = walk_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
    assert_eq!(report.too_large, 1);
    assert_eq!(report.truncated, None);
    assert_eq!(seen, vec![(text_of(&root.join("small")), 1, false)]);
    Ok(())
}


#[test]
fn a_sparse_terabyte_file_is_refused_from_its_fstat_with_the_default_limits() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    File::create(root.join("sparse"))?.set_len(TEBIBYTE)?;
    touch(&root.join("small"), ONE_BYTE)?;
    let (report, seen) = walk(&root)?;
    assert_eq!(report.too_large, 1);
    assert_eq!(report.bytes, 1);
    assert_eq!(seen.len(), 1);
    Ok(())
}


#[test]
fn the_default_limits_are_the_call() -> TestResult {
    let limits = default_limits();
    assert_eq!(limits.max_depth, DEFAULT_DEPTH);
    assert_eq!(limits.max_entries, DEFAULT_ENTRIES);
    assert_eq!(limits.max_files, DEFAULT_FILES);
    assert_eq!(limits.max_bytes, DEFAULT_BYTES);
    assert_eq!(limits.max_file_bytes, DEFAULT_FILE_BYTES);
    assert_eq!(limits.total_seconds, DEFAULT_SECONDS);
    assert_eq!(MAX_SCAN_ENTRIES, DEFAULT_ENTRIES);
    assert_eq!(MAX_SCAN_FILES, DEFAULT_FILES);
    assert_eq!(MAX_SCAN_BYTES, DEFAULT_BYTES);
    assert_eq!(MAX_SCAN_FILE_BYTES, DEFAULT_FILE_BYTES);
    assert_eq!(SCAN_TOTAL_SECONDS, DEFAULT_SECONDS);
    Ok(())
}


#[test]
fn the_total_time_bound_runs_on_the_injected_clock() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    (0..MANY_FILES).try_for_each(|i| touch(&root.join(format!("f{i}")), ONE_BYTE))?;
    let ticks = Cell::default();
    let clock = || {
        ticks.set(ticks.get() + 1);
        ticks.get()
    };
    let limits = WalkLimits {
        total_seconds: THREE,
        ..default_limits()
    };
    let (report, seen) = walk_with(&production_ops(), &limits, &root, &[], &clock)?;
    assert_eq!(report.truncated, Some(Bound::Seconds));
    assert!(seen.len() < MANY_FILES);
    assert_eq!(Bound::Seconds.to_string(), "seconds");
    Ok(())
}


#[test]
fn a_stream_of_dots_cannot_outrun_the_step_cap() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let ops = WalkOps {
        next_name: endless_dots,
        ..production_ops()
    };
    let limits = WalkLimits {
        max_entries: STEP_BOUND_ENTRIES,
        ..default_limits()
    };
    let (report, seen) = walk_with(&ops, &limits, &root, &[], &zero_clock)?;
    assert!(seen.is_empty());
    assert_eq!(report.entries, 0);
    assert_eq!(report.truncated, Some(Bound::Entries));
    Ok(())
}


#[test]
fn a_failed_directory_read_is_counted_and_the_directory_left() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let ops = WalkOps {
        next_name: failing_read,
        ..production_ops()
    };
    let (report, _seen) = walk_with(&ops, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(report.unreadable, 1);
    Ok(())
}


#[test]
fn an_entry_that_fails_in_a_system_call_is_counted_alone_and_the_rest_is_walked() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("good"), ONE_BYTE)?;
    touch(&root.join("perm"), ONE_BYTE)?;
    touch(&root.join("permfail"), ONE_BYTE)?;
    touch(&root.join("badopen"), ONE_BYTE)?;
    touch(&root.join("bads"), ONE_BYTE)?;
    fs::create_dir(root.join("baddir"))?;
    let ops = WalkOps {
        stat_below: fault_stat,
        open_directory: fault_open_directory,
        open_regular: fault_open_regular,
        ..production_ops()
    };
    let (report, seen) = walk_with(&ops, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(report.unreadable, TREE_ENTRIES / TWO);
    assert_eq!(seen.len(), usize::try_from(TWO)?);
    Ok(())
}


#[test]
fn a_handle_that_fails_its_fstat_a_changed_device_or_a_swapped_directory_is_refused_alone() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("file"), ONE_BYTE)?;
    fs::create_dir(root.join("sub"))?;
    let failing = WalkOps {
        stat_handle: regular_fails_stat,
        ..production_ops()
    };
    let (failed, _) = walk_with(&failing, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(failed.unreadable, 1);
    let moved = WalkOps {
        stat_handle: regular_other_device,
        ..production_ops()
    };
    let (changed, seen) = walk_with(&moved, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(changed.not_regular, 1);
    assert!(seen.is_empty());
    let fifo = WalkOps {
        stat_handle: regular_looks_like_a_fifo,
        ..production_ops()
    };
    let (typed, none) = walk_with(&fifo, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(typed.not_regular, 1);
    assert!(none.is_empty());
    let renumbered = WalkOps {
        stat_handle: regular_other_inode,
        ..production_ops()
    };
    let (other, nothing) = walk_with(&renumbered, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(other.not_regular, 1);
    assert!(nothing.is_empty());
    let swapped = WalkOps {
        stat_handle: directory_other_inode,
        ..production_ops()
    };
    let (replaced, _) = walk_with(&swapped, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(replaced.unreadable, 1);
    Ok(())
}


#[test]
fn an_entry_on_another_device_is_never_opened() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("devdir"))?;
    touch(&root.join("devdir").join("inside"), ONE_BYTE)?;
    touch(&root.join("devfile"), ONE_BYTE)?;
    touch(&root.join("same"), ONE_BYTE)?;
    let ops = WalkOps {
        stat_below: other_device_stat,
        ..production_ops()
    };
    let (report, seen) = walk_with(&ops, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(report.other_filesystem, TWO);
    assert_eq!(seen, vec![(text_of(&root.join("same")), 1, false)]);
    Ok(())
}


#[test]
fn a_protected_directory_is_skipped_and_so_is_a_protected_root_or_ancestor() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir_all(root.join("vault").join("deep"))?;
    touch(&root.join("vault").join("deep").join("secret"), ONE_BYTE)?;
    touch(&root.join("open"), ONE_BYTE)?;
    let vault = identity_at(&root.join("vault"))?;
    let (skipped, seen) = walk_with(&production_ops(), &default_limits(), &root, &[vault], &zero_clock)?;
    assert_eq!(skipped.protected_skipped, 1);
    assert_eq!(seen, vec![(text_of(&root.join("open")), 1, false)]);
    let whole = identity_at(&root)?;
    let (at_root, none) = walk_with(&production_ops(), &default_limits(), &root, &[whole], &zero_clock)?;
    assert_eq!(at_root.protected_skipped, 1);
    assert!(none.is_empty());
    let (below, empty) = walk_with(&production_ops(), &default_limits(), &root.join("vault"), &[whole], &zero_clock)?;
    assert_eq!(below.protected_skipped, 1);
    assert!(empty.is_empty());
    let (file, nothing) = walk_with(&production_ops(), &default_limits(), &root.join("open"), &[whole], &zero_clock)?;
    assert_eq!(file.protected_skipped, 1);
    assert!(nothing.is_empty());
    Ok(())
}


#[test]
fn a_single_file_root_is_offered_and_marked_shared_when_linked() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("one"), HELLO)?;
    let (report, seen) = walk(&root.join("one"))?;
    assert_eq!(seen, vec![(text_of(&root.join("one")), FIVE, false)]);
    assert_eq!(report.offered, 1);
    fs::hard_link(root.join("one"), root.join("two"))?;
    let (_, linked) = walk(&root.join("two"))?;
    assert!(linked.iter().all(|(_path, _size, shared)| *shared));
    Ok(())
}


#[test]
fn a_single_file_root_on_another_device_or_failing_open_is_counted() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("devfile"), ONE_BYTE)?;
    touch(&root.join("badopen"), ONE_BYTE)?;
    let ops = WalkOps {
        stat_below: other_device_stat,
        open_regular: fault_open_regular,
        ..production_ops()
    };
    let (report, seen) = walk_with(&ops, &default_limits(), &root.join("devfile"), &[], &zero_clock)?;
    assert_eq!(report.other_filesystem, 1);
    assert!(seen.is_empty());
    let (failed, none) = walk_with(&ops, &default_limits(), &root.join("badopen"), &[], &zero_clock)?;
    assert_eq!(failed.unreadable, 1);
    assert!(none.is_empty());
    Ok(())
}


#[test]
fn the_scan_root_is_refused_by_name_for_a_link_a_file_in_the_path_or_a_fifo() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("real"))?;
    touch(&root.join("real").join("inner"), ONE_BYTE)?;
    touch(&root.join("plain"), ONE_BYTE)?;
    symlink(root.join("real"), root.join("link"))?;
    mknodat(CWD, root.join("fifo"), FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    assert!(matches!(walk(&root.join("link")), Err(WalkError::PathHasSymlink)));
    assert!(matches!(walk(&root.join("link").join("inner")), Err(WalkError::PathHasSymlink)));
    assert!(matches!(walk(&root.join("plain").join("x")), Err(WalkError::NotDirectory)));
    assert!(matches!(walk(&root.join("fifo")), Err(WalkError::NotRegular)));
    assert!(matches!(walk(Path::new("relative")), Err(WalkError::InvalidPath)));
    assert!(matches!(walk(&root.join("real").join("..").join("real")), Err(WalkError::InvalidPath)));
    assert!(matches!(walk(Path::new(OsStr::from_bytes(b"/a\0b"))), Err(WalkError::InvalidPath)));
    Ok(())
}


#[test]
fn a_pseudo_filesystem_root_is_refused_by_its_magic_before_anything_below_is_opened() -> TestResult {
    let refused = walk(Path::new("/proc"));
    assert!(matches!(refused, Err(WalkError::UnsupportedFilesystem { .. })));
    let below = walk(Path::new("/proc/self"));
    assert!(matches!(below, Err(WalkError::UnsupportedFilesystem { .. })));
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let ops = WalkOps {
        filesystem_magic: unlisted_magic,
        ..production_ops()
    };
    let error = walk_with(&ops, &default_limits(), &root, &[], &zero_clock).err().ok_or("accepted")?;
    assert_eq!(error.to_string(), "unsupported_filesystem 0x1234");
    Ok(())
}


#[test]
fn a_failing_call_on_the_scan_root_is_an_io_error_naming_nothing_of_the_content() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("bads"))?;
    touch(&root.join("bads").join("file"), ONE_BYTE)?;
    let cases = [
        WalkOps {
            filesystem_magic: failing_magic,
            ..production_ops()
        },
        WalkOps {
            stat_handle: all_fail_stat,
            ..production_ops()
        },
        WalkOps {
            open_directory: root_open_fails,
            ..production_ops()
        },
        WalkOps {
            stat_below: fault_stat,
            ..production_ops()
        },
    ];
    let targets = [root.clone(), root.clone(), root.clone(), root.join("bads")];
    cases.iter().zip(targets.iter()).try_for_each(|(ops, target)| -> TestResult {
        let error = walk_with(ops, &default_limits(), target, &[], &zero_clock).err().ok_or("accepted")?;
        assert!(matches!(error, WalkError::Io(Errno::IO)));
        assert_eq!(error.to_string(), "scan walk failed");
        Ok(())
    })?;
    let stat_case = cases.get(THREE as usize).ok_or("missing case")?;
    let inner = walk_with(stat_case, &default_limits(), &root.join("bads").join("file"), &[], &zero_clock);
    assert!(matches!(inner, Err(WalkError::Io(Errno::IO))));
    Ok(())
}


#[test]
fn the_error_words_are_the_audit_words() -> TestResult {
    assert_eq!(WalkError::PathHasSymlink.to_string(), "path_has_symlink");
    assert_eq!(WalkError::NotDirectory.to_string(), "not_a_directory");
    assert_eq!(WalkError::NotRegular.to_string(), "not_regular");
    assert_eq!(WalkError::Protected.to_string(), "protected_path");
    assert_eq!(WalkError::InvalidPath.to_string(), "the scan path is not an absolute plain path");
    Ok(())
}


#[test]
fn a_name_with_a_newline_an_escape_and_invalid_utf8_is_offered_as_exact_bytes() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let name = OsStr::from_bytes(b"a\xff\n\x1b[31m");
    touch(&root.join(name), ONE_BYTE)?;
    let (_, seen) = walk(&root)?;
    let mut expected = text_of(&root);
    expected.push(b'/');
    expected.extend_from_slice(name.as_bytes());
    assert_eq!(seen, vec![(expected, 1, false)]);
    Ok(())
}


#[test]
fn the_root_path_is_split_into_plain_components() -> TestResult {
    let (names, text) = split_root(Path::new("/a//b/./c/"))?;
    assert_eq!(names.len(), usize::try_from(THREE)?);
    assert_eq!(text, b"/a/b/c".to_vec());
    let (none, empty) = split_root(Path::new("/"))?;
    assert!(none.is_empty());
    assert!(empty.is_empty());
    Ok(())
}


#[test]
fn every_handle_is_close_on_exec_and_never_follows_a_link() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("file"), ONE_BYTE)?;
    fs::create_dir(root.join("sub"))?;
    symlink(root.join("file"), root.join("link"))?;
    symlink(root.join("sub"), root.join("dirlink"))?;
    let parent = File::open(&root)?;
    let regular = open_regular(parent.as_fd(), c"file", true)?;
    assert!(fcntl_getfd(&regular)?.contains(FdFlags::CLOEXEC));
    let opened = open_directory(parent.as_fd(), c"sub")?;
    assert!(fcntl_getfd(opened.fd()?)?.contains(FdFlags::CLOEXEC));
    assert!(matches!(open_regular(parent.as_fd(), c"link", false), Err(Errno::LOOP)));
    assert!(open_directory(parent.as_fd(), c"dirlink").is_err());
    let link = stat_below(parent.as_fd(), c"link")?;
    assert_eq!(FileType::from_raw_mode(link.st_mode), FileType::Symlink);
    assert!(STAT_FLAGS.contains(AtFlags::NO_AUTOMOUNT));
    assert!(STAT_FLAGS.contains(AtFlags::SYMLINK_NOFOLLOW));
    assert!(DIRECTORY_FLAGS.contains(OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY));
    assert!(FILE_FLAGS.contains(OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY));
    let mut handles: Vec<bool> = Vec::new();
    scan_walk(&production_ops(), &default_limits(), &root, &[], &zero_clock, &mut |file: ScanFile| {
        handles.push(fcntl_getfd(file.handle.as_fd()).is_ok_and(|flags| flags.contains(FdFlags::CLOEXEC)));
    })?;
    assert_eq!(handles, vec![true]);
    Ok(())
}


#[test]
fn the_production_calls_read_back_what_they_wrote() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let parent = File::open(&root)?;
    let found = stat_handle(parent.as_fd())?;
    assert_eq!(FileType::from_raw_mode(found.st_mode), FileType::Directory);
    assert_ne!(filesystem_magic(parent.as_fd())?, 0);
    touch(&root.join("one"), ONE_BYTE)?;
    let mut stream = open_directory(parent.as_fd(), c".")?;
    let names = (0..THREE * TWO)
        .filter_map(|_| next_name(&mut stream))
        .collect::<Result<Vec<CString>, Errno>>()?;
    assert!(names.iter().any(|name| name.to_bytes() == b"one"));
    Ok(())
}


#[test]
fn the_filesystem_root_is_walked_from_slash_and_an_empty_stream_ends_it() -> TestResult {
    let ops = WalkOps {
        next_name: empty_stream,
        ..production_ops()
    };
    let (report, seen) = walk_with(&ops, &default_limits(), Path::new("/"), &[], &zero_clock)?;
    assert_eq!(
        report,
        WalkReport {
            max_open_directories: 1,
            ..WalkReport::default()
        }
    );
    assert!(seen.is_empty());
    Ok(())
}


#[test]
fn a_component_or_leaf_directory_that_cannot_be_opened_is_an_io_error() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir_all(root.join("badd").join("inner"))?;
    let ops = WalkOps {
        open_directory: fault_open_directory,
        ..production_ops()
    };
    let component = walk_with(&ops, &default_limits(), &root.join("badd").join("inner"), &[], &zero_clock);
    assert!(matches!(component, Err(WalkError::Io(Errno::ACCESS))));
    let leaf = walk_with(&ops, &default_limits(), &root.join("badd"), &[], &zero_clock);
    assert!(matches!(leaf, Err(WalkError::Io(Errno::ACCESS))));
    Ok(())
}


#[test]
fn a_subdirectory_whose_handle_cannot_be_judged_is_counted_unreadable_and_skipped() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("marked"))?;
    touch(&root.join("marked").join("hidden"), ONE_BYTE)?;
    fs::set_permissions(root.join("marked"), fs::Permissions::from_mode(MARK_MODE))?;
    let ops = WalkOps {
        stat_handle: marked_directory_fails_stat,
        ..production_ops()
    };
    let (report, seen) = walk_with(&ops, &default_limits(), &root, &[], &zero_clock)?;
    assert_eq!(report.unreadable, 1);
    assert!(seen.is_empty());
    Ok(())
}


#[test]
fn an_unreadable_entry_is_logged_by_errno_only() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("bads secret name"), ONE_BYTE)?;
    let capture = Capture::default();
    let writer = capture.clone();
    LazyLock::force(&ANCHOR);
    let log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let ops = WalkOps {
        stat_below: fault_stat,
        ..production_ops()
    };
    walk_with(&ops, &default_limits(), &root, &[], &zero_clock)?;
    drop(log);
    let text = String::from_utf8_lossy(&capture.0.lock()).into_owned();
    assert!(text.contains("an entry was unreadable"));
    assert!(!text.contains("secret"));
    Ok(())
}
