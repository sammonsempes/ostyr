use crate::support::ANCHOR;
use crate::types::{TestResult, WalkSeen, Walked};
use agent_linux::quarantine::{fault, Fault, WORD_UNSUPPORTED_FS};
use agent_linux::scan_walk::{
    default_limits, next_name, open_directory, open_regular, pin_below, production_ops, scan_walk, split_root, stat_handle, Bound, ScanFile,
    WalkError, WalkLimits, WalkOps, WalkReport, BELOW_RESOLVE, DIRECTORY_FLAGS, FILE_FLAGS, MAX_SCAN_BYTES, MAX_SCAN_DEPTH, MAX_SCAN_ENTRIES,
    MAX_SCAN_FILES, MAX_SCAN_FILE_BYTES, PIN_FLAGS, SCAN_TOTAL_SECONDS,
};
use parking_lot::Mutex;
use rustix::fs::{fcntl_getfl, fstat, mknodat, openat, renameat, Dir, FileType, Mode, OFlags, ResolveFlags, Stat, CWD};
use rustix::io::{fcntl_getfd, Errno, FdFlags};
use std::cell::Cell;
use std::error::Error;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use tempfile::{tempdir, TempDir};


const DOTS_HANG_GUARD_SECONDS: u64 = 120;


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


const GROWN_BY: i64 = 7;


const HUGE_SIZE: i64 = 1_099_511_627_776;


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


const READ_ATTEMPTS: u64 = 6;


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


fn scan_with(ops: &WalkOps, limits: &WalkLimits, root: &Path, protected: &[(u64, u64)], clock: &dyn Fn() -> u64) -> Walked {
    let mut seen: WalkSeen = Vec::new();
    let report = scan_walk(ops, limits, root, protected, clock, &mut |file: ScanFile| {
        seen.push((file.path, file.size, file.shared));
    })?;
    seen.sort();
    Ok((report, seen))
}


fn scan_root(root: &Path) -> Walked {
    scan_with(&production_ops(), &default_limits(), root, &[], &zero_clock)
}


fn scan_ops(ops: &WalkOps, root: &Path) -> Walked {
    scan_with(ops, &default_limits(), root, &[], &zero_clock)
}


fn word_of(result: Walked) -> Result<String, Box<dyn Error>> {
    match result {
        Err(WalkError::Refused(refused)) => Ok(refused.word.to_owned()),
        Err(WalkError::InvalidPath) => Ok("invalid".to_owned()),
        Ok(_) => Err("the walk was accepted".into()),
    }
}


fn identity_at(path: &Path) -> io::Result<(u64, u64)> {
    let found = fs::metadata(path)?;
    Ok((found.dev(), found.ino()))
}


fn starts(name: &CStr, prefix: &[u8]) -> bool {
    name.to_bytes().starts_with(prefix)
}


fn is_pin(handle: BorrowedFd<'_>) -> bool {
    fcntl_getfl(handle).is_ok_and(|flags| flags.contains(OFlags::PATH))
}


fn kind_of(found: &Stat) -> FileType {
    FileType::from_raw_mode(found.st_mode)
}


fn pin_fault(directory: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    if starts(name, b"bads") {
        Err(Errno::IO)
    } else {
        pin_below(directory, name)
    }
}


fn pin_mount(directory: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    if starts(name, b"mnt") {
        Err(Errno::XDEV)
    } else {
        pin_below(directory, name)
    }
}


fn pin_loop(directory: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    if starts(name, b"lnk") {
        Err(Errno::LOOP)
    } else {
        pin_below(directory, name)
    }
}


fn pin_without_openat2(directory: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    if starts(name, b"nos") {
        Err(Errno::NOSYS)
    } else {
        pin_below(directory, name)
    }
}


fn pin_plain(directory: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    openat(directory, name, PIN_FLAGS, Mode::empty())
}


fn pin_then_swap(directory: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    let pinned = pin_below(directory, name)?;
    if starts(name, b"sub") {
        renameat(directory, "sub", directory, "gone")?;
        renameat(directory, "other", directory, "sub")?;
    }
    Ok(pinned)
}


fn open_fault(directory: BorrowedFd<'_>, name: &CStr, noatime: bool) -> Result<OwnedFd, Errno> {
    if starts(name, b"badopen") {
        Err(Errno::IO)
    } else if starts(name, b"permfail") || (starts(name, b"perm") && noatime) {
        Err(Errno::PERM)
    } else if starts(name, b"mnt") {
        Err(Errno::XDEV)
    } else if starts(name, b"nos") {
        Err(Errno::NOSYS)
    } else {
        open_regular(directory, name, noatime)
    }
}


fn open_directory_fails(_pinned: BorrowedFd<'_>) -> Result<Dir, Errno> {
    Err(Errno::ACCESS)
}


fn open_never(_directory: BorrowedFd<'_>, _name: &CStr, _noatime: bool) -> Result<OwnedFd, Errno> {
    Err(Errno::IO)
}


fn pin_device_shifted(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if is_pin(handle) {
        found.st_dev += 1;
    }
    Ok(found)
}


fn pin_stat_fails(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    if is_pin(handle) {
        Err(Errno::IO)
    } else {
        fstat(handle)
    }
}


fn opened_regular_fails(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let found = fstat(handle)?;
    if !is_pin(handle) && kind_of(&found) == FileType::RegularFile {
        Err(Errno::IO)
    } else {
        Ok(found)
    }
}


fn opened_regular_other_device(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if !is_pin(handle) && kind_of(&found) == FileType::RegularFile {
        found.st_dev += 1;
    }
    Ok(found)
}


fn opened_regular_fifo(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if !is_pin(handle) && kind_of(&found) == FileType::RegularFile {
        found.st_mode = FIFO_TYPE_BITS;
    }
    Ok(found)
}


fn opened_regular_other_inode(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if !is_pin(handle) && kind_of(&found) == FileType::RegularFile {
        found.st_ino += 1;
    }
    Ok(found)
}


fn opened_regular_bigger(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if !is_pin(handle) && kind_of(&found) == FileType::RegularFile {
        found.st_size += GROWN_BY;
    }
    Ok(found)
}


fn opened_regular_huge(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if !is_pin(handle) && kind_of(&found) == FileType::RegularFile {
        found.st_size = HUGE_SIZE;
    }
    Ok(found)
}


fn opened_directory_other_inode(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let mut found = fstat(handle)?;
    if !is_pin(handle) && kind_of(&found) == FileType::Directory {
        found.st_ino += 1;
    }
    Ok(found)
}


fn opened_marked_directory_fails(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let found = fstat(handle)?;
    if !is_pin(handle) && kind_of(&found) == FileType::Directory && found.st_mode & MARK_MASK == MARK_MODE {
        Err(Errno::IO)
    } else {
        Ok(found)
    }
}


fn empty_stream(_directory: &mut Dir) -> Option<Result<CString, Errno>> {
    None
}


fn endless_dots(_directory: &mut Dir) -> Option<Result<CString, Errno>> {
    Some(Ok(CString::from(c".")))
}


fn failing_read(_directory: &mut Dir) -> Option<Result<CString, Errno>> {
    Some(Err(Errno::IO))
}


fn fuse_type(_id: u64) -> Result<String, Fault> {
    Ok("fuse.hangfs".to_owned())
}


fn unknown_type(_id: u64) -> Result<String, Fault> {
    Err(fault("mount_table_unknown"))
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
    let (report, seen) = scan_root(&root)?;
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
    let (report, seen) = scan_root(&root)?;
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
    let (report, seen) = scan_root(&root)?;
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
    let (report, _seen) = scan_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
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
    let (report, seen) = scan_root(&root)?;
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
    let (report, seen) = scan_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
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
    let (report, seen) = scan_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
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
    let (report, seen) = scan_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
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
    let (report, seen) = scan_with(&production_ops(), &limits, &root, &[], &zero_clock)?;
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
    let (report, seen) = scan_root(&root)?;
    assert_eq!(report.too_large, 1);
    assert_eq!(report.bytes, 1);
    assert_eq!(seen.len(), 1);
    Ok(())
}


#[test]
fn the_size_judged_is_the_size_of_the_opened_handle_not_of_the_pin() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("file"), HELLO)?;
    let grown = WalkOps {
        stat_handle: opened_regular_bigger,
        ..production_ops()
    };
    let (report, seen) = scan_ops(&grown, &root)?;
    assert_eq!(seen, vec![(text_of(&root.join("file")), FIVE + u64::try_from(GROWN_BY)?, false)]);
    assert_eq!(report.bytes, FIVE + u64::try_from(GROWN_BY)?);
    let huge = WalkOps {
        stat_handle: opened_regular_huge,
        ..production_ops()
    };
    let (refused, none) = scan_ops(&huge, &root)?;
    assert_eq!(refused.too_large, 1);
    assert_eq!(refused.bytes, 0);
    assert!(none.is_empty());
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
    let (report, seen) = scan_with(&production_ops(), &limits, &root, &[], &clock)?;
    assert_eq!(report.truncated, Some(Bound::Seconds));
    assert!(seen.len() < MANY_FILES);
    assert_eq!(Bound::Seconds.to_string(), "seconds");
    Ok(())
}


#[test]
fn a_stream_of_dots_cannot_outrun_the_step_cap() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ops = WalkOps {
            next_name: endless_dots,
            ..production_ops()
        };
        let limits = WalkLimits {
            max_entries: STEP_BOUND_ENTRIES,
            ..default_limits()
        };
        let walked = scan_with(&ops, &limits, &root, &[], &zero_clock).map_err(|error| error.to_string());
        sender.send(walked).is_err()
    });
    let walked = receiver
        .recv_timeout(std::time::Duration::from_secs(DOTS_HANG_GUARD_SECONDS))
        .map_err(|_| "hang guard: the walk of a stream of dots never ended")?;
    let (report, seen) = walked?;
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
    let (report, _seen) = scan_ops(&ops, &root)?;
    assert_eq!(report.unreadable, 1);
    Ok(())
}


#[test]
fn an_entry_whose_pin_fails_is_counted_alone_and_the_rest_is_walked() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("good"), ONE_BYTE)?;
    touch(&root.join("bads"), ONE_BYTE)?;
    fs::create_dir(root.join("badsdir"))?;
    let ops = WalkOps {
        pin_below: pin_fault,
        ..production_ops()
    };
    let (report, seen) = scan_ops(&ops, &root)?;
    assert_eq!(report.unreadable, TWO);
    assert_eq!(seen, vec![(text_of(&root.join("good")), 1, false)]);
    Ok(())
}


#[test]
fn a_file_that_cannot_be_opened_is_counted_alone_and_noatime_is_retried_without() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    ["good", "perm", "permfail", "badopen"]
        .iter()
        .try_for_each(|name| touch(&root.join(name), ONE_BYTE))?;
    let ops = WalkOps {
        open_regular: open_fault,
        ..production_ops()
    };
    let (report, seen) = scan_ops(&ops, &root)?;
    assert_eq!(report.unreadable, TWO);
    assert_eq!(seen.len(), usize::try_from(TWO)?);
    Ok(())
}


#[test]
fn a_directory_that_cannot_be_opened_from_its_pin_is_counted_unreadable() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("sub"))?;
    let ops = WalkOps {
        open_directory: open_directory_fails,
        ..production_ops()
    };
    let (report, _seen) = scan_ops(&ops, &root)?;
    assert_eq!(report.unreadable, 1);
    Ok(())
}


#[test]
fn a_handle_that_fails_its_fstat_a_changed_device_or_a_swapped_directory_is_refused_alone() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("file"), ONE_BYTE)?;
    fs::create_dir(root.join("sub"))?;
    let failing = WalkOps {
        stat_handle: opened_regular_fails,
        ..production_ops()
    };
    let (failed, _) = scan_ops(&failing, &root)?;
    assert_eq!(failed.unreadable, 1);
    let moved = WalkOps {
        stat_handle: opened_regular_other_device,
        ..production_ops()
    };
    let (changed, seen) = scan_ops(&moved, &root)?;
    assert_eq!(changed.not_regular, 1);
    assert!(seen.is_empty());
    let fifo = WalkOps {
        stat_handle: opened_regular_fifo,
        ..production_ops()
    };
    let (typed, none) = scan_ops(&fifo, &root)?;
    assert_eq!(typed.not_regular, 1);
    assert!(none.is_empty());
    let renumbered = WalkOps {
        stat_handle: opened_regular_other_inode,
        ..production_ops()
    };
    let (other, nothing) = scan_ops(&renumbered, &root)?;
    assert_eq!(other.not_regular, 1);
    assert!(nothing.is_empty());
    let swapped = WalkOps {
        stat_handle: opened_directory_other_inode,
        ..production_ops()
    };
    let (replaced, _) = scan_ops(&swapped, &root)?;
    assert_eq!(replaced.unreadable, 1);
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
        stat_handle: opened_marked_directory_fails,
        ..production_ops()
    };
    let (report, seen) = scan_ops(&ops, &root)?;
    assert_eq!(report.unreadable, 1);
    assert!(seen.is_empty());
    Ok(())
}


#[test]
fn an_entry_on_another_device_is_counted_and_never_opened() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("devdir"))?;
    touch(&root.join("devdir").join("inside"), ONE_BYTE)?;
    touch(&root.join("devfile"), ONE_BYTE)?;
    let ops = WalkOps {
        stat_handle: pin_device_shifted,
        open_regular: open_never,
        open_directory: open_directory_fails,
        ..production_ops()
    };
    let (report, seen) = scan_ops(&ops, &root)?;
    assert_eq!(report.other_filesystem, TWO);
    assert_eq!(report.unreadable, 0);
    assert!(seen.is_empty());
    Ok(())
}


#[test]
fn a_mount_on_the_name_is_exdev_at_the_pin_or_at_the_open_and_counted_other_filesystem() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("mntpin"), ONE_BYTE)?;
    touch(&root.join("mntopen"), ONE_BYTE)?;
    touch(&root.join("good"), ONE_BYTE)?;
    let at_pin = WalkOps {
        pin_below: pin_mount,
        open_regular: open_never,
        ..production_ops()
    };
    let (pinned, seen) = scan_ops(&at_pin, &root)?;
    assert_eq!(pinned.other_filesystem, TWO);
    assert_eq!(pinned.unreadable, 1);
    assert!(seen.is_empty());
    let at_open = WalkOps {
        open_regular: open_fault,
        ..production_ops()
    };
    let (opened, visible) = scan_ops(&at_open, &root)?;
    assert_eq!(opened.other_filesystem, TWO);
    assert_eq!(opened.unreadable, 0);
    assert_eq!(visible, vec![(text_of(&root.join("good")), 1, false)]);
    Ok(())
}


#[test]
fn a_link_at_the_pin_is_skipped_whether_the_kernel_says_eloop_or_the_pin_is_the_link() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("lnkfile"), ONE_BYTE)?;
    symlink(root.join("lnkfile"), root.join("real_link"))?;
    let kernel = WalkOps {
        pin_below: pin_loop,
        ..production_ops()
    };
    let (refused, _) = scan_ops(&kernel, &root)?;
    assert_eq!(refused.symlink_skipped, TWO);
    let plain = WalkOps {
        pin_below: pin_plain,
        ..production_ops()
    };
    let (judged, seen) = scan_ops(&plain, &root)?;
    assert_eq!(judged.symlink_skipped, 1);
    assert_eq!(seen.len(), 1);
    Ok(())
}


#[test]
fn a_kernel_without_openat2_ends_the_walk_by_name_at_the_pin_the_open_or_the_root_file() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("nosfile"), ONE_BYTE)?;
    let at_pin = WalkOps {
        pin_below: pin_without_openat2,
        ..production_ops()
    };
    assert_eq!(word_of(scan_ops(&at_pin, &root))?, "openat2_unsupported");
    let at_open = WalkOps {
        open_regular: open_fault,
        ..production_ops()
    };
    assert_eq!(word_of(scan_ops(&at_open, &root))?, "openat2_unsupported");
    assert_eq!(word_of(scan_ops(&at_open, &root.join("nosfile")))?, "openat2_unsupported");
    Ok(())
}


#[test]
fn a_directory_is_opened_from_its_pin_so_a_swapped_name_is_never_followed() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("sub"))?;
    touch(&root.join("sub").join("inner"), ONE_BYTE)?;
    fs::create_dir(root.join("other"))?;
    touch(&root.join("other").join("x"), HELLO)?;
    let ops = WalkOps {
        pin_below: pin_then_swap,
        ..production_ops()
    };
    let (report, seen) = scan_ops(&ops, &root)?;
    let inner = seen.iter().any(|(path, size, _)| path.ends_with(b"/sub/inner") && *size == 1);
    let intruder = seen.iter().any(|(path, _, _)| path.ends_with(b"/sub/x"));
    assert!(inner);
    assert!(!intruder);
    assert!(report.unreadable <= 1);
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
    let (skipped, seen) = scan_with(&production_ops(), &default_limits(), &root, &[vault], &zero_clock)?;
    assert_eq!(skipped.protected_skipped, 1);
    assert_eq!(seen, vec![(text_of(&root.join("open")), 1, false)]);
    let whole = identity_at(&root)?;
    let (at_root, none) = scan_with(&production_ops(), &default_limits(), &root, &[whole], &zero_clock)?;
    assert_eq!(at_root.protected_skipped, 1);
    assert!(none.is_empty());
    let (below, empty) = scan_with(&production_ops(), &default_limits(), &root.join("vault"), &[whole], &zero_clock)?;
    assert_eq!(below.protected_skipped, 1);
    assert!(empty.is_empty());
    let (file, nothing) = scan_with(&production_ops(), &default_limits(), &root.join("open"), &[whole], &zero_clock)?;
    assert_eq!(file.protected_skipped, 1);
    assert!(nothing.is_empty());
    Ok(())
}


#[test]
fn a_single_file_root_is_offered_and_marked_shared_when_linked() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("one"), HELLO)?;
    let (report, seen) = scan_root(&root.join("one"))?;
    assert_eq!(seen, vec![(text_of(&root.join("one")), FIVE, false)]);
    assert_eq!(report.offered, 1);
    fs::hard_link(root.join("one"), root.join("two"))?;
    let (_, linked) = scan_root(&root.join("two"))?;
    assert!(linked.iter().all(|(_path, _size, shared)| *shared));
    Ok(())
}


#[test]
fn a_single_file_root_on_another_mount_or_failing_open_is_counted() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("mntfile"), ONE_BYTE)?;
    touch(&root.join("badopen"), ONE_BYTE)?;
    let ops = WalkOps {
        open_regular: open_fault,
        ..production_ops()
    };
    let (report, seen) = scan_ops(&ops, &root.join("mntfile"))?;
    assert_eq!(report.other_filesystem, 1);
    assert!(seen.is_empty());
    let (failed, none) = scan_ops(&ops, &root.join("badopen"))?;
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
    assert_eq!(word_of(scan_root(&root.join("link")))?, "path_has_symlink");
    assert_eq!(word_of(scan_root(&root.join("link").join("inner")))?, "path_has_symlink");
    assert_eq!(word_of(scan_root(&root.join("plain").join("x")))?, "not_a_directory");
    assert_eq!(word_of(scan_root(&root.join("fifo")))?, "not_regular");
    assert_eq!(word_of(scan_root(Path::new("relative")))?, "invalid");
    assert_eq!(word_of(scan_root(&root.join("real").join("..").join("real")))?, "invalid");
    assert_eq!(word_of(scan_root(Path::new(OsStr::from_bytes(b"/a\0b"))))?, "invalid");
    assert_eq!(word_of(scan_root(Path::new(OsStr::from_bytes(b"/a\xffb"))))?, "invalid");
    Ok(())
}


#[test]
fn a_pseudo_filesystem_or_a_fuse_mount_is_refused_by_its_type_before_anything_is_opened() -> TestResult {
    let refused = scan_root(Path::new("/proc"));
    assert!(matches!(&refused, Err(WalkError::Refused(found)) if found.word == WORD_UNSUPPORTED_FS && found.fs_type.as_deref() == Some("proc")));
    assert_eq!(word_of(scan_root(Path::new("/proc/self")))?, WORD_UNSUPPORTED_FS);
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let fuse = WalkOps {
        mount_type: fuse_type,
        open_regular: open_never,
        ..production_ops()
    };
    let hung = scan_ops(&fuse, &root);
    assert!(matches!(&hung, Err(WalkError::Refused(found)) if found.fs_type.as_deref() == Some("fuse.hangfs")));
    let unknown = WalkOps {
        mount_type: unknown_type,
        ..production_ops()
    };
    assert_eq!(word_of(scan_ops(&unknown, &root))?, "mount_table_unknown");
    Ok(())
}


#[test]
fn the_error_words_are_the_audit_words() -> TestResult {
    assert_eq!(WalkError::InvalidPath.to_string(), "the scan path is not an absolute plain UTF-8 path");
    assert_eq!(WalkError::from(fault("protected_path")).to_string(), "protected_path");
    Ok(())
}


#[test]
fn a_name_with_a_newline_an_escape_and_invalid_utf8_is_offered_as_exact_bytes() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let name = OsStr::from_bytes(b"a\xff\n\x1b[31m");
    touch(&root.join(name), ONE_BYTE)?;
    let (_, seen) = scan_root(&root)?;
    let mut expected = text_of(&root);
    expected.push(b'/');
    expected.extend_from_slice(name.as_bytes());
    assert_eq!(seen, vec![(expected, 1, false)]);
    Ok(())
}


#[test]
fn the_root_path_is_split_into_plain_components() -> TestResult {
    let (names, text) = split_root(Path::new("/a//b/./c/"))?;
    let plain = names.iter().map(|(name, _)| name.as_str()).collect::<Vec<&str>>();
    assert_eq!(plain, vec!["a", "b", "c"]);
    assert_eq!(text, b"/a/b/c".to_vec());
    let (none, empty) = split_root(Path::new("/"))?;
    assert!(none.is_empty());
    assert!(empty.is_empty());
    Ok(())
}


#[test]
fn every_handle_is_close_on_exec_and_the_calls_never_leave_the_mount_or_the_directory() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("file"), ONE_BYTE)?;
    fs::create_dir(root.join("sub"))?;
    symlink(root.join("file"), root.join("link"))?;
    symlink(root.join("sub"), root.join("dirlink"))?;
    let parent = File::open(&root)?;
    let regular = open_regular(parent.as_fd(), c"file", true)?;
    assert!(fcntl_getfd(&regular)?.contains(FdFlags::CLOEXEC));
    let pinned = pin_below(parent.as_fd(), c"sub")?;
    assert!(fcntl_getfd(&pinned)?.contains(FdFlags::CLOEXEC));
    assert!(is_pin(pinned.as_fd()));
    let opened = open_directory(pinned.as_fd())?;
    assert!(fcntl_getfd(opened.fd()?)?.contains(FdFlags::CLOEXEC));
    assert!(matches!(open_regular(parent.as_fd(), c"link", false), Err(Errno::LOOP)));
    let link_pin = pin_below(parent.as_fd(), c"dirlink")?;
    assert_eq!(kind_of(&stat_handle(link_pin.as_fd())?), FileType::Symlink);
    assert!(DIRECTORY_FLAGS.contains(OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY));
    assert!(FILE_FLAGS.contains(OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY));
    assert!(PIN_FLAGS.contains(OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::PATH));
    assert!(BELOW_RESOLVE.contains(ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH));
    let mut handles: Vec<bool> = Vec::new();
    scan_walk(&production_ops(), &default_limits(), &root, &[], &zero_clock, &mut |file: ScanFile| {
        handles.push(fcntl_getfd(file.handle.as_fd()).is_ok_and(|flags| flags.contains(FdFlags::CLOEXEC)));
    })?;
    assert_eq!(handles, vec![true]);
    Ok(())
}


#[test]
fn a_name_that_leaves_the_directory_or_crosses_a_mount_is_exdev_for_the_pin_and_the_open() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    fs::create_dir(root.join("sub"))?;
    touch(&root.join("outside"), ONE_BYTE)?;
    let sub = File::open(root.join("sub"))?;
    assert!(matches!(pin_below(sub.as_fd(), c"../outside"), Err(Errno::XDEV)));
    assert!(matches!(open_regular(sub.as_fd(), c"../outside", false), Err(Errno::XDEV)));
    assert!(matches!(pin_below(sub.as_fd(), c"/etc/passwd"), Err(Errno::XDEV)));
    assert!(matches!(open_regular(sub.as_fd(), c"/etc/passwd", false), Err(Errno::XDEV)));
    let top = File::open("/")?;
    assert!(matches!(pin_below(top.as_fd(), c"proc"), Err(Errno::XDEV)));
    assert!(matches!(open_regular(top.as_fd(), c"proc/version", false), Err(Errno::XDEV)));
    Ok(())
}


#[test]
fn the_production_calls_read_back_what_they_wrote() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    let parent = File::open(&root)?;
    let found = stat_handle(parent.as_fd())?;
    assert_eq!(kind_of(&found), FileType::Directory);
    touch(&root.join("one"), ONE_BYTE)?;
    let pinned = pin_below(parent.as_fd(), c".")?;
    let mut stream = open_directory(pinned.as_fd())?;
    let names = (0..READ_ATTEMPTS)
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
    let (report, seen) = scan_ops(&ops, Path::new("/"))?;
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
        pin_below: pin_fault,
        ..production_ops()
    };
    scan_ops(&ops, &root)?;
    drop(log);
    let text = String::from_utf8_lossy(&capture.0.lock()).into_owned();
    assert!(text.contains("an entry was unreadable"));
    assert!(!text.contains("secret"));
    Ok(())
}


#[test]
fn an_entry_whose_pin_cannot_be_judged_is_counted_unreadable_and_a_missing_or_unlistable_root_is_refused() -> TestResult {
    let directory = tempdir()?;
    let root = root_of(&directory)?;
    touch(&root.join("file"), ONE_BYTE)?;
    let ops = WalkOps {
        stat_handle: pin_stat_fails,
        ..production_ops()
    };
    let (report, seen) = scan_ops(&ops, &root)?;
    assert_eq!(report.unreadable, 1);
    assert!(seen.is_empty());
    assert_eq!(word_of(scan_root(&root.join("missing")))?, "no_such_file");
    let fuse = WalkOps {
        mount_type: fuse_type,
        ..production_ops()
    };
    assert_eq!(word_of(scan_ops(&fuse, Path::new("/")))?, WORD_UNSUPPORTED_FS);
    let file = File::open(root.join("file"))?;
    assert!(matches!(open_directory(file.as_fd()), Err(Errno::NOTDIR)));
    Ok(())
}
