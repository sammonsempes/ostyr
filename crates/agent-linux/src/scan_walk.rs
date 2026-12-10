//! The bounded tree walk of the YARA scan: `openat` handles, never a link, never another device, every bound counted and named.

use crate::quarantine::{identity_of, ALLOWED_FILESYSTEMS};
use crate::types::{FileId, MagicFn, NextNameFn, OpenDirectoryFn, OpenRegularFn, StatBelowFn, StatHandleFn, VisitFn};
use rustix::fs::{fstat, fstatfs, openat, statat, AtFlags, Dir, FileType, Mode, OFlags, Stat, CWD};
use rustix::io::Errno;
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use thiserror::Error;


pub const MAX_SCAN_DEPTH: usize = 32;


pub const MAX_SCAN_ENTRIES: u64 = 100_000;


pub const MAX_SCAN_FILES: u64 = 10_000;


pub const MAX_SCAN_BYTES: u64 = 4_294_967_296;


pub const MAX_SCAN_FILE_BYTES: u64 = 67_108_864;


pub const SCAN_TOTAL_SECONDS: u64 = 1_800;


pub const STEPS_PER_ENTRY: u64 = 4;


pub const STEP_SLACK: u64 = 4;


pub const MAX_WALK_STEPS: u64 = MAX_SCAN_ENTRIES * STEPS_PER_ENTRY + STEP_SLACK;


pub const STAT_FLAGS: AtFlags = AtFlags::SYMLINK_NOFOLLOW.union(AtFlags::NO_AUTOMOUNT);


pub const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);


pub const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);


/// The bound that ended a walk early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    Entries,
    Files,
    Bytes,
    Seconds,
}


impl fmt::Display for Bound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Bound::Entries => "entries",
            Bound::Files => "files",
            Bound::Bytes => "bytes",
            Bound::Seconds => "seconds",
        })
    }
}


/// What the walk saw: every refusal has its own count and nothing is dropped silently.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WalkReport {
    pub entries: u64,
    pub files: u64,
    pub bytes: u64,
    pub offered: u64,
    pub shared: u64,
    pub symlink_skipped: u64,
    pub not_regular: u64,
    pub other_filesystem: u64,
    pub too_deep: u64,
    pub too_large: u64,
    pub protected_skipped: u64,
    pub unreadable: u64,
    pub max_open_directories: usize,
    pub truncated: Option<Bound>,
}


/// The refusal of the scan root itself.
#[derive(Debug, Error)]
pub enum WalkError {
    #[error("the scan path is not an absolute plain path")]
    InvalidPath,
    #[error("path_has_symlink")]
    PathHasSymlink,
    #[error("not_a_directory")]
    NotDirectory,
    #[error("not_regular")]
    NotRegular,
    #[error("unsupported_filesystem {magic:#x}")]
    UnsupportedFilesystem { magic: u64 },
    #[error("protected_path")]
    Protected,
    #[error("scan walk failed")]
    Io(#[from] Errno),
}


/// The limits of one walk.
#[derive(Debug, Clone, Copy)]
pub struct WalkLimits {
    pub max_depth: usize,
    pub max_entries: u64,
    pub max_files: u64,
    pub max_bytes: u64,
    pub max_file_bytes: u64,
    pub total_seconds: u64,
}


/// The system calls of the walk, injected as function pointers so a test can make any one of them fail.
#[derive(Clone, Copy)]
pub struct WalkOps {
    pub stat_below: StatBelowFn,
    pub open_directory: OpenDirectoryFn,
    pub open_regular: OpenRegularFn,
    pub stat_handle: StatHandleFn,
    pub filesystem_magic: MagicFn,
    pub next_name: NextNameFn,
}


/// The injected calls, the limits and the protected identities of one walk.
#[derive(Clone, Copy)]
pub struct Context<'context> {
    pub ops: &'context WalkOps,
    pub limits: &'context WalkLimits,
    pub protected: &'context [FileId],
}


/// One regular file offered to the scanner: its handle, judged on the handle, and its path as bytes.
#[derive(Debug)]
pub struct ScanFile {
    pub path: Vec<u8>,
    pub handle: File,
    pub size: u64,
    pub shared: bool,
    pub id: FileId,
}


/// The scan root once resolved: a directory to walk, or one file below an admitted directory.
pub enum Root {
    Directory(Dir, FileId),
    File { device: u64, parent: Dir, name: CString, found: Stat },
}


/// One open directory of the walk and the length of its path.
pub struct Level {
    pub dir: Dir,
    pub path_len: usize,
}


/// What one step of the walk decided.
pub enum StepResult {
    Continue,
    Pop,
    Push(Level),
}


/// The running facts of one walk.
pub struct WalkState {
    pub report: WalkReport,
    pub root_device: u64,
    pub start: u64,
}


pub fn default_limits() -> WalkLimits {
    WalkLimits {
        max_depth: MAX_SCAN_DEPTH,
        max_entries: MAX_SCAN_ENTRIES,
        max_files: MAX_SCAN_FILES,
        max_bytes: MAX_SCAN_BYTES,
        max_file_bytes: MAX_SCAN_FILE_BYTES,
        total_seconds: SCAN_TOTAL_SECONDS,
    }
}


pub fn stat_below(directory: BorrowedFd<'_>, name: &CStr) -> Result<Stat, Errno> {
    statat(directory, name, STAT_FLAGS)
}


pub fn open_directory(directory: BorrowedFd<'_>, name: &CStr) -> Result<Dir, Errno> {
    Dir::new(openat(directory, name, DIRECTORY_FLAGS, Mode::empty())?)
}


pub fn open_regular(directory: BorrowedFd<'_>, name: &CStr, noatime: bool) -> Result<OwnedFd, Errno> {
    let flags = if noatime { FILE_FLAGS.union(OFlags::NOATIME) } else { FILE_FLAGS };
    openat(directory, name, flags, Mode::empty())
}


pub fn stat_handle(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    fstat(handle)
}


pub fn filesystem_magic(handle: BorrowedFd<'_>) -> Result<u64, Errno> {
    fstatfs(handle).map(|found| found.f_type as u64)
}


pub fn next_name(directory: &mut Dir) -> Option<Result<CString, Errno>> {
    directory.read().map(|entry| entry.map(|found| found.file_name().to_owned()))
}


/// The handle of a directory stream; `Dir::fd` cannot fail on Linux (it returns the stored descriptor), so the fallback is never used.
pub fn directory_fd(directory: &Dir) -> BorrowedFd<'_> {
    directory.fd().unwrap_or(CWD)
}


pub fn production_ops() -> WalkOps {
    WalkOps {
        stat_below,
        open_directory,
        open_regular,
        stat_handle,
        filesystem_magic,
        next_name,
    }
}


/// The plain components of an absolute path and its text; a relative path, `..` or a NUL is refused.
pub fn split_root(root: &Path) -> Result<(Vec<CString>, Vec<u8>), WalkError> {
    let names = root
        .components()
        .filter(|component| *component != Component::RootDir)
        .map(|component| match component {
            Component::Normal(name) => CString::new(name.as_bytes()).ok(),
            _ => None,
        })
        .collect::<Option<Vec<CString>>>()
        .filter(|_| root.is_absolute())
        .ok_or(WalkError::InvalidPath)?;
    let text = names
        .iter()
        .flat_map(|name| std::iter::once(b'/').chain(name.to_bytes().iter().copied()))
        .collect::<Vec<u8>>();
    Ok((names, text))
}


/// A directory judged on its handle: an allowed filesystem and not a protected identity.
pub fn admit(ops: &WalkOps, directory: Dir, protected: &[FileId]) -> Result<(Dir, FileId), WalkError> {
    let magic = (ops.filesystem_magic)(directory_fd(&directory))?;
    if ALLOWED_FILESYSTEMS.contains(&magic) {
        let id = identity_of(&(ops.stat_handle)(directory_fd(&directory))?);
        if protected.contains(&id) {
            Err(WalkError::Protected)
        } else {
            Ok((directory, id))
        }
    } else {
        Err(WalkError::UnsupportedFilesystem { magic })
    }
}


/// One component below an admitted directory, judged by `fstatat` before it is opened: a link or a file is refused.
pub fn enter(ops: &WalkOps, parent: &Dir, name: &CStr, protected: &[FileId]) -> Result<(Dir, FileId), WalkError> {
    let found = (ops.stat_below)(directory_fd(parent), name)?;
    match FileType::from_raw_mode(found.st_mode) {
        FileType::Directory => admit(ops, (ops.open_directory)(directory_fd(parent), name)?, protected),
        FileType::Symlink => Err(WalkError::PathHasSymlink),
        _ => Err(WalkError::NotDirectory),
    }
}


/// The root path walked one component at a time from `/`, every directory judged on its handle before the next open.
pub fn resolve_root(ops: &WalkOps, names: &[CString], protected: &[FileId]) -> Result<Root, WalkError> {
    let (top, top_id) = admit(ops, (ops.open_directory)(CWD, c"/")?, protected)?;
    match names.split_last() {
        None => Ok(Root::Directory(top, top_id)),
        Some((leaf, parents)) => {
            let (parent, parent_id) = parents
                .iter()
                .try_fold((top, top_id), |(directory, _id), name| enter(ops, &directory, name, protected))?;
            let found = (ops.stat_below)(directory_fd(&parent), leaf)?;
            match FileType::from_raw_mode(found.st_mode) {
                FileType::Directory => {
                    let (directory, id) = admit(ops, (ops.open_directory)(directory_fd(&parent), leaf)?, protected)?;
                    Ok(Root::Directory(directory, id))
                }
                FileType::RegularFile => Ok(Root::File {
                    device: parent_id.0,
                    parent,
                    name: leaf.clone(),
                    found,
                }),
                FileType::Symlink => Err(WalkError::PathHasSymlink),
                _ => Err(WalkError::NotRegular),
            }
        }
    }
}


pub fn note_unreadable(state: &mut WalkState, errno: Errno) {
    let code = errno.raw_os_error();
    state.report.unreadable += 1;
    tracing::debug!(code, "scan walk: an entry was unreadable");
}


/// Opens a file with `O_NOATIME`, once more without it when the kernel refuses it (not the owner).
pub fn open_retrying(ops: &WalkOps, parent: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    match (ops.open_regular)(parent, name, true) {
        Err(Errno::PERM) => (ops.open_regular)(parent, name, false),
        other => other,
    }
}


/// The facts of the opened handle decide: a regular file of the same identity and device, within the size and byte bounds.
pub fn deliver(limits: &WalkLimits, state: &mut WalkState, found: &Stat, opened: &Stat, handle: OwnedFd, path: &[u8], visit: &mut VisitFn<'_>) {
    let size = opened.st_size.unsigned_abs();
    if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile || identity_of(opened) != identity_of(found) {
        state.report.not_regular += 1;
    } else if size > limits.max_file_bytes {
        state.report.too_large += 1;
    } else if state.report.bytes.saturating_add(size) > limits.max_bytes {
        state.report.truncated = Some(Bound::Bytes);
    } else {
        let shared = opened.st_nlink > 1;
        state.report.bytes += size;
        state.report.offered += 1;
        state.report.shared += u64::from(shared);
        visit(ScanFile {
            path: path.to_vec(),
            handle: File::from(handle),
            size,
            shared,
            id: identity_of(opened),
        });
    }
}


/// One regular file seen by `fstatat`: counted, kept on this device, opened without following a link and judged again on its handle.
pub fn offer_file(
    context: Context<'_>,
    state: &mut WalkState,
    parent: BorrowedFd<'_>,
    name: &CStr,
    found: &Stat,
    path: &[u8],
    visit: &mut VisitFn<'_>,
) -> Result<(), Errno> {
    let (ops, limits) = (context.ops, context.limits);
    state.report.files += 1;
    if state.report.files > limits.max_files {
        state.report.truncated = Some(Bound::Files);
        Ok(())
    } else if found.st_dev != state.root_device {
        state.report.other_filesystem += 1;
        Ok(())
    } else {
        let handle = open_retrying(ops, parent, name)?;
        let opened = (ops.stat_handle)(handle.as_fd())?;
        deliver(limits, state, found, &opened, handle, path, visit);
        Ok(())
    }
}


/// One directory entry: kept on this device, not protected, not deeper than the bound, opened and judged again on its handle.
pub fn descend(
    context: Context<'_>,
    state: &mut WalkState,
    parent: BorrowedFd<'_>,
    name: &CStr,
    found: &Stat,
    depth: usize,
    path_len: usize,
) -> Result<StepResult, Errno> {
    let (ops, limits, protected) = (context.ops, context.limits, context.protected);
    if found.st_dev != state.root_device {
        state.report.other_filesystem += 1;
        Ok(StepResult::Continue)
    } else if protected.contains(&identity_of(found)) {
        state.report.protected_skipped += 1;
        Ok(StepResult::Continue)
    } else if depth > limits.max_depth {
        state.report.too_deep += 1;
        Ok(StepResult::Continue)
    } else {
        let directory = (ops.open_directory)(parent, name)?;
        let opened = (ops.stat_handle)(directory_fd(&directory))?;
        if identity_of(&opened) == identity_of(found) {
            state.report.max_open_directories = state.report.max_open_directories.max(depth + 1);
            Ok(StepResult::Push(Level { dir: directory, path_len }))
        } else {
            state.report.unreadable += 1;
            Ok(StepResult::Continue)
        }
    }
}


/// One named entry of a directory: judged by `fstatat` without following a link or an automount, then by its type.
pub fn classify(
    context: Context<'_>,
    state: &mut WalkState,
    level: &Level,
    depth: usize,
    path: &mut Vec<u8>,
    name: &CStr,
    visit: &mut VisitFn<'_>,
) -> Result<StepResult, Errno> {
    let parent = directory_fd(&level.dir);
    let found = (context.ops.stat_below)(parent, name)?;
    path.truncate(level.path_len);
    path.push(b'/');
    path.extend_from_slice(name.to_bytes());
    match FileType::from_raw_mode(found.st_mode) {
        FileType::Symlink => {
            state.report.symlink_skipped += 1;
            Ok(StepResult::Continue)
        }
        FileType::Directory => descend(context, state, parent, name, &found, depth, path.len()),
        FileType::RegularFile => offer_file(context, state, parent, name, &found, path, visit).map(|()| StepResult::Continue),
        _ => {
            state.report.not_regular += 1;
            Ok(StepResult::Continue)
        }
    }
}


/// The next entry of the top directory: dots are skipped, the entry bound is counted, a failure is counted and the directory left.
pub fn step_level(
    context: Context<'_>,
    state: &mut WalkState,
    level: &mut Level,
    depth: usize,
    path: &mut Vec<u8>,
    visit: &mut VisitFn<'_>,
) -> StepResult {
    let (ops, limits) = (context.ops, context.limits);
    match (ops.next_name)(&mut level.dir) {
        None => StepResult::Pop,
        Some(Err(errno)) => {
            note_unreadable(state, errno);
            StepResult::Pop
        }
        Some(Ok(name)) if name.to_bytes() == b"." || name.to_bytes() == b".." => StepResult::Continue,
        Some(Ok(name)) => {
            state.report.entries += 1;
            if state.report.entries > limits.max_entries {
                state.report.truncated = Some(Bound::Entries);
                StepResult::Continue
            } else {
                match classify(context, state, level, depth, path, &name, visit) {
                    Ok(step) => step,
                    Err(errno) => {
                        note_unreadable(state, errno);
                        StepResult::Continue
                    }
                }
            }
        }
    }
}


/// The depth-first loop: one directory handle per level, the entries streamed, a step cap that no stream can outrun.
pub fn walk_directory(context: Context<'_>, state: &mut WalkState, root: Dir, root_text: Vec<u8>, clock: &dyn Fn() -> u64, visit: &mut VisitFn<'_>) {
    let limits = context.limits;
    let mut path = root_text;
    let mut stack = vec![Level {
        dir: root,
        path_len: path.len(),
    }];
    let mut steps = 0;
    state.report.max_open_directories = 1;
    while !stack.is_empty() && state.report.truncated.is_none() && steps < MAX_WALK_STEPS {
        steps += 1;
        let depth = stack.len();
        if clock().saturating_sub(state.start) >= limits.total_seconds {
            state.report.truncated = Some(Bound::Seconds);
        } else {
            let step = stack
                .last_mut()
                .map_or(StepResult::Pop, |level| step_level(context, state, level, depth, &mut path, visit));
            match step {
                StepResult::Push(level) => stack.push(level),
                StepResult::Pop => {
                    stack.pop();
                    if let Some(parent) = stack.last() {
                        path.truncate(parent.path_len);
                    }
                }
                StepResult::Continue => {}
            }
        }
    }
    if !stack.is_empty() && state.report.truncated.is_none() {
        state.report.truncated = Some(Bound::Entries);
    }
}


/// Walks the scan root and offers each regular file to `visit`; only the root's own refusal is an error.
pub fn scan_walk(
    ops: &WalkOps,
    limits: &WalkLimits,
    root: &Path,
    protected: &[FileId],
    clock: &dyn Fn() -> u64,
    visit: &mut VisitFn<'_>,
) -> Result<WalkReport, WalkError> {
    let context = Context { ops, limits, protected };
    let (names, text) = split_root(root)?;
    let mut state = WalkState {
        report: WalkReport::default(),
        root_device: 0,
        start: clock(),
    };
    let resolved = match resolve_root(ops, &names, protected) {
        Err(WalkError::Protected) => Ok(None),
        other => other.map(Some),
    }?;
    match resolved {
        None => state.report.protected_skipped += 1,
        Some(Root::Directory(directory, id)) => {
            state.root_device = id.0;
            walk_directory(context, &mut state, directory, text, clock, visit);
        }
        Some(Root::File { device, parent, name, found }) => {
            state.root_device = device;
            if let Err(errno) = offer_file(context, &mut state, directory_fd(&parent), &name, &found, &text, visit) {
                note_unreadable(&mut state, errno);
            }
        }
    }
    Ok(state.report)
}
