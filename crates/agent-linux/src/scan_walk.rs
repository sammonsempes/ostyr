//! The bounded tree walk of the YARA scan: `openat2` pins, never a link, never another mount, every bound counted and named.

use crate::quarantine::{self, fault, identity_of, Fault, WORD_NOT_REGULAR, WORD_OPENAT2_UNSUPPORTED, WORD_PROTECTED, WORD_SYMLINK};
use crate::types::{FileId, MountTypeFn, NextNameFn, OpenDirectoryFn, OpenRegularFn, PinFn, RootName, StatHandleFn, VisitFn};
use rustix::fs::{fstat, openat, openat2, Dir, FileType, Mode, OFlags, ResolveFlags, Stat};
use rustix::io::Errno;
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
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


pub const PIN_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);


pub const BELOW_RESOLVE: ResolveFlags = ResolveFlags::NO_XDEV
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::BENEATH);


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


/// The refusal of the scan root itself, or of the whole walk: the fixed word of the refusal is its text.
#[derive(Debug, Error)]
pub enum WalkError {
    #[error("the scan path is not an absolute plain UTF-8 path")]
    InvalidPath,
    #[error("{}", .0.word)]
    Refused(#[from] Fault),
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
    pub pin_below: PinFn,
    pub stat_handle: StatHandleFn,
    pub open_directory: OpenDirectoryFn,
    pub open_regular: OpenRegularFn,
    pub next_name: NextNameFn,
    pub mount_type: MountTypeFn,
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
    File {
        device: u64,
        parent: OwnedFd,
        name: CString,
        found: Stat,
    },
}


/// One directory entry as pinned: where it lives, its name and the facts of its pin.
pub struct Entry<'entry> {
    pub parent: BorrowedFd<'entry>,
    pub name: &'entry CStr,
    pub found: Stat,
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


/// Pins one name below a directory handle with a single `openat2` that never leaves the mount, never follows a link and never asks the filesystem.
pub fn pin_below(directory: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    openat2(directory, name, PIN_FLAGS, Mode::empty(), BELOW_RESOLVE)
}


/// The directory a pin names, opened from the pin itself (never by name) as a directory stream.
pub fn open_directory(pinned: BorrowedFd<'_>) -> Result<Dir, Errno> {
    Dir::new(openat(pinned, c".", DIRECTORY_FLAGS, Mode::empty())?)
}


/// Opens a regular file by `openat2` under the same resolve flags as the pin, so a mount laid over the name since is `EXDEV`.
pub fn open_regular(directory: BorrowedFd<'_>, name: &CStr, noatime: bool) -> Result<OwnedFd, Errno> {
    let flags = if noatime { FILE_FLAGS.union(OFlags::NOATIME) } else { FILE_FLAGS };
    openat2(directory, name, flags, Mode::empty(), BELOW_RESOLVE)
}


pub fn stat_handle(handle: BorrowedFd<'_>) -> Result<Stat, Errno> {
    fstat(handle)
}


pub fn next_name(directory: &mut Dir) -> Option<Result<CString, Errno>> {
    directory.read().map(|entry| entry.map(|found| found.file_name().to_owned()))
}


pub fn production_ops() -> WalkOps {
    WalkOps {
        pin_below,
        stat_handle,
        open_directory,
        open_regular,
        next_name,
        mount_type: quarantine::mount_type,
    }
}


/// The plain UTF-8 components of an absolute path and its text; a relative path, `..`, a NUL or a non-UTF-8 byte is refused.
pub fn split_root(root: &Path) -> Result<(Vec<RootName>, Vec<u8>), WalkError> {
    let names = root
        .components()
        .filter(|component| *component != Component::RootDir)
        .map(|component| match component {
            Component::Normal(name) => name
                .to_str()
                .and_then(|text| CString::new(text).ok().map(|terminated| (text.to_owned(), terminated))),
            _ => None,
        })
        .collect::<Option<Vec<RootName>>>()
        .filter(|_| root.is_absolute())
        .ok_or(WalkError::InvalidPath)?;
    let text = names
        .iter()
        .flat_map(|(plain, _terminated)| std::iter::once(b'/').chain(plain.bytes()))
        .collect::<Vec<u8>>();
    Ok((names, text))
}


/// The directory a pin names: its mount is already judged, its filesystem and identity are judged here before anything is read from it.
pub fn admit_pinned(pinned: &OwnedFd, protected: &[FileId]) -> Result<Root, Fault> {
    quarantine::descend(pinned)
        .map_err(Fault::from)
        .and_then(|handle| quarantine::admit_directory(handle, protected))
        .and_then(|(handle, id)| Dir::new(handle).map(|directory| Root::Directory(directory, id)).map_err(Fault::from))
}


/// The root leaf judged on the facts of its pin: a directory is admitted, a regular file is kept for the walk, a link or anything else is refused.
pub fn root_of_pin(pinned: &OwnedFd, found: Stat, parent: OwnedFd, device: u64, leaf: &CStr, protected: &[FileId]) -> Result<Root, Fault> {
    match FileType::from_raw_mode(found.st_mode) {
        FileType::Directory => admit_pinned(pinned, protected),
        FileType::RegularFile => Ok(Root::File {
            device,
            parent,
            name: leaf.to_owned(),
            found,
        }),
        FileType::Symlink => Err(fault(WORD_SYMLINK)),
        _ => Err(fault(WORD_NOT_REGULAR)),
    }
}


/// The root path walked by quarantine's `walk` (pins, mount ids, the type allowlist), then its leaf pinned and judged the same way.
pub fn resolve_root(ops: &WalkOps, names: &[RootName], protected: &[FileId]) -> Result<Root, Fault> {
    match names.split_last() {
        None => {
            let (handle, id, _mount) = quarantine::walk(ops.mount_type, &[], protected)?;
            Dir::new(handle).map(|directory| Root::Directory(directory, id)).map_err(Fault::from)
        }
        Some(((leaf, terminated), parents)) => {
            let directories = parents.iter().map(|(plain, _terminated)| plain.as_str()).collect::<Vec<&str>>();
            let (parent, parent_id, parent_mount) = quarantine::walk(ops.mount_type, &directories, protected)?;
            let pinned = quarantine::pin(&parent, leaf)?;
            quarantine::judge_mount(ops.mount_type, &pinned, Some(parent_mount))?;
            fstat(&pinned)
                .map_err(Fault::from)
                .and_then(|found| root_of_pin(&pinned, found, parent, parent_id.0, terminated, protected))
        }
    }
}


/// An errno of one entry: the missing `openat2` ends the walk by name, anything else is counted and the entry left.
pub fn settle_errno(state: &mut WalkState, errno: Errno) -> Result<(), Fault> {
    if errno == Errno::NOSYS {
        Err(fault(WORD_OPENAT2_UNSUPPORTED))
    } else {
        note_unreadable(state, errno);
        Ok(())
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


/// The facts of the opened handle decide: a regular file of the same identity as its pin, within the size and byte bounds.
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


/// One regular file seen on its pin: counted, kept on this device, opened by `openat2` and judged again on its handle.
pub fn offer_file(context: Context<'_>, state: &mut WalkState, entry: &Entry<'_>, path: &[u8], visit: &mut VisitFn<'_>) -> Result<(), Errno> {
    let (ops, limits) = (context.ops, context.limits);
    state.report.files += 1;
    if state.report.files > limits.max_files {
        state.report.truncated = Some(Bound::Files);
        Ok(())
    } else if entry.found.st_dev != state.root_device {
        state.report.other_filesystem += 1;
        Ok(())
    } else {
        match open_retrying(ops, entry.parent, entry.name) {
            Ok(handle) => {
                let opened = (ops.stat_handle)(handle.as_fd())?;
                deliver(limits, state, &entry.found, &opened, handle, path, visit);
                Ok(())
            }
            Err(Errno::XDEV) => {
                state.report.other_filesystem += 1;
                Ok(())
            }
            Err(errno) => Err(errno),
        }
    }
}


/// One pinned directory: kept on this device, not protected, not deeper than the bound, opened from its pin and judged again on its handle.
pub fn descend_entry(
    context: Context<'_>,
    state: &mut WalkState,
    entry: &Entry<'_>,
    pinned: BorrowedFd<'_>,
    depth: usize,
    path_len: usize,
) -> Result<StepResult, Errno> {
    let (ops, limits, protected) = (context.ops, context.limits, context.protected);
    if entry.found.st_dev != state.root_device {
        state.report.other_filesystem += 1;
        Ok(StepResult::Continue)
    } else if protected.contains(&identity_of(&entry.found)) {
        state.report.protected_skipped += 1;
        Ok(StepResult::Continue)
    } else if depth > limits.max_depth {
        state.report.too_deep += 1;
        Ok(StepResult::Continue)
    } else {
        let directory = (ops.open_directory)(pinned)?;
        let opened = directory.fd().and_then(ops.stat_handle)?;
        if identity_of(&opened) == identity_of(&entry.found) {
            state.report.max_open_directories = state.report.max_open_directories.max(depth + 1);
            Ok(StepResult::Push(Level { dir: directory, path_len }))
        } else {
            state.report.unreadable += 1;
            Ok(StepResult::Continue)
        }
    }
}


/// A pinned entry judged by its type.
pub fn judge_pinned(
    context: Context<'_>,
    state: &mut WalkState,
    entry: &Entry<'_>,
    pinned: BorrowedFd<'_>,
    depth: usize,
    path: &[u8],
    visit: &mut VisitFn<'_>,
) -> Result<StepResult, Errno> {
    match FileType::from_raw_mode(entry.found.st_mode) {
        FileType::Symlink => {
            state.report.symlink_skipped += 1;
            Ok(StepResult::Continue)
        }
        FileType::Directory => descend_entry(context, state, entry, pinned, depth, path.len()),
        FileType::RegularFile => offer_file(context, state, entry, path, visit).map(|()| StepResult::Continue),
        _ => {
            state.report.not_regular += 1;
            Ok(StepResult::Continue)
        }
    }
}


/// One named entry pinned by `openat2` (a mount is `EXDEV`, a link `ELOOP`, both counted and never opened further), then judged on the pin.
pub fn pin_entry(
    context: Context<'_>,
    state: &mut WalkState,
    parent: BorrowedFd<'_>,
    depth: usize,
    path: &[u8],
    name: &CStr,
    visit: &mut VisitFn<'_>,
) -> Result<StepResult, Errno> {
    match (context.ops.pin_below)(parent, name) {
        Ok(pinned) => {
            let found = (context.ops.stat_handle)(pinned.as_fd())?;
            judge_pinned(context, state, &Entry { parent, name, found }, pinned.as_fd(), depth, path, visit)
        }
        Err(Errno::XDEV) => {
            state.report.other_filesystem += 1;
            Ok(StepResult::Continue)
        }
        Err(Errno::LOOP) => {
            state.report.symlink_skipped += 1;
            Ok(StepResult::Continue)
        }
        Err(errno) => Err(errno),
    }
}


/// One named entry of a directory: its path is extended, then it is pinned and judged.
pub fn classify(
    context: Context<'_>,
    state: &mut WalkState,
    level: &Level,
    depth: usize,
    path: &mut Vec<u8>,
    name: &CStr,
    visit: &mut VisitFn<'_>,
) -> Result<StepResult, Errno> {
    path.truncate(level.path_len);
    path.push(b'/');
    path.extend_from_slice(name.to_bytes());
    level
        .dir
        .fd()
        .and_then(|parent| pin_entry(context, state, parent, depth, path, name, visit))
}


/// The next entry of the top directory: dots are skipped, the entry bound is counted, a failure is counted and the directory left.
pub fn step_level(
    context: Context<'_>,
    state: &mut WalkState,
    level: &mut Level,
    depth: usize,
    path: &mut Vec<u8>,
    visit: &mut VisitFn<'_>,
) -> Result<StepResult, Fault> {
    let (ops, limits) = (context.ops, context.limits);
    match (ops.next_name)(&mut level.dir) {
        None => Ok(StepResult::Pop),
        Some(Err(errno)) => {
            note_unreadable(state, errno);
            Ok(StepResult::Pop)
        }
        Some(Ok(name)) if name.to_bytes() == b"." || name.to_bytes() == b".." => Ok(StepResult::Continue),
        Some(Ok(name)) => {
            state.report.entries += 1;
            if state.report.entries > limits.max_entries {
                state.report.truncated = Some(Bound::Entries);
                Ok(StepResult::Continue)
            } else {
                classify(context, state, level, depth, path, &name, visit).or_else(|errno| settle_errno(state, errno).map(|()| StepResult::Continue))
            }
        }
    }
}


/// The depth-first loop: one directory handle per level, the entries streamed, a step cap that no stream can outrun.
pub fn walk_directory(
    context: Context<'_>,
    state: &mut WalkState,
    root: Dir,
    root_text: Vec<u8>,
    clock: &dyn Fn() -> u64,
    visit: &mut VisitFn<'_>,
) -> Result<(), Fault> {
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
                .map_or(Ok(StepResult::Pop), |level| step_level(context, state, level, depth, &mut path, visit))?;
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
    Ok(())
}


/// Walks the scan root and offers each regular file to `visit`; only the root's own refusal, or a kernel without `openat2`, is an error.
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
        Err(refused) if refused.word == WORD_PROTECTED => Ok(None),
        other => other.map(Some),
    }?;
    match resolved {
        None => state.report.protected_skipped += 1,
        Some(Root::Directory(directory, id)) => {
            state.root_device = id.0;
            walk_directory(context, &mut state, directory, text, clock, visit)?;
        }
        Some(Root::File { device, parent, name, found }) => {
            state.root_device = device;
            let entry = Entry {
                parent: parent.as_fd(),
                name: &name,
                found,
            };
            offer_file(context, &mut state, &entry, &text, visit).or_else(|errno| settle_errno(&mut state, errno))?;
        }
    }
    Ok(state.report)
}
