use crate::cgroup::{path_verdict, Verdict};
use crate::container::Container;
use crate::types::NanosFn;
use rustix::fs::{fstat, fstatfs, openat, Dir, FileType, Mode, OFlags, CWD};
use rustix::io::Errno;
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::path::PathBuf;


/// The most directories one walk opens (a 110-pod node holds about 1 000).
pub const MAX_CGROUP_WALK_DIRS: usize = 8192;


/// The deepest level a walk enters (a Kubernetes container scope sits at level 4).
pub const MAX_CGROUP_WALK_DEPTH: u32 = 6;


/// The most directory entries read from one directory (a cgroup directory holds about 60 control files).
pub const MAX_CGROUP_DIR_ENTRIES: usize = 4096;


/// The most entry reads of one walk: every opened directory read to its entry cap.
pub const MAX_WALK_STEPS: usize = MAX_CGROUP_WALK_DIRS * MAX_CGROUP_DIR_ENTRIES;


/// The magic number of a cgroup2 filesystem (`CGROUP2_SUPER_MAGIC`).
pub const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;


/// The production cgroup mount.
pub const CGROUP_ROOT_PATH: &str = "/sys/fs/cgroup";


/// The only top-level directories a walk enters: the runtime roots.
pub const RUNTIME_ROOTS: [&str; 5] = ["system.slice", "machine.slice", "kubepods.slice", "kubepods", "docker"];


/// The owner every directory a walk enters must have.
pub const ROOT_UID: u32 = 0;


/// What the walk needs of the host: the cgroup mount, the filesystem it must be, the owner it trusts and the monotonic clock.
#[derive(Clone, Debug)]
pub struct CgroupEnv {
    pub root: PathBuf,
    pub fs_magic: u64,
    pub trusted_uid: u32,
    pub now_ns: NanosFn,
}


/// What a walk read from one directory handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirMeta {
    pub dev: u64,
    pub uid: u32,
    pub ino: u64,
    pub directory: bool,
}


/// The bound that stopped a walk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalkBound {
    Dirs,
    Depth,
    Entries,
    Read,
}


/// Why no walk happened.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WalkError {
    #[error("the cgroup root cannot be opened: {0}")]
    Open(Errno),
    #[error("the cgroup root is not a cgroup2 mount")]
    NotCgroup2,
    #[error("the cgroup root is not owned by the trusted user")]
    Untrusted,
}


/// What one walk found; `seen` holds the id of every directory entered, `truncated` the bound that stopped it, `skipped` the entries refused.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WalkOutcome {
    pub containers: Vec<(u64, Container)>,
    pub seen: Vec<u64>,
    pub truncated: Option<WalkBound>,
    pub skipped: u64,
}


/// One directory being read.
#[derive(Debug)]
pub struct Frame {
    pub dir: Dir,
    pub fd: OwnedFd,
    pub path: String,
    pub level: u32,
    pub read: usize,
}


/// The walk in progress.
#[derive(Debug)]
pub struct WalkState {
    pub stack: Vec<Frame>,
    pub out: WalkOutcome,
    pub opened: usize,
    pub root_dev: u64,
    pub trusted_uid: u32,
}


/// One entry read from a directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub name: Option<String>,
    pub directory: bool,
}


/// What reading the top directory gave.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Next {
    Finished(Option<WalkBound>),
    Entry(Candidate),
}


/// The word of a bound, for the status and the log.
pub fn bound_name(bound: WalkBound) -> &'static str {
    match bound {
        WalkBound::Dirs => "dirs",
        WalkBound::Depth => "depth",
        WalkBound::Entries => "entries",
        WalkBound::Read => "read",
    }
}


/// Whether a directory is entered: a directory, on the root's device, owned by the trusted uid. A delegated subtree is owned by its user and is never entered.
pub fn dir_trusted(meta: &DirMeta, root_dev: u64, trusted_uid: u32) -> bool {
    meta.directory && meta.dev == root_dev && meta.uid == trusted_uid
}


/// Opens the cgroup root once without following a link, and proves it is a cgroup2 mount owned by the trusted uid.
pub fn open_root(env: &CgroupEnv) -> Result<(OwnedFd, DirMeta), WalkError> {
    let fd = openat(
        CWD,
        env.root.as_path(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(WalkError::Open)?;
    let magic = fstatfs(&fd).map_err(WalkError::Open)?.f_type;
    (u64::try_from(magic).ok() == Some(env.fs_magic))
        .then_some(())
        .ok_or(WalkError::NotCgroup2)?;
    let meta = meta_of(&fd).map_err(WalkError::Open)?;
    (meta.uid == env.trusted_uid).then_some(()).ok_or(WalkError::Untrusted)?;
    Ok((fd, meta))
}


/// The device, owner, inode and type read from an open handle.
pub fn meta_of(fd: &OwnedFd) -> Result<DirMeta, Errno> {
    let stat = fstat(fd)?;
    Ok(DirMeta {
        dev: stat.st_dev,
        uid: stat.st_uid,
        ino: stat.st_ino,
        directory: FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
    })
}


/// The next entry of a directory, or why it ends: its entries cap, its end or a failed read.
pub fn next_entry(frame: &mut Frame) -> Next {
    if frame.read >= MAX_CGROUP_DIR_ENTRIES {
        Next::Finished(Some(WalkBound::Entries))
    } else {
        frame.read += 1;
        next_of(frame.dir.read().map(|read| read.map(|entry| candidate_of(&entry))))
    }
}


/// The candidate of one directory entry: a UTF-8 name and whether it may be a directory.
pub fn candidate_of(entry: &rustix::fs::DirEntry) -> Candidate {
    Candidate {
        name: entry.file_name().to_str().ok().map(str::to_owned),
        directory: matches!(entry.file_type(), FileType::Directory | FileType::Unknown),
    }
}


/// What one read of a directory means: an entry, the end, or a failed read that is a named bound and never a clean end.
pub fn next_of(read: Option<Result<Candidate, Errno>>) -> Next {
    match read {
        None => Next::Finished(None),
        Some(Err(errno)) => read_failed(errno),
        Some(Ok(candidate)) => Next::Entry(candidate),
    }
}


/// The end of a directory whose entries cannot be read: a named bound, never a clean end.
pub fn read_failed(errno: Errno) -> Next {
    tracing::debug!(?errno, "a cgroup directory entry cannot be read");
    Next::Finished(Some(WalkBound::Read))
}


/// Whether an entry is worth opening at `level`: a directory with a UTF-8 name that is not a dot entry, and at the top only a runtime root.
pub fn worth_opening(candidate: &Candidate, level: u32) -> Option<&str> {
    candidate
        .name
        .as_deref()
        .filter(|name| candidate.directory && *name != "." && *name != "..")
        .filter(|name| level > 0 || RUNTIME_ROOTS.contains(name))
}


/// The path of a child of the directory at `parent`.
pub fn child_path(parent: &str, name: &str) -> String {
    format!("{parent}/{name}")
}


/// Opens a child of `parent` without following a link, reads its handle and keeps it only when it is trusted.
pub fn open_child(parent: &Frame, name: &str, root_dev: u64, trusted_uid: u32) -> Result<(OwnedFd, DirMeta), Errno> {
    let fd = openat(
        &parent.fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let meta = meta_of(&fd)?;
    dir_trusted(&meta, root_dev, trusted_uid).then_some(()).ok_or(Errno::PERM)?;
    Ok((fd, meta))
}


/// Enters one directory entry: records its id and its container, and pushes it. A refused entry is counted in `skipped` and the walk goes on.
pub fn enter(state: WalkState, name: &str) -> WalkState {
    let mut current = state;
    let opened = current.stack.last().map(|parent| {
        let level = parent.level + 1;
        let path = child_path(&parent.path, name);
        open_child(parent, name, current.root_dev, current.trusted_uid)
            .and_then(|(fd, meta)| Dir::read_from(&fd).map(|dir| (fd, dir, meta, path, level)))
    });
    match opened {
        Some(Ok((fd, dir, meta, path, level))) => {
            current.opened += 1;
            current.out.seen.push(meta.ino);
            if let Verdict::Container(container) = path_verdict(level, &path, false) {
                current.out.containers.push((meta.ino, container));
            }
            current.stack.push(Frame {
                dir,
                fd,
                path,
                level,
                read: 0,
            });
        }
        Some(Err(errno)) => {
            tracing::debug!(?errno, "a cgroup directory is not entered");
            current.out.skipped += 1;
        }
        None => {}
    }
    current
}


/// Handles one candidate against the depth and directory bounds.
pub fn visit(state: WalkState, candidate: &Candidate) -> WalkState {
    let mut current = state;
    let level = current.stack.last().map_or(0, |frame| frame.level);
    match worth_opening(candidate, level) {
        None => current,
        Some(_) if level + 1 > MAX_CGROUP_WALK_DEPTH => {
            current.out.truncated = current.out.truncated.or(Some(WalkBound::Depth));
            current
        }
        Some(_) if current.opened >= MAX_CGROUP_WALK_DIRS => {
            current.out.truncated = current.out.truncated.or(Some(WalkBound::Dirs));
            current.stack.clear();
            current
        }
        Some(name) => {
            let owned = name.to_owned();
            enter(current, &owned)
        }
    }
}


/// One entry read of the walk; the walk is over when no directory is left to read.
pub fn step(state: WalkState) -> ControlFlow<WalkState, WalkState> {
    let mut current = state;
    match current.stack.last_mut().map(next_entry) {
        None => ControlFlow::Break(current),
        Some(Next::Finished(bound)) => {
            current.stack.pop();
            current.out.truncated = current.out.truncated.or(bound);
            ControlFlow::Continue(current)
        }
        Some(Next::Entry(candidate)) => ControlFlow::Continue(visit(current, &candidate)),
    }
}


/// Walks the runtime roots in at most `max_steps` entry reads, depth first, with no recursion.
pub fn walk_with(env: &CgroupEnv, max_steps: usize) -> Result<WalkOutcome, WalkError> {
    let (fd, meta) = open_root(env)?;
    let dir = Dir::read_from(&fd).map_err(WalkError::Open)?;
    let start = WalkState {
        stack: vec![Frame {
            dir,
            fd,
            path: String::new(),
            level: 0,
            read: 0,
        }],
        out: WalkOutcome::default(),
        opened: 0,
        root_dev: meta.dev,
        trusted_uid: env.trusted_uid,
    };
    let ended = (0..max_steps).try_fold(start, |state, _| step(state));
    let finished = match ended {
        ControlFlow::Break(done) => done,
        ControlFlow::Continue(unfinished) => WalkState {
            out: WalkOutcome {
                truncated: unfinished.out.truncated.or(Some(WalkBound::Entries)),
                ..unfinished.out
            },
            ..unfinished
        },
    };
    Ok(finished.out)
}


/// The production walk.
pub fn walk_runtime_roots(env: &CgroupEnv) -> Result<WalkOutcome, WalkError> {
    walk_with(env, MAX_WALK_STEPS)
}
