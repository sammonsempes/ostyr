use crate::error::ConnectorError;
use crate::kill::signal_user;
use crate::pool::{Lease, Pool, PERMISSION_BITS, PRIVATE_DIRECTORY_MODE};
use crate::run::{check_program, LaunchPlan, ROOT_UID};
use crate::scan::errno_error;
use crate::types::{HookFn, LaunchFn};
use core_config::trusted_dir::open_trusted_dir;
use rustix::fs::{fchmod, fchown, fstat, fstatfs, mkdirat, openat, unlinkat, AtFlags, FileType, Gid, Mode, OFlags, RawMode, Uid};
use rustix::io::Errno;
use script_library::launch::wait_deadline;
use script_library::model::RunAs;
use std::ffi::OsString;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;


pub const WORK_ROOT: &str = "/run/ostyr-connector/work";


pub const TMPFS_MAGIC: u64 = 0x0102_1994;


pub const SCRATCH_PREFIX: &str = "scratch-";


pub const SCRATCH_MODE: RawMode = 0o701;


pub const FIND_PATH: &str = "/usr/bin/find";


pub const FIND_ARGUMENTS: [&str; 4] = [".", "-mindepth", "1", "-delete"];


pub const CLEANUP_SECONDS: u64 = 10;


pub const REAP_SECONDS: u64 = 5;


/// The run's working directory below the work root: held by its handle, owned by the run uid, removed after the run.
#[derive(Debug)]
pub struct Scratch {
    pub path: PathBuf,
    pub name: String,
    pub handle: OwnedFd,
}


/// The work root is a tmpfs closed to everyone else; `open_trusted_dir` has already judged its owner and every ancestor.
pub fn open_work_root(path: &Path, runner_uid: u32) -> Result<OwnedFd, ConnectorError> {
    let label = path.display().to_string();
    let directory = open_trusted_dir(path, runner_uid)?;
    fstatfs(&directory)
        .and_then(|filesystem| fstat(&directory).map(|stat| (filesystem.f_type, stat)))
        .map_err(errno_error(&label))
        .and_then(|(magic, stat)| {
            if u64::try_from(magic) != Ok(TMPFS_MAGIC) {
                Err(ConnectorError::ScratchNotTmpfs)
            } else if stat.st_mode & PERMISSION_BITS != PRIVATE_DIRECTORY_MODE {
                Err(ConnectorError::Invalid { field: "work root" })
            } else {
                Ok(directory)
            }
        })
}


pub fn no_hook(_root: std::os::fd::BorrowedFd<'_>, _name: &str) {}


/// A name that exists is a leftover, never reused; no room is its own refusal.
pub fn mkdir_error(uid: u32, name: &str) -> impl Fn(Errno) -> ConnectorError + '_ {
    move |errno| match errno {
        Errno::EXIST => ConnectorError::ScratchLeftover { uid },
        Errno::NOSPC | Errno::DQUOT => ConnectorError::ScratchFull,
        other => errno_error(name)(other),
    }
}


/// A directory, owned by the run uid and gid, with exactly the pinned mode.
pub fn scratch_is_sound(stat: &rustix::fs::Stat, uid: u32, gid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_uid == uid
        && stat.st_gid == gid
        && stat.st_mode & PERMISSION_BITS == SCRATCH_MODE
}


/// Everything after the `mkdirat` goes through the opened handle: `fchmod` first (a mode change on another uid's directory needs `CAP_FOWNER`), then `fchown`, then a check.
pub fn open_scratch(pool: &Pool, lease: &Lease, name: &str) -> Result<Scratch, ConnectorError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(pool.work.as_fd(), name, flags, Mode::empty())
        .and_then(|handle| {
            fchmod(&handle, Mode::from_bits_truncate(SCRATCH_MODE))
                .and_then(|()| fchown(&handle, Some(Uid::from_raw(lease.uid)), Some(Gid::from_raw(lease.gid))))
                .and_then(|()| fstat(&handle))
                .map(|stat| (handle, stat))
        })
        .map_err(errno_error(name))
        .and_then(|(handle, stat)| {
            let sound = scratch_is_sound(&stat, lease.uid, lease.gid);
            sound
                .then(|| Scratch {
                    path: pool.config.work_root.join(name),
                    name: name.to_owned(),
                    handle,
                })
                .ok_or(ConnectorError::Invalid { field: "scratch directory" })
        })
}


/// `mkdirat` relative to the held root (an existing name is a leftover and stays); a scratch that failed after its `mkdirat` is empty and ours, so it is removed again.
pub fn create_scratch(pool: &Pool, lease: &Lease, hook: HookFn) -> Result<Scratch, ConnectorError> {
    let name = format!("{SCRATCH_PREFIX}{}", lease.uid);
    mkdirat(pool.work.as_fd(), name.as_str(), Mode::from_bits_truncate(PRIVATE_DIRECTORY_MODE)).map_err(mkdir_error(lease.uid, &name))?;
    hook(pool.work.as_fd(), &name);
    open_scratch(pool, lease, &name).inspect_err(|_refused| remove_empty(pool, &name))
}


/// Removes the empty directory this run made; a failure is logged, never raised over the refusal that led here.
pub fn remove_empty(pool: &Pool, name: &str) {
    if let Err(errno) = unlinkat(pool.work.as_fd(), name, AtFlags::REMOVEDIR) {
        log::warn!("a refused scratch directory was not removed: {errno}");
    }
}


/// What the cleanup child needs: the `find` program, its deadline and the launcher that drops privileges.
pub fn cleanup_plan(find: &Path, setpriv: &Path, lease: &Lease, scratch: &Scratch) -> LaunchPlan {
    LaunchPlan {
        argv: std::iter::once(find.as_os_str().to_owned())
            .chain(FIND_ARGUMENTS.iter().map(OsString::from))
            .collect(),
        run_as: RunAs {
            uid: lease.uid,
            gid: lease.gid,
        },
        directory: scratch.path.clone(),
        setpriv: setpriv.to_path_buf(),
        unshare: None,
    }
}


/// Everything the cleanup of one scratch directory uses; the signaller of the run user is the one the kill rounds use.
pub struct CleanupHost<'a> {
    pub launch: LaunchFn,
    pub find: &'a Path,
    pub setpriv: &'a Path,
    pub kill: &'a crate::kill::KillHost,
    pub deadline: Duration,
}


/// A wait that failed is logged by its kind and read as a cleanup that did not end.
pub fn wait_failed(error: std::io::Error) -> std::io::Error {
    let kind = error.kind();
    log::warn!("waiting for a cleanup failed: {kind:?}");
    error
}


/// `find . -mindepth 1 -delete` as the run uid, cwd the scratch directory, never following a link; then the directory itself is removed by the runner.
pub fn clean_scratch(host: &CleanupHost<'_>, pool: &Pool, lease: &Lease, scratch: &Scratch) -> Result<(), ConnectorError> {
    check_program(host.find, ROOT_UID)?;
    let plan = cleanup_plan(host.find, host.setpriv, lease, scratch);
    let mut command = (host.launch)(&plan);
    let mut child = command
        .env_clear()
        .current_dir(&scratch.path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(ConnectorError::Launch)?;
    let finished = wait_deadline(&mut child, host.deadline).map_err(wait_failed).unwrap_or(None);
    let ended = finished.map_or_else(
        || {
            let killed = signal_user(host.kill, lease.uid).is_ok();
            let reaped = wait_deadline(&mut child, Duration::from_secs(REAP_SECONDS)).is_ok();
            log::warn!("a cleanup of a scratch directory timed out: killed {killed}, reaped {reaped}");
            None
        },
        Some,
    );
    ended
        .filter(|status| status.success())
        .ok_or(ConnectorError::CleanupFailed { uid: lease.uid })?;
    unlinkat(pool.work.as_fd(), scratch.name.as_str(), AtFlags::REMOVEDIR).map_err(errno_error(&scratch.name))
}
