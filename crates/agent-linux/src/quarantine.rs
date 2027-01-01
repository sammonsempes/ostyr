use crate::dispatch::publish_outcome;
use crate::model::{
    LinuxFile, OutcomeTicket, StateDir, MOUNT_PATH, NFT_PATH, NSENTER_PATH, OSQUERYI_PATH, PRLIMIT_PATH, SYSTEMCTL_PATH, UMOUNT_PATH, UNSHARE_PATH,
};
use crate::reboot::SHUTDOWN_PATH;
use crate::types::{
    CountFn, CountSpawnFn, FileId, FillFn, LeafOpenFn, MountTypeFn, OrderSpawnFn, QuarantineStepFn, QuarantineWriteFn, SyncDirFn, UnnamedFn,
};
use agent_channel::agent_app::AgentFile;
use agent_command::action::validate_quarantine;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use rustix::fs::{
    fstat, fstatfs, fstatvfs, fsync, mkdirat, openat, openat2, renameat_with, statat, unlinkat, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags,
    ResolveFlags, Stat,
};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use time::OffsetDateTime;


pub const QUARANTINE_MODULE: &str = "agent_linux_command";


pub const VAULT_NAME: &str = "quarantine";


pub const STAGING_PREFIX: &str = ".ostyr-q-";


pub const STAGING_ATTEMPTS: usize = 4;


pub const STAGING_RANDOM_BYTES: usize = 8;


pub const COUNT_THREAD_NAME: &str = "quarantine-count";


pub const ORDER_THREAD_NAME: &str = "quarantine-order";


pub const COUNT_UNAVAILABLE: &str = "unavailable";


pub const MAX_QUARANTINE_ENTRIES: usize = 1_024;


pub const MAX_QUARANTINE_TOTAL_BYTES: u64 = 4_294_967_296;


pub const MIN_FREE_BYTES: u64 = 1_073_741_824;


pub const MAX_PROTECTED_PROCESSES: usize = 256;


pub const MAX_PROTECTED_MAPPINGS: usize = 65_536;


pub const MAX_PROCESS_SCAN: usize = 65_536;


pub const MAX_CGROUP_PROCS_BYTES: u64 = 65_536;


pub const MAX_MOUNTINFO_LINES: usize = 65_536;


pub const MAX_MOUNTINFO_LINE_BYTES: u64 = 16_384;


pub const MAX_FDINFO_BYTES: u64 = 4_096;


pub const FS_TYPE_BYTES: usize = 32;


pub const MOUNTINFO_PATH: &str = "/proc/self/mountinfo";


pub const FDINFO_ROOT: &str = "/proc/self/fdinfo";


/// The filesystem type names of `mountinfo` a quarantine may touch: the same set as `ALLOWED_FILESYSTEMS`, by name.
pub const ALLOWED_FS_TYPES: [&str; 10] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "overlay", "f2fs", "squashfs", "vfat"];


pub const SSHD_PATH: &str = "/usr/sbin/sshd";


pub const SELF_EXE_PATH: &str = "/proc/self/exe";


pub const INIT_EXE_PATH: &str = "/proc/1/exe";


pub const PROC_ROOT: &str = "/proc";


pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";


pub const SYSTEM_FILES: [&str; 5] = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers"];


pub const SYSTEM_DIRECTORIES: [&str; 3] = ["/boot", "/usr/lib/modules", "/lib/modules"];


pub const PROGRAM_PATHS: [&str; 10] = [
    NFT_PATH,
    SYSTEMCTL_PATH,
    SHUTDOWN_PATH,
    PRLIMIT_PATH,
    UNSHARE_PATH,
    NSENTER_PATH,
    MOUNT_PATH,
    UMOUNT_PATH,
    OSQUERYI_PATH,
    SSHD_PATH,
];


/// Filesystem magics a quarantine may touch: ext2/3/4, xfs, btrfs, tmpfs, overlayfs, f2fs, squashfs, vfat; any other is refused by magic.
pub const ALLOWED_FILESYSTEMS: [u64; 8] = [
    0xEF53,
    0x5846_5342,
    0x9123_683E,
    0x0102_1994,
    0x794C_7630,
    0xF2F5_2010,
    0x7371_7368,
    0x4D44,
];


/// Names an entry may hold (`.bin` and `.meta`) and the orphan names read beyond them.
pub const NAMES_PER_ENTRY: usize = 2;


pub const NAME_SLACK: usize = 2;


pub const DOT_NAMES: usize = 2;


pub const GROUP_OTHER_BITS: u32 = 0o077;


pub const META_MAGIC: &str = "ostyr-quarantine-v1";


pub const WORD_QUARANTINED: &str = "quarantined";


pub const WORD_INVALID: &str = "invalid_request";


pub const WORD_IO: &str = "io_failed";


pub const WORD_NO_SUCH_FILE: &str = "no_such_file";


pub const WORD_SYMLINK: &str = "path_has_symlink";


pub const WORD_NOT_DIRECTORY: &str = "not_a_directory";


pub const WORD_NOT_REGULAR: &str = "not_regular";


pub const WORD_HARD_LINKED: &str = "hard_linked";


pub const WORD_SIZE_CHANGED: &str = "size_changed";


pub const WORD_DIGEST: &str = "digest_mismatch";


pub const WORD_MOUNT_POINT: &str = "mount_point";


pub const WORD_PROTECTED: &str = "protected_path";


pub const WORD_PROTECTED_UNKNOWN: &str = "protected_set_unknown";


pub const WORD_UNSUPPORTED_FS: &str = "unsupported_filesystem";


pub const WORD_MOUNT_TABLE: &str = "mount_table_unknown";


pub const COUNT_STARTED: &str = "started";


pub const COUNT_BUSY: &str = "busy";


pub const WORD_ENTRY_EXISTS: &str = "entry_exists";


pub const WORD_STORE_FULL: &str = "store_full";


pub const WORD_DISK_LOW: &str = "disk_low";


pub const WORD_VAULT_UNTRUSTED: &str = "vault_untrusted";


pub const WORD_STORE_WRITE: &str = "store_write_failed";


pub const WORD_STAGING_TAKEN: &str = "staging_name_taken";


pub const WORD_COPIED_NOT_REMOVED: &str = "copied_not_removed";


pub const WORD_CHANGED: &str = "changed";


pub const WORD_OPENAT2_UNSUPPORTED: &str = "openat2_unsupported";


pub const WORD_CHANGED_NOT_RESTORED: &str = "changed_not_restored";


pub const WORD_OTHER_LINK: &str = "other_link_remains";


pub const WORD_WORKER_UNAVAILABLE: &str = "worker_unavailable";


pub const WORD_WORKER_LOST: &str = "worker_lost";


/// Where an order is: after the leaf pin, after the read, before and after the rename of the original; the hook of a test runs at each point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    AfterPin,
    AfterRead,
    BeforeRename,
    AfterRename,
    BeforeCreate,
    BeforeLink,
    AfterCreate,
}


/// A verified quarantine order: the path, the digest and the size the platform signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineTarget {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}


/// What a refused or failed quarantine reports: one fixed word, plus the errno, the filesystem magic and the kept entry when known.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("quarantine order failed: {word}")]
pub struct Fault {
    pub word: &'static str,
    pub errno: Option<i32>,
    pub magic: Option<u64>,
    pub entry: Option<u64>,
    pub fs_type: Option<String>,
}


/// A done quarantine: the entry number and the identity of the removed file, which the count of running processes looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub entry: u64,
    pub id: FileId,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuarantineLimits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
    pub min_free_bytes: u64,
    pub max_processes: usize,
    pub max_mappings: usize,
    pub max_scan: usize,
}


/// The files and directories that are never quarantined, the processes whose mappings are protected, the limits and the injected steps.
#[derive(Clone)]
pub struct QuarantineEnv {
    pub files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
    pub proc_root: PathBuf,
    pub pids: Vec<u32>,
    pub cgroup_procs: Option<PathBuf>,
    pub limits: QuarantineLimits,
    pub write: QuarantineWriteFn,
    pub sync_dir: SyncDirFn,
    pub unnamed: UnnamedFn,
    pub open_leaf: LeafOpenFn,
    pub step: QuarantineStepFn,
    pub mount_type: MountTypeFn,
    pub count: CountFn,
    pub fill: FillFn,
    pub spawn: CountSpawnFn,
    pub order_spawn: OrderSpawnFn,
    pub count_slot: Arc<AtomicBool>,
    pub running_audit: Arc<core_config::types::SharedAuditFn>,
}


/// Held by the one count thread in flight; released when the thread ends, whatever the way.
pub struct CountSlot {
    pub slot: Arc<AtomicBool>,
}


impl Drop for CountSlot {
    fn drop(&mut self) {
        self.slot.store(false, Ordering::Release);
    }
}


/// The identities that may never be quarantined: directories crossed and files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Protected {
    pub directories: Vec<FileId>,
    pub files: Vec<FileId>,
}


/// The two files of a stored entry, by identity, so a rollback removes only what this order created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    pub entry: u64,
    pub bin: FileId,
    pub meta: FileId,
}


/// What the vault allows: the next entry number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub entry: u64,
}


pub fn fault(word: &'static str) -> Fault {
    Fault {
        word,
        errno: None,
        magic: None,
        entry: None,
        fs_type: None,
    }
}


impl From<Errno> for Fault {
    fn from(errno: Errno) -> Self {
        let word = match errno {
            Errno::NOENT => WORD_NO_SUCH_FILE,
            Errno::EXIST => WORD_ENTRY_EXISTS,
            _ => WORD_IO,
        };
        Self {
            errno: Some(errno.raw_os_error()),
            ..fault(word)
        }
    }
}


impl From<io::Error> for Fault {
    fn from(error: io::Error) -> Self {
        error
            .raw_os_error()
            .map_or_else(|| fault(WORD_IO), |code| Errno::from_raw_os_error(code).into())
    }
}


pub fn unknown<Source>(_source: Source) -> Fault {
    fault(WORD_PROTECTED_UNKNOWN)
}


pub fn default_limits() -> QuarantineLimits {
    QuarantineLimits {
        max_entries: MAX_QUARANTINE_ENTRIES,
        max_total_bytes: MAX_QUARANTINE_TOTAL_BYTES,
        min_free_bytes: MIN_FREE_BYTES,
        max_processes: MAX_PROTECTED_PROCESSES,
        max_mappings: MAX_PROTECTED_MAPPINGS,
        max_scan: MAX_PROCESS_SCAN,
    }
}


pub fn no_step(_step: Step, _parent: &OwnedFd, _name: &str) {}


pub fn write_synced(file: &File, bytes: &[u8]) -> io::Result<()> {
    let mut writer = file;
    writer.write_all(bytes)?;
    file.sync_all()
}


pub fn open_unnamed(parent: &OwnedFd) -> rustix::io::Result<OwnedFd> {
    openat(parent, ".", OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC, Mode::RUSR | Mode::WUSR)
}


pub fn sync_vault(directory: &OwnedFd) -> io::Result<()> {
    Ok(fsync(directory)?)
}


/// The agent's own files and every program it runs: the leaf identities no order may quarantine.
pub fn protected_files(settings: &Path, file: &LinuxFile, agent: &AgentFile, agent_file: &Path) -> Vec<PathBuf> {
    [SELF_EXE_PATH, INIT_EXE_PATH]
        .iter()
        .chain(PROGRAM_PATHS.iter())
        .chain(SYSTEM_FILES.iter())
        .map(PathBuf::from)
        .chain([
            settings.to_path_buf(),
            agent_file.to_path_buf(),
            file.export_path.clone(),
            file.cursor_file.clone(),
            file.audit_file.clone(),
            file.credentials_path.clone(),
            agent.certificate.clone(),
            agent.key.clone(),
            agent.platform_ca.clone(),
            agent.keys_file.clone(),
            agent.state_file.clone(),
            agent.audit_file.clone(),
            agent.spool_file.clone(),
            agent.sequence_file.clone(),
            agent.executed_file.clone(),
        ])
        .collect()
}


/// The production environment; the cgroup of the agent is none when the host has no cgroup v2 path for it.
pub fn production_quarantine_env(
    files: Vec<PathBuf>,
    own_cgroup: Option<&str>,
    running_audit: Arc<core_config::types::SharedAuditFn>,
) -> QuarantineEnv {
    QuarantineEnv {
        files,
        directories: SYSTEM_DIRECTORIES.iter().map(PathBuf::from).collect(),
        proc_root: PathBuf::from(PROC_ROOT),
        pids: vec![std::process::id(), 1],
        cgroup_procs: own_cgroup.map(|path| Path::new(CGROUP_ROOT).join(path.trim_start_matches('/')).join("cgroup.procs")),
        limits: default_limits(),
        write: write_synced,
        sync_dir: sync_vault,
        unnamed: open_unnamed,
        open_leaf: open_beneath,
        step: no_step,
        mount_type,
        count: count_running,
        fill: fill_random,
        spawn: spawn_named,
        order_spawn: spawn_order,
        count_slot: Arc::new(AtomicBool::new(false)),
        running_audit,
    }
}


pub fn identity_of(stat: &Stat) -> FileId {
    (stat.st_dev, stat.st_ino)
}


/// The identity of a path by `stat` (symlinks followed); a missing path is none, any other failure is `protected_set_unknown`.
pub fn stat_identity(path: &Path) -> Result<Option<FileId>, Fault> {
    match fs::metadata(path) {
        Ok(found) => Ok(Some((found.dev(), found.ino()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(fault(WORD_PROTECTED_UNKNOWN)),
    }
}


pub fn identities(paths: &[PathBuf]) -> Result<Vec<FileId>, Fault> {
    let found = paths.iter().map(|path| stat_identity(path)).collect::<Result<Vec<_>, _>>()?;
    Ok(found.into_iter().flatten().collect())
}


/// The files a process maps, by `stat` of its `map_files` entries; more than `room` is `protected_set_unknown`.
pub fn mapped_files(proc_root: &Path, pid: u32, room: usize) -> Result<Vec<FileId>, Fault> {
    match fs::read_dir(proc_root.join(pid.to_string()).join("map_files")) {
        Ok(entries) => {
            let listed = entries
                .take(room + 1)
                .map(|entry| entry.map(|found| found.path()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(unknown)?;
            if listed.len() > room {
                Err(fault(WORD_PROTECTED_UNKNOWN))
            } else {
                identities(&listed)
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(fault(WORD_PROTECTED_UNKNOWN)),
    }
}


/// The pids of the agent's cgroup leaf, none when the host gave no cgroup; a file over the cap or with a bad line is `protected_set_unknown`.
pub fn cgroup_pids(env: &QuarantineEnv) -> Result<Vec<u32>, Fault> {
    match &env.cgroup_procs {
        None => Ok(Vec::new()),
        Some(path) => {
            let mut text = String::new();
            File::open(path)
                .and_then(|file| file.take(MAX_CGROUP_PROCS_BYTES + 1).read_to_string(&mut text))
                .map_err(unknown)?;
            if text.len() as u64 > MAX_CGROUP_PROCS_BYTES {
                Err(fault(WORD_PROTECTED_UNKNOWN))
            } else {
                text.lines().map(|line| line.parse::<u32>().map_err(unknown)).collect()
            }
        }
    }
}


/// The directories no order may cross: the state directory and the listed system directories (a restore needs only these).
pub fn protected_directories(env: &QuarantineEnv, state: &StateDir) -> Result<Vec<FileId>, Fault> {
    let mut directories = identities(&env.directories)?;
    directories.push(identity_of(&fstat(&state.handle)?));
    Ok(directories)
}


/// Rebuilt for each order: the state directory, the listed directories, the listed files and every file mapped by the agent, PID 1 and the agent's cgroup.
pub fn build_protected(env: &QuarantineEnv, state: &StateDir) -> Result<Protected, Fault> {
    let directories = protected_directories(env, state)?;
    let mut pids = env.pids.clone();
    pids.extend(cgroup_pids(env)?);
    if pids.len() > env.limits.max_processes {
        Err(fault(WORD_PROTECTED_UNKNOWN))?;
    }
    let mapped = pids.iter().try_fold(Vec::new(), |mut all: Vec<FileId>, pid| {
        let room = env.limits.max_mappings.saturating_sub(all.len());
        all.extend(mapped_files(&env.proc_root, *pid, room)?);
        Ok::<_, Fault>(all)
    })?;
    let mut files = identities(&env.files)?;
    files.extend(mapped);
    Ok(Protected { directories, files })
}


pub fn check_filesystem(handle: &impl AsFd) -> Result<(), Fault> {
    let magic = fstatfs(handle)?.f_type as u64;
    if ALLOWED_FILESYSTEMS.contains(&magic) {
        Ok(())
    } else {
        Err(Fault {
            magic: Some(magic),
            ..fault(WORD_UNSUPPORTED_FS)
        })
    }
}


/// A directory handle judged before anything below it is opened: an allowed filesystem and not a protected directory.
pub fn admit_directory(handle: OwnedFd, protected: &[FileId]) -> Result<(OwnedFd, FileId), Fault> {
    check_filesystem(&handle)?;
    let id = identity_of(&fstat(&handle)?);
    if protected.contains(&id) {
        Err(fault(WORD_PROTECTED))
    } else {
        Ok((handle, id))
    }
}


pub fn table_unknown<Source>(_source: Source) -> Fault {
    fault(WORD_MOUNT_TABLE)
}


/// The mount id of a pinned handle, from its `fdinfo` (a `mnt_id:` line); anything else is `mount_table_unknown`.
pub fn mount_id(pinned: &impl AsFd) -> Result<u64, Fault> {
    let mut text = String::new();
    File::open(format!("{FDINFO_ROOT}/{}", pinned.as_fd().as_raw_fd()))
        .and_then(|file| file.take(MAX_FDINFO_BYTES).read_to_string(&mut text))
        .map_err(table_unknown)?;
    mount_id_in(&text)
}


pub fn mount_id_in(text: &str) -> Result<u64, Fault> {
    text.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or(fault(WORD_MOUNT_TABLE))
}


/// One line, at most `max_line` bytes; none at the end of the table.
pub fn next_line(reader: &mut impl BufRead, max_line: u64) -> Result<Option<String>, Fault> {
    let mut raw = Vec::new();
    let read = reader.by_ref().take(max_line + 1).read_until(b'\n', &mut raw).map_err(table_unknown)?;
    if read == 0 {
        Ok(None)
    } else if read as u64 > max_line {
        Err(fault(WORD_MOUNT_TABLE))
    } else {
        Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
    }
}


/// The filesystem type of a `mountinfo` line with this mount id: the token after the lone `-`.
pub fn type_of_line(line: &str, id: u64) -> Option<String> {
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?.parse::<u64>().ok()?;
    if first == id {
        tokens.skip_while(|token| *token != "-").nth(1).map(str::to_owned)
    } else {
        None
    }
}


/// The type of mount `id`, one line at a time under a line count and a line size cap; a table that ends or breaks a cap without the id is `mount_table_unknown`.
pub fn mount_type_in(mut reader: impl BufRead, id: u64, max_lines: usize, max_line: u64) -> Result<String, Fault> {
    (0..max_lines)
        .find_map(|_| match next_line(&mut reader, max_line) {
            Ok(Some(line)) => type_of_line(&line, id).map(Ok),
            Ok(None) => Some(Err(fault(WORD_MOUNT_TABLE))),
            Err(failed) => Some(Err(failed)),
        })
        .unwrap_or(Err(fault(WORD_MOUNT_TABLE)))
}


/// The production reader of the mount table.
pub fn mount_type(id: u64) -> Result<String, Fault> {
    let table = File::open(MOUNTINFO_PATH).map_err(table_unknown)?;
    mount_type_in(BufReader::new(table), id, MAX_MOUNTINFO_LINES, MAX_MOUNTINFO_LINE_BYTES)
}


/// The type text of a refusal: printable ASCII only, at most `FS_TYPE_BYTES`.
pub fn printable_type(kind: &str) -> String {
    kind.chars().filter(char::is_ascii_graphic).take(FS_TYPE_BYTES).collect()
}


pub fn check_mount_type(reader: MountTypeFn, id: u64) -> Result<(), Fault> {
    let kind = reader(id)?;
    if ALLOWED_FS_TYPES.contains(&kind.as_str()) {
        Ok(())
    } else {
        Err(Fault {
            fs_type: Some(printable_type(&kind)),
            ..fault(WORD_UNSUPPORTED_FS)
        })
    }
}


/// The mount of a pinned handle, its type checked when it is not the mount of the parent.
pub fn judge_mount(reader: MountTypeFn, pinned: &OwnedFd, previous: Option<u64>) -> Result<u64, Fault> {
    let id = mount_id(pinned)?;
    if previous == Some(id) {
        Ok(id)
    } else {
        check_mount_type(reader, id).map(|()| id)
    }
}


/// A handle that reads nothing from the filesystem: `O_PATH`, no `O_DIRECTORY`, never a symlink followed.
pub fn pin(parent: &impl AsFd, name: &str) -> Result<OwnedFd, Fault> {
    Ok(openat(parent, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?)
}


/// The directory a pinned handle names, opened for reading only after its mount was judged.
pub fn descend(pinned: &OwnedFd) -> Result<OwnedFd, Errno> {
    openat(
        pinned,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}


/// A failed descent: a link is `path_has_symlink`, another file `not_a_directory`; the pin was taken before the mount was judged, so `fstat` of it never blocks.
pub fn descend_fault(pinned: Result<Stat, Errno>, errno: Errno) -> Fault {
    if errno == Errno::NOTDIR {
        match pinned {
            Ok(found) if FileType::from_raw_mode(found.st_mode) == FileType::Symlink => fault(WORD_SYMLINK),
            Ok(_) => fault(WORD_NOT_DIRECTORY),
            Err(other) => other.into(),
        }
    } else {
        errno.into()
    }
}


/// One component: pinned, its mount judged, then opened as a directory and admitted; returns the handle, its identity and its mount id.
pub fn enter_directory(
    reader: MountTypeFn,
    parent: &OwnedFd,
    component: &str,
    previous: Option<u64>,
    protected: &[FileId],
) -> Result<(OwnedFd, FileId, u64), Fault> {
    let pinned = pin(parent, component)?;
    let mount = judge_mount(reader, &pinned, previous)?;
    let handle = descend(&pinned).map_err(|errno| descend_fault(fstat(&pinned), errno))?;
    let (admitted, id) = admit_directory(handle, protected)?;
    Ok((admitted, id, mount))
}


/// Walks from `/` one component at a time without following a link; nothing below a mount is opened before the mount's type is allowed.
pub fn walk(reader: MountTypeFn, directories: &[&str], protected: &[FileId]) -> Result<(OwnedFd, FileId, u64), Fault> {
    let pinned = rustix::fs::open("/", OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?;
    let mount = judge_mount(reader, &pinned, None)?;
    let (root, id) = admit_directory(descend(&pinned)?, protected)?;
    directories.iter().try_fold((root, id, mount), |(current, _id, previous), component| {
        enter_directory(reader, &current, component, Some(previous), protected)
    })
}


/// The directories and the leaf of a validated absolute path.
pub fn split_path(path: &str) -> Result<(Vec<&str>, &str), Fault> {
    let components: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let (leaf, directories) = components.split_last().ok_or(fault(WORD_INVALID))?;
    Ok((directories.to_vec(), leaf))
}


/// The facts of the opened leaf: a hard link, another size, another device than its parent or a protected identity refuses.
pub fn judge_leaf(stat: &Stat, size: u64, parent_device: u64, protected: &[FileId]) -> Result<(), Fault> {
    if stat.st_nlink != 1 {
        Err(fault(WORD_HARD_LINKED))
    } else if u64::try_from(stat.st_size) != Ok(size) {
        Err(fault(WORD_SIZE_CHANGED))
    } else if stat.st_dev != parent_device {
        Err(fault(WORD_MOUNT_POINT))
    } else if protected.contains(&identity_of(stat)) {
        Err(fault(WORD_PROTECTED))
    } else {
        Ok(())
    }
}


/// The refusal of the by-handle open: a mount crossed, a link, or a kernel without `openat2`; nothing falls back to an open by name.
pub fn open_fault(errno: Errno) -> Fault {
    match errno {
        Errno::XDEV => Fault {
            errno: Some(errno.raw_os_error()),
            ..fault(WORD_MOUNT_POINT)
        },
        Errno::LOOP => fault(WORD_SYMLINK),
        Errno::NOSYS => fault(WORD_OPENAT2_UNSUPPORTED),
        other => other.into(),
    }
}


/// The production leaf open: one `openat2` that refuses a mount, a link and a magic link in the path, so a mount on the name is `EXDEV` and never reaches its driver.
pub fn open_beneath(parent: &OwnedFd, name: &str) -> rustix::io::Result<OwnedFd> {
    openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH,
    )
}


/// A pinned leaf judged without touching the name: its mount must be the parent's and it must be a regular file; returns its identity.
pub fn judge_pin(env: &QuarantineEnv, pinned: &OwnedFd, parent_mount: u64) -> Result<FileId, Fault> {
    if judge_mount(env.mount_type, pinned, Some(parent_mount))? != parent_mount {
        Err(fault(WORD_MOUNT_POINT))?;
    }
    let found = fstat(pinned)?;
    match FileType::from_raw_mode(found.st_mode) {
        FileType::Symlink => Err(fault(WORD_SYMLINK)),
        FileType::RegularFile => Ok(identity_of(&found)),
        _ => Err(fault(WORD_NOT_REGULAR)),
    }
}


/// Pins the leaf and judges the pin, then opens it once by `openat2`; the handle must be the pinned inode, and nothing is ever stat-ed or opened by name.
pub fn open_leaf(
    env: &QuarantineEnv,
    parent: &OwnedFd,
    parent_mount: u64,
    name: &str,
    parent_device: u64,
    size: u64,
    protected: &[FileId],
) -> Result<(File, Stat), Fault> {
    let pinned = pin(parent, name)?;
    let pinned_id = judge_pin(env, &pinned, parent_mount)?;
    (env.step)(Step::AfterPin, parent, name);
    let handle = File::from((env.open_leaf)(parent, name).map_err(open_fault)?);
    let opened = fstat(&handle)?;
    if identity_of(&opened) != pinned_id {
        Err(fault(WORD_CHANGED))?;
    }
    check_filesystem(&handle)?;
    judge_leaf(&opened, size, parent_device, protected)?;
    Ok((handle, opened))
}


/// At most `size + 1` bytes into one buffer: more or fewer is `size_changed`, another digest `digest_mismatch`; the store keeps exactly these bytes.
pub fn read_verified(file: &File, target: &QuarantineTarget) -> Result<Vec<u8>, Fault> {
    let mut bytes = Vec::new();
    let mut reader = file.take(target.size + 1);
    reader.read_to_end(&mut bytes)?;
    if bytes.len() as u64 != target.size {
        Err(fault(WORD_SIZE_CHANGED))
    } else if format!("{:x}", Sha256::digest(&bytes)) == target.sha256 {
        Ok(bytes)
    } else {
        Err(fault(WORD_DIGEST))
    }
}


/// The record of the entry: one fixed grammar, the path last.
pub fn meta_text(target: &QuarantineTarget, stat: &Stat, parent: &Stat, time: i64) -> String {
    format!(
        "{META_MAGIC}\nsize={}\nsha256={}\nmode={:o}\nuid={}\ngid={}\nparent_uid={}\nparent_mode={:o}\ntime={time}\npath={}\n",
        target.size, target.sha256, stat.st_mode, stat.st_uid, stat.st_gid, parent.st_uid, parent.st_mode, target.path
    )
}


/// The entry number a vault name belongs to: `<n>.bin` or `<n>.meta`.
pub fn entry_of(name: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(name).ok()?;
    let (stem, suffix) = text.split_once('.')?;
    matches!(suffix, "bin" | "meta").then(|| stem.parse::<u64>().ok()).flatten()
}


/// The vault belongs to the process user and is closed to group and others.
pub fn vault_trusted(owner: u32, process_uid: u32, mode: u32) -> bool {
    owner == process_uid && mode & GROUP_OTHER_BITS == 0
}


/// Opens the vault below the held state directory, creating it; anything not owned by the agent or open to group and others is refused.
pub fn open_vault(state: &StateDir) -> Result<OwnedFd, Fault> {
    match mkdirat(&state.handle, VAULT_NAME, Mode::RWXU) {
        Err(error) if error != Errno::EXIST => Err(error)?,
        _ => {}
    }
    let vault = openat(
        &state.handle,
        VAULT_NAME,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let found = fstat(&vault)?;
    if vault_trusted(found.st_uid, rustix::process::geteuid().as_raw(), found.st_mode) {
        Ok(vault)
    } else {
        Err(fault(WORD_VAULT_UNTRUSTED))
    }
}


/// At most `limit` raw directory names, `.` and `..` included.
pub fn dir_names(vault: &OwnedFd, limit: usize) -> Result<Vec<Vec<u8>>, Errno> {
    Dir::read_from(vault)?
        .take(limit)
        .map(|entry| entry.map(|found| found.file_name().to_bytes().to_vec()))
        .collect()
}


/// The summed size of the `.bin` names, each looked at without following.
pub fn bin_bytes(vault: &OwnedFd, names: &[Vec<u8>]) -> Result<u64, Errno> {
    names
        .iter()
        .filter(|name| name.ends_with(b".bin"))
        .map(|name| statat(vault, name.as_slice(), AtFlags::SYMLINK_NOFOLLOW).map(|found| found.st_size as u64))
        .sum()
}


/// Counts every name (orphans included, at most `2 * max + 2` read), the entries and the `.bin` bytes against the caps, then the free space; returns the next entry number.
pub fn vault_room(vault: &OwnedFd, limits: &QuarantineLimits, size: u64) -> Result<Room, Fault> {
    let name_limit = NAMES_PER_ENTRY * limits.max_entries + NAME_SLACK;
    let raw = dir_names(vault, name_limit + DOT_NAMES + 1)?;
    let names: Vec<Vec<u8>> = raw.into_iter().filter(|name| name != b"." && name != b"..").collect();
    let entries: BTreeSet<u64> = names.iter().filter_map(|name| entry_of(name)).collect();
    let bytes = bin_bytes(vault, &names)?;
    let free = fstatvfs(vault)?;
    let available = free.f_bavail.saturating_mul(free.f_frsize);
    let next = entries.last().map_or(Some(1), |highest| highest.checked_add(1));
    if names.len() > name_limit || entries.len() >= limits.max_entries || bytes.saturating_add(size) > limits.max_total_bytes {
        Err(fault(WORD_STORE_FULL))
    } else if available < size.saturating_add(limits.min_free_bytes) {
        Err(fault(WORD_DISK_LOW))
    } else {
        next.map(|entry| Room { entry }).ok_or(fault(WORD_STORE_FULL))
    }
}


/// Whether each of the two names of the entry exists, looked at without following.
pub fn taken_names(vault: &OwnedFd, entry: u64) -> Result<Vec<bool>, Fault> {
    [format!("{entry}.bin"), format!("{entry}.meta")]
        .iter()
        .map(|name| match statat(vault, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => Ok(false),
            other => other.map(|_found| true).map_err(Fault::from),
        })
        .collect()
}


/// A name that exists in the vault (looked at without following) means the entry number is taken.
pub fn ensure_free_entry(vault: &OwnedFd, entry: u64) -> Result<(), Fault> {
    let taken = taken_names(vault, entry)?;
    if taken.contains(&true) {
        Err(fault(WORD_ENTRY_EXISTS))
    } else {
        Ok(())
    }
}


pub fn create_exclusive(vault: &OwnedFd, name: &str, mode: Mode) -> Result<(File, FileId), Fault> {
    let file = File::from(openat(
        vault,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )?);
    let id = identity_of(&fstat(&file)?);
    Ok((file, id))
}


/// Removes a name only while it is still the file this order created.
pub fn discard(vault: &OwnedFd, name: &str, id: FileId) -> Result<(), Fault> {
    let found = statat(vault, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if identity_of(&found) == id {
        Ok(unlinkat(vault, name, AtFlags::empty())?)
    } else {
        Ok(())
    }
}


/// The identity of a pinned name, read only when it is on the parent's mount: a mount there is `mount_point`, and `fstat` of the pin never reaches its driver.
pub fn pinned_identity(pinned: &OwnedFd, parent_mount: u64) -> Result<FileId, Fault> {
    if mount_id(pinned)? == parent_mount {
        Ok(identity_of(&fstat(pinned)?))
    } else {
        Err(fault(WORD_MOUNT_POINT))
    }
}


/// Removes a name of the target directory only while it is still the file this order created and not a mount: pinned, never stat-ed by name.
pub fn discard_leaf(parent: &OwnedFd, name: &str, id: FileId) -> Result<(), Fault> {
    let parent_mount = mount_id(&pin(parent, ".")?)?;
    if pinned_identity(&pin(parent, name)?, parent_mount)? == id {
        Ok(unlinkat(parent, name, AtFlags::empty())?)
    } else {
        Ok(())
    }
}


pub fn rollback(vault: &OwnedFd, stored: &Stored) -> Result<(), Fault> {
    discard(vault, &format!("{}.bin", stored.entry), stored.bin)?;
    discard(vault, &format!("{}.meta", stored.entry), stored.meta)
}


/// `<entry>.bin` 0400 then `<entry>.meta` 0600 (written last), both synced and the vault synced; a failed write removes what was created.
pub fn store(env: &QuarantineEnv, vault: &OwnedFd, entry: u64, bytes: &[u8], meta: &str) -> Result<Stored, Fault> {
    let (bin, bin_id) = create_exclusive(vault, &format!("{entry}.bin"), Mode::RUSR)?;
    if (env.write)(&bin, bytes).is_err() {
        discard(vault, &format!("{entry}.bin"), bin_id)?;
        Err(fault(WORD_STORE_WRITE))?;
    }
    let (record, meta_id) = create_exclusive(vault, &format!("{entry}.meta"), Mode::RUSR | Mode::WUSR)?;
    let stored = Stored {
        entry,
        bin: bin_id,
        meta: meta_id,
    };
    if (env.write)(&record, meta.as_bytes()).and_then(|()| (env.sync_dir)(vault)).is_err() {
        rollback(vault, &stored)?;
        Err(fault(WORD_STORE_WRITE))?;
    }
    Ok(stored)
}


pub fn staging_name(entry: u64, suffix: &[u8]) -> String {
    let hex = suffix.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    format!("{STAGING_PREFIX}{entry}-{hex}")
}


/// Fills the buffer from the kernel's random source; the attempt number is for test doubles.
pub fn fill_random(_attempt: usize, buffer: &mut [u8]) -> io::Result<()> {
    rustix::rand::getrandom(buffer, rustix::rand::GetRandomFlags::empty())
        .map(|_filled| ())
        .map_err(io::Error::from)
}


/// Runs the order on a named thread outside the blocking pool; the handle is dropped, the thread detached.
pub fn spawn_order(work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    std::thread::Builder::new()
        .name(ORDER_THREAD_NAME.to_owned())
        .spawn(work)
        .map(|_handle| ())
}


/// Runs the closure on a named thread; the handle is dropped, the thread detached.
pub fn spawn_named(work: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    std::thread::Builder::new()
        .name(COUNT_THREAD_NAME.to_owned())
        .spawn(work)
        .map(|_handle| ())
}


/// The fault of the rename that takes the original away.
pub fn rename_fault(errno: Errno) -> Fault {
    match errno {
        Errno::EXIST => fault(WORD_STAGING_TAKEN),
        Errno::BUSY => fault(WORD_MOUNT_POINT),
        other => Fault {
            errno: Some(other.raw_os_error()),
            ..fault(WORD_COPIED_NOT_REMOVED)
        },
    }
}


/// True when the entry is removed with the failure: the original stayed where it was.
pub fn drops_entry(word: &str) -> bool {
    matches!(word, WORD_STAGING_TAKEN | WORD_MOUNT_POINT | WORD_CHANGED)
}


/// Another file sits at the staging name: rename it back without replacing anything, and report `changed`.
pub fn put_back(parent: &OwnedFd, staged: &str, name: &str) -> Result<usize, Fault> {
    renameat_with(parent, staged, parent, name, RenameFlags::NOREPLACE).map_err(|_| fault(WORD_CHANGED_NOT_RESTORED))?;
    Err(fault(WORD_CHANGED))
}


/// Processes whose `/proc/<pid>/exe` is this identity, at most `max_scan` directory entries read.
pub fn count_running(env: &QuarantineEnv, id: FileId) -> Result<usize, Fault> {
    let listed = fs::read_dir(&env.proc_root)?.take(env.limits.max_scan).collect::<Result<Vec<_>, _>>()?;
    Ok(listed
        .iter()
        .filter(|entry| entry.file_name().to_str().is_some_and(|name| name.parse::<u32>().is_ok()))
        .filter(|entry| fs::metadata(entry.path().join("exe")).is_ok_and(|found| (found.dev(), found.ino()) == id))
        .count())
}


/// One attempt at a fresh staging name: the name when the rename took it, none when it was taken or the random source failed.
pub fn try_stage(env: &QuarantineEnv, parent: &OwnedFd, name: &str, entry: u64, attempt: usize) -> Result<Option<String>, Fault> {
    let mut suffix = [u8::default(); STAGING_RANDOM_BYTES];
    match (env.fill)(attempt, &mut suffix) {
        Ok(()) => {
            let staged = staging_name(entry, &suffix);
            match renameat_with(parent, name, parent, staged.as_str(), RenameFlags::NOREPLACE) {
                Ok(()) => Ok(Some(staged)),
                Err(Errno::EXIST) => Ok(None),
                Err(other) => Err(rename_fault(other)),
            }
        }
        Err(error) => {
            let kind = error.kind();
            tracing::warn!(?kind, "staging name random source failed");
            Ok(None)
        }
    }
}


/// Moves the original to a random staging name, at most `STAGING_ATTEMPTS` names tried; all taken is `staging_name_taken`.
pub fn stage(env: &QuarantineEnv, parent: &OwnedFd, name: &str, entry: u64) -> Result<String, Fault> {
    (0..STAGING_ATTEMPTS)
        .find_map(|attempt| try_stage(env, parent, name, entry, attempt).transpose())
        .unwrap_or_else(|| Err(fault(WORD_STAGING_TAKEN)))
}


/// Whether the staged name still holds the removed file: another file or a mount there is no, any other failure is an error.
pub fn staged_is_original(found: Result<FileId, Fault>, id: FileId) -> Result<bool, Fault> {
    match found {
        Ok(staged) => Ok(staged == id),
        Err(failed) if failed.word == WORD_MOUNT_POINT => Ok(false),
        Err(failed) => Err(failed),
    }
}


/// A staged rename, a check of the identity there on a pin, then `unlinkat`; another file or a mount there is put back.
pub fn remove_original(
    env: &QuarantineEnv,
    parent: &OwnedFd,
    parent_mount: u64,
    name: &str,
    file: &File,
    id: FileId,
    entry: u64,
) -> Result<(), Fault> {
    (env.step)(Step::BeforeRename, parent, name);
    let staged = stage(env, parent, name, entry)?;
    (env.step)(Step::AfterRename, parent, &staged);
    let found = pinned_identity(&pin(parent, staged.as_str())?, parent_mount);
    if staged_is_original(found, id)? {
        unlinkat(parent, staged.as_str(), AtFlags::empty())?;
        if fstat(file)?.st_nlink == 0 {
            Ok(())
        } else {
            Err(fault(WORD_OTHER_LINK))
        }
    } else {
        put_back(parent, &staged, name).map(|_never| ())
    }
}


/// One order after the vault has room: the walk, the leaf, the read, the store, the removal.
pub fn quarantine_entry(env: &QuarantineEnv, vault: &OwnedFd, protected: &Protected, entry: u64, target: &QuarantineTarget) -> Result<Done, Fault> {
    ensure_free_entry(vault, entry)?;
    let (directories, leaf) = split_path(&target.path)?;
    let (parent, parent_id, parent_mount) = walk(env.mount_type, &directories, &protected.directories)?;
    let (file, stat) = open_leaf(env, &parent, parent_mount, leaf, parent_id.0, target.size, &protected.files)?;
    let bytes = read_verified(&file, target)?;
    (env.step)(Step::AfterRead, &parent, leaf);
    let meta = meta_text(target, &stat, &fstat(&parent)?, OffsetDateTime::now_utc().unix_timestamp());
    let stored = store(env, vault, entry, &bytes, &meta)?;
    match remove_original(env, &parent, parent_mount, leaf, &file, identity_of(&stat), entry) {
        Ok(()) => Ok(Done {
            entry,
            id: identity_of(&stat),
        }),
        Err(failed) if drops_entry(failed.word) => {
            rollback(vault, &stored)?;
            Err(failed)
        }
        Err(failed) => Err(Fault {
            entry: Some(entry),
            ..failed
        }),
    }
}


/// The whole order on the blocking side.
pub fn quarantine(env: &QuarantineEnv, state: &StateDir, target: &QuarantineTarget) -> Result<Done, Fault> {
    validate_quarantine(&target.path, &target.sha256, target.size).map_err(|_| fault(WORD_INVALID))?;
    let protected = build_protected(env, state)?;
    let vault = open_vault(state)?;
    let room = vault_room(&vault, &env.limits, target.size)?;
    quarantine_entry(env, &vault, &protected, room.entry, target)
}


/// Hands the result to the awaiting worker; a worker that stopped waiting is logged.
pub fn deliver<Output>(sender: tokio::sync::oneshot::Sender<Output>, value: Output) {
    sender
        .send(value)
        .map_err(|_lost| ())
        .inspect_err(|()| tracing::warn!("order result not awaited"))
        .ok();
}


/// The fault of an order thread that could not start: the original is untouched.
pub fn unavailable_fault(error: &io::Error) -> Fault {
    let kind = error.kind();
    tracing::error!(?kind, "order thread not started");
    Fault {
        errno: error.raw_os_error(),
        ..fault(WORD_WORKER_UNAVAILABLE)
    }
}


/// Runs the work on its own named thread and awaits its result; a thread that cannot start or ends without a result is a fault.
pub async fn run_on_order_thread<Output: Send + 'static>(
    spawn: OrderSpawnFn,
    work: impl FnOnce() -> Output + Send + 'static,
) -> Result<Output, Fault> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    spawn(Box::new(move || deliver(sender, work()))).map_err(|error| unavailable_fault(&error))?;
    receiver.await.map_err(|_lost| fault(WORD_WORKER_LOST))
}


/// Runs the order on its own thread with its own copies, so the worker never blocks the channel.
pub async fn run_quarantine(env: &QuarantineEnv, state: &StateDir, target: &QuarantineTarget) -> Result<Done, Fault> {
    let owned_env = env.clone();
    let owned_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let owned_target = target.clone();
    run_on_order_thread(env.order_spawn, move || quarantine(&owned_env, &owned_state, &owned_target)).await?
}


/// The write-ahead record: the intent only, written and synced before the first change; no outcome record for its sequence means the file state is unknown.
pub fn quarantine_started_record(tenant: &str, sequence: u64, path: &str) -> NewEntry {
    command_entry(
        tenant,
        sequence,
        "command.quarantine.started",
        Outcome::Success,
        None,
        vec![("path", path.to_owned())],
    )
}


/// The first record: the entry number as justification, fixed words and numbers, the path through the audit's own escaping.
pub fn quarantine_record(tenant: &str, sequence: u64, path: &str, result: &Result<Done, Fault>, count: &str) -> NewEntry {
    let (outcome, justification, parameters) = match result {
        Ok(done) => (
            Outcome::Success,
            Some(done.entry.to_string()),
            vec![("result", WORD_QUARANTINED.to_owned()), ("count", count.to_owned())],
        ),
        Err(failed) => (
            Outcome::Failure,
            None,
            std::iter::once(("result", "failed".to_owned()))
                .chain(std::iter::once(("reason", failed.word.to_owned())))
                .chain(failed.errno.map(|code| ("errno", code.to_string())))
                .chain(failed.magic.map(|magic| ("fs_magic", format!("{magic:x}"))))
                .chain(failed.fs_type.clone().map(|kind| ("fs_type", kind)))
                .chain(failed.entry.map(|kept| ("entry", kept.to_string())))
                .collect(),
        ),
    };
    command_entry(
        tenant,
        sequence,
        "command.quarantine",
        outcome,
        justification,
        parameters.into_iter().chain(std::iter::once(("path", path.to_owned()))).collect(),
    )
}


/// The second record, written when the count thread ends: the processes still running the file, or the word of the failure.
pub fn running_record(tenant: &str, sequence: u64, entry: u64, counted: &Result<usize, Fault>) -> NewEntry {
    let (outcome, parameters) = match counted {
        Ok(running) => (Outcome::Success, vec![("still_running", running.to_string())]),
        Err(failed) => (
            Outcome::Failure,
            vec![("result", "failed".to_owned()), ("reason", failed.word.to_owned())],
        ),
    };
    command_entry(
        tenant,
        sequence,
        "command.quarantine.running",
        outcome,
        Some(entry.to_string()),
        parameters,
    )
}


/// The follow-up record when the count thread could not start: fixed words and the error kind only.
pub fn unavailable_record(tenant: &str, sequence: u64, entry: u64, kind: io::ErrorKind) -> NewEntry {
    command_entry(
        tenant,
        sequence,
        "command.quarantine.running",
        Outcome::Failure,
        Some(entry.to_string()),
        vec![("count", COUNT_UNAVAILABLE.to_owned()), ("reason", format!("{kind:?}"))],
    )
}


pub fn command_entry(
    tenant: &str,
    sequence: u64,
    action: &str,
    outcome: Outcome,
    justification: Option<String>,
    parameters: Vec<(&str, String)>,
) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: QUARANTINE_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: QUARANTINE_MODULE.to_owned(),
        action: action.to_owned(),
        target: format!("sequence {sequence}"),
        outcome,
        request_id: format!("{}-{sequence}", action.replace('.', "-")),
        justification,
        parameters: parameters.into_iter().map(|(key, value)| (key.to_owned(), value)).collect(),
    }
}


/// Takes the one count slot, or none while a count is still in flight.
pub fn claim_slot(slot: &Arc<AtomicBool>) -> Option<CountSlot> {
    slot.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_free| CountSlot { slot: Arc::clone(slot) })
}


/// The body of the count thread: count, write the second record, release the slot.
pub fn run_count(env: QuarantineEnv, tenant: String, sequence: u64, done: Done, slot: CountSlot) {
    let counted = (env.count)(&env, done.id);
    (env.running_audit)(running_record(&tenant, sequence, done.entry, &counted))
        .inspect_err(|error| tracing::error!(%error, "command audit failed"))
        .ok();
    drop(slot);
}


/// Runs a quarantine and audits it; the count of running processes runs on its own thread, never on the worker.
pub async fn settle_quarantine(
    env: &QuarantineEnv,
    state: &StateDir,
    tenant: &str,
    audit: &core_config::types::SharedAuditFn,
    sequence: u64,
    target: QuarantineTarget,
    ticket: &OutcomeTicket<'_>,
) {
    let intent = audit(quarantine_started_record(tenant, sequence, &target.path));
    if let Err(error) = intent {
        tracing::error!(sequence, %error, "quarantine intent not recorded, order not run");
    } else {
        run_settled_quarantine(env, state, tenant, audit, sequence, target, ticket).await;
    }
}


/// Runs the order once its intent is recorded, and audits the outcome.
pub async fn run_settled_quarantine(
    env: &QuarantineEnv,
    state: &StateDir,
    tenant: &str,
    audit: &core_config::types::SharedAuditFn,
    sequence: u64,
    target: QuarantineTarget,
    ticket: &OutcomeTicket<'_>,
) {
    let result = run_quarantine(env, state, &target).await;
    let word = result.as_ref().map_or_else(|failed| failed.word, |_done| WORD_QUARANTINED);
    tracing::info!(sequence, word, "quarantine settled");
    let slot = result.as_ref().ok().and_then(|_done| claim_slot(&env.count_slot));
    let count = if slot.is_some() { COUNT_STARTED } else { COUNT_BUSY };
    audit(quarantine_record(tenant, sequence, &target.path, &result, count))
        .inspect_err(|error| tracing::error!(%error, "command audit failed"))
        .ok();
    publish_outcome(ticket, result.as_ref().map(|_done| ()).map_err(|failed| failed.word)).await;
    if let (Some(held), Ok(done)) = (slot, &result) {
        let owned_env = env.clone();
        let owned_tenant = tenant.to_owned();
        let owned_done = *done;
        let started = (env.spawn)(Box::new(move || run_count(owned_env, owned_tenant, sequence, owned_done, held)));
        if let Err(error) = started {
            let kind = error.kind();
            tracing::error!(?kind, "count thread not started");
            (env.running_audit)(unavailable_record(tenant, sequence, done.entry, kind))
                .inspect_err(|failed| tracing::error!(%failed, "command audit failed"))
                .ok();
        }
    }
}
