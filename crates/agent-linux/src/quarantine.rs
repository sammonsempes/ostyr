use crate::model::{LinuxFile, StateDir, MOUNT_PATH, NFT_PATH, NSENTER_PATH, OSQUERYI_PATH, PRLIMIT_PATH, SYSTEMCTL_PATH, UMOUNT_PATH, UNSHARE_PATH};
use crate::reboot::SHUTDOWN_PATH;
use crate::types::{FileId, QuarantineStepFn, QuarantineWriteFn, SyncDirFn};
use agent_channel::agent_app::AgentFile;
use agent_command::action::validate_quarantine;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use rustix::fs::{
    fstat, fstatfs, fstatvfs, fsync, mkdirat, openat, renameat_with, statat, unlinkat, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, Stat,
};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;


pub const QUARANTINE_MODULE: &str = "agent_linux_command";


pub const VAULT_NAME: &str = "quarantine";


pub const STAGING_PREFIX: &str = ".ostyr-q-";


pub const MAX_QUARANTINE_ENTRIES: usize = 1_024;


pub const MAX_QUARANTINE_TOTAL_BYTES: u64 = 4_294_967_296;


pub const MIN_FREE_BYTES: u64 = 1_073_741_824;


pub const MAX_PROTECTED_PROCESSES: usize = 256;


pub const MAX_PROTECTED_MAPPINGS: usize = 65_536;


pub const MAX_PROCESS_SCAN: usize = 65_536;


pub const MAX_CGROUP_PROCS_BYTES: u64 = 65_536;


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


pub const WORD_ENTRY_EXISTS: &str = "entry_exists";


pub const WORD_STORE_FULL: &str = "store_full";


pub const WORD_DISK_LOW: &str = "disk_low";


pub const WORD_VAULT_UNTRUSTED: &str = "vault_untrusted";


pub const WORD_STORE_WRITE: &str = "store_write_failed";


pub const WORD_STAGING_TAKEN: &str = "staging_name_taken";


pub const WORD_COPIED_NOT_REMOVED: &str = "copied_not_removed";


pub const WORD_CHANGED: &str = "changed";


pub const WORD_CHANGED_NOT_RESTORED: &str = "changed_not_restored";


pub const WORD_OTHER_LINK: &str = "other_link_remains";


pub const WORD_WORKER: &str = "worker_failed";


/// Where an order is: after the read, before and after the rename of the original; the hook of a test runs at each point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    AfterRead,
    BeforeRename,
    AfterRename,
}


/// A verified quarantine order: the path, the digest and the size the platform signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineTarget {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}


/// What a refused or failed quarantine reports: one fixed word, plus the errno, the filesystem magic and the kept entry when known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("quarantine order failed: {word}")]
pub struct Fault {
    pub word: &'static str,
    pub errno: Option<i32>,
    pub magic: Option<u64>,
    pub entry: Option<u64>,
}


/// A done quarantine: the entry number and how many processes still run the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub entry: u64,
    pub still_running: usize,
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
    pub step: QuarantineStepFn,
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


impl From<tokio::task::JoinError> for Fault {
    fn from(_error: tokio::task::JoinError) -> Self {
        fault(WORD_WORKER)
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
pub fn production_quarantine_env(files: Vec<PathBuf>, own_cgroup: Option<&str>) -> QuarantineEnv {
    QuarantineEnv {
        files,
        directories: SYSTEM_DIRECTORIES.iter().map(PathBuf::from).collect(),
        proc_root: PathBuf::from(PROC_ROOT),
        pids: vec![std::process::id(), 1],
        cgroup_procs: own_cgroup.map(|path| Path::new(CGROUP_ROOT).join(path.trim_start_matches('/')).join("cgroup.procs")),
        limits: default_limits(),
        write: write_synced,
        sync_dir: sync_vault,
        step: no_step,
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


/// Rebuilt for each order: the state directory, the listed directories, the listed files and every file mapped by the agent, PID 1 and the agent's cgroup.
pub fn build_protected(env: &QuarantineEnv, state: &StateDir) -> Result<Protected, Fault> {
    let mut directories = identities(&env.directories)?;
    directories.push(identity_of(&fstat(&state.handle)?));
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


pub fn open_directory(parent: &impl AsFd, component: &str) -> Result<OwnedFd, Fault> {
    match openat(
        parent,
        component,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(Errno::NOTDIR) => {
            let found = statat(parent, component, AtFlags::SYMLINK_NOFOLLOW)?;
            if FileType::from_raw_mode(found.st_mode) == FileType::Symlink {
                Err(fault(WORD_SYMLINK))
            } else {
                Err(fault(WORD_NOT_DIRECTORY))
            }
        }
        other => Ok(other?),
    }
}


/// Walks from `/` one component at a time without following a link, judging each handle; returns the last directory and its identity.
pub fn walk(directories: &[&str], protected: &[FileId]) -> Result<(OwnedFd, FileId), Fault> {
    let root = rustix::fs::open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let start = admit_directory(root, protected)?;
    directories.iter().try_fold(start, |(current, _id), component| {
        admit_directory(open_directory(&current, component)?, protected)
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


/// `fstatat` without following, then an open without following, then the same judgement on the handle.
pub fn open_leaf(parent: &OwnedFd, name: &str, parent_device: u64, size: u64, protected: &[FileId]) -> Result<(File, Stat), Fault> {
    let named = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    match FileType::from_raw_mode(named.st_mode) {
        FileType::Symlink => Err(fault(WORD_SYMLINK))?,
        FileType::RegularFile => {}
        _ => Err(fault(WORD_NOT_REGULAR))?,
    }
    let handle = File::from(openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    check_filesystem(&handle)?;
    let opened = fstat(&handle)?;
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


pub fn staging_name(entry: u64) -> String {
    format!("{STAGING_PREFIX}{entry}")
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


/// `renameat2(NOREPLACE)` to the staging name, a check of the identity there, then `unlinkat`; another file there is put back.
pub fn remove_original(env: &QuarantineEnv, parent: &OwnedFd, name: &str, file: &File, id: FileId, entry: u64) -> Result<usize, Fault> {
    let staged = staging_name(entry);
    (env.step)(Step::BeforeRename, parent, name);
    renameat_with(parent, name, parent, staged.as_str(), RenameFlags::NOREPLACE).map_err(rename_fault)?;
    (env.step)(Step::AfterRename, parent, &staged);
    let found = statat(parent, staged.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
    if identity_of(&found) == id {
        unlinkat(parent, staged.as_str(), AtFlags::empty())?;
        if fstat(file)?.st_nlink == 0 {
            count_running(env, id)
        } else {
            Err(fault(WORD_OTHER_LINK))
        }
    } else {
        put_back(parent, &staged, name)
    }
}


/// One order after the vault has room: the walk, the leaf, the read, the store, the removal.
pub fn quarantine_entry(env: &QuarantineEnv, vault: &OwnedFd, protected: &Protected, entry: u64, target: &QuarantineTarget) -> Result<Done, Fault> {
    ensure_free_entry(vault, entry)?;
    let (directories, leaf) = split_path(&target.path)?;
    let (parent, parent_id) = walk(&directories, &protected.directories)?;
    let (file, stat) = open_leaf(&parent, leaf, parent_id.0, target.size, &protected.files)?;
    let bytes = read_verified(&file, target)?;
    (env.step)(Step::AfterRead, &parent, leaf);
    let meta = meta_text(target, &stat, &fstat(&parent)?, OffsetDateTime::now_utc().unix_timestamp());
    let stored = store(env, vault, entry, &bytes, &meta)?;
    match remove_original(env, &parent, leaf, &file, identity_of(&stat), entry) {
        Ok(still_running) => Ok(Done { entry, still_running }),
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


/// Runs the order on the blocking pool with its own copies, so the worker never blocks the channel.
pub async fn run_quarantine(env: &QuarantineEnv, state: &StateDir, target: &QuarantineTarget) -> Result<Done, Fault> {
    let owned_env = env.clone();
    let owned_state = StateDir {
        handle: state.handle.try_clone()?,
    };
    let owned_target = target.clone();
    tokio::task::spawn_blocking(move || quarantine(&owned_env, &owned_state, &owned_target)).await?
}


/// The audit record: the entry number as justification, fixed words and numbers, the path through the audit's own escaping.
pub fn quarantine_record(tenant: &str, sequence: u64, path: &str, result: &Result<Done, Fault>) -> NewEntry {
    let (outcome, justification, parameters) = match result {
        Ok(done) => (
            Outcome::Success,
            Some(done.entry.to_string()),
            vec![("result", WORD_QUARANTINED.to_owned()), ("still_running", done.still_running.to_string())],
        ),
        Err(failed) => (
            Outcome::Failure,
            None,
            std::iter::once(("result", "failed".to_owned()))
                .chain(std::iter::once(("reason", failed.word.to_owned())))
                .chain(failed.errno.map(|code| ("errno", code.to_string())))
                .chain(failed.magic.map(|magic| ("fs_magic", format!("{magic:x}"))))
                .chain(failed.entry.map(|kept| ("entry", kept.to_string())))
                .collect(),
        ),
    };
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: QUARANTINE_MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: QUARANTINE_MODULE.to_owned(),
        action: "command.quarantine".to_owned(),
        target: format!("sequence {sequence}"),
        outcome,
        request_id: format!("command-quarantine-{sequence}"),
        justification,
        parameters: parameters
            .into_iter()
            .chain(std::iter::once(("path", path.to_owned())))
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    }
}


/// Runs a quarantine and audits it.
pub async fn settle_quarantine(
    env: &QuarantineEnv,
    state: &StateDir,
    tenant: &str,
    audit: &core_config::types::SharedAuditFn,
    sequence: u64,
    target: QuarantineTarget,
) {
    let result = run_quarantine(env, state, &target).await;
    let word = result.map_or_else(|failed| failed.word, |_done| WORD_QUARANTINED);
    tracing::info!(sequence, word, "quarantine settled");
    audit(quarantine_record(tenant, sequence, &target.path, &result))
        .inspect_err(|error| tracing::error!(%error, "command audit failed"))
        .ok();
}
