use crate::error::ConnectorError;
use crate::kill::{tolerate_gone, UID_PREFIX};
use crate::package::{io_at, read_capped};
use crate::scan::errno_error;
use crate::scratch::open_work_root;
use core_config::trusted_dir::open_trusted_dir;
use rustix::fs::{flock, fstat, openat, statat, AtFlags, FlockOperation, Mode, OFlags, RawMode};
use rustix::io::Errno;
use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};


pub const POOL_BASE_UID: u32 = 59_000;


pub const POOL_SIZE: u32 = 64;


pub const MAX_PROC_ENTRIES: usize = 262_144;


pub const MAX_ACCOUNT_FILE_BYTES: u64 = 1_048_576;


pub const MAX_IPC_BYTES: u64 = 1_048_576;


pub const LEASE_DIR: &str = "/run/ostyr-connector/leases";


pub const PASSWD_PATH: &str = "/etc/passwd";


pub const GROUP_PATH: &str = "/etc/group";


pub const SUBUID_PATH: &str = "/etc/subuid";


pub const SUBGID_PATH: &str = "/etc/subgid";


pub const MOUNTINFO_PATH: &str = "/proc/self/mountinfo";


pub const PROC_ROOT: &str = "/proc";


pub const SYSVIPC_DIR: &str = "/proc/sysvipc";


pub const KEY_USERS_PATH: &str = "/proc/key-users";


pub const IPC_TABLES: [&str; 3] = ["shm", "msg", "sem"];


pub const QUARANTINE_SUFFIX: &str = ".quarantine";


pub const PERMISSION_BITS: RawMode = 0o7777;


pub const PRIVATE_DIRECTORY_MODE: RawMode = 0o700;


pub const LEASE_FILE_MODE: RawMode = 0o600;


pub const UID_FIELDS: usize = 4;


pub const IPC_ID_COLUMNS: usize = 4;


pub const MOUNT_POINT_FIELD: usize = 4;


pub const PASSWD_ID_FIELDS: [usize; 2] = [2, 3];


pub const GROUP_ID_FIELDS: [usize; 1] = [2];


/// Where the pool lives and which files it reads; every field is a constant in production (`system_pool_config`) and a temporary path in tests.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub base: u32,
    pub size: u32,
    pub max_proc_entries: usize,
    pub lease_dir: PathBuf,
    pub work_root: PathBuf,
    pub passwd: PathBuf,
    pub group: PathBuf,
    pub subuid: PathBuf,
    pub subgid: PathBuf,
    pub mountinfo: PathBuf,
    pub proc_root: PathBuf,
    pub sysvipc_dir: PathBuf,
    pub key_users: PathBuf,
}


/// An opened pool: its configuration and the held lease directory.
#[derive(Debug)]
pub struct Pool {
    pub config: PoolConfig,
    pub leases: OwnedFd,
    pub work: OwnedFd,
}


/// One uid and its private group for one live run; the flock on `file` is released by drop, or by the kernel when the process dies.
#[derive(Debug)]
pub struct Lease {
    pub uid: u32,
    pub gid: u32,
    pub file: OwnedFd,
}


impl Drop for Lease {
    fn drop(&mut self) {
        log_unlock(self.uid, flock(&self.file, FlockOperation::Unlock));
    }
}


/// The unlock names the open file description, so a copy of the descriptor held by a concurrent fork before its exec cannot keep the uid busy.
pub fn log_unlock(uid: u32, result: Result<(), Errno>) {
    if let Err(errno) = result {
        log::warn!("the lease of uid {uid} was not unlocked: {errno}");
    }
}


#[derive(Debug)]
pub enum Attempt {
    Taken(Lease),
    Busy,
    Quarantined,
}


/// The uids found in `/proc/<n>/status` and whether the entry cap cut the scan.
#[derive(Debug, Default)]
pub struct ProcScan {
    pub uids: BTreeSet<u32>,
    pub cut: bool,
}


pub fn system_pool_config() -> PoolConfig {
    PoolConfig {
        base: POOL_BASE_UID,
        size: POOL_SIZE,
        max_proc_entries: MAX_PROC_ENTRIES,
        lease_dir: PathBuf::from(LEASE_DIR),
        work_root: PathBuf::from(crate::scratch::WORK_ROOT),
        passwd: PathBuf::from(PASSWD_PATH),
        group: PathBuf::from(GROUP_PATH),
        subuid: PathBuf::from(SUBUID_PATH),
        subgid: PathBuf::from(SUBGID_PATH),
        mountinfo: PathBuf::from(MOUNTINFO_PATH),
        proc_root: PathBuf::from(PROC_ROOT),
        sysvipc_dir: PathBuf::from(SYSVIPC_DIR),
        key_users: PathBuf::from(KEY_USERS_PATH),
    }
}


/// The first id of the range, `None` when `id` is outside it.
pub fn in_range(config: &PoolConfig, id: u64) -> bool {
    id >= u64::from(config.base) && id < u64::from(config.base) + u64::from(config.size)
}


/// A refused range: nothing to allocate, an overflow, or the runner's own ids inside it.
pub fn check_range(config: &PoolConfig, runner_uid: u32, runner_gid: u32) -> Result<(), ConnectorError> {
    let sound = config.base != 0
        && config.size != 0
        && config.base.checked_add(config.size).is_some()
        && !in_range(config, u64::from(runner_uid))
        && !in_range(config, u64::from(runner_gid));
    sound.then_some(()).ok_or(ConnectorError::Invalid { field: "pool" })
}


pub fn read_text(path: &Path, optional: bool) -> Result<String, ConnectorError> {
    let label = path.display().to_string();
    match File::open(path) {
        Err(error) if optional && error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(io_at(&label)(error)),
        Ok(mut file) => {
            let bytes = read_capped(&mut file, MAX_ACCOUNT_FILE_BYTES, &label)?;
            String::from_utf8(bytes).map_err(|_bad| ConnectorError::Invalid { field: "account file" })
        }
    }
}


/// The numbers at the given positions of every colon-separated line; a line too short or with a non-number there is refused (fail closed).
pub fn account_ids(text: &str, positions: &[usize]) -> Result<Vec<u64>, ConnectorError> {
    text.lines()
        .map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            positions
                .iter()
                .map(|position| {
                    fields
                        .get(*position)
                        .and_then(|field| field.parse::<u64>().ok())
                        .ok_or(ConnectorError::Invalid { field: "account file" })
                })
                .collect::<Result<Vec<u64>, ConnectorError>>()
        })
        .collect::<Result<Vec<Vec<u64>>, ConnectorError>>()
        .map(|rows| rows.into_iter().flatten().collect())
}


/// An account holding a uid or gid of the range refuses the pool.
pub fn check_accounts(config: &PoolConfig) -> Result<(), ConnectorError> {
    let passwd = account_ids(&read_text(&config.passwd, false)?, &PASSWD_ID_FIELDS)?;
    let group = account_ids(&read_text(&config.group, false)?, &GROUP_ID_FIELDS)?;
    passwd
        .iter()
        .chain(group.iter())
        .find(|id| in_range(config, **id))
        .map_or(Ok(()), |id| Err(ConnectorError::PoolRangeTaken { uid: *id as u32 }))
}


/// `name:start:count` lines; a range that overlaps the pool refuses it, a missing file is an empty one.
pub fn check_subids(config: &PoolConfig, path: &Path) -> Result<(), ConnectorError> {
    let text = read_text(path, true)?;
    let pool_start = u64::from(config.base);
    let pool_end = pool_start + u64::from(config.size);
    text.lines().try_for_each(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.as_slice() {
            [_name, start, count] => match (start.parse::<u64>(), count.parse::<u64>()) {
                (Ok(first), Ok(length)) if first < pool_end && pool_start < first.saturating_add(length) => Err(ConnectorError::PoolRangeTaken {
                    uid: first.max(pool_start) as u32,
                }),
                (Ok(_), Ok(_)) => Ok(()),
                _ => Err(ConnectorError::Invalid { field: "subid file" }),
            },
            _ => Err(ConnectorError::Invalid { field: "subid file" }),
        }
    })
}


/// A `/proc` mount with `hidepid` other than 0 or off hides other users' processes from the busy check.
pub fn check_proc_mount(text: &str) -> Result<(), ConnectorError> {
    let hidden = text
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<&str>>())
        .filter(|tokens| tokens.get(MOUNT_POINT_FIELD) == Some(&"/proc"))
        .flatten()
        .flat_map(|token| token.split(','))
        .filter_map(|option| option.strip_prefix("hidepid="))
        .any(|value| value != "0" && value != "off");
    if hidden {
        Err(ConnectorError::ProcHidden)
    } else {
        Ok(())
    }
}


pub fn open_lease_dir(path: &Path, runner_uid: u32) -> Result<OwnedFd, ConnectorError> {
    let label = path.display().to_string();
    let directory = open_trusted_dir(path, runner_uid)?;
    fstat(&directory).map_err(errno_error(&label)).and_then(|stat| {
        (stat.st_mode & PERMISSION_BITS == PRIVATE_DIRECTORY_MODE)
            .then_some(directory)
            .ok_or(ConnectorError::Invalid { field: "lease directory" })
    })
}


/// Run once at start: the range is sound and held by no account, no subid range or hidden `/proc`, and the lease directory is the runner's private one.
pub fn open_pool(config: PoolConfig, runner_uid: u32, runner_gid: u32) -> Result<Pool, ConnectorError> {
    check_range(&config, runner_uid, runner_gid)?;
    check_accounts(&config)?;
    check_subids(&config, &config.subuid)?;
    check_subids(&config, &config.subgid)?;
    check_proc_mount(&read_text(&config.mountinfo, false)?)?;
    let leases = open_lease_dir(&config.lease_dir, runner_uid)?;
    let work = open_work_root(&config.work_root, runner_uid)?;
    Ok(Pool { config, leases, work })
}


pub fn process_uids(status: &str) -> io::Result<Vec<u32>> {
    if status.is_empty() {
        Ok(Vec::new())
    } else {
        let numbers = status.lines().find_map(|line| line.strip_prefix(UID_PREFIX)).and_then(|rest| {
            rest.split_whitespace()
                .map(|number| number.parse::<u32>().ok())
                .collect::<Option<Vec<u32>>>()
        });
        numbers
            .filter(|ids| ids.len() == UID_FIELDS)
            .ok_or_else(|| io::Error::other("a process status has no Uid line"))
    }
}


/// Every uid (real, effective, saved, filesystem) of every numeric `/proc` entry, at most `max_entries` of them; a vanished entry is gone.
pub fn scan_proc(proc_root: &Path, max_entries: usize) -> io::Result<ProcScan> {
    std::fs::read_dir(proc_root)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
                .collect::<io::Result<Vec<String>>>()
        })
        .map(|names| {
            names
                .into_iter()
                .filter(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
                .collect::<Vec<String>>()
        })
        .and_then(|ids| {
            read_uids(proc_root, &ids, max_entries).map(|uids| ProcScan {
                uids,
                cut: ids.len() > max_entries,
            })
        })
}


pub fn read_uids(proc_root: &Path, ids: &[String], max_entries: usize) -> io::Result<BTreeSet<u32>> {
    ids.iter()
        .take(max_entries)
        .map(|id| tolerate_gone(std::fs::read_to_string(proc_root.join(id).join("status"))).and_then(|status| process_uids(&status)))
        .try_fold(BTreeSet::new(), |mut found, ids_of_one| {
            found.extend(ids_of_one?);
            Ok::<BTreeSet<u32>, io::Error>(found)
        })
}


pub fn marker_name(uid: u32) -> String {
    format!("{uid}{QUARANTINE_SUFFIX}")
}


/// Opens the uid's lease file relative to the held directory and takes its lock without waiting; a marker or a live process of the uid gives it back.
pub fn try_uid(pool: &Pool, uid: u32, scan: &ProcScan) -> Result<Attempt, ConnectorError> {
    let name = uid.to_string();
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file = openat(pool.leases.as_fd(), name.as_str(), flags, Mode::from_bits_truncate(LEASE_FILE_MODE)).map_err(errno_error(&name))?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Err(_not_taken) => Ok(Attempt::Busy),
        Ok(()) => {
            let lease = Lease { uid, gid: uid, file };
            marker_present(pool, uid).map(|marked| {
                if marked {
                    Attempt::Quarantined
                } else if scan.uids.contains(&uid) {
                    Attempt::Busy
                } else {
                    Attempt::Taken(lease)
                }
            })
        }
    }
}


pub fn marker_present(pool: &Pool, uid: u32) -> Result<bool, ConnectorError> {
    let name = marker_name(uid);
    match statat(pool.leases.as_fd(), name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_found) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(errno) => Err(errno_error(&name)(errno)),
    }
}


/// The first free uid of the pool, scanning `/proc` once; nothing free is a named refusal, never a wait and never a shared uid.
pub fn allocate(pool: &Pool) -> Result<Lease, ConnectorError> {
    let config = &pool.config;
    let scan = scan_proc(&config.proc_root, config.max_proc_entries).map_err(ConnectorError::Pipe)?;
    if scan.cut {
        let limit = config.max_proc_entries;
        log::warn!("the process scan of the uid pool was cut at {limit} entries");
    }
    let (busy, quarantined, found) = (config.base..config.base + config.size).try_fold((0, 0, None), |(busy, quarantined, found), uid| {
        if found.is_some() {
            Ok((busy, quarantined, found))
        } else {
            try_uid(pool, uid, &scan).map(|attempt| match attempt {
                Attempt::Taken(lease) => (busy, quarantined, Some(lease)),
                Attempt::Busy => (busy + 1, quarantined, None),
                Attempt::Quarantined => (busy, quarantined + 1, None),
            })
        }
    })?;
    found.ok_or(ConnectorError::PoolExhausted {
        size: config.size,
        busy,
        quarantined,
    })
}


/// Writes the marker `<uid>.quarantine` (kept until the runner restarts) and logs the uid and the kind once, never content.
pub fn quarantine(pool: &Pool, uid: u32, kind: &str, package: &str, version: &str) -> Result<(), ConnectorError> {
    let name = marker_name(uid);
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let marker = openat(pool.leases.as_fd(), name.as_str(), flags, Mode::from_bits_truncate(LEASE_FILE_MODE)).map_err(errno_error(&name))?;
    drop(marker);
    log::warn!("uid {uid} is quarantined ({kind}) after {package} {version}");
    Ok(())
}


pub fn read_table(path: &Path) -> Result<String, ConnectorError> {
    let label = path.display().to_string();
    let mut file = File::open(path).map_err(io_at(&label))?;
    let bytes = read_capped(&mut file, MAX_IPC_BYTES, &label)?;
    String::from_utf8(bytes).map_err(|_bad| ConnectorError::Invalid { field: "ipc table" })
}


/// A row names the user or the group (owner or creator) when one of the four id columns equals it; a column that is not a number counts as a match.
pub fn rows_hold(text: &str, uid: u32, gid: u32) -> bool {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().map_or_else(Vec::new, |line| line.split_whitespace().collect());
    let columns: Vec<(usize, u32)> = [("uid", uid), ("cuid", uid), ("gid", gid), ("cgid", gid)]
        .iter()
        .filter_map(|(name, wanted)| header.iter().position(|column| column == name).map(|position| (position, *wanted)))
        .collect();
    columns.len() < IPC_ID_COLUMNS
        || lines.any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            columns.iter().any(|(position, wanted)| {
                fields
                    .get(*position)
                    .and_then(|field| field.parse::<u32>().ok())
                    .is_none_or(|found| found == *wanted)
            })
        })
}


pub fn tables_hold(config: &PoolConfig, uid: u32, gid: u32) -> bool {
    IPC_TABLES.iter().any(|table| match read_table(&config.sysvipc_dir.join(table)) {
        Ok(text) => rows_hold(&text, uid, gid),
        Err(error) => {
            let failure = error.to_string();
            log::warn!("a SysV IPC table could not be read, the uid counts as holding objects: {failure}");
            true
        }
    })
}


/// `/proc/key-users` has one line per uid that owns kernel keys: `<uid>: ...`.
pub fn keys_hold(config: &PoolConfig, uid: u32) -> bool {
    match read_table(&config.key_users) {
        Ok(text) => text.lines().any(|line| {
            line.split_whitespace()
                .next()
                .and_then(|token| token.strip_suffix(':'))
                .and_then(|number| number.parse::<u32>().ok())
                .is_none_or(|found| found == uid)
        }),
        Err(error) => {
            let failure = error.to_string();
            log::warn!("the kernel key users could not be read, the uid counts as holding keys: {failure}");
            true
        }
    }
}


pub fn processes_hold(config: &PoolConfig, uid: u32) -> bool {
    match scan_proc(&config.proc_root, config.max_proc_entries) {
        Ok(scan) => scan.cut || scan.uids.contains(&uid),
        Err(error) => {
            let kind = error.kind();
            log::warn!("the process scan failed, the uid counts as busy: {kind:?}");
            true
        }
    }
}


/// Why a uid must not be handed to another run, `None` when it is clean; checked after the kill rounds and the scratch removal.
pub fn dirty_reason(pool: &Pool, lease: &Lease, cleaned: bool, kill_failed: bool) -> Option<&'static str> {
    let config = &pool.config;
    if !cleaned {
        Some("scratch cleanup failed")
    } else if kill_failed {
        Some("kill rounds failed")
    } else if tables_hold(config, lease.uid, lease.gid) {
        Some("SysV IPC objects")
    } else if keys_hold(config, lease.uid) {
        Some("kernel keys")
    } else if processes_hold(config, lease.uid) {
        Some("processes of the uid remain")
    } else {
        None
    }
}
