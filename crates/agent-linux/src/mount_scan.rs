//! Which mount namespaces see the disk of the host: every minute one pass over `/proc`, outside the delivery of the records.

use crate::blocking::{on_thread, MOUNT_SCAN_SITE, MOUNT_SCAN_THREAD};
use crate::error::SourceError;
use crate::exec_path::read_proc_link;
use crate::types::{ListPidsFn, MountNumberFn, RootOfFn, SharedNamespaces};
use agent_channel::types::{PauseFn, SpawnFn};
use ebpf_probes::capability::{create_unseen_from_reader, OSRELEASE_PATH};
use rustix::fs::{statx, AtFlags, StatxFlags, CWD};
use rustix::process::Pid;
use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;


/// The processes one scan looks at, from the lowest pid.
pub const MAX_NAMESPACE_PROCESSES: usize = 4_096;


/// The namespaces one scan keeps.
pub const MAX_HOST_NAMESPACES: usize = 256;


pub const MOUNT_SCAN_SECONDS: u64 = 60;


const MOUNT_LINK: &str = "ns/mnt";


/// `mnt:[4294967295]` has 16 bytes.
const MAX_MOUNT_LINK_BYTES: usize = 32;


/// The injected reads of a scan.
#[derive(Clone, Copy, Debug)]
pub struct ScanEnv {
    pub pids: ListPidsFn,
    pub number: MountNumberFn,
    pub root: RootOfFn,
    pub spawn: SpawnFn,
}


/// The identity of a root directory, as `statx` gives it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootId {
    pub device_major: u32,
    pub device_minor: u32,
    pub inode: u64,
}


/// What a scan could not do: read `/proc` or its process 1, or stay within one of the two bounds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScanFaults {
    pub unreadable: bool,
    pub processes_over: bool,
    pub namespaces_over: bool,
}


/// The namespaces known to see the disk of the host; none before the first scan or when process 1 could not be read.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostNamespaces {
    pub numbers: Option<BTreeSet<u32>>,
    pub faults: ScanFaults,
}


/// The production reads.
pub fn production_scan_env(spawn: SpawnFn) -> ScanEnv {
    ScanEnv {
        pids: list_pids,
        number: mount_number,
        root: root_of,
        spawn,
    }
}


/// At most `limit` pids of `/proc`, in the order of the kernel: the lowest first.
pub fn list_pids(limit: usize) -> io::Result<Vec<Pid>> {
    std::fs::read_dir("/proc")?
        .filter_map(|entry| entry.map(|found| pid_of(&found.file_name().to_string_lossy())).transpose())
        .take(limit)
        .collect()
}


/// The pid a name of `/proc` stands for.
pub fn pid_of(name: &str) -> Option<Pid> {
    name.parse::<i32>().ok().and_then(Pid::from_raw)
}


/// The mount namespace of a process, from the link alone.
pub fn mount_number(pid: Pid) -> io::Result<u32> {
    read_proc_link(pid, MOUNT_LINK, MAX_MOUNT_LINK_BYTES).and_then(|text| parse_mount_link(&text))
}


/// The number in `mnt:[<number>]`; any other text is refused.
pub fn parse_mount_link(text: &[u8]) -> io::Result<u32> {
    std::str::from_utf8(text)
        .ok()
        .and_then(|link| link.strip_prefix("mnt:["))
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|number| number.parse().ok())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}


/// The root directory of a process as the kernel holds it: a file system of a user is never asked, so it cannot hold the scan.
pub fn root_of(pid: Pid) -> io::Result<RootId> {
    let path = Path::new("/proc").join(pid.as_raw_nonzero().to_string()).join("root");
    let found = statx(CWD, &path, AtFlags::STATX_DONT_SYNC, StatxFlags::INO)?;
    Ok(RootId {
        device_major: found.stx_dev_major,
        device_minor: found.stx_dev_minor,
        inode: found.stx_ino,
    })
}


/// A read of one process, none when it failed: a process may end while it is looked at.
fn seen<Value>(read: io::Result<Value>) -> Option<Value> {
    read.inspect_err(|error| tracing::debug!(%error, "a process could not be read")).ok()
}


/// The namespaces that have a process whose root is `host`, from the lowest pid.
fn known_namespaces(env: &ScanEnv, host: RootId, first: u32, pids: &[Pid]) -> HostNamespaces {
    let mut numbers = BTreeSet::from([first]);
    let mut namespaces_over = false;
    pids.iter().take(MAX_NAMESPACE_PROCESSES).for_each(|pid| {
        let unknown = seen((env.number)(*pid)).filter(|number| !numbers.contains(number));
        let fresh = unknown.filter(|_| seen((env.root)(*pid)) == Some(host));
        namespaces_over |= fresh.is_some() && numbers.len() >= MAX_HOST_NAMESPACES;
        numbers.extend(fresh.filter(|_| !namespaces_over));
    });
    HostNamespaces {
        numbers: Some(numbers),
        faults: ScanFaults {
            unreadable: false,
            processes_over: pids.len() > MAX_NAMESPACE_PROCESSES,
            namespaces_over,
        },
    }
}


/// One pass: process 1 first, then the others.
pub fn scan(env: &ScanEnv) -> io::Result<HostNamespaces> {
    let first = (env.number)(Pid::INIT)?;
    let host = (env.root)(Pid::INIT)?;
    let pids = (env.pids)(MAX_NAMESPACE_PROCESSES.saturating_add(1))?;
    Ok(known_namespaces(env, host, first, &pids))
}


/// One scan in place of the list of before; a change of what it could not do is warned once.
pub fn scan_round(env: &ScanEnv, shared: &SharedNamespaces) {
    let found = scan(env).unwrap_or_else(|error| {
        tracing::debug!(%error, "mount namespaces not read");
        HostNamespaces {
            numbers: None,
            faults: ScanFaults {
                unreadable: true,
                ..ScanFaults::default()
            },
        }
    });
    let faults = found.faults;
    if shared.swap(Arc::new(found)).faults != faults {
        tracing::warn!(?faults, "scan of the mount namespaces changed");
    }
}


/// Every minute, first at start, one `scan_round` on its own named thread; a refused thread keeps the list of before.
pub async fn run_mount_scan(env: ScanEnv, shared: SharedNamespaces, max_polls: u64, pause: &PauseFn) -> Result<(), SourceError> {
    for _ in 0..max_polls {
        let target = Arc::clone(&shared);
        if let Err(error) = on_thread(env.spawn, MOUNT_SCAN_SITE, MOUNT_SCAN_THREAD, move || scan_round(&env, &target)).await {
            tracing::warn!(%error, "mount namespaces not scanned, skipping this round");
        }
        pause(Duration::from_secs(MOUNT_SCAN_SECONDS)).await;
    }
    Ok(())
}


/// Whether this kernel leaves the created bit unset, read once at start; a release that cannot be read says so too.
pub fn created_unseen(read: fn() -> io::Result<bool>) -> bool {
    read().unwrap_or_else(|error| {
        tracing::warn!(%error, "kernel release not read, no file line says created or rewritten");
        true
    })
}


/// The production read of the release.
pub fn release_unseen() -> io::Result<bool> {
    File::open(OSRELEASE_PATH).and_then(create_unseen_from_reader)
}
