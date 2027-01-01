use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_channel::types::PauseFuture;
use agent_linux::mount_scan::{
    created_unseen, list_pids, mount_number, parse_mount_link, pid_of, production_scan_env, release_unseen, root_of, run_mount_scan, scan,
    scan_round, HostNamespaces, RootId, ScanEnv, ScanFaults, MAX_HOST_NAMESPACES, MAX_NAMESPACE_PROCESSES,
};
use agent_linux::types::SharedNamespaces;
use arc_swap::ArcSwap;
use ebpf_probes::capability::create_unseen_for;
use rustix::process::{getpid, Pid};
use std::collections::BTreeSet;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::process::Command;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::Duration;


const HOST: u32 = 4_026_531_841;


const HOST_ROOT: RootId = RootId {
    device_major: 252,
    device_minor: 1,
    inode: 2,
};


const CONTAINER_INODE: u64 = 524_504;


const OTHER_DISK: u32 = 9;


const SERVICE_PID: i32 = 700;


const CONTAINER_PID: i32 = 800;


const GONE_PID: i32 = 900;


const OTHER_DISK_PID: i32 = 950;


const OTHER_MAJOR_PID: i32 = 960;


const FIRST_OF_MANY: i32 = 1_000;


const CLOSED_PID: i32 = 970;


const MANY: usize = 5_000;


const ONE_MINUTE: u64 = 60;


const TWO_ROUNDS: u64 = 2;


/// Every process of these doubles has a namespace of its own, `HOST` plus its pid; process 1 has `HOST`.
fn number_by_pid(pid: Pid) -> io::Result<u32> {
    match pid.as_raw_nonzero().get() {
        1 => Ok(HOST),
        GONE_PID => Err(io::Error::from(io::ErrorKind::NotFound)),
        other => Ok(number_of(other)),
    }
}


fn number_of(pid: i32) -> u32 {
    HOST.saturating_add(pid.unsigned_abs())
}


/// A container has another inode, two processes have the inode on another disk; the others share the root of process 1.
fn root_by_pid(pid: Pid) -> io::Result<RootId> {
    Ok(match pid.as_raw_nonzero().get() {
        CLOSED_PID => unread_root(pid)?,
        CONTAINER_PID => RootId {
            inode: CONTAINER_INODE,
            ..HOST_ROOT
        },
        OTHER_DISK_PID => RootId {
            device_minor: OTHER_DISK,
            ..HOST_ROOT
        },
        OTHER_MAJOR_PID => RootId {
            device_major: OTHER_DISK,
            ..HOST_ROOT
        },
        _ => HOST_ROOT,
    })
}


fn one_number(_pid: Pid) -> io::Result<u32> {
    Ok(HOST)
}


fn unread_root(_pid: Pid) -> io::Result<RootId> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn unread_number(_pid: Pid) -> io::Result<u32> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn unread_pids(_limit: usize) -> io::Result<Vec<Pid>> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn few_pids(_limit: usize) -> io::Result<Vec<Pid>> {
    Ok([1, SERVICE_PID, CONTAINER_PID, GONE_PID, OTHER_DISK_PID, OTHER_MAJOR_PID, CLOSED_PID]
        .into_iter()
        .filter_map(Pid::from_raw)
        .collect())
}


/// A machine of 5 000 processes, from pid 1000 on, as many as asked for.
fn many_pids(limit: usize) -> io::Result<Vec<Pid>> {
    Ok((FIRST_OF_MANY..).take(limit.min(MANY)).filter_map(Pid::from_raw).collect())
}


/// Exactly as many processes as one scan looks at.
fn pids_at_the_bound(_limit: usize) -> io::Result<Vec<Pid>> {
    many_pids(MAX_NAMESPACE_PROCESSES)
}


/// Process 1 and 255 others: as many namespaces as one scan keeps.
fn namespaces_at_the_bound(_limit: usize) -> io::Result<Vec<Pid>> {
    many_pids(MAX_HOST_NAMESPACES.saturating_sub(1))
}


fn one_namespace_more(_limit: usize) -> io::Result<Vec<Pid>> {
    many_pids(MAX_HOST_NAMESPACES)
}


fn env_of(pids: fn(usize) -> io::Result<Vec<Pid>>) -> ScanEnv {
    ScanEnv {
        pids,
        number: number_by_pid,
        root: root_by_pid,
        spawn: spawn_named,
    }
}


#[test]
fn a_service_with_the_root_of_the_host_is_known_and_a_container_or_an_unread_root_is_not() -> TestResult {
    let found = scan(&env_of(few_pids))?;
    assert_eq!(found.numbers, Some(BTreeSet::from([HOST, number_of(SERVICE_PID)])));
    assert_eq!(found.faults, ScanFaults::default());
    Ok(())
}


#[test]
fn one_process_too_many_is_named_and_the_bound_itself_is_not() -> TestResult {
    let env = ScanEnv {
        number: one_number,
        ..env_of(many_pids)
    };
    let over = ScanFaults {
        processes_over: true,
        ..ScanFaults::default()
    };
    assert_eq!(scan(&env)?.faults, over);
    let within = ScanEnv {
        pids: pids_at_the_bound,
        ..env
    };
    assert_eq!(scan(&within)?.faults, ScanFaults::default());
    Ok(())
}


/// The first process past the bound is alone in a namespace of the host.
fn number_past_the_bound(pid: Pid) -> io::Result<u32> {
    let place = usize::try_from(pid.as_raw_nonzero().get()).map_err(io::Error::other)?;
    let last = usize::try_from(FIRST_OF_MANY)
        .map_err(io::Error::other)?
        .saturating_add(MAX_NAMESPACE_PROCESSES);
    Ok(if place < last { HOST } else { number_of(1) })
}


#[test]
fn a_process_past_the_bound_is_not_looked_at() -> TestResult {
    let env = ScanEnv {
        number: number_past_the_bound,
        ..env_of(many_pids)
    };
    assert_eq!(scan(&env)?.numbers, Some(BTreeSet::from([HOST])));
    Ok(())
}


#[test]
fn one_namespace_too_many_is_named_and_the_lowest_pids_are_kept() -> TestResult {
    let full = scan(&env_of(namespaces_at_the_bound))?;
    assert_eq!(full.faults, ScanFaults::default());
    assert_eq!(full.numbers.as_ref().map(BTreeSet::len), Some(MAX_HOST_NAMESPACES));
    let over = scan(&env_of(one_namespace_more))?;
    assert_eq!(
        over.faults,
        ScanFaults {
            namespaces_over: true,
            ..ScanFaults::default()
        }
    );
    assert_eq!(over.numbers, full.numbers);
    Ok(())
}


#[test]
fn a_scan_that_cannot_read_process_1_or_the_list_knows_nothing_and_says_so_once() -> TestResult {
    let blind = [
        ScanEnv {
            number: unread_number,
            ..env_of(few_pids)
        },
        ScanEnv {
            root: unread_root,
            ..env_of(few_pids)
        },
        env_of(unread_pids),
    ];
    blind.iter().try_for_each(|env| {
        let shared: SharedNamespaces = Arc::new(ArcSwap::from_pointee(HostNamespaces {
            numbers: Some(BTreeSet::from([HOST])),
            faults: ScanFaults::default(),
        }));
        let logs = crate::support::captured_logs(|| {
            scan_round(env, &shared);
            scan_round(env, &shared);
            scan_round(env, &shared);
        })?;
        assert!(shared.load().numbers.is_none() && shared.load().faults.unreadable);
        assert_eq!(logs.matches("scan of the mount namespaces changed").count(), 1, "{logs}");
        Ok(())
    })
}


#[tokio::test]
async fn the_scan_is_repeated_and_each_one_replaces_the_list_of_before() -> TestResult {
    let shared = SharedNamespaces::default();
    assert!(shared.load().numbers.is_none());
    let (sender, rounds) = channel();
    let stale = HostNamespaces {
        numbers: Some(BTreeSet::from([number_of(CONTAINER_PID)])),
        faults: ScanFaults::default(),
    };
    let live = Arc::clone(&shared);
    let pause = move |delay: Duration| -> PauseFuture {
        let before = live.swap(Arc::new(stale.clone()));
        let sent = sender.send((delay, before.numbers.clone()));
        Box::pin(async move { assert!(sent.is_ok()) })
    };
    run_mount_scan(env_of(few_pids), shared, TWO_ROUNDS, &pause).await?;
    let known = Some(BTreeSet::from([HOST, number_of(SERVICE_PID)]));
    let round = (Duration::from_secs(ONE_MINUTE), known);
    assert_eq!(rounds.try_iter().collect::<Vec<_>>(), [round.clone(), round]);
    Ok(())
}


#[tokio::test]
async fn a_refused_thread_keeps_the_list_of_before() -> TestResult {
    let known = HostNamespaces {
        numbers: Some(BTreeSet::from([HOST])),
        faults: ScanFaults::default(),
    };
    let shared: SharedNamespaces = Arc::new(ArcSwap::from_pointee(known.clone()));
    let env = ScanEnv {
        spawn: |_, _| Err(io::Error::from(io::ErrorKind::WouldBlock)),
        ..env_of(few_pids)
    };
    run_mount_scan(env, Arc::clone(&shared), 1, &|_| Box::pin(tokio::task::yield_now())).await?;
    assert_eq!(*shared.load_full(), known);
    Ok(())
}


#[test]
fn the_production_reads_agree_with_the_link_and_the_root_of_this_process() -> TestResult {
    let own = getpid();
    let link = std::fs::read_link("/proc/self/ns/mnt")?;
    assert_eq!(format!("mnt:[{}]", mount_number(own)?), link.to_string_lossy());
    let root = std::fs::metadata("/proc/self/root")?;
    let found = root_of(own)?;
    let device = rustix::fs::makedev(found.device_major, found.device_minor);
    assert_eq!((device, found.inode), (root.dev(), root.ino()));
    let listed = list_pids(usize::MAX)?;
    assert!(listed.contains(&own) && listed.is_sorted_by_key(|pid| pid.as_raw_nonzero()));
    assert_eq!(list_pids(1)?.len(), 1);
    let gone = Pid::from_raw(i32::MAX).ok_or("no pid")?;
    assert!(mount_number(gone).is_err() && root_of(gone).is_err());
    let production = production_scan_env(spawn_named);
    assert_eq!((production.number)(own)?, mount_number(own)?);
    assert_eq!((production.root)(own)?, found);
    assert_eq!((production.pids)(1)?.len(), 1);
    Ok(())
}


#[test]
fn only_a_whole_mount_link_and_a_positive_number_are_read() -> TestResult {
    assert_eq!(parse_mount_link(b"mnt:[4026531841]")?, HOST);
    ["mnt:[4026531841", "pid:[4026531841]", "mnt:[]", "mnt:[4294967296]", ""]
        .into_iter()
        .for_each(|text| assert!(parse_mount_link(text.as_bytes()).is_err(), "{text}"));
    assert!(parse_mount_link(&[u8::MAX]).is_err());
    assert_eq!(pid_of("1"), Some(Pid::INIT));
    ["0", "self", "-", "99999999999"]
        .into_iter()
        .for_each(|name| assert_eq!(pid_of(name), None, "{name}"));
    Ok(())
}


#[test]
fn the_release_decides_and_one_that_cannot_be_read_counts_as_an_old_kernel() -> TestResult {
    assert!(created_unseen(|| Ok(true)));
    assert!(!created_unseen(|| Ok(false)));
    assert!(created_unseen(|| Err(io::Error::from(io::ErrorKind::NotFound))));
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
    assert_eq!(release_unseen()?, create_unseen_for(&release));
    Ok(())
}


const OLD_KERNEL_CHILD: &str = "AGENT_LINUX_MOUNT_SCAN_OLD_KERNEL_CHILD";


const OLD_KERNEL_TEST: &str = "mount_scan::the_production_read_sees_the_release_of_an_old_kernel";


const RELEASE_FILE: &str = "/proc/sys/kernel/osrelease";


/// Its own program runs again where a file with the release of Rocky 8 is mounted over the one of this machine; `timeout` ends one that hangs.
#[test]
fn the_production_read_sees_the_release_of_an_old_kernel() -> TestResult {
    if std::env::var_os(OLD_KERNEL_CHILD).is_some() {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let old = dir.path().join("osrelease");
        std::fs::write(&old, "4.18.0-553.el8_10.x86_64\n")?;
        assert!(Command::new("/usr/bin/mount")
            .arg("--bind")
            .arg(&old)
            .arg(RELEASE_FILE)
            .status()?
            .success());
        assert!(release_unseen()?);
    } else {
        let ended = Command::new("/usr/bin/timeout")
            .args(["-k", "5", "60", "/usr/bin/unshare", "--user", "--map-root-user", "--mount"])
            .arg(std::env::current_exe()?)
            .args([OLD_KERNEL_TEST, "--exact", "--test-threads=1"])
            .env(OLD_KERNEL_CHILD, "1")
            .output()?;
        let said = String::from_utf8_lossy(&ended.stdout);
        assert!(
            ended.status.success() && said.contains("1 passed"),
            "{said} {}",
            String::from_utf8_lossy(&ended.stderr)
        );
    }
    Ok(())
}
