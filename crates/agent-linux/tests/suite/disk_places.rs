use crate::support::{captured_logs, LEN_TWO};
use crate::types::TestResult;
use agent_linux::capabilities::read_bounded;
use agent_linux::disks::{covers_in, disks_in, disks_of, pin_path, statvfs_handle, statvfs_place, MAX_DISK_PATH_BYTES, OTHER_MOUNT, PLACE_CALLS};
use agent_linux::hostmetrics::{list_names, path_exists, statvfs_path};
use agent_linux::metrics::metrics_round;
use agent_linux::model::{DiskList, DiskPlace, MetricsEnv, MetricsMemory, MetricsSettings, PlaceCalls, SourceSettings};
use agent_linux::quarantine::{mount_id, mount_id_in, Fault};
use agent_linux::types::SpoolLock;
use rustix::fs::{StatVfs, CWD};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use tempfile::tempdir;


const LINE_LIMIT: usize = 1_000_000;


/// The ids the double gives: one to every handle, another to a file of the name `foreign`, none to one of the name `unread`.
const OURS: u64 = 1;


const FOREIGN: u64 = 99;


/// No mount of the test host has it.
const NO_MOUNT: u64 = 4_000_000_000;


const ROOT: &str = "10 0 8:1 / / rw - ext4 /dev/a rw\n";


const DATA: &str = "20 10 8:2 / /data rw - ext4 /dev/b rw\n";


const ROOT_ID: u64 = 10;


const LAST_ABOVE: u64 = 13;


const DATA_ID: u64 = 20;


const COPY_ID: u64 = 21;


fn counted_pin(parent: BorrowedFd<'_>, path: &Path) -> io::Result<OwnedFd> {
    tracing::info!(name = ?path, "looked up");
    pin_path(parent, path)
}


fn id_by_name(handle: BorrowedFd<'_>) -> Result<u64, Fault> {
    let path = fs::read_link(format!("/proc/self/fd/{}", handle.as_raw_fd()))?;
    if path.ends_with("unread") {
        mount_id_in("")
    } else {
        Ok(if path.ends_with("foreign") { FOREIGN } else { OURS })
    }
}


fn counted_stat(handle: BorrowedFd<'_>) -> io::Result<StatVfs> {
    tracing::info!("asked the filesystem");
    statvfs_handle(handle)
}


const COUNTED: PlaceCalls = PlaceCalls {
    pin: counted_pin,
    mount_id: id_by_name,
    stat: counted_stat,
};


fn ids(values: &[u64]) -> HashSet<u64> {
    values.iter().copied().collect()
}


fn place(good: u64, walled: bool) -> DiskPlace {
    DiskPlace {
        ids: ids(&[good]),
        above: ids(&[OURS]),
        walled,
    }
}


/// The outcome for a path and what the doubles counted.
fn asked_at(point: &Path, known: &DiskPlace) -> Result<(io::Result<StatVfs>, String), Box<dyn std::error::Error>> {
    let mut outcome = None;
    let logs = captured_logs(|| outcome = Some(statvfs_place(point, known, &COUNTED)))?;
    Ok((outcome.ok_or("not asked")?, logs))
}


fn list_over(first: &str, second: &str, listed: &[&str]) -> io::Result<DiskList> {
    let table = disks_in(&mut first.as_bytes())?;
    let (covers, _) = covers_in(&mut second.as_bytes(), &table.disks)?;
    let points: Vec<PathBuf> = listed.iter().map(PathBuf::from).collect();
    Ok(disks_of(&table, &covers, &points))
}


#[test]
fn a_handle_on_the_mount_of_the_place_gives_the_figure() -> TestResult {
    let dir = tempdir()?;
    let point = dir.path().join("work/disk");
    fs::create_dir_all(&point)?;
    let (usage, logs) = asked_at(&point, &place(OURS, false))?;
    assert!(usage?.f_blocks > 0);
    assert_eq!(logs.matches("asked the filesystem").count(), 1);
    assert_eq!(logs.matches("looked up").count(), point.components().count());
    Ok(())
}


#[test]
fn a_handle_on_another_mount_or_on_none_known_is_never_asked() -> TestResult {
    let dir = tempdir()?;
    for (name, good, reason) in [
        ("foreign", OURS, OTHER_MOUNT),
        ("disk", FOREIGN, OTHER_MOUNT),
        ("unread", OURS, "mount_table_unknown"),
    ] {
        let point = dir.path().join(name);
        fs::create_dir(&point)?;
        for walled in [false, true] {
            let (usage, logs) = asked_at(&point, &place(good, walled))?;
            let refused = usage.err().ok_or("a figure")?.to_string();
            assert!(refused.contains(reason), "{name}: {refused}");
            assert!(logs.contains(name), "{logs}");
            assert!(!logs.contains("asked the filesystem"), "{logs}");
        }
    }
    Ok(())
}


#[test]
fn nothing_is_looked_up_in_a_mount_the_table_does_not_show_above() -> TestResult {
    let dir = tempdir()?;
    for name in ["foreign", "unread"] {
        let point = dir.path().join(name).join("inner/disk");
        fs::create_dir_all(&point)?;
        let (usage, logs) = asked_at(&point, &place(OURS, false))?;
        assert!(usage.is_err());
        assert!(logs.contains(name), "{logs}");
        assert!(!logs.contains("inner"), "{logs}");
        assert!(!logs.contains("asked the filesystem"), "{logs}");
    }
    Ok(())
}


#[test]
fn a_link_above_the_place_or_at_it_gives_no_figure() -> TestResult {
    let dir = tempdir()?;
    fs::create_dir_all(dir.path().join("decoy/disk"))?;
    symlink(dir.path().join("decoy"), dir.path().join("work"))?;
    symlink(dir.path().join("decoy/disk"), dir.path().join("foreign"))?;
    let (above, _) = asked_at(&dir.path().join("work/disk"), &place(OURS, false))?;
    assert_eq!(above.err().map(|error| error.kind()), Some(io::ErrorKind::NotADirectory));
    for walled in [false, true] {
        let (last, logs) = asked_at(&dir.path().join("foreign"), &place(OURS, walled))?;
        assert!(last.is_err());
        assert!(!logs.contains("asked the filesystem"), "{logs}");
    }
    Ok(())
}


#[test]
fn a_disk_below_a_foreign_mount_is_opened_in_one_call() -> TestResult {
    let dir = tempdir()?;
    let point = dir.path().join("foreign/disk");
    fs::create_dir_all(&point)?;
    let (usage, logs) = asked_at(&point, &place(OURS, true))?;
    assert!(usage.is_ok());
    assert_eq!(logs.matches("looked up").count(), 1);
    let share = "30 10 0:50 / /mnt rw - autofs systemd-1 rw\n";
    let table = format!("{ROOT}{share}31 30 8:2 / /mnt/disk rw - ext4 /dev/b rw\n");
    let list = list_over(&table, &table, &["/", "/mnt/disk"])?;
    let walled = |path: &str| list.places.get(Path::new(path)).map(|known| known.walled);
    assert_eq!((walled("/"), walled("/mnt/disk")), (Some(false), Some(true)));
    Ok(())
}


/// The id of the line `mountinfo` holds last for this mount point.
fn id_in_the_table(point: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let table = fs::read_to_string("/proc/self/mountinfo")?;
    let last = table
        .lines()
        .rfind(|line| line.split(' ').nth(LEN_TWO + LEN_TWO) == Some(point))
        .and_then(|line| line.split(' ').next())
        .ok_or("no such mount")?;
    Ok(last.parse()?)
}


#[test]
fn the_real_calls_give_the_mount_id_of_the_table() -> TestResult {
    let real = |point: &str| -> Result<u64, Box<dyn std::error::Error>> {
        let handle = (PLACE_CALLS.pin)(CWD, Path::new(point))?;
        Ok((PLACE_CALLS.mount_id)(handle.as_fd())?)
    };
    let (root, proc) = (id_in_the_table("/")?, id_in_the_table("/proc")?);
    assert_eq!((real("/")?, real("/proc")?), (root, proc));
    assert_ne!(root, proc);
    let known = |good: u64| DiskPlace {
        ids: ids(&[good]),
        above: ids(&[root]),
        walled: false,
    };
    assert!(statvfs_path(Path::new("/proc"), Some(&known(proc))).is_ok());
    assert!(statvfs_path(Path::new("/proc"), Some(&known(root))).is_err());
    assert!(statvfs_path(Path::new("/proc/self"), Some(&known(proc))).is_err());
    assert!(statvfs_path(Path::new("/proc"), None).is_ok());
    Ok(())
}


#[test]
fn a_round_with_the_real_calls_sends_the_figure_of_the_mount_of_the_table_only() -> TestResult {
    let dir = tempdir()?;
    let point = dir.path().join("disk");
    fs::create_dir(&point)?;
    let id_at = |path: &Path| -> Result<u64, Box<dyn std::error::Error>> { Ok(mount_id(&pin_path(CWD, path)?)?) };
    let above: String = dir
        .path()
        .ancestors()
        .map(|path| Ok(format!("{} 0 0:9 / {} rw - tmpfs x rw\n", id_at(path)?, path.display())))
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    let spool = dir.path().join("spool");
    let env = MetricsEnv {
        spawn: agent_channel::blocking::spawn_named,
        root: dir.path().to_path_buf(),
        sending: dir.path().join("spool.sending"),
        spool: spool.clone(),
        lock: SpoolLock::default(),
        line_limit: LINE_LIMIT,
        read: read_bounded,
        stat: statvfs_path,
        table: agent_linux::disks::open_table,
        exists: path_exists,
        list: list_names,
    };
    let settings = MetricsSettings {
        mounts: Vec::new(),
        ..MetricsSettings::default()
    };
    fs::create_dir_all(dir.path().join("proc/self"))?;
    for (id, failed, words) in [(id_at(&point)?, 0, 0), (NO_MOUNT, 1, 1)] {
        let table = format!("{above}{id} 0 8:2 / {} rw - ext4 /dev/b rw\n", point.display());
        fs::write(dir.path().join("proc/self/mountinfo"), table)?;
        fs::write(&spool, "")?;
        metrics_round(&env, &settings, &SourceSettings::default(), &MetricsMemory::default(), 0)?;
        let text = fs::read_to_string(&spool)?;
        assert_eq!(text.matches("disk_covered").count(), words, "{text}");
        let line: Value = serde_json::from_str(text.lines().last().ok_or("no line")?)?;
        assert_eq!(line.get("metrics_failed"), Some(&Value::from(failed)), "{line}");
        let sent = line.pointer("/metrics/system.filesystem.limit/0/value").and_then(Value::as_u64);
        assert_eq!(sent.is_some(), failed == 0, "{line}");
    }
    Ok(())
}


#[test]
fn the_good_ids_are_those_of_the_volume_at_this_very_path() -> TestResult {
    let table = format!("{ROOT}{DATA}{COPY_ID} 10 8:2 / /copy rw - ext4 /dev/b rw\n");
    let list = list_over(&table, &table, &["/", "/copy"])?;
    let good = |found: &DiskList, path: &str| found.places.get(Path::new(path)).map(|known| known.ids.clone());
    assert_eq!(good(&list, "/copy"), Some(ids(&[COPY_ID])));
    let twice = format!("{ROOT}{DATA}{COPY_ID} 10 8:2 / /data rw - ext4 /dev/b rw\n");
    assert_eq!(good(&list_over(&twice, &twice, &["/"])?, "/data"), Some(ids(&[DATA_ID, COPY_ID])));
    let stacked = format!("{ROOT}{DATA}{COPY_ID} 10 8:3 / /data rw - ext4 /dev/c rw\n");
    assert_eq!(good(&list_over(&stacked, &stacked, &["/"])?, "/data"), Some(ids(&[COPY_ID])));
    let shared = format!("{ROOT}{DATA}{COPY_ID} 10 0:50 / /data rw - nfs4 server:/ rw\n");
    assert_eq!(good(&list_over(&shared, &shared, &["/data"])?, "/data"), Some(HashSet::new()));
    assert_eq!(
        good(&list_over(&format!("{ROOT}{DATA}"), ROOT, &["/data"])?, "/data"),
        Some(HashSet::new())
    );
    Ok(())
}


#[test]
fn the_walk_passes_the_disks_overlays_and_tmpfs_above_the_place_alone() -> TestResult {
    let table = format!(
        "{ROOT}11 10 0:30 / /run rw - tmpfs x rw\n12 11 0:31 / /run/a rw - overlay x rw\n13 12 8:3 / /run/a/b rw - xfs /dev/c rw\n\
         14 13 8:2 / /run/a/b/data rw - ext4 /dev/b rw\n15 10 0:32 / /other rw - tmpfs x rw\n16 14 0:33 / /run/a/b/data/in rw - tmpfs x rw\n17 15 8:4 / /other/disk rw - ext4 /dev/d rw\n"
    );
    let list = list_over(&table, &table, &["/"])?;
    let above = list.places.get(Path::new("/run/a/b/data")).map(|known| known.above.clone());
    assert_eq!(above, Some((ROOT_ID..=LAST_ABOVE).collect()));
    Ok(())
}


#[test]
fn a_listed_path_that_is_no_disk_is_asked_as_it_is() -> TestResult {
    let table = format!("1 0 0:30 / / rw - overlay x rw\n2 1 0:50 / /share rw - nfs4 server:/ rw\n3 1 0:31 / /tmp rw - tmpfs x rw\n{DATA}");
    let list = list_over(&table, &table, &["/", "/share", "/tmp", "/var/lib"])?;
    let known: Vec<&PathBuf> = list.places.keys().collect();
    assert_eq!(known, [Path::new("/data")]);
    Ok(())
}


#[test]
fn a_disk_gone_from_its_place_is_told_unless_it_is_nowhere() -> TestResult {
    let covered = |first: &str, second: &str, listed: &[&str]| {
        list_over(&format!("{ROOT}{first}"), &format!("{ROOT}{second}"), listed).map(|list| (list.covered, list.unnamed))
    };
    let long = format!("20 10 8:2 / /{} rw - ext4 /dev/b rw\n", "w".repeat(MAX_DISK_PATH_BYTES));
    for moved in ["20 10 8:2 / /moved rw - ext4 /dev/b rw\n", &long] {
        assert_eq!(covered(DATA, moved, &["/"])?, (1, 0));
        let read_only = DATA.replace("rw -", "ro -");
        assert_eq!(covered(&read_only, moved, &["/"])?, (0, 0));
        assert_eq!(covered(&read_only, moved, &["/", "/data"])?, (1, 0));
        let copy = "21 10 8:2 / /copy rw - ext4 /dev/b rw\n";
        assert_eq!(covered(&format!("{DATA}{copy}"), &format!("{moved}{copy}"), &["/"])?, (0, 0));
    }
    assert_eq!(covered(DATA, "", &["/", "/data"])?, (0, 0));
    assert_eq!(covered(DATA, "22 10 0:50 / /data rw - autofs systemd-1 rw\n", &["/"])?, (0, 0));
    Ok(())
}
