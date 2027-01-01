use crate::support::{captured_logs, LEN_TWO};
use crate::types::TestResult;
use agent_channel::types::PauseFuture;
use agent_linux::capabilities::read_bounded;
use agent_linux::disks::{
    covers_in, disks_in, disks_line, disks_of, open_table, parse_line, unescape, DISK_FS_TYPES, MAX_DISK_PATH_BYTES, OTHER_MOUNT,
};
use agent_linux::error::SourceError;
use agent_linux::hostmetrics::{list_names, path_exists, MAX_MOUNTS};
use agent_linux::metrics::{metrics_round, run_metrics};
use agent_linux::model::{Covers, DiskList, DiskNotes, DiskPlace, DisksState, MetricsEnv, MetricsMemory, MetricsSettings, MountKind, SourceSettings};
use agent_linux::types::{SharedMetrics, SharedSource, SpoolLock, StatFn, TableFn};
use agent_linux::watched_units::UNITS_REPEAT_SECONDS;
use arc_swap::ArcSwap;
use rustix::fs::{StatVfs, StatVfsMountFlags};
use serde_json::Value;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const LINE_LIMIT: usize = 1_000_000;


const SIZE: u64 = 1_000;


const ROOT_LINE: &str = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n";


const SYSTEMS: usize = 6;


const MANY_DISKS: usize = 69;


const PAST_CAP: usize = 6;


const FIRST_MINOR: usize = 10;


const FOREIGN_TYPES: [&str; 12] = [
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "fuse",
    "fuse.sshfs",
    "fuse.ext4",
    "fuseblk",
    "overlay",
    "tmpfs",
    "squashfs",
    "autofs",
];


const WALL_TYPES: [&str; 5] = ["nfs4", "cifs", "fuse.sshfs", "autofs", "proc"];


const ASKED: &str = "statvfs asked=";


/// What one ordinary user can hold with `fusermount`: this many mounts, each under a path of spaces, four bytes each in the table.
const USER_MOUNTS: usize = 1_000;


const SPACES: usize = 4_080;


const DATA_LINE: &str = "2 1 8:2 / /data rw - ext4 /dev/b rw\n";


/// The mount of a user over `/data`.
const OVER_DATA: &str = "9 2 0:60 / /data rw,nosuid,nodev - fuse.x x rw,user_id=1001\n";


/// The three bounds of one reading, written out: a changed bound fails a test.
const TABLE_BYTES: u64 = 134_217_728;


const TABLE_LINES: usize = 200_000;


const LINE_BYTES: u64 = 65_536;


const MINUTE: u64 = 60;


/// Room for no line at all.
const NO_ROOM: u64 = 10;


const MAX_ROUNDS: u64 = 4;


const PLAIN: &[&str] = &["/", "/data"];


/// Answers for a path as it is and for a disk with a mount at its place; as the real call, it asks nothing where no mount is good.
fn recording(path: &Path, place: Option<&DiskPlace>) -> io::Result<StatVfs> {
    if place.is_some_and(|known| known.ids.is_empty()) {
        Err(io::Error::other(OTHER_MOUNT))
    } else {
        tracing::info!(asked = ?path, "statvfs");
        Ok(answer())
    }
}


fn answer() -> StatVfs {
    StatVfs {
        f_bsize: 1,
        f_frsize: 1,
        f_blocks: SIZE,
        f_bfree: SIZE,
        f_bavail: SIZE,
        f_files: 0,
        f_ffree: 0,
        f_favail: 0,
        f_fsid: 0,
        f_flag: StatVfsMountFlags::empty(),
        f_namemax: 0,
    }
}


/// What a FUSE mount answers to anyone but its user: success, and 0 of 0.
fn data_without_a_block(path: &Path, place: Option<&DiskPlace>) -> io::Result<StatVfs> {
    let blocks = if path.ends_with("data") { 0 } else { SIZE };
    recording(path, place).map(|usage| StatVfs {
        f_blocks: blocks,
        f_bfree: blocks,
        f_bavail: blocks,
        ..usage
    })
}


fn data_refused(path: &Path, place: Option<&DiskPlace>) -> io::Result<StatVfs> {
    if path.ends_with("data") {
        Err(rustix::io::Errno::NOTCONN.into())
    } else {
        recording(path, place)
    }
}


fn data_full(path: &Path, place: Option<&DiskPlace>) -> io::Result<StatVfs> {
    let free = if path.ends_with("data") { 0 } else { SIZE };
    recording(path, place).map(|usage| StatVfs {
        f_bfree: free,
        f_bavail: free,
        ..usage
    })
}


/// The paths the double was called with, in order, as it logged them.
fn asked(logs: &str) -> Result<Vec<PathBuf>, serde_json::Error> {
    logs.lines()
        .filter_map(|line| line.split_once(ASKED))
        .map(|(_, path)| serde_json::from_str(path))
        .collect()
}


fn paths(names: &[&str]) -> Vec<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}


fn list_of(table: &str, listed: &[&str]) -> io::Result<DiskList> {
    let read = disks_in(&mut table.as_bytes())?;
    let (covers, _) = covers_in(&mut table.as_bytes(), &read.disks)?;
    Ok(disks_of(&read, &covers, &paths(listed)))
}


fn points_of(table: &str) -> io::Result<Vec<PathBuf>> {
    list_of(table, &["/"]).map(|list| list.points)
}


struct Host {
    dir: TempDir,
    env: MetricsEnv,
}


fn host(table: Option<&[u8]>) -> Result<Host, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::create_dir_all(dir.path().join("proc/self"))?;
    fs::create_dir_all(dir.path().join("sys/class/net"))?;
    if let Some(bytes) = table {
        fs::write(dir.path().join("proc/self/mountinfo"), bytes)?;
    }
    let env = MetricsEnv {
        spawn: agent_channel::blocking::spawn_named,
        root: dir.path().to_path_buf(),
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        lock: SpoolLock::default(),
        line_limit: LINE_LIMIT,
        read: read_bounded,
        stat: recording,
        table: open_table,
        exists: path_exists,
        list: list_names,
    };
    Ok(Host { dir, env })
}


fn logged(host: &Host, settings: &MetricsSettings, memory: &MetricsMemory) -> Result<(String, MetricsMemory), Box<dyn std::error::Error>> {
    logged_at(host, settings, memory, 0)
}


fn logged_at(
    host: &Host,
    settings: &MetricsSettings,
    memory: &MetricsMemory,
    now: u64,
) -> Result<(String, MetricsMemory), Box<dyn std::error::Error>> {
    let mut outcome: Option<Result<_, SourceError>> = None;
    let logs = captured_logs(|| outcome = Some(metrics_round(&host.env, settings, &SourceSettings::default(), memory, now)))?;
    let (_, next) = outcome.ok_or("no round")??;
    Ok((logs, next))
}


fn put_table(host: &Host, table: impl AsRef<[u8]>) -> io::Result<()> {
    fs::write(host.dir.path().join("proc/self/mountinfo"), table)
}


/// One round of the default settings at this second over this table; the words about the disks spooled so far.
fn words_after(
    host: &Host,
    table: impl AsRef<[u8]>,
    memory: &MetricsMemory,
    now: u64,
) -> Result<(Vec<String>, MetricsMemory), Box<dyn std::error::Error>> {
    put_table(host, table)?;
    let (_, next) = logged_at(host, &MetricsSettings::default(), memory, now)?;
    Ok((words(host)?, next))
}


/// The `event.action` of each line of the dataset of the disks, in order.
fn words(host: &Host) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(host.dir.path().join("spool"))?;
    let events: Vec<Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    Ok(events
        .iter()
        .filter(|event| event.pointer("/event/dataset") == Some(&Value::from("ostyr.agent.disks")))
        .filter_map(|event| event.pointer("/event/action").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn last_line(host: &Host) -> Result<Value, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(host.dir.path().join("spool"))?;
    Ok(serde_json::from_str(text.lines().last().ok_or("nothing spooled")?)?)
}


#[test]
fn the_saved_table_of_each_system_gives_its_disks() -> TestResult {
    let tables: [(&str, &str, &[&str]); SYSTEMS] = [
        (
            "ubuntu2404",
            include_str!("../fixtures/mounts/ubuntu2404"),
            &["/", "/boot", "/boot/efi", "/mnt/bind", "/srv/btr-a", "/srv/with space"],
        ),
        (
            "rocky9",
            include_str!("../fixtures/mounts/rocky9"),
            &["/", "/boot", "/efi", "/mnt/bind", "/srv/with space"],
        ),
        ("ubuntu2204", include_str!("../fixtures/mounts/ubuntu2204"), &["/", "/boot/efi"]),
        ("ubuntu26", include_str!("../fixtures/mounts/ubuntu26"), &["/", "/boot", "/boot/efi"]),
        ("rocky8", include_str!("../fixtures/mounts/rocky8"), &["/", "/boot", "/boot/efi"]),
        ("debian", include_str!("../fixtures/mounts/debian"), &["/", "/boot/efi"]),
    ];
    for (name, table, expected) in tables {
        assert_eq!(points_of(table)?, paths(expected), "{name}");
    }
    Ok(())
}


#[test]
fn every_local_type_is_measured_and_no_other() -> TestResult {
    let expected = [
        "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "vfat", "exfat", "ntfs3", "bcachefs",
    ];
    assert_eq!(DISK_FS_TYPES, expected);
    let line = |kind: &str| format!("{ROOT_LINE}2 1 8:2 / /data rw - {kind} source rw\n");
    for kind in expected {
        assert_eq!(points_of(&line(kind))?, paths(&["/", "/data"]), "{kind}");
    }
    for kind in FOREIGN_TYPES {
        let read = disks_in(&mut line(kind).as_bytes())?;
        assert_eq!(
            (read.disks.len(), read.other_types, read.refused, read.end.skipped),
            (1, 1, 0, 0),
            "{kind}"
        );
        assert_eq!(points_of(&line(kind))?, paths(&["/"]), "{kind}");
    }
    Ok(())
}


#[test]
fn a_mount_that_is_no_local_disk_is_never_asked() -> TestResult {
    let table = FOREIGN_TYPES.iter().fold(ROOT_LINE.to_owned(), |table, kind| {
        format!("{table}2 1 0:50 / /{kind} rw,relatime shared:9 - {kind} server:/x rw\n")
    });
    let host = host(Some(table.as_bytes()))?;
    let (logs, _) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert_eq!(asked(&logs)?, paths(&["/"]));
    Ok(())
}


#[test]
fn a_disk_under_a_dead_share_or_covered_by_one_is_never_asked() -> TestResult {
    for kind in WALL_TYPES {
        let covered = format!("{ROOT_LINE}2 1 8:2 / /data rw - ext4 /dev/b rw\n3 2 0:50 / /data rw - {kind} server:/ rw\n");
        let below = format!("{ROOT_LINE}2 1 0:50 / /mnt rw - {kind} server:/ rw\n3 2 8:2 / /mnt/a/disk rw - ext4 /dev/b rw\n");
        for table in [covered, below] {
            let host = host(Some(table.as_bytes()))?;
            let (logs, memory) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
            assert_eq!(asked(&logs)?, paths(&["/"]), "{table}");
            assert_eq!((memory.disks.unreached, memory.disks.covered), (1, 1), "{table}");
            assert_eq!(words(&host)?, ["disk_covered"], "{table}");
        }
    }
    Ok(())
}


#[test]
fn a_disk_below_an_overlay_or_a_tmpfs_and_one_mounted_over_a_share_are_measured() -> TestResult {
    let under = |kind: &str| format!("{ROOT_LINE}2 1 0:50 / /run rw - {kind} none rw\n3 2 8:2 / /run/media rw - vfat /dev/b rw\n");
    assert_eq!(points_of(&under("tmpfs"))?, paths(&["/", "/run/media"]));
    assert_eq!(points_of(&under("overlay"))?, paths(&["/", "/run/media"]));
    let over = format!("{ROOT_LINE}2 1 0:50 / /data rw - nfs4 server:/ rw\n3 2 8:2 / /data rw - ext4 /dev/b rw\n");
    assert_eq!(points_of(&over)?, paths(&["/", "/data"]));
    let sibling = format!("{ROOT_LINE}2 1 0:50 / /mnt rw - nfs4 server:/ rw\n3 1 8:2 / /mnt2 rw - ext4 /dev/b rw\n");
    assert_eq!(points_of(&sibling)?, paths(&["/", "/mnt2"]));
    Ok(())
}


#[test]
fn one_volume_gives_one_mount_the_shortest_then_the_first_by_name() -> TestResult {
    let bind = format!(
        "{ROOT_LINE}2 1 8:2 /s /a/long rw - ext4 /dev/b rw\n3 1 8:2 / /srv rw - ext4 /dev/b rw\n4 1 8:2 / /opt rw - ext4 /dev/b rw\n5 1 8:1 /x /b rw - ext4 /dev/sda1 rw\n"
    );
    assert_eq!(points_of(&bind)?, paths(&["/", "/opt"]));
    let pools = format!(
        "{ROOT_LINE}2 1 0:40 /@a /a rw - btrfs /dev/b rw\n3 1 0:41 /@b /b rw - btrfs /dev/b rw\n4 1 0:42 / /c rw - btrfs /dev/c rw\n\
         5 1 0:43 / /t rw - zfs tank rw\n6 1 0:44 / /u rw - zfs tank/u rw\n7 1 0:45 / /v rw - zfs other/u rw\n"
    );
    assert_eq!(points_of(&pools)?, paths(&["/", "/a", "/c", "/t", "/v"]));
    Ok(())
}


#[test]
fn a_volume_that_is_already_listed_is_not_added_again() -> TestResult {
    let table = format!("{ROOT_LINE}2 1 8:2 / /srv rw - ext4 /dev/b rw\n3 1 8:2 /s /mnt/bind rw - ext4 /dev/b rw\n");
    assert_eq!(list_of(&table, &["/mnt/bind"])?.points, paths(&["/mnt/bind", "/"]));
    assert_eq!(list_of(&table, &["/", "/var/lib"])?.points, paths(&["/", "/var/lib", "/srv"]));
    Ok(())
}


#[test]
fn a_mount_made_read_only_is_left_out_unless_it_is_listed() -> TestResult {
    let table = format!("{ROOT_LINE}2 1 8:2 / /iso ro,relatime shared:1 - ext4 /dev/b ro\n3 1 8:3 / /disc rw - ext4 /dev/c rw,errors=remount-ro\n");
    let list = list_of(&table, &["/"])?;
    assert_eq!(list.points, paths(&["/", "/disc"]));
    assert_eq!(list.disk_read_only, 0);
    assert_eq!(list_of(&table, &["/", "/iso"])?.points, paths(&["/", "/iso", "/disc"]));
    let both = format!("{ROOT_LINE}2 1 8:2 / /a ro - ext4 /dev/b rw\n3 1 8:2 / /long rw - ext4 /dev/b rw\n");
    assert_eq!(points_of(&both)?, paths(&["/", "/long"]));
    Ok(())
}


#[test]
fn a_disk_the_kernel_made_read_only_stays_and_is_told_when_the_number_changes() -> TestResult {
    let table =
        "1 0 8:1 / / rw,relatime - ext4 /dev/a ro,errors=remount-ro\n2 1 8:2 / /data rw - ext4 /dev/b ro\n3 1 8:2 / /data/bind rw - ext4 /dev/b ro\n";
    let host = host(Some(table.as_bytes()))?;
    let (first, memory) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert_eq!(asked(&first)?, paths(&["/", "/data"]));
    assert!(first.contains("disks made read-only by the kernel disks=2"), "{first}");
    let (second, _) = logged(&host, &MetricsSettings::default(), &memory)?;
    assert!(!second.contains("WARN"), "{second}");
    fs::write(host.dir.path().join("proc/self/mountinfo"), ROOT_LINE)?;
    let (healed, _) = logged(&host, &MetricsSettings::default(), &memory)?;
    assert!(healed.contains("disks made read-only by the kernel disks=0"), "{healed}");
    Ok(())
}


#[test]
fn seventy_disks_give_the_first_by_name_and_the_rest_is_counted_and_told_once() -> TestResult {
    let table = (0..MANY_DISKS).rev().fold(String::new(), |table, index| {
        format!("{table}2 1 8:{} / /disk{index:02} rw - ext4 /dev/b rw\n", index + FIRST_MINOR)
    });
    let host = host(Some(format!("{table}{ROOT_LINE}").as_bytes()))?;
    let settings = MetricsSettings {
        mounts: Vec::new(),
        ..MetricsSettings::default()
    };
    let (logs, memory) = logged(&host, &settings, &MetricsMemory::default())?;
    let measured = asked(&logs)?;
    assert_eq!(measured.len(), MAX_MOUNTS);
    assert_eq!(measured.first(), Some(&PathBuf::from("/")));
    assert_eq!(measured.get(1), Some(&PathBuf::from("/disk00")));
    assert_eq!(measured.last(), Some(&PathBuf::from(format!("/disk{:02}", MAX_MOUNTS - LEN_TWO))));
    assert_eq!(last_line(&host)?.get("metrics_omitted"), Some(&Value::from(PAST_CAP)));
    assert_eq!((memory.disks.omitted, memory.disks.silent), (PAST_CAP, 0));
    assert_eq!(words(&host)?, ["disks_unread"]);
    assert!(logs.contains("disks past the cap, not measured omitted=6"), "{logs}");
    let (again, _) = logged(&host, &settings, &memory)?;
    assert!(!again.contains("WARN"), "{again}");
    Ok(())
}


#[test]
fn the_four_escapes_are_decoded_and_any_other_text_is_kept() -> TestResult {
    let table = format!(
        "{ROOT_LINE}2 1 8:2 / /a\\040b rw - ext4 /dev/b rw\n3 1 8:3 / /c\\011d rw - ext4 /dev/c rw\n\
         4 1 8:4 / /e\\012f rw - ext4 /dev/d rw\n5 1 8:5 / /g\\134040h rw - ext4 /dev/e rw\n"
    );
    assert_eq!(points_of(&table)?, paths(&["/", "/a b", "/c\td", "/e\nf", "/g\\040h"]));
    assert_eq!(unescape(b"/x\\041y\\04\\"), b"/x\\041y\\04\\");
    assert_eq!(unescape(b"\\040\\040"), b"  ");
    Ok(())
}


#[test]
fn a_path_too_long_or_not_utf8_is_counted_and_left_out() -> TestResult {
    let long = format!("/{}", "a".repeat(MAX_DISK_PATH_BYTES - 1));
    let kept = format!("{ROOT_LINE}2 1 8:2 / {long} rw - ext4 /dev/b rw\n");
    assert_eq!(list_of(&kept, &["/"])?.points, paths(&["/", &long]));
    let table = format!("{ROOT_LINE}2 1 8:2 / {long}a rw - ext4 /dev/b rw\n");
    assert_eq!((points_of(&table)?, disks_in(&mut table.as_bytes())?.refused), (paths(&["/"]), 1));
    let raw = [ROOT_LINE.as_bytes(), b"2 1 8:2 / /\xff rw - ext4 /dev/b rw\n"].concat();
    let host = host(Some(&raw))?;
    let (logs, _) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert_eq!(asked(&logs)?, paths(&["/"]));
    assert!(
        logs.contains("mounts of disks left out unreached=0 covered=0 refused=1 other_types=0"),
        "{logs}"
    );
    Ok(())
}


/// The line of the disk of `/data` when its mount point has this name.
fn data_at(name: &[u8]) -> Vec<u8> {
    [ROOT_LINE.as_bytes(), b"2 1 8:2 / ", name, b" rw - ext4 /dev/b rw\n"].concat()
}


/// The two names a user gives to a directory so that no disk below it can be sent: not UTF-8, and one byte too long.
fn refused_names() -> [Vec<u8>; LEN_TWO] {
    [
        b"/home/m/work\xff/disk".to_vec(),
        format!("/{}", "w".repeat(MAX_DISK_PATH_BYTES)).into_bytes(),
    ]
}


#[test]
fn a_disk_whose_only_path_is_refused_is_told_once_until_its_name_is_good_again() -> TestResult {
    for name in refused_names() {
        let host = host(Some(b""))?;
        let (told, memory) = words_after(&host, data_at(&name), &MetricsMemory::default(), 0)?;
        assert_eq!(told, ["disks_unread"]);
        assert_eq!((memory.disks.refused, memory.disks.unnamed), (1, 1));
        let (same_day, still) = words_after(&host, data_at(&name), &memory, UNITS_REPEAT_SECONDS - 1)?;
        assert_eq!(same_day, ["disks_unread"]);
        let (healed, _) = words_after(&host, data_at(b"/home/m/work/disk"), &still, UNITS_REPEAT_SECONDS)?;
        assert_eq!(healed, ["disks_unread", "disks_read"]);
    }
    Ok(())
}


#[test]
fn a_disk_with_a_refused_path_and_a_measured_one_is_not_told() -> TestResult {
    for name in refused_names() {
        for table in [
            [data_at(&name), DATA_LINE.as_bytes().to_vec()].concat(),
            [
                data_at(b"/data"),
                b"4 1 8:2 /s ".to_vec(),
                name.clone(),
                b" rw - ext4 /dev/b rw\n".to_vec(),
            ]
            .concat(),
        ] {
            let host = host(Some(&table))?;
            let (logs, memory) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
            assert_eq!(asked(&logs)?, paths(PLAIN));
            assert_eq!((memory.disks.refused, memory.disks.unnamed), (1, 0));
            assert!(words(&host)?.is_empty());
        }
    }
    Ok(())
}


#[test]
fn what_counts_as_a_disk_without_a_name() -> TestResult {
    let long = format!("/{}", "w".repeat(MAX_DISK_PATH_BYTES));
    let left_out = |data: &str, listed: &[&str]| list_of(&format!("{ROOT_LINE}{data}"), listed).map(|list| (list.unnamed, list.covered));
    assert_eq!(left_out(&format!("2 1 8:2 / {long} ro - ext4 /dev/b ro\n"), &["/"])?, (0, 0));
    let twice = format!("2 1 8:2 / {long} rw - ext4 /dev/b rw\n3 1 8:2 / {long}b rw - ext4 /dev/b rw\n");
    assert_eq!(left_out(&twice, &["/"])?, (1, 0));
    let copy = format!("2 1 8:2 / {long} rw - ext4 /dev/b rw\n3 1 8:2 / /copy ro - ext4 /dev/b rw\n");
    assert_eq!(left_out(&copy, &["/"])?, (1, 0));
    assert_eq!(left_out(&copy, &["/", "/copy"])?, (0, 0));
    assert_eq!(
        left_out(&format!("{DATA_LINE}2 1 8:2 / {long} rw - ext4 /dev/b rw\n{OVER_DATA}"), &["/"])?,
        (0, 1)
    );
    let of_root = format!("2 1 8:1 /s {long} rw - ext4 /dev/sda1 rw\n");
    assert_eq!(left_out(&of_root, &["/"])?, (0, 0));
    assert_eq!(left_out(&of_root, &[])?, (0, 0));
    Ok(())
}


/// The host of this table, whose answers for each path come from this double.
fn host_answering(table: &str, stat: StatFn) -> Result<Host, Box<dyn std::error::Error>> {
    let made = host(Some(table.as_bytes()))?;
    Ok(Host {
        env: MetricsEnv { stat, ..made.env.clone() },
        dir: made.dir,
    })
}


/// The mount points of one metric in the last line, each with its value.
fn sent(host: &Host, metric: &str) -> Result<Vec<(String, u64)>, Box<dyn std::error::Error>> {
    let line = last_line(host)?;
    let points = line.get("metrics").and_then(|metrics| metrics.get(metric)).and_then(Value::as_array);
    Ok(points
        .into_iter()
        .flatten()
        .filter_map(|point| Some((point.get("mountpoint")?.as_str()?.to_owned(), point.get("value")?.as_u64()?)))
        .collect())
}


#[test]
fn a_disk_that_answers_nothing_sends_no_point_and_is_told_as_covered() -> TestResult {
    let table = format!("{ROOT_LINE}{DATA_LINE}");
    let doubles: &[StatFn] = &[data_without_a_block, data_refused];
    for stat in doubles.iter().copied() {
        let host = host_answering(&table, stat)?;
        let (logs, memory) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
        let root = vec![("/".to_owned(), SIZE)];
        assert_eq!(sent(&host, "system.filesystem.free")?, root);
        assert_eq!(sent(&host, "system.filesystem.limit")?, root);
        assert_eq!(last_line(&host)?.get("metrics_failed"), Some(&Value::from(1)));
        assert_eq!(memory.disks.silent, 1);
        assert!(logs.contains("disks that gave no figure disks=1"), "{logs}");
        assert_eq!(words(&host)?, ["disk_covered"]);
        let (again, still) = logged(&host, &MetricsSettings::default(), &memory)?;
        assert!(!again.contains("disks that gave no figure"), "{again}");
        let healed = Host {
            env: MetricsEnv {
                stat: recording,
                ..host.env.clone()
            },
            dir: host.dir,
        };
        let (after, _) = logged(&healed, &MetricsSettings::default(), &still)?;
        assert!(after.contains("disks that gave no figure disks=0"), "{after}");
        assert_eq!(words(&healed)?, ["disk_covered", "disks_read"]);
    }
    Ok(())
}


#[test]
fn a_disk_that_answers_by_one_of_its_listed_paths_is_not_told() -> TestResult {
    let table = format!("{ROOT_LINE}{DATA_LINE}3 1 8:2 /s /copy rw - ext4 /dev/b rw\n");
    let listing = |mounts: &[&str]| MetricsSettings {
        mounts: paths(mounts),
        ..MetricsSettings::default()
    };
    let answered = host_answering(&table, data_without_a_block)?;
    let (_, memory) = logged(&answered, &listing(&["/data", "/copy"]), &MetricsMemory::default())?;
    assert_eq!(memory.disks.silent, 0);
    assert!(words(&answered)?.is_empty());
    let mute = host_answering(&table, data_without_a_block)?;
    let (_, alone) = logged(&mute, &listing(&["/data"]), &MetricsMemory::default())?;
    assert_eq!((alone.disks.silent, words(&mute)?), (1, vec!["disk_covered".to_owned()]));
    let no_disk = host_answering(ROOT_LINE, data_without_a_block)?;
    let (_, other) = logged(&no_disk, &listing(&["/data"]), &MetricsMemory::default())?;
    assert_eq!(other.disks.silent, 0);
    assert!(words(&no_disk)?.is_empty());
    Ok(())
}


#[test]
fn a_full_disk_is_measured_as_any_other() -> TestResult {
    let host = host_answering(&format!("{ROOT_LINE}{DATA_LINE}"), data_full)?;
    logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
    let row = |free: u64| vec![("/".to_owned(), SIZE), ("/data".to_owned(), free)];
    assert_eq!(sent(&host, "system.filesystem.free")?, row(0));
    assert_eq!(sent(&host, "system.filesystem.limit")?, row(SIZE));
    assert!(words(&host)?.is_empty());
    Ok(())
}


/// One round over a table that is read from this double.
fn round_over(table: TableFn) -> Result<(Host, Vec<PathBuf>, DiskNotes), Box<dyn std::error::Error>> {
    let host = host(None)?;
    let doubled = Host {
        env: MetricsEnv { table, ..host.env.clone() },
        dir: host.dir,
    };
    let (logs, memory) = logged(&doubled, &MetricsSettings::default(), &MetricsMemory::default())?;
    Ok((doubled, asked(&logs)?, memory.disks))
}


/// A line of a foreign type of this many bytes, between the two disks.
fn long_line(bytes: u64) -> Box<dyn Read> {
    let (start, end) = ("9 1 0:9 / /", " rw - fuse.x x rw");
    let filler = io::repeat(b'x').take(bytes - (start.len() + end.len()) as u64);
    let line = start.as_bytes().chain(filler).chain(end.as_bytes()).chain(&b"\n"[..]);
    Box::new(ROOT_LINE.as_bytes().chain(line).chain(DATA_LINE.as_bytes()))
}


#[test]
fn a_line_over_its_bound_is_passed_over_told_and_hides_no_other() -> TestResult {
    let (whole, asked_whole, notes) = round_over(|_| Ok(long_line(LINE_BYTES)))?;
    assert_eq!((asked_whole, notes.skipped, notes.other_types), (paths(PLAIN), 0, 1));
    assert!(words(&whole)?.is_empty());
    let (longer, asked_longer, passed_over) = round_over(|_| Ok(long_line(LINE_BYTES + 1)))?;
    assert_eq!((asked_longer, passed_over.skipped, passed_over.other_types), (paths(PLAIN), 1, 0));
    assert!(!passed_over.cut);
    assert_eq!(words(&longer)?, ["disks_unread"]);
    Ok(())
}


#[test]
fn a_line_out_of_shape_or_without_an_end_is_passed_over_and_told() -> TestResult {
    for odd in ["3 1 8:3 / /odd rw - ext4\n", "\n", "3 1 8:3 / /odd rw - ext4 /dev/c rw"] {
        let host = host(Some(format!("{ROOT_LINE}{DATA_LINE}{odd}").as_bytes()))?;
        let (logs, memory) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
        assert_eq!((asked(&logs)?, memory.disks.skipped), (paths(PLAIN), 1), "{odd}");
        assert!(logs.contains("mount table not read whole cut=false skipped=1"), "{logs}");
        assert_eq!(words(&host)?, ["disks_unread"], "{odd}");
    }
    Ok(())
}


#[test]
fn past_the_bound_of_lines_the_disks_read_are_measured_and_it_is_told() -> TestResult {
    let table = |others: usize| format!("{ROOT_LINE}{}{DATA_LINE}", "9 1 0:9 / /x rw - proc x rw\n".repeat(others));
    let full = host(Some(table(TABLE_LINES - LEN_TWO).as_bytes()))?;
    let (logs, memory) = logged(&full, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert_eq!((asked(&logs)?, memory.disks.cut), (paths(PLAIN), false));
    assert!(words(&full)?.is_empty());
    let over = host(Some(table(TABLE_LINES - 1).as_bytes()))?;
    let (cut_logs, cut_memory) = logged(&over, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert_eq!((asked(&cut_logs)?, cut_memory.disks.cut), (paths(&["/"]), true));
    assert!(cut_logs.contains("mount table not read whole cut=true skipped=0"), "{cut_logs}");
    assert_eq!(words(&over)?, ["disks_unread"]);
    Ok(())
}


/// A table of this many bytes: a disk, a line far too long, a disk.
fn table_of(bytes: u64) -> Box<dyn Read> {
    let filler = io::repeat(b'x').take(bytes - (ROOT_LINE.len() + DATA_LINE.len() + 1) as u64);
    Box::new(ROOT_LINE.as_bytes().chain(filler).chain(&b"\n"[..]).chain(DATA_LINE.as_bytes()))
}


#[test]
fn past_the_bound_of_bytes_the_table_is_cut_and_it_is_told() -> TestResult {
    let (_, asked_full, full) = round_over(|_| Ok(table_of(TABLE_BYTES)))?;
    assert_eq!((asked_full, full.cut, full.skipped), (paths(PLAIN), false, 1));
    let (over, asked_over, notes) = round_over(|_| Ok(table_of(TABLE_BYTES + DATA_LINE.len() as u64)))?;
    assert_eq!((asked_over, notes.cut), (paths(&["/"]), true));
    assert_eq!(words(&over)?, ["disks_unread"]);
    Ok(())
}


/// One table for the first reading of a round, another for the second.
fn in_turn(path: &Path, first: fn() -> Box<dyn Read>, second: fn() -> Box<dyn Read>) -> io::Result<Box<dyn Read>> {
    let marker = path.with_extension("read");
    if marker.exists() {
        Ok(second())
    } else {
        fs::write(&marker, "")?;
        Ok(first())
    }
}


fn whole() -> Box<dyn Read> {
    Box::new(ROOT_LINE.as_bytes().chain(DATA_LINE.as_bytes()))
}


fn with_a_long_line() -> Box<dyn Read> {
    long_line(LINE_BYTES + 1)
}


fn too_many() -> Box<dyn Read> {
    let others = "9 1 0:9 / /x rw - proc x rw\n".repeat(TABLE_LINES);
    Box::new(io::Cursor::new(format!("{ROOT_LINE}{DATA_LINE}{others}").into_bytes()))
}


#[test]
fn what_one_of_the_two_readings_leaves_out_is_told() -> TestResult {
    let doubles: &[TableFn] = &[
        |path| in_turn(path, with_a_long_line, whole),
        |path| in_turn(path, whole, with_a_long_line),
        |path| in_turn(path, too_many, whole),
        |path| in_turn(path, whole, too_many),
    ];
    for table in doubles.iter().copied() {
        let (host, asked_paths, notes) = round_over(table)?;
        assert_eq!(asked_paths, paths(PLAIN));
        assert_eq!(notes.skipped + usize::from(notes.cut), 1);
        assert_eq!(words(&host)?, ["disks_unread"]);
    }
    Ok(())
}


fn data_moved() -> Box<dyn Read> {
    Box::new(ROOT_LINE.as_bytes().chain(&b"2 1 8:2 / /moved rw - ext4 /dev/b rw\n"[..]))
}


fn data_unmounted() -> Box<dyn Read> {
    Box::new(ROOT_LINE.as_bytes())
}


#[test]
fn a_disk_moved_between_the_readings_gives_no_figure_and_is_told_an_unmounted_one_is_not() -> TestResult {
    let doubles: [(TableFn, &[&str]); LEN_TWO] = [
        (|path| in_turn(path, whole, data_moved), &["disk_covered"]),
        (|path| in_turn(path, whole, data_unmounted), &[]),
    ];
    for (table, expected) in doubles {
        for (listed, failed) in [(&["/"][..], 0), (PLAIN, 1)] {
            let plain = host(None)?;
            let doubled = Host {
                env: MetricsEnv { table, ..plain.env.clone() },
                dir: plain.dir,
            };
            let settings = MetricsSettings {
                mounts: paths(listed),
                ..MetricsSettings::default()
            };
            let (logs, _) = logged(&doubled, &settings, &MetricsMemory::default())?;
            assert_eq!(asked(&logs)?, paths(&["/"]));
            assert_eq!(last_line(&doubled)?.get("metrics_failed"), Some(&Value::from(failed)));
            assert_eq!(words(&doubled)?, *expected);
        }
    }
    Ok(())
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("injected"))
    }
}


/// The table, then nothing but errors: the second reading of the same round fails.
fn broken_after_one_reading(path: &Path) -> io::Result<Box<dyn Read>> {
    let marker = path.with_extension("read");
    if marker.exists() {
        Ok(Box::new(Broken))
    } else {
        fs::write(&marker, "")?;
        open_table(path)
    }
}


#[test]
fn an_unreadable_table_measures_the_listed_mounts_and_is_told_each_day_until_it_is_read() -> TestResult {
    let doubles: &[TableFn] = &[
        broken_after_one_reading,
        |_| Err(io::Error::other("injected")),
        |_| Ok(Box::new(ROOT_LINE.as_bytes().chain(DATA_LINE.as_bytes()).chain(Broken))),
    ];
    for table in doubles.iter().copied() {
        let whole = host(Some(format!("{ROOT_LINE}{DATA_LINE}").as_bytes()))?;
        let failing = Host {
            env: MetricsEnv { table, ..whole.env.clone() },
            dir: whole.dir,
        };
        let before = MetricsMemory {
            disks: DiskNotes {
                omitted: PAST_CAP,
                ..DiskNotes::default()
            },
            ..MetricsMemory::default()
        };
        let settings = MetricsSettings::default();
        let (first, memory) = logged_at(&failing, &settings, &before, MINUTE)?;
        assert_eq!(asked(&first)?, paths(&["/"]));
        assert!(
            first.contains("mount table unusable, only the listed mounts are measured problem=\"injected\""),
            "{first}"
        );
        assert!(!first.contains("past the cap"), "{first}");
        let (second, day) = logged_at(&failing, &settings, &memory, MINUTE + UNITS_REPEAT_SECONDS - 1)?;
        assert!(!second.contains("mount table unusable"), "{second}");
        assert_eq!(words(&failing)?, ["disks_unread"]);
        let (_, repeated) = logged_at(&failing, &settings, &day, MINUTE + UNITS_REPEAT_SECONDS)?;
        assert_eq!(words(&failing)?, ["disks_unread", "disks_unread"]);
        let healed = Host {
            env: MetricsEnv {
                table: open_table,
                ..failing.env.clone()
            },
            dir: failing.dir,
        };
        let (third, read) = logged_at(&healed, &settings, &repeated, MINUTE + UNITS_REPEAT_SECONDS)?;
        logged_at(&healed, &settings, &read, MINUTE + UNITS_REPEAT_SECONDS + UNITS_REPEAT_SECONDS)?;
        assert_eq!(asked(&third)?, paths(PLAIN));
        assert_eq!(words(&healed)?, ["disks_unread", "disks_unread", "disks_read"]);
    }
    let absent = host(None)?;
    let (_, gone) = logged(&absent, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert!(gone.disks.problem.is_some());
    assert_eq!(words(&absent)?, ["disks_unread"]);
    Ok(())
}


#[test]
fn a_disk_under_the_mount_of_a_user_is_told_and_the_others_are_measured() -> TestResult {
    let plain = format!("{ROOT_LINE}{DATA_LINE}3 1 8:3 / /team rw - ext4 /dev/c rw\n");
    let covered = format!("{plain}{OVER_DATA}");
    let host = host(Some(covered.as_bytes()))?;
    let (logs, memory) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert_eq!(asked(&logs)?, paths(&["/", "/team"]));
    assert!(logs.contains("unreached=1 covered=1 refused=0 other_types=1"), "{logs}");
    assert!(!fs::read_to_string(host.dir.path().join("spool"))?.contains("/data"));
    let (same_day, still) = words_after(&host, &covered, &memory, UNITS_REPEAT_SECONDS - 1)?;
    assert_eq!(same_day, ["disk_covered"]);
    let (next_day, again) = words_after(&host, &covered, &still, UNITS_REPEAT_SECONDS)?;
    assert_eq!(next_day, ["disk_covered", "disk_covered"]);
    let (healed, read) = words_after(&host, &plain, &again, UNITS_REPEAT_SECONDS)?;
    assert_eq!(healed, ["disk_covered", "disk_covered", "disks_read"]);
    assert!(read.told_disks.is_empty());
    Ok(())
}


#[test]
fn a_disk_reached_by_another_mount_point_is_not_told() -> TestResult {
    let table = format!("{ROOT_LINE}{DATA_LINE}4 1 8:2 /s /mnt/bind rw - ext4 /dev/b rw\n{OVER_DATA}");
    let host = host(Some(table.as_bytes()))?;
    let (logs, memory) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert_eq!(asked(&logs)?, paths(&["/", "/mnt/bind"]));
    assert_eq!((memory.disks.unreached, memory.disks.covered), (1, 0));
    assert!(words(&host)?.is_empty());
    Ok(())
}


#[test]
fn what_counts_as_a_covered_disk() -> TestResult {
    let covered = |data: &str, listed: &[&str]| list_of(&format!("{ROOT_LINE}{data}"), listed).map(|list| list.covered);
    let read_only = format!("2 1 8:2 / /data ro - ext4 /dev/b ro\n{OVER_DATA}");
    assert_eq!(covered(&read_only, &["/"])?, 0);
    assert_eq!(covered(&read_only, &["/", "/data"])?, 1);
    let read_only_elsewhere = format!("{DATA_LINE}4 1 8:2 / /copy ro - ext4 /dev/b rw\n{OVER_DATA}");
    assert_eq!(covered(&read_only_elsewhere, &["/"])?, 1);
    assert_eq!(covered(&read_only_elsewhere, &["/", "/copy"])?, 0);
    let twice = format!("{DATA_LINE}{DATA_LINE}{OVER_DATA}");
    assert_eq!(covered(&twice, &["/"])?, 1);
    let other_disk = format!("{DATA_LINE}4 1 8:4 / /data rw - ext4 /dev/d rw\n");
    assert_eq!(covered(&other_disk, &["/"])?, 1);
    let gone = disks_in(&mut DATA_LINE.as_bytes())?;
    let list = disks_of(&gone, &Covers::default(), &paths(&["/"]));
    assert_eq!((list.points, list.unreached, list.covered), (paths(&["/"]), 1, 0));
    Ok(())
}


#[test]
fn both_words_are_told_when_both_hold_and_one_line_closes_them() -> TestResult {
    let odd = "3 1 8:3 / /odd rw - ext4\n";
    let tables = [
        (format!("{ROOT_LINE}{DATA_LINE}{odd}"), &["disks_unread"][..]),
        (format!("{ROOT_LINE}{DATA_LINE}{odd}{OVER_DATA}"), &["disks_unread", "disk_covered"][..]),
        (format!("{ROOT_LINE}{DATA_LINE}{OVER_DATA}"), &["disks_unread", "disk_covered"][..]),
        (format!("{ROOT_LINE}{DATA_LINE}{odd}"), &["disks_unread", "disk_covered"][..]),
        (format!("{ROOT_LINE}{DATA_LINE}"), &["disks_unread", "disk_covered", "disks_read"][..]),
        (format!("{ROOT_LINE}{DATA_LINE}"), &["disks_unread", "disk_covered", "disks_read"][..]),
        (
            format!("{ROOT_LINE}{DATA_LINE}{OVER_DATA}"),
            &["disks_unread", "disk_covered", "disks_read", "disk_covered"][..],
        ),
    ];
    let host = host(Some(b""))?;
    tables.iter().try_fold(MetricsMemory::default(), |memory, (table, expected)| {
        let (told, next) = words_after(&host, table, &memory, 0)?;
        assert_eq!(told, *expected, "{table}");
        Ok::<_, Box<dyn std::error::Error>>(next)
    })?;
    Ok(())
}


#[test]
fn words_the_spool_has_no_room_for_are_sent_at_the_next_round() -> TestResult {
    let host = host(Some(format!("{ROOT_LINE}{DATA_LINE}{OVER_DATA}").as_bytes()))?;
    let settings = MetricsSettings::default();
    let full = SourceSettings {
        max_spool_bytes: NO_ROOM,
        ..SourceSettings::default()
    };
    let (_, refused) = metrics_round(&host.env, &settings, &full, &MetricsMemory::default(), 0)?;
    assert!(refused.told_disks.is_empty());
    let (_, sent) = metrics_round(&host.env, &settings, &SourceSettings::default(), &refused, MINUTE)?;
    assert_eq!(sent.told_disks, [(DisksState::Covered, MINUTE)]);
    assert_eq!(words(&host)?, ["disk_covered"]);
    put_table(&host, format!("{ROOT_LINE}{DATA_LINE}"))?;
    let (_, owed) = metrics_round(&host.env, &settings, &full, &sent, MINUTE)?;
    assert_eq!(owed.told_disks, sent.told_disks);
    metrics_round(&host.env, &settings, &SourceSettings::default(), &owed, MINUTE)?;
    assert_eq!(words(&host)?, ["disk_covered", "disks_read"]);
    Ok(())
}


#[tokio::test]
async fn a_reload_of_the_settings_keeps_what_was_told() -> TestResult {
    let host = host(Some(format!("{ROOT_LINE}{DATA_LINE}{OVER_DATA}").as_bytes()))?;
    let metrics: SharedMetrics = Arc::new(ArcSwap::from_pointee(MetricsSettings::default()));
    let source: SharedSource = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let rounds = Arc::new(AtomicU64::new(0));
    let (paused, live) = (Arc::clone(&rounds), Arc::clone(&metrics));
    let reloading = move |_: Duration| -> PauseFuture {
        let done = paused.fetch_add(1, Ordering::SeqCst);
        live.store(Arc::new(MetricsSettings {
            all_disks: done > 0,
            interval_seconds: MINUTE,
            ..MetricsSettings::default()
        }));
        Box::pin(async {})
    };
    run_metrics(&metrics, &source, &host.env, MAX_ROUNDS, &reloading, &|| 0).await?;
    assert_eq!(rounds.load(Ordering::SeqCst), MAX_ROUNDS);
    assert_eq!(words(&host)?, ["disk_covered"]);
    Ok(())
}


#[test]
fn the_line_of_the_disks_holds_fixed_words_and_the_host() -> TestResult {
    let expected = concat!(
        r#"{"@timestamp":"T","ecs":{"version":"8.11"},"event":{"action":"disks_unread","category":["host"],"dataset":"ostyr.agent.disks","#,
        r#""kind":"event","type":["info"]},"host":{"hostname":"web1","name":"web1"}}"#
    );
    assert_eq!(disks_line(DisksState::Unread, "T", Some("web1")), expected);
    Ok(())
}


#[test]
fn a_change_of_what_is_left_out_is_told_and_other_mounts_are_not() -> TestResult {
    let count = |unreached, covered, refused, other_types| DiskNotes {
        unreached,
        covered,
        refused,
        other_types,
        ..DiskNotes::default()
    };
    let told = |before: &DiskNotes, now: &DiskNotes| captured_logs(|| agent_linux::disks::tell_changes(before, now));
    assert!(told(&count(0, 0, 0, 1), &count(1, 0, 0, 1))?.contains("unreached=1"));
    assert!(told(&count(0, 0, 0, 1), &count(0, 1, 0, 1))?.contains("covered=1"));
    assert!(told(&count(0, 0, 0, 1), &count(0, 0, 1, 1))?.contains("refused=1"));
    assert!(told(&count(1, 1, 1, 1), &count(1, 1, 1, LEN_TWO))?.is_empty());
    Ok(())
}


/// The lines of the mounts of one user, every path written with escapes.
fn user_lines() -> String {
    let path = "\\040".repeat(SPACES);
    (0..USER_MOUNTS).fold(String::new(), |table, index| {
        format!("{table}{index} 1 0:{index} / /home/m/{path}/m{index} rw,nosuid,nodev - fuse.x x rw,user_id=1001\n")
    })
}


#[test]
fn a_user_with_a_thousand_long_mounts_hides_no_disk() -> TestResult {
    let user = user_lines();
    for table in [
        format!("{user}{ROOT_LINE}{DATA_LINE}"),
        format!("{ROOT_LINE}{user}{DATA_LINE}"),
        format!("{ROOT_LINE}{DATA_LINE}{user}"),
    ] {
        let host = host(Some(table.as_bytes()))?;
        let (logs, _) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
        assert_eq!(asked(&logs)?, paths(PLAIN));
        assert!(!logs.contains("WARN"), "{logs}");
        assert!(words(&host)?.is_empty());
        let read = disks_in(&mut table.as_bytes())?;
        let (covers, _) = covers_in(&mut table.as_bytes(), &read.disks)?;
        assert_eq!((read.disks.len(), covers.last.len(), covers.walls.len()), (LEN_TWO, LEN_TWO, 0));
    }
    Ok(())
}


#[test]
fn without_the_setting_only_the_listed_mounts_are_measured() -> TestResult {
    let table = format!("{ROOT_LINE}2 1 8:2 / /data rw - ext4 /dev/b rw\n");
    let host = host(Some(table.as_bytes()))?;
    let settings = MetricsSettings {
        all_disks: false,
        ..MetricsSettings::default()
    };
    let (logs, memory) = logged(&host, &settings, &MetricsMemory::default())?;
    assert_eq!(asked(&logs)?, paths(&["/"]));
    assert_eq!(memory.disks, DiskNotes::default());
    let (every, _) = logged(&host, &MetricsSettings::default(), &MetricsMemory::default())?;
    assert_eq!(asked(&every)?, paths(&["/", "/data"]));
    Ok(())
}


#[test]
fn a_line_without_a_field_is_refused() -> TestResult {
    for line in [
        "",
        "1 0 8:1 / / rw",
        "1 0 8:1 / / rw - ext4 /dev/a",
        "1 0 8:1 / / rw ext4 /dev/a rw",
        "1 0 8:1 / - ext4 /dev/a rw",
        "x 0 8:1 / / rw - ext4 /dev/a rw",
    ] {
        assert_eq!(parse_line(line.as_bytes()), None, "{line}");
    }
    assert!(parse_line(b"1 0 8:1 / / rw a:1 b:2 - tmpfs  rw").is_some_and(|line| line.kind == MountKind::Passed));
    Ok(())
}


#[test]
fn the_platform_takes_as_many_mounts_and_as_long_a_path() -> TestResult {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mounts = fs::read_to_string(crates.join("metrics-ingest/src/host.rs"))?;
    assert!(mounts.contains(&format!("pub const MAX_MOUNTS: usize = {MAX_MOUNTS};\n")));
    let labels = fs::read_to_string(crates.join("metrics-ingest/src/model.rs"))?;
    assert!(labels.contains(&format!("pub const DEFAULT_MAX_LABEL_VALUE_BYTES: usize = {MAX_DISK_PATH_BYTES};\n")));
    Ok(())
}
