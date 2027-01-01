//! Which local disks one round of the host metrics measures, read from `mountinfo`, and what is told when one is not.

use crate::error::SourceError;
use crate::exec_events::{now_text, with_host};
use crate::hostmetrics::MAX_MOUNTS;
use crate::model::{
    Covers, DiskList, DiskMount, DiskNotes, DiskPlace, DisksState, HostIdentity, MetricsEnv, MetricsSettings, MountKind, MountLine, MountSurvey,
    PlaceCalls, TableEnd, TableRead,
};
use crate::quarantine::{mount_id, Fault, MOUNTINFO_PATH};
use crate::scan_walk::PIN_FLAGS;
use crate::spool::append_within;
use crate::types::{DisksTold, LineFn};
use crate::watched_units::is_due;
use core_audit::ecs::ECS_VERSION;
use rustix::fs::{fstatvfs, openat, Mode, StatVfs, CWD};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};


/// Local filesystems that hold data; `quarantine::ALLOWED_FS_TYPES` also has `tmpfs`, `overlay` and `squashfs`, which are no disk to fill.
pub const DISK_FS_TYPES: [&str; 12] = [
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "vfat", "exfat", "ntfs3", "bcachefs",
];


/// Types that are no disk but never wait for a server: a disk mounted below one of them is still measured.
pub const PASSED_FS_TYPES: [&str; 2] = ["overlay", "tmpfs"];


/// Bounds of one reading of the table; the kernel holds 100 000 mounts in a namespace, a user of `fusermount3` made 3 241.
pub const MAX_TABLE_LINES: usize = 200_000;


pub const MAX_TABLE_BYTES: u64 = 134_217_728;


/// A path of 4 096 bytes is 16 KiB once escaped, and a line holds two.
pub const MAX_TABLE_LINE_BYTES: u64 = 65_536;


pub const TABLE_BUFFER_BYTES: usize = 65_536;


/// Why a disk gives no figure when its path now leads to another mount.
pub const OTHER_MOUNT: &str = "another mount is at this path";


pub const DISKS_DATASET: &str = "ostyr.agent.disks";


pub const MAX_DISK_PATH_BYTES: usize = 256;


/// Fields between the mount id and the device.
pub const DEVICE_AFTER_ID: usize = 1;


/// Fields between the device and the mount point.
pub const POINT_AFTER_DEVICE: usize = 1;


pub const ESCAPE_DIGITS: usize = 3;


/// The byte an escape of `mountinfo` stands for; the kernel escapes these four in a path.
pub fn escaped_byte(digits: &[u8]) -> Option<u8> {
    match digits {
        b"040" => Some(b' '),
        b"011" => Some(b'\t'),
        b"012" => Some(b'\n'),
        b"134" => Some(b'\\'),
        _ => None,
    }
}


/// The path as the kernel holds it; a backslash that begins no known escape is kept.
pub fn unescape(raw: &[u8]) -> Vec<u8> {
    let mut pieces = raw.split(|byte| *byte == b'\\');
    let head = pieces.next().map_or_else(Vec::new, <[u8]>::to_vec);
    pieces.fold(head, |mut path, piece| {
        let decoded = piece
            .split_at_checked(ESCAPE_DIGITS)
            .and_then(|(digits, rest)| escaped_byte(digits).map(|byte| (byte, rest)));
        let (byte, rest) = decoded.unwrap_or((b'\\', piece));
        path.push(byte);
        path.extend_from_slice(rest);
        path
    })
}


pub fn is_read_only(options: &[u8]) -> bool {
    options.split(|byte| *byte == b',').any(|option| option == b"ro")
}


/// What names the volume behind a mount: the pool or source of `btrfs` and `zfs`, the device number of the others.
pub fn volume_of(fs_type: &str, device: &[u8], source: &[u8]) -> Vec<u8> {
    match fs_type {
        "btrfs" => source.to_vec(),
        "zfs" => source.split(|byte| *byte == b'/').next().unwrap_or(source).to_vec(),
        _ => device.to_vec(),
    }
}


pub fn kind_of(fs_type: &str) -> MountKind {
    if DISK_FS_TYPES.contains(&fs_type) {
        MountKind::Disk
    } else if PASSED_FS_TYPES.contains(&fs_type) {
        MountKind::Passed
    } else {
        MountKind::Foreign
    }
}


/// One line of `mountinfo`; `None` when a field is missing.
pub fn parse_line(line: &[u8]) -> Option<MountLine<'_>> {
    let mut fields = line.split(|byte| *byte == b' ');
    let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
    let device = fields.nth(DEVICE_AFTER_ID)?;
    let raw_point = fields.nth(POINT_AFTER_DEVICE)?;
    let options = fields.next()?;
    let mut after = fields.skip_while(|field| *field != b"-").skip(1);
    let (fs_type, source, disk_options) = (after.next()?, after.next()?, after.next()?);
    let name = String::from_utf8_lossy(fs_type);
    Some(MountLine {
        id,
        raw_point,
        volume: volume_of(&name, device, source),
        kind: kind_of(&name),
        read_only: is_read_only(options),
        disk_read_only: is_read_only(disk_options),
    })
}


pub fn point_of(line: &MountLine) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(&unescape(line.raw_point)))
}


/// Shows `visit` each whole line within the bounds, one in memory at a time; a longer line is passed over and counted.
pub fn each_line(source: &mut dyn Read, visit: LineFn) -> io::Result<TableEnd> {
    let mut table = BufReader::with_capacity(TABLE_BUFFER_BYTES, source).take(MAX_TABLE_BYTES + 1);
    let mut line = Vec::new();
    let mut lines = 0;
    let mut skipped = 0;
    while lines < MAX_TABLE_LINES && !table.fill_buf()?.is_empty() {
        line.clear();
        table.by_ref().take(MAX_TABLE_LINE_BYTES + 1).read_until(b'\n', &mut line)?;
        let understood = match line.strip_suffix(b"\n") {
            Some(whole) => visit(whole),
            None => {
                table.skip_until(b'\n')?;
                false
            }
        };
        skipped += usize::from(!understood);
        lines += 1;
    }
    let cut = table.limit() == 0 || !table.fill_buf()?.is_empty();
    Ok(TableEnd { skipped, cut })
}


/// The first reading: the disks alone are kept, any other line is counted and dropped.
pub fn disks_in(source: &mut dyn Read) -> io::Result<TableRead> {
    let mut found = TableRead::default();
    let end = each_line(source, &mut |raw| {
        let line = parse_line(raw);
        match &line {
            Some(disk) if disk.kind == MountKind::Disk => {
                let point = point_of(disk);
                if point.to_str().is_some_and(|path| path.len() <= MAX_DISK_PATH_BYTES) {
                    found.disks.push(DiskMount {
                        point,
                        volume: disk.volume.clone(),
                        read_only: disk.read_only,
                        disk_read_only: disk.disk_read_only,
                    });
                } else {
                    found.refused += 1;
                    if !disk.read_only {
                        found.refused_volumes.insert(disk.volume.clone());
                    }
                }
            }
            Some(_) => found.other_types += 1,
            None => (),
        }
        line.is_some()
    })?;
    Ok(TableRead { end, ..found })
}


/// The second reading: of all the mounts, only what lies at the place of a disk or above one is kept, and which known volumes are still there.
pub fn covers_in(source: &mut dyn Read, disks: &[DiskMount]) -> io::Result<(Covers, TableEnd)> {
    let places: HashSet<&Path> = disks.iter().map(|disk| disk.point.as_path()).collect();
    let known: HashSet<&[u8]> = disks.iter().map(|disk| disk.volume.as_slice()).collect();
    let above: HashSet<&Path> = places.iter().flat_map(|place| place.ancestors().skip(1)).collect();
    let mut covers = Covers::default();
    let end = each_line(source, &mut |raw| {
        let line = parse_line(raw);
        if let Some(mount) = &line {
            let point = point_of(mount);
            if above.contains(point.as_path()) {
                if mount.kind == MountKind::Foreign {
                    covers.walls.insert(point.clone());
                } else {
                    covers.passed.entry(point.clone()).or_default().insert(mount.id);
                }
            }
            let volume = (mount.kind == MountKind::Disk).then(|| mount.volume.clone());
            if let Some(seen) = volume.as_ref().filter(|seen| known.contains(seen.as_slice())) {
                covers.present.insert(seen.clone());
            }
            if places.contains(point.as_path()) {
                if let Some(seen) = &volume {
                    covers.ids.entry(point.clone()).or_default().push((mount.id, seen.clone()));
                }
                covers.last.insert(point, volume);
            }
        }
        line.is_some()
    })?;
    Ok((covers, end))
}


/// Whether the path of a disk reaches it: its volume is the last mounted there, and no foreign filesystem is above, where a dead server would hold the call.
pub fn is_reached(disk: &DiskMount, covers: &Covers) -> bool {
    is_on_top(disk, covers) && !is_walled(&disk.point, covers)
}


pub fn is_on_top(disk: &DiskMount, covers: &Covers) -> bool {
    covers.last.get(&disk.point).and_then(Option::as_ref) == Some(&disk.volume)
}


pub fn is_walled(point: &Path, covers: &Covers) -> bool {
    point.ancestors().skip(1).any(|above| covers.walls.contains(above))
}


/// Where the figure of this path must come from when the first reading shows a disk there; `None` for any other path.
pub fn place_of(point: &Path, table: &TableRead, covers: &Covers) -> Option<DiskPlace> {
    let here: Vec<&DiskMount> = table.disks.iter().filter(|disk| disk.point == point).collect();
    let top = here.iter().find(|disk| is_on_top(disk, covers));
    let lines = covers.ids.get(point).into_iter().flatten();
    (!here.is_empty()).then(|| DiskPlace {
        ids: lines
            .filter(|(_, volume)| top.is_some_and(|disk| disk.volume == *volume))
            .map(|(id, _)| *id)
            .collect(),
        above: point
            .ancestors()
            .skip(1)
            .filter_map(|above| covers.passed.get(above))
            .flatten()
            .copied()
            .collect(),
        walled: is_walled(point, covers),
    })
}


/// The real calls, for production; none of the first two asks the filesystem.
pub const PLACE_CALLS: PlaceCalls = PlaceCalls {
    pin: pin_path,
    mount_id: id_of_handle,
    stat: statvfs_handle,
};


pub fn pin_path(parent: BorrowedFd<'_>, path: &Path) -> io::Result<OwnedFd> {
    Ok(openat(parent, path, PIN_FLAGS, Mode::empty())?)
}


pub fn id_of_handle(handle: BorrowedFd<'_>) -> Result<u64, Fault> {
    mount_id(&handle)
}


pub fn statvfs_handle(handle: BorrowedFd<'_>) -> io::Result<StatVfs> {
    Ok(fstatvfs(handle)?)
}


/// The handle, when its mount is one of these; an id that cannot be read is none of them.
pub fn on_mount(handle: OwnedFd, ids: &HashSet<u64>, calls: &PlaceCalls) -> io::Result<OwnedFd> {
    let id = (calls.mount_id)(handle.as_fd()).map_err(io::Error::other)?;
    if ids.contains(&id) {
        Ok(handle)
    } else {
        Err(io::Error::other(OTHER_MOUNT))
    }
}


/// The last name of a place, reached one name at a time from `/`; a name is looked up only in a mount the table shows above the place.
pub fn walk_to(point: &Path, above: &HashSet<u64>, calls: &PlaceCalls) -> io::Result<OwnedFd> {
    let root = (calls.pin)(CWD, Path::new("/"))?;
    point.components().skip(1).try_fold(root, |parent, name| {
        let checked = on_mount(parent, above, calls)?;
        (calls.pin)(checked.as_fd(), Path::new(name.as_os_str()))
    })
}


/// The statistics of the disk at this place, asked only on a handle whose mount is the one the table shows there.
pub fn statvfs_place(point: &Path, place: &DiskPlace, calls: &PlaceCalls) -> io::Result<StatVfs> {
    let handle = if place.walled {
        (calls.pin)(CWD, point)?
    } else {
        walk_to(point, &place.above, calls)?
    };
    let checked = on_mount(handle, &place.ids, calls)?;
    (calls.stat)(checked.as_fd())
}


/// The listed mounts, then one mount for each other disk that can be written, by name.
pub fn disks_of(table: &TableRead, covers: &Covers, listed: &[PathBuf]) -> DiskList {
    let is_listed = |disk: &DiskMount| listed.contains(&disk.point);
    let (mut reached, hidden): (Vec<&DiskMount>, Vec<&DiskMount>) = table.disks.iter().partition(|disk| is_reached(disk, covers));
    let asked: HashSet<&[u8]> = reached.iter().filter(|disk| is_listed(disk)).map(|disk| disk.volume.as_slice()).collect();
    let volumes: HashMap<PathBuf, Vec<u8>> = reached.iter().map(|disk| (disk.point.clone(), disk.volume.clone())).collect();
    reached.sort_by_key(|disk| (disk.point.as_os_str().len(), disk.point.as_path()));
    let mut seen = HashSet::new();
    let writable: Vec<&DiskMount> = reached
        .into_iter()
        .filter(|disk| !disk.read_only && seen.insert(disk.volume.as_slice()))
        .collect();
    let covered: HashSet<&[u8]> = hidden
        .iter()
        .filter(|disk| covers.present.contains(&disk.volume) && (!disk.read_only || is_listed(disk)))
        .map(|disk| disk.volume.as_slice())
        .filter(|volume| !seen.contains(volume) && !asked.contains(volume))
        .collect();
    let unnamed = table
        .refused_volumes
        .iter()
        .map(Vec::as_slice)
        .filter(|volume| !seen.contains(volume) && !asked.contains(volume) && !covered.contains(volume))
        .count();
    let mut added: Vec<PathBuf> = writable
        .iter()
        .filter(|disk| !asked.contains(disk.volume.as_slice()))
        .map(|disk| disk.point.clone())
        .collect();
    added.sort();
    let points: Vec<PathBuf> = listed.iter().cloned().chain(added).collect();
    let asked_points = points.iter().take(MAX_MOUNTS);
    let places = asked_points
        .filter_map(|point| place_of(point, table, covers).map(|place| (point.clone(), place)))
        .collect();
    DiskList {
        points,
        volumes,
        places,
        disk_read_only: writable.iter().filter(|disk| disk.disk_read_only).count(),
        unreached: hidden.len(),
        covered: covered.len(),
        unnamed,
    }
}


/// The real call, for production: the mount table, opened once for each reading.
pub fn open_table(path: &Path) -> io::Result<Box<dyn Read>> {
    Ok(Box::new(File::open(path)?))
}


/// Two bounded readings of the mount table of the agent; what a bound left out is in the notes, the rest is measured.
pub fn read_disks(env: &MetricsEnv, listed: &[PathBuf]) -> io::Result<(DiskList, DiskNotes)> {
    let path = env.root.join(MOUNTINFO_PATH.trim_start_matches('/'));
    let table = disks_in(&mut (env.table)(&path)?)?;
    let (covers, end) = covers_in(&mut (env.table)(&path)?, &table.disks)?;
    let list = disks_of(&table, &covers, listed);
    let notes = DiskNotes {
        problem: None,
        cut: table.end.cut || end.cut,
        skipped: table.end.skipped.max(end.skipped),
        omitted: list.points.len().saturating_sub(MAX_MOUNTS),
        disk_read_only: list.disk_read_only,
        unreached: list.unreached,
        covered: list.covered,
        refused: table.refused,
        unnamed: list.unnamed,
        silent: 0,
        other_types: table.other_types,
    };
    Ok((list, notes))
}


/// One warning for each thing that changed since the last round; numbers and fixed words, never a path of a mount.
pub fn tell_changes(before: &DiskNotes, now: &DiskNotes) {
    if let Some(problem) = now.problem.as_ref().filter(|_| now.problem != before.problem) {
        tracing::warn!(problem, "mount table unusable, only the listed mounts are measured");
    }
    if (now.cut, now.skipped) != (before.cut, before.skipped) {
        let (cut, skipped) = (now.cut, now.skipped);
        tracing::warn!(cut, skipped, "mount table not read whole");
    }
    if now.omitted != before.omitted {
        tracing::warn!(omitted = now.omitted, "disks past the cap, not measured");
    }
    if now.disk_read_only != before.disk_read_only {
        tracing::warn!(disks = now.disk_read_only, "disks made read-only by the kernel");
    }
    if (now.unreached, now.covered, now.refused) != (before.unreached, before.covered, before.refused) {
        let (unreached, covered, refused, other_types) = (now.unreached, now.covered, now.refused, now.other_types);
        tracing::warn!(unreached, covered, refused, other_types, "mounts of disks left out");
    }
    if now.unnamed != before.unnamed {
        tracing::warn!(disks = now.unnamed, "disks with no path that can be sent, not measured");
    }
}


/// How many of the disks asked gave no figure by any of the paths asked; one warning when the number changes.
pub fn silent_disks(list: &DiskList, survey: &MountSurvey, before: usize) -> usize {
    let figures: HashSet<&Path> = survey.mounts.iter().map(|mount| Path::new(&mount.mount)).collect();
    let asked = list.points.iter().take(MAX_MOUNTS);
    let (answered, mute): (Vec<_>, Vec<_>) = asked
        .filter_map(|point| list.volumes.get(point).map(|volume| (point, volume)))
        .partition(|(point, _)| figures.contains(point.as_path()));
    let known: HashSet<&Vec<u8>> = answered.into_iter().map(|(_, volume)| volume).collect();
    let silent: HashSet<&Vec<u8>> = mute
        .into_iter()
        .map(|(_, volume)| volume)
        .filter(|volume| !known.contains(volume))
        .collect();
    if silent.len() != before {
        tracing::warn!(disks = silent.len(), "disks that gave no figure");
    }
    silent.len()
}


/// The paths this round asks, and what the next round compares with; without a usable table, the listed mounts.
pub fn points_to_measure(env: &MetricsEnv, settings: &MetricsSettings, before: &DiskNotes) -> (DiskList, DiskNotes) {
    let listed_alone = || DiskList {
        points: settings.mounts.clone(),
        ..DiskList::default()
    };
    if settings.all_disks {
        let (list, notes) = read_disks(env, &settings.mounts).unwrap_or_else(|error| {
            let notes = DiskNotes {
                problem: Some(error.to_string()),
                ..before.clone()
            };
            (listed_alone(), notes)
        });
        tell_changes(before, &notes);
        (list, notes)
    } else {
        (listed_alone(), DiskNotes::default())
    }
}


/// What is wrong with the disks of a round; both can be at once.
pub fn disks_wrong(notes: &DiskNotes) -> Vec<DisksState> {
    let unread = notes.problem.is_some() || notes.cut || notes.skipped > 0 || notes.omitted > 0 || notes.unnamed > 0;
    let covered = notes.covered > 0 || notes.silent > 0;
    [(unread, DisksState::Unread), (covered, DisksState::Covered)]
        .into_iter()
        .filter(|(holds, _)| *holds)
        .map(|(_, state)| state)
        .collect()
}


/// The words this round must tell: each wrong one at first and once a day, or `Read` when nothing told is wrong any more.
pub fn due_disks(told: &DisksTold, wrong: &[DisksState], now: u64) -> Vec<DisksState> {
    if wrong.is_empty() {
        told.first().map(|_| DisksState::Read).into_iter().collect()
    } else {
        wrong
            .iter()
            .copied()
            .filter(|state| is_due(told.iter().copied().find(|(known, _)| known == state), *state, true, now))
            .collect()
    }
}


/// The word of a state, the `event.action` of its line.
pub fn disks_action(state: DisksState) -> &'static str {
    match state {
        DisksState::Read => "disks_read",
        DisksState::Unread => "disks_unread",
        DisksState::Covered => "disk_covered",
    }
}


/// The line of a state: fixed words only, no path, which a user can write.
pub fn disks_line(state: DisksState, timestamp: &str, host: Option<&str>) -> String {
    let event = json!({
        "@timestamp": timestamp,
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": DISKS_DATASET, "action": disks_action(state)},
    });
    with_host(event, host).to_string()
}


/// The memory once these words are queued; `Read` closes all of them.
pub fn after_words(told: DisksTold, due: &[DisksState], now: u64) -> DisksTold {
    if due.contains(&DisksState::Read) {
        DisksTold::new()
    } else {
        let kept = told.into_iter().filter(|(known, _)| !due.contains(known));
        kept.chain(due.iter().map(|state| (*state, now))).collect()
    }
}


/// Queues the words of this round under the whole bound of the spool; they are remembered only once queued.
pub fn tell_disks(
    env: &MetricsEnv,
    identity: &HostIdentity,
    wrong: &[DisksState],
    told: DisksTold,
    max_spool_bytes: u64,
    now: u64,
) -> Result<DisksTold, SourceError> {
    let due = due_disks(&told, wrong, now);
    let timestamp = now_text();
    let lines: Vec<String> = due.iter().map(|state| disks_line(*state, &timestamp, identity.name.as_deref())).collect();
    let queued = !due.is_empty() && append_within(&env.lock, &env.spool, &env.sending, max_spool_bytes, &lines)?;
    if !due.is_empty() {
        tracing::warn!(?due, queued, "state of the disks");
    }
    Ok(if queued { after_words(told, &due, now) } else { told })
}
