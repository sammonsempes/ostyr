//! What leaves at once and what is only counted among the files opened for writing: the watched places always leave, any other folder gives its first lines, then a number.


use crate::exec_events::with_host;
use crate::file_events::{DATASET_FILE, FMODE_NOACCOUNT};
use core_audit::ecs::ECS_VERSION;
use ebpf_probes::record::FileRecord;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;


/// The records of one key that leave as lines in one window; the next ones are counted.
pub const GROUP_LINES: u64 = 10;


/// A window ends this long after its first record and never slides.
pub const GROUP_WINDOW_SECONDS: u64 = 600;


/// The keys of the root of the host.
pub const MAX_HOST_GROUPS: usize = 3_072;


/// The keys of every other writer together.
pub const MAX_OTHER_GROUPS: usize = 1_024;


/// The keys of one writer that is not the root of the host.
pub const MAX_WRITER_GROUPS: usize = 64;


/// The windows told in one drain at most, the oldest first.
pub const MAX_CLOSINGS: usize = 500;


/// The parts of a folder kept in its key.
pub const FOLDER_PARTS: usize = 3;


pub const COUNTED_ACTION: &str = "files_counted";


const DIGITS_MARK: &str = "*";


const SECONDS_PER_MINUTE: u64 = 60;


/// The places a rule reads: a path that contains one of these always has its line. A rule on another place needs its entry here first.
pub const WATCHED_PLACES: [&str; 15] = [
    "/etc/",
    "/.ssh/",
    "/var/spool/cron/",
    "/systemd/system/",
    "/systemd/user/",
    "/.config/autostart/",
    "/cron.d/",
    "/cron.hourly/",
    "/cron.daily/",
    "/cron.weekly/",
    "/cron.monthly/",
    "/crontabs/",
    "/pam.d/",
    "/profile.d/",
    "/update-motd.d/",
];


/// The file names a rule reads, wherever they are.
pub const WATCHED_NAMES: [&str; 9] = [
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    "authorized_keys",
    "authorized_keys2",
];


/// Who shares one part of the table: the root of the host, any other uid, or the uid 0 of one mount namespace; the last two hold what met a full table.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Writer {
    Host,
    User(u32),
    Namespace(u32),
    HostCommon,
    OthersCommon,
}


/// What the records of one key have in common, for one writer.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Place {
    Folder {
        mount_namespace: u32,
        uid: u32,
        folder: String,
    },
    Pathless {
        mount_namespace: u32,
        uid: u32,
        pid: u32,
    },
    Watched {
        mount_namespace: u32,
        uid: u32,
        pid: u32,
        device: u32,
        inode: u64,
        path: String,
    },
    Common,
}


/// A number to tell: the records counted, the seconds of the first and the last window they come from, the stamp of the last one.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tally {
    pub number: u64,
    pub since: u64,
    pub until: u64,
    pub last: String,
    pub other_mount: bool,
}


/// One key: its open window, and the number of its ended ones that no accepted line has told yet.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Group {
    pub sent: u64,
    pub open: Tally,
    pub owed: Option<Tally>,
}


/// The table of the keys; it lives as long as the probe thread.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileGroups {
    pub held: BTreeMap<Writer, BTreeMap<Place, Group>>,
}


/// A number on its way to the spool, with its key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Closing {
    pub writer: Writer,
    pub place: Place,
    pub tally: Tally,
}


/// What becomes of one record: a line of its own or not, in a watched place or not, and whether it met a full table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fate {
    pub leaves: bool,
    pub watched: bool,
    pub common: bool,
}


/// Whether a record always leaves: its path is in a watched place, or it is a decoy.
pub fn is_watched(record: &FileRecord) -> bool {
    let name = record.path.rsplit_once('/').map_or(record.path.as_str(), |(_, last)| last);
    record.decoy || WATCHED_PLACES.iter().any(|place| record.path.contains(place)) || WATCHED_NAMES.contains(&name)
}


/// The root of the host is uid 0, on the disk of the host, in an open that is not the kernel's own (the second record of an overlay has uid 0 whoever wrote).
pub fn writer_of(record: &FileRecord, other_mount: bool) -> Writer {
    if record.uid != 0 {
        Writer::User(record.uid)
    } else if other_mount || record.mode & FMODE_NOACCOUNT != 0 {
        Writer::Namespace(record.mount_namespace)
    } else {
        Writer::Host
    }
}


/// The first parts of the folder of a path; a part made only of digits is one mark, so the folders of processes are one.
pub fn folder_of(path: &str) -> String {
    let inner = path.strip_prefix('/').unwrap_or(path);
    let folder = inner.rsplit_once('/').map_or("", |(before, _)| before);
    let parts: Vec<&str> = folder
        .split('/')
        .take(FOLDER_PARTS)
        .map(|part| {
            if !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()) {
                DIGITS_MARK
            } else {
                part
            }
        })
        .collect();
    format!("/{}", parts.join("/"))
}


/// The key of a record.
pub fn place_of(record: &FileRecord, watched: bool) -> Place {
    let (mount_namespace, uid, pid) = (record.mount_namespace, record.uid, record.pid);
    if watched {
        Place::Watched {
            mount_namespace,
            uid,
            pid,
            device: record.device,
            inode: record.inode,
            path: record.path.clone(),
        }
    } else if record.too_long || record.path_error {
        Place::Pathless { mount_namespace, uid, pid }
    } else {
        Place::Folder {
            mount_namespace,
            uid,
            folder: folder_of(&record.path),
        }
    }
}


fn held_by(groups: &FileGroups, writer: Writer) -> usize {
    groups.held.get(&writer).map_or(0, BTreeMap::len)
}


/// Whether the table takes one more key of a writer.
pub fn has_room(groups: &FileGroups, writer: Writer) -> bool {
    match writer {
        Writer::Host => held_by(groups, writer) < MAX_HOST_GROUPS,
        Writer::User(_) | Writer::Namespace(_) => {
            let others: usize = groups
                .held
                .iter()
                .filter(|(held, _)| matches!(held, Writer::User(_) | Writer::Namespace(_)))
                .map(|(_, places)| places.len())
                .sum();
            others < MAX_OTHER_GROUPS && held_by(groups, writer) < MAX_WRITER_GROUPS
        }
        Writer::HostCommon | Writer::OthersCommon => true,
    }
}


fn is_over(open: &Tally, now: u64) -> bool {
    now.saturating_sub(open.since) >= GROUP_WINDOW_SECONDS
}


/// The number of an ended or cut window added to the one still owed.
fn owed_with(owed: Option<Tally>, open: &Tally, now: u64) -> Option<Tally> {
    let ended = Tally {
        until: now.min(open.since.saturating_add(GROUP_WINDOW_SECONDS)),
        ..open.clone()
    };
    if ended.number == 0 {
        owed
    } else {
        Some(match owed {
            Some(earlier) => Tally {
                number: earlier.number.saturating_add(ended.number),
                since: earlier.since,
                ..ended
            },
            None => ended,
        })
    }
}


/// Counts one record in its key; `true` while the window still gives lines. A window that is over is owed and a new one starts.
fn enter(groups: &mut FileGroups, writer: Writer, place: Place, stamp: &str, other_mount: bool, now: u64) -> bool {
    let started = Tally {
        since: now,
        ..Tally::default()
    };
    let group = groups.held.entry(writer).or_default().entry(place).or_insert_with(|| Group {
        open: started.clone(),
        ..Group::default()
    });
    if is_over(&group.open, now) {
        group.owed = owed_with(group.owed.take(), &group.open, now);
        group.open = started;
        group.sent = 0;
    }
    let leaves = group.sent < GROUP_LINES;
    if leaves {
        group.sent += 1;
    } else {
        group.open.number = group.open.number.saturating_add(1);
        group.open.last = stamp.to_owned();
        group.open.other_mount = other_mount;
    }
    leaves
}


/// Decides one record. With no room in the table a watched one leaves, any other joins the common key of its side.
pub fn decide(groups: &mut FileGroups, record: &FileRecord, stamp: &str, other_mount: bool, now: u64) -> Fate {
    let writer = writer_of(record, other_mount);
    let watched = is_watched(record);
    let place = place_of(record, watched);
    let known = groups.held.get(&writer).is_some_and(|places| places.contains_key(&place));
    let admitted = known || has_room(groups, writer);
    let common = !admitted && !watched;
    let leaves = if admitted {
        enter(groups, writer, place, stamp, other_mount, now)
    } else if watched {
        true
    } else {
        let shared = if writer == Writer::Host {
            Writer::HostCommon
        } else {
            Writer::OthersCommon
        };
        enter(groups, shared, Place::Common, stamp, other_mount, now)
    };
    Fate { leaves, watched, common }
}


/// Frees the keys whose window is over with nothing to tell.
pub fn sweep(groups: &mut FileGroups, now: u64) {
    groups.held.retain(|_, places| {
        places.retain(|_, group| !is_over(&group.open, now) || group.open.number > 0 || group.owed.is_some());
        !places.is_empty()
    });
}


/// The numbers to tell now, the oldest first, `limit` at most: those of the windows that are over, or of every window when `all`.
pub fn closings(groups: &FileGroups, now: u64, all: bool, limit: usize) -> Vec<Closing> {
    let mut due: Vec<(&Writer, &Place, Tally)> = groups
        .held
        .iter()
        .flat_map(|(writer, places)| places.iter().map(move |(place, group)| (writer, place, group)))
        .filter_map(|(writer, place, group)| {
            let tally = if all || is_over(&group.open, now) {
                owed_with(group.owed.clone(), &group.open, now)
            } else {
                group.owed.clone()
            };
            tally.map(|told| (writer, place, told))
        })
        .collect();
    due.sort_by_key(|(_, _, tally)| tally.since);
    due.into_iter()
        .take(limit)
        .map(|(writer, place, tally)| Closing {
            writer: *writer,
            place: place.clone(),
            tally,
        })
        .collect()
}


/// Forgets the numbers an accepted line told: the whole key when its window is over, else only what it owed.
pub fn settle_closings(groups: &mut FileGroups, told: &[Closing], now: u64) {
    told.iter().for_each(|closing| {
        if let Some(places) = groups.held.get_mut(&closing.writer) {
            if places.get(&closing.place).is_some_and(|group| is_over(&group.open, now)) {
                places.remove(&closing.place);
            } else if let Some(group) = places.get_mut(&closing.place) {
                group.owed = None;
            }
        }
    });
}


/// The length of the counted time in words: whole minutes, else seconds.
pub fn span_text(seconds: u64) -> String {
    if seconds > SECONDS_PER_MINUTE && seconds.is_multiple_of(SECONDS_PER_MINUTE) {
        format!("{} minutes", seconds / SECONDS_PER_MINUTE)
    } else {
        format!("{seconds} seconds")
    }
}


/// The sentence of a count, by what its records have in common.
pub fn count_message(place: &Place, tally: &Tally) -> String {
    let (number, span) = (tally.number, span_text(tally.until.saturating_sub(tally.since)));
    match place {
        Place::Folder { .. } => format!("{number} more files opened for writing under this folder in {span}, not sent one by one"),
        Place::Pathless { .. } => {
            format!("{number} more files with no readable path opened for writing by the same program in {span}, not sent one by one")
        }
        Place::Watched { .. } => format!("This file was opened for writing {number} more times by the same program in {span}, not sent one by one"),
        Place::Common => format!("{number} more files opened for writing in other folders in {span}, not sent one by one"),
    }
}


/// The line of a count: its own action, which no rule may read as a write.
pub fn count_line(closing: &Closing, host: Option<&str>) -> String {
    let tally = &closing.tally;
    let (mount_namespace, uid, pid, path) = match &closing.place {
        Place::Folder {
            mount_namespace,
            uid,
            folder,
        } => (Some(*mount_namespace), Some(*uid), None, Some(folder)),
        Place::Pathless { mount_namespace, uid, pid } => (Some(*mount_namespace), Some(*uid), Some(*pid), None),
        Place::Watched {
            mount_namespace,
            uid,
            pid,
            path,
            ..
        } => (Some(*mount_namespace), Some(*uid), Some(*pid), Some(path).filter(|text| !text.is_empty())),
        Place::Common => (None, (closing.writer == Writer::HostCommon).then_some(0), None, None),
    };
    let other_mount = tally.other_mount && closing.place != Place::Common;
    let process = present(vec![
        ("pid", pid.map(|number| json!(number))),
        ("real_user", uid.map(|number| json!({"id": number.to_string()}))),
    ]);
    let ostyr = present(vec![
        ("counted", Some(json!(tally.number))),
        ("mount_namespace", mount_namespace.map(|number| json!(number))),
        ("other_mount", other_mount.then(|| json!(1))),
    ]);
    let file: Map<String, Value> = path.map(|text| ("path".to_owned(), json!(text))).into_iter().collect();
    with_host(
        json!({
            "@timestamp": tally.last,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "event", "category": ["file"], "type": ["info"], "action": COUNTED_ACTION, "dataset": DATASET_FILE},
            "message": count_message(&closing.place, tally),
            "process": process,
            "file": file,
            "ostyr": {"file": ostyr},
        }),
        host,
    )
    .to_string()
}


fn present(entries: Vec<(&str, Option<Value>)>) -> Map<String, Value> {
    entries
        .into_iter()
        .filter_map(|(key, value)| value.map(|known| (key.to_owned(), known)))
        .collect()
}
