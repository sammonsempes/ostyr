use crate::file_events::record;
use crate::support::{fill_lane, hold_spool, no_cgroup, no_cgroup_env, no_paths, waiting_text, TWO};
use crate::types::{Failure, TestResult};
use agent_channel::spool::REJECTED_SUFFIX;
use agent_linux::exec_events::{Delivery, ExecSink, ThreadDelivery};
use agent_linux::file_document::DocumentWindows;
use agent_linux::file_events::{
    deliver_file, file_cap, file_line, file_pending, file_status_line, watched_cap, FileDelivery, FileFacts, FileHealth, FileLosses, OwnKernel,
    OwnProcess, DATASET_FILE_STATUS, FMODE_NOACCOUNT, MAX_FILE_LINE_BYTES, OTHERS_WATCHED_DIVISOR,
};
use agent_linux::file_group::{
    count_line, decide, folder_of, has_room, is_watched, settle_closings, span_text, writer_of, Closing, FileGroups, Place, Tally, Writer,
    COUNTED_ACTION, GROUP_LINES, GROUP_WINDOW_SECONDS, MAX_CLOSINGS, MAX_HOST_GROUPS, MAX_OTHER_GROUPS, MAX_WRITER_GROUPS, WATCHED_NAMES,
    WATCHED_PLACES,
};
use agent_linux::lanes::{append_pieces, lanes_root, FILE_LANE, FILE_WATCHED_LANE, LANE_SEGMENT_BYTES};
use agent_linux::model::{Lane, SourceSettings};
use agent_linux::mount_scan::{HostNamespaces, ScanFaults};
use agent_linux::types::SpoolLock;
use arc_swap::ArcSwap;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, RecursionMisses};
use ebpf_probes::record::FileRecord;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};


const OFFSET_NANOS: i128 = 1_700_000_000_000_000_000;


const FAR_FUTURE_NANOS: i128 = 400_000_000_000_000_000_000;


const ENVELOPE_LIMIT: usize = 1_048_576;


pub const USER: u32 = 1_000;


pub const OTHER_USER: u32 = 1_001;


const HOST_NAMESPACE: u32 = 4_026_531_841;


pub const CONTAINER_NAMESPACE: u32 = 4_026_532_303;


const OTHER_CONTAINER: u32 = 4_026_532_404;


const PID: u32 = 4_242;


const OWN_PID: u32 = 1_000_000;


const THOUSAND: u32 = 1_000;


const COUNTED_OF_THOUSAND: u64 = 990;


const ONE_OVER: u32 = 11;


pub const TEN: usize = 10;


const WINDOW: u64 = 600;


pub const SMALL_BOUND: u64 = 4_194_304;


const NOTHING: Value = Value::Null;


pub struct Rig {
    _directory: TempDir,
    pub sink: ExecSink,
    pub groups: FileGroups,
    pub documents: DocumentWindows,
    pub state: FileDelivery,
}


fn offset() -> i128 {
    OFFSET_NANOS
}


fn far_offset() -> i128 {
    FAR_FUTURE_NANOS
}


fn second_0() -> u64 {
    0
}


fn second_1() -> u64 {
    1
}


fn second_599() -> u64 {
    WINDOW - 1
}


fn second_600() -> u64 {
    WINDOW
}


fn second_601() -> u64 {
    WINDOW + 1
}


fn second_602() -> u64 {
    WINDOW + TWO
}


fn second_1199() -> u64 {
    TWO * WINDOW - 1
}


fn second_1200() -> u64 {
    TWO * WINDOW
}


pub fn rig_of(max_spool_bytes: u64) -> Result<Rig, Failure> {
    let directory = tempdir()?;
    let sink = ExecSink {
        read_cgroup: no_cgroup,
        cgroup: no_cgroup_env(),
        paths: no_paths(),
        docker: Default::default(),
        namespaces: Arc::new(ArcSwap::from_pointee(HostNamespaces {
            numbers: Some(BTreeSet::from([HOST_NAMESPACE])),
            faults: ScanFaults::default(),
        })),
        created_unseen: false,
        spool: directory.path().join("spool"),
        sending: directory.path().join("sending"),
        lock: SpoolLock::default(),
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes,
            ..SourceSettings::default()
        })),
        offset,
        monotonic: second_0,
        line_limit: ENVELOPE_LIMIT,
        host: None,
        own: OwnProcess {
            pid: OWN_PID,
            initial_namespace: true,
        },
    };
    Ok(Rig {
        _directory: directory,
        sink,
        groups: FileGroups::default(),
        documents: DocumentWindows::default(),
        state: FileDelivery::default(),
    })
}


pub fn rig() -> Result<Rig, Failure> {
    rig_of(SourceSettings::default().max_spool_bytes)
}


fn drained(records: Vec<FileRecord>) -> Drained<FileRecord> {
    Drained {
        records,
        report: DrainReport {
            delivered: 0,
            refused: 0,
            first_refused_len: None,
            limited: 0,
            kernel_dropped: KernelDropped::Counted(0),
            recursion_misses: RecursionMisses::Unsupported,
            more_pending: false,
        },
    }
}


/// One drain at a second of the clock, through the production function; no status is due, so the losses add up in the state.
pub fn deliver_at(rig: &mut Rig, clock: fn() -> u64, records: Vec<FileRecord>) -> TestResult {
    rig.sink.monotonic = clock;
    rig.state.written = Some(rig.state.health);
    rig.state.last_status = Some(clock());
    rig.state = deliver_file(
        &rig.sink,
        std::mem::take(&mut rig.state),
        &mut rig.groups,
        &mut rig.documents,
        &drained(records),
    )?;
    Ok(())
}


/// An open by the root of the host.
pub fn opened(path: &str) -> FileRecord {
    FileRecord {
        uid: 0,
        mount_namespace: HOST_NAMESPACE,
        ..record(PID, path)
    }
}


pub fn opened_by(uid: u32, path: &str) -> FileRecord {
    FileRecord { uid, ..opened(path) }
}


/// An open by the uid 0 of a container.
pub fn in_container(path: &str) -> FileRecord {
    FileRecord {
        mount_namespace: CONTAINER_NAMESPACE,
        ..opened(path)
    }
}


pub fn many(count: u32, of: impl Fn(u32) -> FileRecord) -> Vec<FileRecord> {
    (0..count).map(of).collect()
}


fn events(text: &str) -> Result<Vec<Value>, Failure> {
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


/// The file lines that wait anywhere, status lines left out.
pub fn files_of(rig: &Rig) -> Result<Vec<Value>, Failure> {
    Ok(events(&waiting_text(&rig.sink.spool)?)?
        .into_iter()
        .filter(|event| at(event, "/event/dataset") != DATASET_FILE_STATUS)
        .collect())
}


pub fn at<'event>(event: &'event Value, pointer: &str) -> &'event Value {
    event.pointer(pointer).unwrap_or(&NOTHING)
}


fn is_count(event: &&Value) -> bool {
    at(event, "/event/action") == COUNTED_ACTION
}


pub fn counts_of(rig: &Rig) -> Result<Vec<(Value, u64)>, Failure> {
    Ok(files_of(rig)?
        .iter()
        .filter(is_count)
        .map(|event| (at(event, "/file/path").clone(), at(event, "/ostyr/file/counted").as_u64().unwrap_or(0)))
        .collect())
}


pub fn paths_of(rig: &Rig) -> Result<Vec<String>, Failure> {
    Ok(files_of(rig)?
        .iter()
        .filter(|event| !is_count(event))
        .map(|event| at(event, "/file/path").as_str().unwrap_or("").to_owned())
        .collect())
}


fn lane_text(rig: &Rig, lane: &Lane) -> Result<String, Failure> {
    let directory = lanes_root(&rig.sink.spool).join(lane.name);
    let mut names = fs::read_dir(directory)?
        .map(|entry| entry.map(|found| found.path()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names
        .iter()
        .filter(|path| !path.to_string_lossy().contains(REJECTED_SUFFIX))
        .map(fs::read_to_string)
        .collect::<Result<Vec<_>, _>>()?
        .concat())
}


pub fn empty_everything(rig: &Rig) -> TestResult {
    crate::support::empty_all(&rig.sink.spool)?;
    fs::write(&rig.sink.sending, "")?;
    Ok(())
}


pub fn part(path: &str, name: u32) -> String {
    format!("{path}/a{name}/part.bin")
}


#[test]
fn the_bounds_are_the_ones_of_the_rules() -> TestResult {
    const WRITTEN: [u64; 7] = [10, 600, 3_072, 1_024, 64, 500, 2];
    let bounds = [
        GROUP_LINES,
        GROUP_WINDOW_SECONDS,
        MAX_HOST_GROUPS as u64,
        MAX_OTHER_GROUPS as u64,
        MAX_WRITER_GROUPS as u64,
        MAX_CLOSINGS as u64,
        OTHERS_WATCHED_DIVISOR,
    ];
    assert_eq!(bounds, WRITTEN);
    Ok(())
}


#[test]
fn a_thousand_new_files_of_one_folder_are_ten_lines_then_one_number() -> TestResult {
    let mut rig = rig()?;
    let records = many(THOUSAND, |name| opened(&part("/var/lib/clickhouse/store", name)));
    let facts = FileFacts {
        created_unseen: false,
        namespaces: rig.sink.namespaces.load_full(),
    };
    let today: Vec<Value> = records
        .iter()
        .take(TEN)
        .map(|first| serde_json::from_str(&file_line(first, "2023-11-14T22:13:21Z", None, &facts)))
        .collect::<Result<_, _>>()?;
    deliver_at(&mut rig, second_0, records)?;
    assert_eq!(files_of(&rig)?, today);
    assert_eq!((rig.state.losses.grouped, rig.state.losses.groups_full), (COUNTED_OF_THOUSAND, 0));
    deliver_at(&mut rig, second_599, Vec::new())?;
    assert_eq!(files_of(&rig)?.len(), TEN);
    deliver_at(&mut rig, second_600, Vec::new())?;
    let all = files_of(&rig)?;
    let told = all.get(TEN..).ok_or("no count")?;
    assert_eq!(
        told,
        [json!({
            "@timestamp": "2023-11-14T22:13:21Z",
            "ecs": {"version": core_audit::ecs::ECS_VERSION},
            "event": {"kind": "event", "category": ["file"], "type": ["info"], "action": "files_counted", "dataset": "ostyr.file"},
            "message": "990 more files opened for writing under this folder in 10 minutes, not sent one by one",
            "process": {"real_user": {"id": "0"}},
            "file": {"path": "/var/lib/clickhouse"},
            "ostyr": {"file": {"counted": COUNTED_OF_THOUSAND, "mount_namespace": HOST_NAMESPACE}},
        })]
    );
    assert_eq!(rig.groups.held.values().map(|places| places.len()).sum::<usize>(), 0);
    Ok(())
}


#[test]
fn the_first_lines_are_byte_for_byte_those_of_before() -> TestResult {
    let mut rig = rig()?;
    let records = many(ONE_OVER, |name| in_container(&part("/data/jetstream/EVENTS", name)));
    let facts = FileFacts {
        created_unseen: false,
        namespaces: rig.sink.namespaces.load_full(),
    };
    let before: String = records
        .iter()
        .take(TEN)
        .map(|first| format!("{}\n", file_line(first, "2023-11-14T22:13:21Z", None, &facts)))
        .collect();
    deliver_at(&mut rig, second_0, records)?;
    assert!(fs::read_to_string(&rig.sink.spool)?.starts_with(&before));
    Ok(())
}


#[test]
fn a_record_at_the_last_second_does_not_move_the_end_and_the_next_one_opens_a_new_window() -> TestResult {
    let mut rig = rig()?;
    let busy = |count: u32| many(count, |name| opened(&part("/srv/a/b", name)));
    deliver_at(&mut rig, second_0, busy(ONE_OVER))?;
    deliver_at(&mut rig, second_599, busy(1))?;
    assert_eq!(counts_of(&rig)?, []);
    deliver_at(&mut rig, second_600, busy(ONE_OVER))?;
    let folder = json!("/srv/a/b");
    assert_eq!(counts_of(&rig)?, [(folder.clone(), TWO)]);
    assert_eq!(paths_of(&rig)?.len(), TEN + TEN);
    deliver_at(&mut rig, second_1199, Vec::new())?;
    assert_eq!(counts_of(&rig)?.len(), 1);
    deliver_at(&mut rig, second_1200, Vec::new())?;
    assert_eq!(counts_of(&rig)?, [(folder.clone(), TWO), (folder, 1)]);
    Ok(())
}


/// Ten opens that use up the lines of one key, then one more: whether it still has its line.
fn leaves_after(busy: &FileRecord, next: FileRecord) -> Result<bool, Failure> {
    let mut rig = rig()?;
    let mut records = vec![busy.clone(); TEN];
    records.push(next);
    deliver_at(&mut rig, second_0, records)?;
    Ok(files_of(&rig)?.len() == TEN + 1)
}


#[test]
fn each_part_of_the_key_gives_its_own_lines_and_nothing_else_does() -> TestResult {
    let busy = opened_by(USER, "/data/one/two/three/x");
    let namespace = FileRecord {
        mount_namespace: CONTAINER_NAMESPACE,
        ..busy.clone()
    };
    let under_overlay = FileRecord {
        mode: FMODE_NOACCOUNT,
        ..opened("/data/one/two/x")
    };
    assert!(leaves_after(&busy, namespace)?);
    assert!(leaves_after(&busy, opened_by(OTHER_USER, "/data/one/two/three/x"))?);
    assert!(leaves_after(&busy, opened_by(USER, "/other/one/two/x"))?);
    assert!(leaves_after(&busy, opened_by(USER, "/data/other/two/x"))?);
    assert!(leaves_after(&busy, opened_by(USER, "/data/one/other/x"))?);
    assert!(leaves_after(&under_overlay, opened("/data/one/two/x"))?);
    assert!(!leaves_after(&busy, opened_by(USER, "/data/one/two/other/y"))?);
    assert!(!leaves_after(&opened("/proc/12/oom_score_adj"), opened("/proc/13/oom_score_adj"))?);
    let another_program = FileRecord {
        pid: PID + 1,
        inode: 1,
        ..busy.clone()
    };
    assert!(!leaves_after(&busy, another_program)?);
    Ok(())
}


#[test]
fn a_folder_is_its_first_three_parts_and_a_number_is_one_mark() -> TestResult {
    let wanted = [
        ("/var/lib/clickhouse/store/a/x", "/var/lib/clickhouse"),
        ("/data/jetstream/EVENTS/streams/x", "/data/jetstream/EVENTS"),
        ("/proc/12/oom_score_adj", "/proc/*"),
        ("/12/task/345/attr/x", "/*/task/*"),
        ("/run/a1/2b/x", "/run/a1/2b"),
        ("/tmp/x", "/tmp"),
        ("/x", "/"),
        ("x", "/"),
        ("a/x", "/a"),
        ("/a//b/x", "/a//b"),
    ];
    wanted
        .into_iter()
        .for_each(|(path, folder)| assert_eq!(folder_of(path), folder, "{path}"));
    Ok(())
}


/// Each entry of the watched list, here apart from the code, under a folder whose lines are used up.
const WATCHED_UNDER_BUSY: [&str; 24] = [
    "/data/a/b/etc/x",
    "/data/a/b/.ssh/x",
    "/data/a/b/var/spool/cron/x",
    "/data/a/b/systemd/system/x",
    "/data/a/b/systemd/user/x",
    "/data/a/b/.config/autostart/x",
    "/data/a/b/cron.d/x",
    "/data/a/b/cron.hourly/x",
    "/data/a/b/cron.daily/x",
    "/data/a/b/cron.weekly/x",
    "/data/a/b/cron.monthly/x",
    "/data/a/b/crontabs/x",
    "/data/a/b/pam.d/x",
    "/data/a/b/profile.d/x",
    "/data/a/b/update-motd.d/x",
    "/data/a/b/.bashrc",
    "/data/a/b/.bash_profile",
    "/data/a/b/.bash_login",
    "/data/a/b/.profile",
    "/data/a/b/.zshrc",
    "/data/a/b/.zprofile",
    "/data/a/b/.zshenv",
    "/data/a/b/authorized_keys",
    "/data/a/b/authorized_keys2",
];


#[test]
fn after_a_thousand_files_of_one_folder_each_watched_place_and_name_still_has_its_line() -> TestResult {
    assert_eq!(WATCHED_UNDER_BUSY.len(), WATCHED_PLACES.len() + WATCHED_NAMES.len());
    let mut rig = rig()?;
    let watched = WATCHED_UNDER_BUSY.iter().map(|path| opened_by(USER, path));
    let records = many(THOUSAND, |name| opened_by(USER, &part("/data/a/b", name)))
        .into_iter()
        .chain(watched)
        .collect();
    deliver_at(&mut rig, second_0, records)?;
    let paths = paths_of(&rig)?;
    assert_eq!(
        paths.get(..WATCHED_UNDER_BUSY.len()),
        Some(WATCHED_UNDER_BUSY.map(str::to_owned).as_slice())
    );
    assert_eq!(paths.len(), WATCHED_UNDER_BUSY.len() + TEN);
    Ok(())
}


/// Every path that the rules of `R01CB9` tell or judge: its calls 2 to 5, its table "Tried" and its tests.
const RULE_PATHS: [&str; 37] = [
    "/etc/cron.d/x",
    "/etc/cron.hourly/x",
    "/etc/cron.daily/x",
    "/etc/cron.weekly/x",
    "/etc/cron.monthly/x",
    "/etc/pam.d/x",
    "/etc/profile.d/x",
    "/etc/update-motd.d/x",
    "/etc/cron.d/x.dpkg-new.sh",
    "/etc/cron.d/x.dpkg-new",
    "/home/u/.ssh/authorized_keys",
    "/home/u/.ssh/authorized_keys2",
    "/var/lib/git/.ssh/authorized_keys",
    "/var/www/.ssh/authorized_keys",
    "/var/www/.ssh/authorized_keys2",
    "/root/.ssh/authorized_keys",
    "/root/.ssh/authorized_keys2",
    "/var/spool/cron/root",
    "/var/spool/cron/crontabs/alice",
    "/root/.bashrc",
    "/root/.bash_profile",
    "/root/.profile",
    "/root/.zshrc",
    "/root/.zprofile",
    "/home/u/.bashrc",
    "/home/u/.bash_profile",
    "/home/u/.profile",
    "/home/u/.zshrc",
    "/home/u/.zprofile",
    "/host/etc/cron.d/x",
    "/h/etc/cron.d/x",
    "/a1/etc/cron.d/x",
    "/host/root/.ssh/authorized_keys",
    "/host/home/me/.ssh/authorized_keys",
    "/host/var/www/.ssh/authorized_keys",
    "/host/var/spool/cron/crontabs/root",
    "/tmp/containerd-mount1/etc/pam.d/x",
];


#[test]
fn every_path_of_the_intruder_rules_is_watched_and_look_alikes_are_not() -> TestResult {
    RULE_PATHS.into_iter().for_each(|path| assert!(is_watched(&opened(path)), "{path}"));
    let near = [
        "/etcetera/x",
        "/data/etc",
        "/home/u/x.bashrc",
        "/home/u/.bashrc.swp",
        "/home/u/.bashrc/x",
        "/home/u/ssh/x",
        "/srv/xcron.d/y",
        "/srv/xpam.d/y",
        "/srv/my_authorized_keys",
        "",
    ];
    near.into_iter().for_each(|path| assert!(!is_watched(&opened(path)), "{path}"));
    assert!(is_watched(&opened(".profile")));
    let decoy = FileRecord {
        decoy: true,
        ..opened("/srv/passwords.kdbx")
    };
    assert!(is_watched(&decoy));
    Ok(())
}


#[test]
fn one_program_that_writes_one_watched_file_again_and_again_is_counted_and_nobody_else_is() -> TestResult {
    let mut rig = rig()?;
    let first = opened("/etc/cron.d/x");
    let others = [
        FileRecord {
            pid: PID + 1,
            ..first.clone()
        },
        FileRecord { inode: 1, ..first.clone() },
        FileRecord { device: 1, ..first.clone() },
        opened("/etc/cron.d/y"),
        opened_by(USER, "/etc/cron.d/x"),
    ];
    let records = vec![first.clone(); ONE_OVER as usize].into_iter().chain(others.clone()).collect();
    deliver_at(&mut rig, second_0, records)?;
    assert_eq!(files_of(&rig)?.len(), TEN + others.len());
    deliver_at(&mut rig, second_600, Vec::new())?;
    let all = files_of(&rig)?;
    let told: Vec<&Value> = all.iter().filter(is_count).collect();
    assert_eq!(told.len(), 1);
    let count = told.first().ok_or("no count")?;
    assert_eq!(at(count, "/file/path"), "/etc/cron.d/x");
    assert_eq!(at(count, "/process/pid"), PID);
    assert_eq!(at(count, "/ostyr/file/counted"), 1);
    assert_eq!(
        at(count, "/message"),
        "This file was opened for writing 1 more times by the same program in 10 minutes, not sent one by one"
    );
    Ok(())
}


#[test]
fn files_without_a_path_are_one_key_for_each_program() -> TestResult {
    [(true, false), (false, true)].into_iter().try_for_each(|(too_long, path_error)| {
        let nameless = |pid: u32| FileRecord {
            pid,
            too_long,
            path_error,
            ..in_container("")
        };
        let mut rig = rig()?;
        let records = many(ONE_OVER, |_| nameless(PID)).into_iter().chain([nameless(PID + 1)]).collect();
        deliver_at(&mut rig, second_0, records)?;
        assert_eq!(files_of(&rig)?.len(), TEN + 1);
        deliver_at(&mut rig, second_600, Vec::new())?;
        let all = files_of(&rig)?;
        let count = all.iter().find(is_count).ok_or("no count")?;
        assert_eq!(count.pointer("/file/path"), None);
        assert_eq!(at(count, "/process/pid"), PID);
        assert_eq!(at(count, "/ostyr/file/other_mount"), 1);
        assert_eq!(at(count, "/ostyr/file/mount_namespace"), CONTAINER_NAMESPACE);
        assert!(at(count, "/message")
            .as_str()
            .is_some_and(|text| text.starts_with("1 more files with no readable path")));
        Ok::<(), Failure>(())
    })
}


#[test]
fn the_root_of_the_host_is_uid_0_on_its_own_disk_in_an_open_a_program_asked_for() -> TestResult {
    let under_overlay = FileRecord {
        mode: FMODE_NOACCOUNT,
        ..opened("/a")
    };
    assert_eq!(writer_of(&opened("/a"), false), Writer::Host);
    assert_eq!(writer_of(&opened("/a"), true), Writer::Namespace(HOST_NAMESPACE));
    assert_eq!(writer_of(&under_overlay, false), Writer::Namespace(HOST_NAMESPACE));
    assert_eq!(writer_of(&opened_by(USER, "/a"), false), Writer::User(USER));
    assert_eq!(writer_of(&opened_by(USER, "/a"), true), Writer::User(USER));
    Ok(())
}


#[test]
fn a_writer_with_64_folders_joins_the_common_key_and_takes_nothing_from_the_next_writer() -> TestResult {
    let mut rig = rig()?;
    let folders = MAX_WRITER_GROUPS as u32;
    let of_user = |name: u32| opened_by(USER, &format!("/home/u/d{name}/x"));
    deliver_at(&mut rig, second_0, many(folders, of_user))?;
    assert_eq!(rig.state.losses.groups_full, 0);
    deliver_at(&mut rig, second_1, many(ONE_OVER, |name| of_user(folders + name)))?;
    assert_eq!((rig.state.losses.groups_full, rig.state.losses.grouped), (u64::from(ONE_OVER), 1));
    deliver_at(
        &mut rig,
        second_1,
        vec![opened_by(OTHER_USER, "/home/v/d/x"), in_container("/srv/d/x"), of_user(0)],
    )?;
    assert_eq!(rig.state.losses.groups_full, u64::from(ONE_OVER));
    deliver_at(&mut rig, second_601, Vec::new())?;
    let all = files_of(&rig)?;
    let count = all.iter().find(is_count).ok_or("no count")?;
    assert_eq!(at(count, "/file"), &json!({}));
    assert_eq!(at(count, "/process"), &json!({}));
    assert_eq!(at(count, "/ostyr/file"), &json!({"counted": 1}));
    assert_eq!(
        at(count, "/message"),
        "1 more files opened for writing in other folders in 10 minutes, not sent one by one"
    );
    Ok(())
}


#[test]
fn sixteen_writers_fill_the_share_of_the_others_and_the_root_of_the_host_keeps_his_own() -> TestResult {
    const WRITERS: u32 = 16;
    let mut rig = rig()?;
    let folders = MAX_WRITER_GROUPS as u32;
    let records = (0..WRITERS)
        .flat_map(|writer| {
            many(folders, |name| FileRecord {
                mount_namespace: CONTAINER_NAMESPACE + writer,
                ..in_container(&format!("/d{name}/x"))
            })
        })
        .collect();
    deliver_at(&mut rig, second_0, records)?;
    deliver_at(&mut rig, second_1, Vec::new())?;
    assert_eq!(rig.state.losses.groups_full, 0);
    assert!(!has_room(&rig.groups, Writer::User(USER)));
    assert!(has_room(&rig.groups, Writer::Host));
    deliver_at(&mut rig, second_1, vec![opened_by(USER, "/home/u/x"), opened("/srv/new/x")])?;
    assert_eq!(rig.state.losses.groups_full, 1);
    let watched = many(ONE_OVER + 1, |_| opened_by(USER, "/home/u/.bashrc"));
    let before = files_of(&rig)?.len();
    let expected = watched.len();
    deliver_at(&mut rig, second_1, watched)?;
    assert_eq!(files_of(&rig)?.len(), before + expected);
    assert_eq!((rig.state.losses.groups_full, rig.state.losses.grouped), (1, 0));
    Ok(())
}


#[test]
fn the_folders_of_the_host_stop_at_their_own_limit_and_its_common_key_is_not_that_of_the_others() -> TestResult {
    let mut groups = FileGroups::default();
    let limit = MAX_HOST_GROUPS as u32;
    let mut commons = |record: FileRecord, other_mount: bool| decide(&mut groups, &record, "", other_mount, 0).common;
    let full = many(limit, |name| opened(&format!("/d{name}/x")))
        .into_iter()
        .filter(|record| commons(record.clone(), false));
    assert_eq!(full.count(), 0);
    assert!(commons(opened("/one/more/x"), false));
    assert!(!commons(opened("/d0/y"), false));
    assert!(!commons(in_container("/one/more/x"), true));
    let shared = groups.held.keys().copied().filter(|writer| *writer == Writer::HostCommon).count();
    assert_eq!(shared, 1);
    assert!(has_room(&groups, Writer::HostCommon) && has_room(&groups, Writer::OthersCommon));
    let line: Value = serde_json::from_str(&count_line(
        &Closing {
            writer: Writer::HostCommon,
            place: Place::Common,
            tally: Tally {
                number: 1,
                other_mount: true,
                ..Tally::default()
            },
        },
        Some("pc"),
    ))?;
    assert_eq!(at(&line, "/process/real_user/id"), "0");
    assert_eq!(line.pointer("/ostyr/file/other_mount"), None);
    assert_eq!(at(&line, "/host/name"), "pc");
    Ok(())
}


#[test]
fn a_watched_line_is_written_while_the_lane_of_the_other_files_is_full() -> TestResult {
    let mut rig = rig_of(SMALL_BOUND)?;
    hold_spool(&rig.sink.sending)?;
    fill_lane(&rig.sink.spool, &FILE_LANE, file_cap(SMALL_BOUND))?;
    deliver_at(&mut rig, second_0, vec![opened("/srv/x"), opened("/etc/cron.d/x")])?;
    assert_eq!(paths_of(&rig)?, ["/etc/cron.d/x"]);
    let lost = &rig.state.losses;
    assert_eq!((lost.base.spool_full, lost.watched_spool_full), (1, 0));
    Ok(())
}


/// Half of the watched lane is full: only the root of the host still has a line.
#[test]
fn whoever_is_not_the_root_of_the_host_stops_at_half_of_the_watched_lane() -> TestResult {
    let under_overlay = FileRecord {
        mode: FMODE_NOACCOUNT,
        ..opened("/etc/a")
    };
    [in_container("/etc/a"), under_overlay, opened_by(USER, "/home/u/.bashrc")]
        .into_iter()
        .try_for_each(|other| {
            let mut rig = rig_of(SMALL_BOUND)?;
            hold_spool(&rig.sink.sending)?;
            fill_lane(&rig.sink.spool, &FILE_WATCHED_LANE, watched_cap(SMALL_BOUND) / TWO)?;
            deliver_at(&mut rig, second_0, vec![other, opened("/etc/cron.d/x")])?;
            assert_eq!(paths_of(&rig)?, ["/etc/cron.d/x"]);
            let lost = &rig.state.losses;
            assert_eq!((lost.base.spool_full, lost.watched_spool_full), (1, 1));
            Ok::<(), Failure>(())
        })
}


#[test]
fn a_writer_floods_his_half_and_the_root_of_the_host_still_writes_in_the_same_drain() -> TestResult {
    const FLOOD: u32 = 1_500;
    let mut rig = rig_of(SMALL_BOUND)?;
    hold_spool(&rig.sink.sending)?;
    let records = many(FLOOD, |name| in_container(&format!("/etc/a{name}")))
        .into_iter()
        .chain([opened("/etc/cron.d/x")])
        .collect();
    deliver_at(&mut rig, second_0, records)?;
    let half = watched_cap(SMALL_BOUND) / TWO;
    let waiting = lane_text(&rig, &FILE_WATCHED_LANE)?;
    assert!(waiting.len() as u64 <= half, "{} over {half}", waiting.len());
    assert!(waiting.lines().next().is_some_and(|line| line.contains("/etc/cron.d/x")));
    let written = waiting.lines().count() as u64;
    assert_eq!(written + rig.state.losses.watched_spool_full, u64::from(FLOOD) + 1);
    assert_eq!(rig.state.losses.watched_spool_full, rig.state.losses.base.spool_full);
    Ok(())
}


#[test]
fn of_a_drain_larger_than_the_room_what_fits_is_written_and_the_rest_counted() -> TestResult {
    const LARGE: u32 = 2_000;
    const EIGHTH: u64 = 8;
    let mut rig = rig_of(SMALL_BOUND)?;
    hold_spool(&rig.sink.sending)?;
    deliver_at(&mut rig, second_0, many(LARGE, |name| opened(&part(&format!("/srv/d{name}"), name))))?;
    let share = file_cap(SMALL_BOUND);
    let text = lane_text(&rig, &FILE_LANE)?;
    let longest = text.lines().map(str::len).max().ok_or("no line")? as u64;
    let bytes = text.len() as u64;
    assert!(bytes <= share && bytes + longest >= share - share / EIGHTH, "{bytes} of {share}");
    let written = text.lines().count();
    assert_eq!(written as u64 + rig.state.losses.base.spool_full, u64::from(LARGE));
    assert_eq!(rig.state.losses.watched_spool_full, 0);
    let firsts: Vec<String> = (0..written as u32).map(|name| part(&format!("/srv/d{name}"), name)).collect();
    assert_eq!(paths_of(&rig)?, firsts);
    Ok(())
}


#[test]
fn in_a_room_smaller_than_a_segment_most_of_the_lines_still_fit() -> TestResult {
    const LARGE: u32 = 400;
    const ROOM: u64 = 65_536;
    const EIGHTH: u64 = 8;
    let mut rig = rig_of(SMALL_BOUND)?;
    hold_spool(&rig.sink.sending)?;
    let held = file_cap(SMALL_BOUND) - ROOM;
    fill_lane(&rig.sink.spool, &FILE_LANE, held)?;
    deliver_at(&mut rig, second_0, many(LARGE, |name| opened(&format!("/srv/d{name}/x"))))?;
    let text = lane_text(&rig, &FILE_LANE)?;
    let longest = text.lines().filter(|line| line.contains("/srv/d")).map(str::len).max().ok_or("no line")? as u64;
    let written = text.len() as u64 - held;
    assert!(written <= ROOM && written + longest >= ROOM - ROOM / EIGHTH, "{written} of {ROOM}");
    Ok(())
}


#[test]
fn a_piece_is_never_larger_than_a_segment() -> TestResult {
    const LINE_BYTES: usize = 65_536;
    const LINES_HELD: u64 = 2;
    const TRIED: usize = 65;
    const IN_WHOLE_PIECES: usize = 60;
    let rig = rig()?;
    hold_spool(&rig.sink.sending)?;
    let bound = SourceSettings::default().max_spool_bytes;
    fill_lane(&rig.sink.spool, &FILE_LANE, LINES_HELD * LINE_BYTES as u64)?;
    let lines = vec!["y".repeat(LINE_BYTES - 1); TRIED];
    let report = append_pieces(&rig.sink, &FILE_LANE, (file_cap(bound), bound), &mut lines.into_iter())?;
    assert_eq!(LANE_SEGMENT_BYTES % LINE_BYTES as u64, 0);
    assert_eq!(
        (report.settled, report.refused, report.oversized),
        (IN_WHOLE_PIECES, TRIED - IN_WHOLE_PIECES, 0)
    );
    Ok(())
}


/// How many lines of one length a lane with 65 536 bytes of room takes, in pieces of 8 192 bytes at most.
fn written_of(line_bytes: usize) -> Result<usize, Failure> {
    const ROOM: u64 = 65_536;
    const TRIED: usize = 80;
    let rig = rig()?;
    hold_spool(&rig.sink.sending)?;
    let whole = SourceSettings::default().max_spool_bytes;
    let mut lines = vec!["y".repeat(line_bytes); TRIED].into_iter();
    Ok(append_pieces(&rig.sink, &FILE_LANE, (ROOM, whole), &mut lines)?.settled)
}


#[test]
fn a_piece_counts_the_end_of_each_line_and_may_be_exactly_as_large_as_allowed() -> TestResult {
    const KIBIBYTE: usize = 1_024;
    const EIGHT_IN_A_PIECE: usize = 64;
    const SEVEN_IN_A_PIECE: usize = 63;
    assert_eq!(written_of(KIBIBYTE - 1)?, EIGHT_IN_A_PIECE);
    assert_eq!(written_of(KIBIBYTE)?, SEVEN_IN_A_PIECE);
    Ok(())
}


#[test]
fn a_line_exactly_at_the_limit_is_written_and_a_longer_one_stays_counted_when_a_later_piece_is_refused() -> TestResult {
    const LIMIT: usize = 1_023;
    const ROOM: u64 = 65_536;
    const TRIED: usize = 80;
    const WRITTEN: usize = 64;
    let mut rig = rig()?;
    hold_spool(&rig.sink.sending)?;
    rig.sink.line_limit = LIMIT;
    let whole = SourceSettings::default().max_spool_bytes;
    let mut lines = vec!["y".repeat(LIMIT + 1)]
        .into_iter()
        .chain(vec!["y".repeat(LIMIT); TRIED])
        .collect::<Vec<_>>()
        .into_iter();
    let report = append_pieces(&rig.sink, &FILE_LANE, (ROOM, whole), &mut lines)?;
    assert_eq!((report.settled, report.refused, report.oversized), (WRITTEN + 1, TRIED - WRITTEN, 1));
    assert_eq!(lane_text(&rig, &FILE_LANE)?.lines().count(), WRITTEN);
    Ok(())
}


#[test]
fn no_later_line_is_made_once_the_lane_refused_a_piece() -> TestResult {
    let rig = rig_of(SMALL_BOUND)?;
    hold_spool(&rig.sink.sending)?;
    fill_lane(&rig.sink.spool, &FILE_LANE, file_cap(SMALL_BOUND))?;
    let mut made = 0;
    let mut lines = [0; TEN].iter().map(|_| {
        made += 1;
        "line".to_owned()
    });
    let report = append_pieces(&rig.sink, &FILE_LANE, (file_cap(SMALL_BOUND), SMALL_BOUND), &mut lines)?;
    assert_eq!((report.settled, report.refused), (0, TEN));
    assert_eq!(made, TWO);
    Ok(())
}


#[test]
fn a_line_over_the_limit_is_left_out_alone_and_counted_once() -> TestResult {
    let long = format!("/srv/{}", "x".repeat(THOUSAND as usize));
    let mut rig = rig()?;
    rig.sink.line_limit = THOUSAND as usize;
    deliver_at(&mut rig, second_0, Vec::new())?;
    deliver_at(
        &mut rig,
        second_1,
        vec![opened("/srv/a"), opened(&long), opened("/srv/b"), opened(&format!("/etc/{long}"))],
    )?;
    assert_eq!(paths_of(&rig)?, ["/srv/a", "/srv/b"]);
    assert_eq!((rig.state.losses.oversized, rig.state.losses.base.spool_full), (TWO, 0));
    Ok(())
}


#[test]
fn a_line_over_the_limit_is_counted_in_each_class_and_among_the_numbers() -> TestResult {
    const CLASSES: u64 = 4;
    let long = "x".repeat(THOUSAND as usize);
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, many(ONE_OVER, |_| opened(&format!("/{long}/x"))))?;
    empty_everything(&rig)?;
    assert_eq!(rig.state.losses.oversized, 0);
    rig.sink.line_limit = THOUSAND as usize;
    deliver_at(
        &mut rig,
        second_600,
        vec![
            opened(&format!("/etc/{long}")),
            opened_by(USER, &format!("/etc/{long}")),
            opened(&format!("/srv/{long}")),
        ],
    )?;
    assert_eq!(files_of(&rig)?, Vec::<Value>::new());
    assert_eq!((rig.state.losses.oversized, rig.state.losses.base.spool_full), (CLASSES, 0));
    Ok(())
}


#[test]
fn what_both_lanes_refuse_adds_up_over_the_classes() -> TestResult {
    let mut rig = rig_of(SMALL_BOUND)?;
    hold_spool(&rig.sink.sending)?;
    fill_lane(&rig.sink.spool, &FILE_LANE, file_cap(SMALL_BOUND))?;
    fill_lane(&rig.sink.spool, &FILE_WATCHED_LANE, watched_cap(SMALL_BOUND))?;
    deliver_at(
        &mut rig,
        second_0,
        vec![opened("/etc/cron.d/x"), opened_by(USER, "/home/u/.bashrc"), opened("/srv/x")],
    )?;
    let lost = &rig.state.losses;
    assert_eq!((lost.watched_spool_full, lost.base.spool_full), (TWO, TWO + 1));
    Ok(())
}


#[test]
fn a_drain_writes_the_host_root_then_the_other_watched_lines_then_the_rest_then_the_numbers() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, many(ONE_OVER, |_| opened("/old/x")))?;
    empty_everything(&rig)?;
    deliver_at(
        &mut rig,
        second_600,
        vec![opened("/srv/x"), opened_by(USER, "/home/u/.bashrc"), opened("/etc/cron.d/x")],
    )?;
    let order: Vec<Value> = files_of(&rig)?.iter().map(|event| at(event, "/file/path").clone()).collect();
    assert_eq!(order, ["/etc/cron.d/x", "/home/u/.bashrc", "/srv/x", "/old"]);
    Ok(())
}


#[test]
fn with_room_for_one_line_the_file_goes_before_the_number_and_the_number_waits() -> TestResult {
    const NEARLY: u64 = 400;
    let mut rig = rig_of(SMALL_BOUND)?;
    deliver_at(&mut rig, second_0, many(ONE_OVER, |_| opened("/old/x")))?;
    empty_everything(&rig)?;
    hold_spool(&rig.sink.sending)?;
    fill_lane(&rig.sink.spool, &FILE_LANE, file_cap(SMALL_BOUND) - NEARLY)?;
    deliver_at(&mut rig, second_600, vec![opened("/srv/x")])?;
    assert_eq!((paths_of(&rig)?, counts_of(&rig)?), (vec!["/srv/x".to_owned()], Vec::new()));
    assert_eq!(rig.state.losses.base.spool_full, 0);
    empty_everything(&rig)?;
    deliver_at(&mut rig, second_601, many(ONE_OVER, |_| opened("/old/x")))?;
    assert_eq!(counts_of(&rig)?, [(json!("/old"), 1)]);
    let told = files_of(&rig)?;
    let message = told.iter().find(is_count).map(|event| at(event, "/message").clone());
    assert_eq!(
        message,
        Some("1 more files opened for writing under this folder in 10 minutes, not sent one by one".into())
    );
    deliver_at(&mut rig, second_602, Vec::new())?;
    assert_eq!(counts_of(&rig)?.len(), 1);
    assert_eq!(paths_of(&rig)?.len(), TEN);
    Ok(())
}


#[test]
fn a_number_refused_for_two_windows_comes_once_with_both() -> TestResult {
    let mut rig = rig_of(SMALL_BOUND)?;
    let busy = || many(ONE_OVER, |_| in_container("/old/x"));
    deliver_at(&mut rig, second_0, busy())?;
    empty_everything(&rig)?;
    hold_spool(&rig.sink.sending)?;
    fill_lane(&rig.sink.spool, &FILE_LANE, file_cap(SMALL_BOUND))?;
    deliver_at(&mut rig, second_600, busy())?;
    deliver_at(&mut rig, second_1200, busy())?;
    assert_eq!(counts_of(&rig)?, []);
    empty_everything(&rig)?;
    deliver_at(&mut rig, second_1200, Vec::new())?;
    let told = files_of(&rig)?;
    assert_eq!(told.len(), 1);
    let count = told.first().ok_or("no count")?;
    assert_eq!(at(count, "/ostyr/file/counted"), TWO);
    assert_eq!(at(count, "/ostyr/file/other_mount"), 1);
    assert_eq!(
        at(count, "/message"),
        "2 more files opened for writing under this folder in 20 minutes, not sent one by one"
    );
    assert_eq!(rig.groups.held.values().map(|places| places.len()).sum::<usize>(), 1);
    Ok(())
}


#[test]
fn five_hundred_numbers_leave_in_a_drain_the_oldest_first() -> TestResult {
    let mut rig = rig()?;
    let busy = |folder: String| many(ONE_OVER, |_| opened(&format!("/{folder}/x")));
    deliver_at(&mut rig, second_0, busy("zzz".to_owned()))?;
    let later = (0..MAX_CLOSINGS).flat_map(|name| busy(format!("d{name:03}"))).collect();
    deliver_at(&mut rig, second_1, later)?;
    empty_everything(&rig)?;
    deliver_at(&mut rig, second_601, Vec::new())?;
    let first = counts_of(&rig)?;
    assert_eq!(first.len(), MAX_CLOSINGS);
    assert_eq!(first.first(), Some(&(json!("/zzz"), 1)));
    deliver_at(&mut rig, second_602, Vec::new())?;
    let all = counts_of(&rig)?;
    assert_eq!(all.len(), MAX_CLOSINGS + 1);
    assert_eq!(all.last(), Some(&(json!("/d499"), 1)));
    Ok(())
}


#[test]
fn a_window_that_ends_with_nothing_counted_frees_its_key_without_a_line() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, vec![opened("/srv/x"), opened("/etc/x"), opened_by(USER, "/a/x")])?;
    let before = files_of(&rig)?.len();
    deliver_at(&mut rig, second_599, Vec::new())?;
    assert!(rig.groups != FileGroups::default());
    deliver_at(&mut rig, second_600, Vec::new())?;
    assert_eq!(rig.groups, FileGroups::default());
    assert_eq!(files_of(&rig)?.len(), before);
    Ok(())
}


#[test]
fn a_record_that_cannot_be_written_takes_no_line_of_its_key() -> TestResult {
    let mut rig = rig()?;
    rig.sink.offset = far_offset;
    deliver_at(&mut rig, second_0, vec![opened("/srv/x")])?;
    assert_eq!(rig.state.losses.base.bad_time, 1);
    rig.sink.offset = offset;
    let own = FileRecord {
        pid: OWN_PID,
        ..opened("/srv/x")
    };
    deliver_at(&mut rig, second_0, vec![own])?;
    assert_eq!(rig.groups, FileGroups::default());
    Ok(())
}


pub fn thread_of(rig: Rig) -> (TempDir, ThreadDelivery) {
    let thread = ThreadDelivery {
        sink: rig.sink,
        state: Delivery::default(),
        file_state: rig.state,
        canary: Default::default(),
        decoy: Default::default(),
        decoy_owed: Default::default(),
        groups: rig.groups,
        documents: rig.documents,
        starts: Default::default(),
    };
    (rig._directory, thread)
}


/// A rig with two open windows, one line of number each, and an owed status.
fn open_rig() -> Result<Rig, Failure> {
    let mut rig = rig_of(SMALL_BOUND)?;
    let records = many(ONE_OVER, |_| opened("/srv/x"))
        .into_iter()
        .chain(many(ONE_OVER, |_| opened("/etc/x")))
        .collect();
    deliver_at(&mut rig, second_0, records)?;
    empty_everything(&rig)?;
    rig.sink.monotonic = second_1;
    rig.state.own_agent = 1;
    Ok(rig)
}


#[test]
fn the_end_of_the_thread_writes_the_open_numbers_before_the_last_status() -> TestResult {
    let (directory, thread) = thread_of(open_rig()?);
    drop(thread);
    let left = events(&fs::read_to_string(directory.path().join("spool"))?)?;
    let told: Vec<(&Value, &Value)> = left
        .iter()
        .map(|event| (at(event, "/event/dataset"), at(event, "/ostyr/file/counted")))
        .collect();
    assert_eq!(json!(told), json!([["ostyr.file", 1], ["ostyr.file", 1], [DATASET_FILE_STATUS, null]]));
    assert_eq!(
        left.first().map(|event| at(event, "/message")),
        Some(&"1 more files opened for writing under this folder in 1 seconds, not sent one by one".into())
    );
    Ok(())
}


#[test]
fn numbers_refused_at_the_end_of_the_thread_are_lost_and_the_last_status_says_so() -> TestResult {
    let rig = open_rig()?;
    fill_lane(&rig.sink.spool, &FILE_LANE, file_cap(SMALL_BOUND))?;
    let (directory, thread) = thread_of(rig);
    drop(thread);
    let left = events(&fs::read_to_string(directory.path().join("spool"))?)?;
    assert_eq!(
        left.iter().map(|event| at(event, "/ostyr/file_probe/spool_full")).collect::<Vec<_>>(),
        [TWO]
    );
    Ok(())
}


#[test]
fn numbers_that_cannot_be_written_at_the_end_are_counted_as_lost() -> TestResult {
    let rig = open_rig()?;
    let mut groups = rig.groups.clone();
    fs::create_dir(&rig.sink.spool)?;
    let after = agent_linux::file_events::final_counts(&rig.sink, FileDelivery::default(), &mut groups);
    assert_eq!(after.losses.base.spool_full, TWO);
    assert_eq!(groups, rig.groups);
    Ok(())
}


/// The watched lane left full by the last run: nothing is written over it, the loss is told, and its lines leave.
#[test]
fn a_restart_with_a_full_watched_lane_tells_the_loss_and_empties_it() -> TestResult {
    let mut rig = rig_of(SMALL_BOUND)?;
    fill_lane(&rig.sink.spool, &FILE_WATCHED_LANE, watched_cap(SMALL_BOUND))?;
    hold_spool(&rig.sink.sending)?;
    agent_linux::lanes::take_up(&rig.sink.lock, &rig.sink.spool, SMALL_BOUND)?;
    deliver_at(&mut rig, second_0, vec![opened("/etc/cron.d/x")])?;
    assert_eq!(rig.state.losses.watched_spool_full, 1);
    fs::write(&rig.sink.sending, "")?;
    let env = agent_linux::model::LaneEnv {
        spool: rig.sink.spool.clone(),
        sending: rig.sink.sending.clone(),
        lock: rig.sink.lock.clone(),
        settings: rig.sink.settings.clone(),
        monotonic: second_1,
        host: None,
        write: agent_linux::lanes::write_text,
        spawn: agent_channel::blocking::spawn_named,
    };
    agent_linux::lanes::lane_round(&env)?;
    assert_eq!(lane_text(&rig, &FILE_WATCHED_LANE)?, "");
    deliver_at(&mut rig, second_1, vec![opened("/etc/cron.d/x")])?;
    assert_eq!(paths_of(&rig)?, ["/etc/cron.d/x"]);
    Ok(())
}


#[test]
fn what_is_counted_is_no_loss_and_a_full_table_or_a_full_watched_lane_is_owed() -> TestResult {
    let state = |losses: FileLosses| FileDelivery {
        losses,
        ..FileDelivery::default()
    };
    let grouped = FileLosses {
        grouped: 1,
        ..FileLosses::default()
    };
    let full = FileLosses {
        groups_full: 1,
        ..FileLosses::default()
    };
    let refused = FileLosses {
        watched_spool_full: 1,
        ..FileLosses::default()
    };
    assert!(!file_pending(&state(grouped.clone())));
    assert!(file_pending(&state(full.clone())) && file_pending(&state(refused.clone())));
    let all = FileLosses {
        grouped: TWO,
        groups_full: TWO + 1,
        watched_spool_full: TWO + TWO,
        ..FileLosses::default()
    };
    let text = file_status_line(
        &FileHealth::default(),
        &all,
        0,
        &OwnKernel::default(),
        "2023-11-14T22:13:21Z",
        None,
        &ScanFaults::default(),
    );
    siem_ingest::parse::check_message(text.as_bytes(), ENVELOPE_LIMIT)?;
    let line: Value = serde_json::from_str(&text)?;
    let told = ["grouped", "groups_full", "watched_spool_full"].map(|key| at(&line, &format!("/ostyr/file_probe/{key}")).as_u64());
    assert_eq!(told, [Some(TWO), Some(TWO + 1), Some(TWO + TWO)]);
    Ok(())
}


#[test]
fn a_count_line_is_an_event_of_the_store_and_no_shipped_rule_can_take_it_for_a_write() -> TestResult {
    const PATH_BYTES: usize = 256;
    let widest = Closing {
        writer: Writer::User(u32::MAX),
        place: Place::Watched {
            mount_namespace: u32::MAX,
            uid: u32::MAX,
            pid: u32::MAX,
            device: u32::MAX,
            inode: u64::MAX,
            path: "\\xff".repeat(PATH_BYTES),
        },
        tally: Tally {
            number: u64::MAX,
            until: u64::MAX,
            last: "2023-11-14T22:13:21.123456789Z".to_owned(),
            other_mount: true,
            ..Tally::default()
        },
    };
    let text = count_line(&widest, None);
    assert!(text.len() <= MAX_FILE_LINE_BYTES, "{}", text.len());
    siem_ingest::parse::check_message(text.as_bytes(), ENVELOPE_LIMIT)?;
    let line: Value = serde_json::from_str(&text)?;
    assert_eq!(line.pointer("/ostyr/file/decoy"), None);
    let writes = ["file_created", "file_rewritten", "open"];
    assert!(writes.into_iter().all(|write| at(&line, "/event/action") != write));
    let shipped = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/compose/config/detection-rules.yaml"))?;
    assert!(!shipped.contains(COUNTED_ACTION));
    let silent = shipped.split("\n---\n").filter(|rule| rule.contains("category: file_event")).all(|rule| {
        ["Decoy: 1", "Action:", "Dataset: ostyr.file_probe.status"]
            .into_iter()
            .any(|narrow| rule.contains(narrow))
    });
    assert!(silent);
    let bare = count_line(
        &Closing {
            place: Place::Watched {
                mount_namespace: OTHER_CONTAINER,
                uid: 0,
                pid: 1,
                device: 1,
                inode: 1,
                path: String::new(),
            },
            ..widest
        },
        None,
    );
    assert_eq!(serde_json::from_str::<Value>(&bare)?.pointer("/file/path"), None);
    Ok(())
}


#[test]
fn the_time_of_a_count_is_in_whole_minutes_or_in_seconds() -> TestResult {
    const MINUTE: u64 = 60;
    let wanted = [
        (0, "0 seconds"),
        (MINUTE - 1, "59 seconds"),
        (MINUTE, "60 seconds"),
        (MINUTE + 1, "61 seconds"),
        (TWO * MINUTE, "2 minutes"),
        (WINDOW, "10 minutes"),
    ];
    wanted.into_iter().for_each(|(seconds, text)| assert_eq!(span_text(seconds), text));
    Ok(())
}


#[test]
fn a_number_whose_key_is_gone_changes_nothing() -> TestResult {
    let mut groups = FileGroups::default();
    decide(&mut groups, &opened("/srv/x"), "", false, 0);
    let before = groups.clone();
    let gone = |writer: Writer| Closing {
        writer,
        place: Place::Common,
        tally: Tally::default(),
    };
    settle_closings(&mut groups, &[gone(Writer::Host), gone(Writer::OthersCommon)], 0);
    assert_eq!(groups, before);
    Ok(())
}


#[test]
fn the_number_of_a_folder_names_the_user_who_wrote_there() -> TestResult {
    let mut rig = rig()?;
    deliver_at(&mut rig, second_0, many(ONE_OVER, |name| opened_by(USER, &part("/home/u/x", name))))?;
    deliver_at(&mut rig, second_600, Vec::new())?;
    let all = files_of(&rig)?;
    let count = all.iter().find(is_count).ok_or("no count")?;
    assert_eq!(at(count, "/process/real_user/id"), &json!(USER.to_string()));
    assert_eq!(count.pointer("/process/pid"), None);
    Ok(())
}
