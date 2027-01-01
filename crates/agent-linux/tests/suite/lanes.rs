use crate::run::{no_systemctl, unit_reads_active, write_files};
use crate::support::{captured_logs, lines, no_cgroup, no_cgroup_env, scoped_logging, unused_root};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_linux::app::{run_linux_with, Injected, UpdateInjection};
use agent_linux::cursor::open_state_dir;
use agent_linux::error::SourceError;
use agent_linux::exec_events::{deliver, Delivery, ExecSink};
use agent_linux::file_document::DocumentWindows;
use agent_linux::file_events::{deliver_file, FileDelivery, OwnProcess};
use agent_linux::file_group::FileGroups;
use agent_linux::journal::{journal_round, journal_spool_cap};
use agent_linux::journal_scan::read_entry;
use agent_linux::lanes::{
    append_lane, lane_round, lane_share, lanes_root, listing_of, note_refused, open_fault, pieces_of, refill_guarded, run_lanes, segment_name,
    source_line, take_up, waiting_bytes, write_text, DOCKER_LANE, EXEC_LANE, FILE_LANE, FILE_WATCHED_LANE, JOURNAL_LANE, LANES, LANES_SPOOL_DIVISOR,
    LANE_FORCED_REFILL_SECONDS, LANE_SEGMENT_BYTES, MAX_LANE_ENTRIES, MAX_REFILL_RETRY_SECONDS, MAX_ROUND_SEGMENTS, SPOOL_LOW_WATER_BYTES,
    SURICATA_LANE,
};
use agent_linux::model::{JournalEnd, JournalEntry, JournalEnv, JournalSettings, JournalSpec, Lane, LaneEnv, SourceSettings};
use agent_linux::types::{JournalSink, SegmentWriteFn, SpoolLock};
use arc_swap::ArcSwap;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, RecursionMisses};
use ebpf_probes::record::{ExecRecord, FileRecord, FilenameStatus};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use rustix::io::Errno;
use std::fs::{self, File, Permissions};
use std::io::{self, Cursor, Write};
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};


const ONE_LINE: usize = 100;


const TWO: usize = 2;


const THREE: usize = 3;


const MINUTE: u64 = 60;


const LATE_REFUSALS: usize = 99;


const LONG_MESSAGE: usize = 4_000;


const FLOOD_LINES: u32 = 500;


const FLOOD_ROUNDS: usize = 5;


const FLOODED_WHOLE: u64 = 25_165_824;


const FOUR: u64 = 4;


const FIVE: usize = 5;


const ROUNDS: usize = 30;


const DRAINS_PER_ROUND: usize = 4;


const RECORDS_PER_DRAIN: u32 = 1_000;


const UPLINK_LINES: usize = 500;


const LINE_LIMIT: usize = 1_000_000;


const NOBODY: u32 = 65_534;


const OPEN_TO_ALL: u32 = 0o777;


const PRIVATE: u32 = 0o700;


const PERMISSION_BITS: u32 = 0o7777;


const GIBIBYTE: u64 = 1_073_741_824;


const LATER: u64 = 1_000;


const SMALL_WHOLE: u64 = 80_000;


const LONG_NAME: usize = 252;


const OFFSET_NANOS: i128 = 1_790_000_000_000_000_000;


/// The seconds of each look, and the second of the next try after it.
const TRY_SECONDS: [u64; 7] = [0, 0, 1, 2, 3, 6, 7];


const NEXT_TRIES: [u64; 7] = [1, 1, 3, 3, 7, 7, 15];


const BOUNDS: [u64; 6] = [262_144, 1_048_576, 30, 4_096, 60, 8];


pub struct Rig {
    pub dir: TempDir,
    pub env: LaneEnv,
}


fn clock_zero() -> u64 {
    0
}


pub fn lane_rig_of(max_spool_bytes: u64) -> io::Result<Rig> {
    let dir = tempdir()?;
    let env = LaneEnv {
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        lock: SpoolLock::default(),
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes,
            ..SourceSettings::default()
        })),
        monotonic: clock_zero,
        spawn: spawn_named,
        write: write_text,
        host: None,
    };
    Ok(Rig { dir, env })
}


fn lane_rig() -> io::Result<Rig> {
    lane_rig_of(SourceSettings::default().max_spool_bytes)
}


pub fn whole(rig: &Rig) -> u64 {
    rig.env.settings.load().max_spool_bytes
}


pub fn batch(rig: &Rig, lane: &Lane, texts: &[String]) -> io::Result<bool> {
    let share = lane_share(lane, whole(rig));
    append_lane(&rig.env.lock, &rig.env.spool, &rig.env.sending, lane, share, texts)
}


pub fn send_one(rig: &Rig, lane: &Lane, text: &str) -> io::Result<bool> {
    batch(rig, lane, &[text.to_owned()])
}


/// Fills the sending file, so the spool stands at the low water and nothing leaves a lane.
fn hold(rig: &Rig) -> io::Result<()> {
    fs::write(&rig.env.sending, vec![b'x'; usize::try_from(SPOOL_LOW_WATER_BYTES).unwrap_or(usize::MAX)])
}


fn give_room(rig: &Rig) -> io::Result<()> {
    fs::remove_file(&rig.env.sending)
}


pub fn step(rig: &Rig, write: SegmentWriteFn) -> io::Result<bool> {
    refill_guarded(&mut rig.env.lock.lock(), &rig.env.spool, &rig.env.sending, whole(rig), write)
}


pub fn at_second(rig: &Rig, second: u64) {
    rig.env.lock.lock().now = second;
}


pub fn lane_path(rig: &Rig, lane: &Lane) -> PathBuf {
    lanes_root(&rig.env.spool).join(lane.name)
}


fn segment_path(rig: &Rig, lane: &Lane, number: u64) -> PathBuf {
    lane_path(rig, lane).join(segment_name(number))
}


pub fn names_in(directory: &Path) -> io::Result<Vec<String>> {
    let mut names = fs::read_dir(directory)?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}


pub fn big(marker: &str) -> String {
    let room = usize::try_from(LANE_SEGMENT_BYTES).unwrap_or(usize::MAX) - 1;
    format!("{marker}{}", "y".repeat(room - marker.len()))
}


fn markers(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(lines(&rig.env.spool)?.iter().map(|line| line.trim_end_matches('y').to_owned()).collect())
}


fn one_login(_spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    let cursor = "s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=5;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1";
    let text = format!("{{\"__CURSOR\":\"{cursor}\",\"__REALTIME_TIMESTAMP\":\"1797096084055697\",\"_TRANSPORT\":\"syslog\",\"SYSLOG_IDENTIFIER\":\"sshd\",\"MESSAGE\":\"Accepted password\"}}\n");
    let entry = read_entry(&mut Cursor::new(text.into_bytes()), LINE_LIMIT)?.ok_or_else(|| io::Error::other("no entry"))?;
    sink(entry)?;
    Ok(JournalEnd::Exited(Some(0)))
}


/// A journal of one login a round, on the spool of the rig.
fn journal_env(rig: &Rig) -> Result<JournalEnv, SourceError> {
    Ok(JournalEnv {
        program: PathBuf::from("/nonexistent"),
        spool: rig.env.spool.clone(),
        sending: rig.env.sending.clone(),
        cursor_file: rig.dir.path().join("cursor.journal-cursor"),
        state: Arc::new(open_state_dir(&rig.dir.path().join("cursor"))?),
        lock: rig.env.lock.clone(),
        line_limit: LINE_LIMIT,
        run: one_login,
        spawn: spawn_named,
        host: None,
    })
}


fn fixed_offset() -> i128 {
    OFFSET_NANOS
}


fn drain_report() -> DrainReport {
    DrainReport {
        delivered: 0,
        refused: 0,
        first_refused_len: None,
        limited: 0,
        kernel_dropped: KernelDropped::Counted(0),
        recursion_misses: RecursionMisses::Counted(0),
        more_pending: false,
    }
}


fn exec_records() -> Drained {
    let records = (1..=RECORDS_PER_DRAIN)
        .map(|pid| ExecRecord {
            pid,
            ppid: 1,
            uid: 1,
            gid: 1,
            monotonic_ns: 1,
            comm: "true".to_owned(),
            filename_status: FilenameStatus::Complete,
            filename_length: 1,
            filename: "/usr/bin/true".to_owned(),
            cgroup_id: 0,
        })
        .collect();
    Drained {
        records,
        report: drain_report(),
    }
}


fn file_records() -> Drained<FileRecord> {
    Drained {
        records: vec![crate::file_events::record(1, "/etc/shadow")],
        report: drain_report(),
    }
}


/// The channel takes the first lines of the spool.
fn uplink(spool: &Path) -> io::Result<()> {
    let text = fs::read_to_string(spool)?;
    let kept: String = text.split_inclusive('\n').skip(UPLINK_LINES).collect();
    fs::write(spool, kept)
}


#[test]
fn a_flood_of_starts_refuses_neither_the_journal_nor_the_file_events() -> TestResult {
    let rig = lane_rig()?;
    let sink = ExecSink {
        read_cgroup: no_cgroup,
        cgroup: no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: rig.env.spool.clone(),
        sending: rig.env.sending.clone(),
        lock: rig.env.lock.clone(),
        settings: rig.env.settings.clone(),
        offset: fixed_offset,
        monotonic: clock_zero,
        line_limit: LINE_LIMIT,
        host: None,
        own: OwnProcess {
            pid: NOBODY,
            initial_namespace: true,
        },
    };
    let journal = journal_env(&rig)?;
    let settings = JournalSettings {
        enabled: true,
        ..JournalSettings::default()
    };
    let cap = journal_spool_cap(&SourceSettings::default());
    let flood = exec_records();
    let start = (Delivery::default(), FileDelivery::default(), (0, 0));
    let (exec, file, journal_counts) = (0..ROUNDS).try_fold(start, |(exec_state, file_state, (spooled, refused)), _| {
        let flooded = (0..DRAINS_PER_ROUND).try_fold(exec_state, |state, _| deliver(&sink, state, &flood))?;
        let opened = deliver_file(
            &sink,
            file_state,
            &mut FileGroups::default(),
            &mut DocumentWindows::default(),
            &file_records(),
        )?;
        lane_round(&rig.env)?;
        let counts = journal_round(&journal, &settings, cap, 1, false)?;
        uplink(&rig.env.spool)?;
        Ok::<_, SourceError>((flooded, opened, (spooled + counts.spooled, refused + counts.spool_full)))
    })?;
    assert_eq!(journal_counts, (ROUNDS as u64, 0));
    assert_eq!(file.losses.base.spool_full, 0);
    assert!(exec.losses.spool_full > 0);
    Ok(())
}


#[test]
fn the_bounds_of_the_lanes_are_the_ones_written_in_the_rules() -> TestResult {
    let bounds = [
        LANE_SEGMENT_BYTES,
        SPOOL_LOW_WATER_BYTES,
        LANE_FORCED_REFILL_SECONDS,
        MAX_LANE_ENTRIES as u64,
        MAX_REFILL_RETRY_SECONDS,
        LANES_SPOOL_DIVISOR,
    ];
    assert_eq!(bounds, BOUNDS);
    Ok(())
}


#[test]
fn a_lane_takes_its_share_to_the_byte_and_refuses_one_more() -> TestResult {
    let rig = lane_rig_of(SMALL_WHOLE)?;
    let share = usize::try_from(lane_share(&EXEC_LANE, SMALL_WHOLE))?;
    assert!(!send_one(&rig, &EXEC_LANE, &"a".repeat(share))?);
    assert!(!rig.env.spool.exists());
    fs::write(&rig.env.sending, vec![b'x'; usize::try_from(SMALL_WHOLE)?])?;
    assert!(send_one(&rig, &EXEC_LANE, &"a".repeat(share - TWO))?);
    assert!(!send_one(&rig, &EXEC_LANE, "b")?);
    assert!(send_one(&rig, &EXEC_LANE, "")?);
    assert!(!send_one(&rig, &EXEC_LANE, "")?);
    assert!(send_one(&rig, &FILE_LANE, "another lane")?);
    assert!(batch(&rig, &EXEC_LANE, &[])?);
    Ok(())
}


#[test]
fn the_straight_way_never_takes_the_spool_over_the_ceiling_of_the_lanes() -> TestResult {
    let rig = lane_rig_of(SMALL_WHOLE)?;
    let room = ONE_LINE as u64;
    let ceiling = SMALL_WHOLE / LANES_SPOOL_DIVISOR;
    fs::write(&rig.env.sending, vec![b'x'; usize::try_from(ceiling - room)?])?;
    assert!(send_one(&rig, &FILE_LANE, &"a".repeat(ONE_LINE))?);
    let through_its_lane = rig.env.lock.lock().turn;
    assert_eq!(through_its_lane, TWO);
    fs::remove_file(&rig.env.spool)?;
    fs::write(&rig.env.sending, vec![b'x'; usize::try_from(ceiling - room - 1)?])?;
    assert!(send_one(&rig, &EXEC_LANE, &"b".repeat(ONE_LINE))?);
    assert_eq!(rig.env.lock.lock().turn, through_its_lane);
    assert_eq!(fs::metadata(&rig.env.spool)?.len(), room + 1);
    Ok(())
}


#[test]
fn one_event_on_an_idle_host_goes_straight_to_the_spool_and_opens_no_segment() -> TestResult {
    let rig = lane_rig()?;
    assert!(send_one(&rig, &EXEC_LANE, "one")?);
    assert_eq!(lines(&rig.env.spool)?, ["one"]);
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?, Vec::<String>::new());
    assert_eq!(rig.env.lock.lock().turn, 0);
    Ok(())
}


#[test]
fn full_lanes_leave_in_turn_and_the_turn_is_kept_between_two_refills() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    ["e1", "e2", "e3"]
        .iter()
        .try_for_each(|marker| send_one(&rig, &EXEC_LANE, &big(marker)).map(|_| ()))?;
    ["f1", "f2", "f3"]
        .iter()
        .try_for_each(|marker| send_one(&rig, &FILE_LANE, &big(marker)).map(|_| ()))?;
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?.len(), THREE);
    give_room(&rig)?;
    (0..THREE).try_for_each(|_| step(&rig, write_text).map(|_| ()))?;
    assert_eq!(markers(&rig)?, ["e1", "f1", "e2"]);
    fs::remove_file(&rig.env.spool)?;
    lane_round(&rig.env)?;
    assert_eq!(markers(&rig)?, ["f2", "e3", "f3"]);
    assert!(!step(&rig, write_text)?);
    Ok(())
}


#[test]
fn a_round_stops_at_the_low_water_and_goes_on_once_the_channel_took_the_spool() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    (0..FIVE).try_for_each(|index| send_one(&rig, &EXEC_LANE, &big(&format!("e{index}"))).map(|_| ()))?;
    give_room(&rig)?;
    lane_round(&rig.env)?;
    assert_eq!(fs::metadata(&rig.env.spool)?.len(), SPOOL_LOW_WATER_BYTES);
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?.len(), 1);
    fs::rename(&rig.env.spool, &rig.env.sending)?;
    lane_round(&rig.env)?;
    assert!(!rig.env.spool.exists());
    give_room(&rig)?;
    lane_round(&rig.env)?;
    assert_eq!(markers(&rig)?, ["e4"]);
    Ok(())
}


#[test]
fn a_round_moves_a_bounded_number_of_segments_and_the_next_one_goes_on() -> TestResult {
    let rig = lane_rig()?;
    take_up(&rig.env.lock, &rig.env.spool, whole(&rig))?;
    (0..=MAX_ROUND_SEGMENTS).try_for_each(|index| fs::write(segment_path(&rig, &EXEC_LANE, index as u64), format!("{index}\n")))?;
    lane_round(&rig.env)?;
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?, [segment_name(MAX_ROUND_SEGMENTS as u64)]);
    lane_round(&rig.env)?;
    let expected: Vec<String> = (0..=MAX_ROUND_SEGMENTS).map(|index| index.to_string()).collect();
    assert_eq!(lines(&rig.env.spool)?, expected);
    Ok(())
}


#[test]
fn a_lane_that_cannot_be_read_is_a_failed_refill_and_nothing_is_lost() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "kept")?;
    let broken = LaneEnv {
        lock: SpoolLock::default(),
        ..rig.env.clone()
    };
    fs::set_permissions(lane_path(&rig, &FILE_LANE), Permissions::from_mode(OPEN_TO_ALL))?;
    give_room(&rig)?;
    let mut moved = Ok(true);
    let logs = captured_logs(|| {
        moved = refill_guarded(&mut broken.lock.lock(), &broken.spool, &broken.sending, whole(&rig), write_text);
    })?;
    assert!(!moved?);
    assert!(logs.contains("could not reach the spool"), "{logs}");
    assert_eq!(fs::read_to_string(segment_path(&rig, &EXEC_LANE, 0))?, "kept\n");
    Ok(())
}


#[test]
fn a_new_batch_never_passes_the_events_its_source_has_waiting() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "first")?;
    send_one(&rig, &EXEC_LANE, &big("second"))?;
    send_one(&rig, &EXEC_LANE, "third")?;
    give_room(&rig)?;
    send_one(&rig, &EXEC_LANE, "fourth")?;
    lane_round(&rig.env)?;
    assert_eq!(markers(&rig)?, ["first", "second", "third", "fourth"]);
    Ok(())
}


#[test]
fn an_append_to_a_lane_moves_one_segment_itself() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "first")?;
    give_room(&rig)?;
    send_one(&rig, &EXEC_LANE, "second")?;
    assert_eq!(markers(&rig)?, ["first", "second"]);
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?, Vec::<String>::new());
    Ok(())
}


fn refuse_write(_out: &mut File, _bytes: &[u8]) -> io::Result<()> {
    Err(io::Error::other("no space left"))
}


/// Writes two of the lines, then fails, as a disk that fills up.
fn write_two_lines(out: &mut File, bytes: &[u8]) -> io::Result<()> {
    let part: Vec<u8> = bytes.split_inclusive(|byte| *byte == b'\n').take(TWO).flatten().copied().collect();
    out.write_all(&part)?;
    Err(io::Error::other("no space left"))
}


/// Writes a part and leaves a handle on which nothing can be cut.
fn write_then_lose_the_handle(out: &mut File, bytes: &[u8]) -> io::Result<()> {
    out.write_all(bytes)?;
    *out = File::open("/dev/null")?;
    Err(io::Error::other("no space left"))
}


#[test]
fn a_write_that_stops_half_way_is_cut_back_and_each_line_arrives_once() -> TestResult {
    let rig = lane_rig()?;
    fs::write(&rig.env.spool, "before\n")?;
    hold(&rig)?;
    let five: Vec<String> = (0..FIVE).map(|index| format!("line-{index}")).collect();
    batch(&rig, &EXEC_LANE, &five)?;
    give_room(&rig)?;
    assert!(!step(&rig, write_two_lines)?);
    assert_eq!(lines(&rig.env.spool)?, ["before"]);
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?, [segment_name(0)]);
    at_second(&rig, 1);
    assert!(step(&rig, write_text)?);
    let expected: Vec<String> = std::iter::once("before".to_owned()).chain(five).collect();
    assert_eq!(lines(&rig.env.spool)?, expected);
    Ok(())
}


#[test]
fn a_failed_refill_keeps_the_segment_is_told_once_and_waits_twice_as_long_each_time() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "kept")?;
    give_room(&rig)?;
    let mut outcomes = Vec::new();
    let logs = captured_logs(|| {
        outcomes = TRY_SECONDS
            .into_iter()
            .map(|second| {
                at_second(&rig, second);
                step(&rig, refuse_write).map(|moved| (moved, rig.env.lock.lock().retry.map(|retry| retry.at)))
            })
            .collect::<Vec<_>>();
    })?;
    let told = outcomes.into_iter().collect::<io::Result<Vec<_>>>()?;
    assert_eq!(told.iter().map(|(_, at)| *at).collect::<Vec<_>>(), NEXT_TRIES.map(Some));
    assert!(told.iter().all(|(moved, _)| !moved));
    assert_eq!(logs.matches("could not reach the spool").count(), 1, "{logs}");
    assert_eq!(fs::read_to_string(segment_path(&rig, &EXEC_LANE, 0))?, "kept\n");
    (0..FIVE).try_for_each(|index| {
        at_second(&rig, LATER * (index as u64 + 1));
        step(&rig, refuse_write).map(|_| ())
    })?;
    let longest = rig.env.lock.lock().retry.map(|retry| retry.delay);
    assert_eq!(longest, Some(MAX_REFILL_RETRY_SECONDS));
    at_second(&rig, LATER * LATER);
    let mut last = Ok(false);
    let recovered = captured_logs(|| last = step(&rig, write_text))?;
    assert!(last?);
    assert!(recovered.contains("leave for the spool again"), "{recovered}");
    assert_eq!(lines(&rig.env.spool)?, ["kept"]);
    assert_eq!(rig.env.lock.lock().retry, None);
    Ok(())
}


#[test]
fn a_failure_gives_the_next_turn_to_the_other_lane() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "e")?;
    send_one(&rig, &FILE_LANE, "f")?;
    give_room(&rig)?;
    fs::create_dir(lane_path(&rig, &EXEC_LANE).join(format!("{}.rejected", segment_name(0))))?;
    assert!(!step(&rig, write_text)?);
    assert_eq!(fs::read_to_string(&rig.env.spool)?, "");
    assert!(segment_path(&rig, &EXEC_LANE, 0).exists());
    at_second(&rig, 1);
    assert!(step(&rig, write_text)?);
    assert_eq!(lines(&rig.env.spool)?, ["f"]);
    Ok(())
}


#[test]
fn a_spool_that_cannot_be_cut_back_ends_the_round_with_its_error() -> TestResult {
    let mut rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "kept")?;
    give_room(&rig)?;
    rig.env.write = write_then_lose_the_handle;
    assert!(lane_round(&rig.env).is_err());
    assert!(segment_path(&rig, &EXEC_LANE, 0).exists());
    Ok(())
}


#[test]
fn a_stop_between_the_append_and_the_removal_gives_the_lines_twice_and_loses_none() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "a")?;
    fs::copy(segment_path(&rig, &EXEC_LANE, 0), &rig.env.spool)?;
    give_room(&rig)?;
    let restarted = LaneEnv {
        lock: SpoolLock::default(),
        ..rig.env.clone()
    };
    let logs = captured_logs(|| {
        take_up(&restarted.lock, &restarted.spool, whole(&rig))
            .and_then(|()| lane_round(&restarted))
            .unwrap_or_else(|error| tracing::error!(%error, "round failed"));
    })?;
    assert!(
        logs.contains("lane left by the last run taken up") && logs.contains("segments=1"),
        "{logs}"
    );
    assert_eq!(lines(&rig.env.spool)?, ["a", "a"]);
    Ok(())
}


#[test]
fn a_cut_last_line_never_blocks_its_lane_nor_glues_the_next_event() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "good")?;
    let path = segment_path(&rig, &EXEC_LANE, 0);
    crate::support::append(&path, "cut")?;
    send_one(&rig, &EXEC_LANE, "next")?;
    crate::support::append(&path, "cut again")?;
    let listing = listing_of(&mut rig.env.lock.lock(), &rig.env.spool, &EXEC_LANE, whole(&rig))?;
    let beside = fs::metadata(path.with_file_name(format!("{}.rejected", segment_name(0))))?.len();
    assert!(beside > 0);
    assert_eq!(waiting_bytes(&listing), fs::metadata(&path)?.len() + beside);
    assert_eq!(listing.foreign, 0);
    give_room(&rig)?;
    let logs = captured_logs(|| lane_round(&rig.env).unwrap_or_else(|error| tracing::error!(%error, "round failed")))?;
    assert_eq!(lines(&rig.env.spool)?, ["good", "next"]);
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?, Vec::<String>::new());
    assert!(!logs.contains("left alone") && !logs.contains("round failed"), "{logs}");
    Ok(())
}


#[test]
fn a_segment_that_holds_only_a_cut_line_is_removed_and_nothing_is_sent() -> TestResult {
    let rig = lane_rig()?;
    take_up(&rig.env.lock, &rig.env.spool, whole(&rig))?;
    fs::write(segment_path(&rig, &EXEC_LANE, 0), "cut")?;
    lane_round(&rig.env)?;
    assert_eq!(fs::read_to_string(&rig.env.spool)?, "");
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?, Vec::<String>::new());
    Ok(())
}


#[test]
fn a_held_spool_still_gets_one_segment_of_each_lane_at_its_forced_turn() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, &big("e1"))?;
    send_one(&rig, &EXEC_LANE, &big("e2"))?;
    send_one(&rig, &FILE_LANE, &big("f1"))?;
    lane_round(&rig.env)?;
    at_second(&rig, LANE_FORCED_REFILL_SECONDS - 1);
    assert!(!step(&rig, write_text)?);
    at_second(&rig, LANE_FORCED_REFILL_SECONDS);
    assert!(step(&rig, write_text)?);
    assert!(step(&rig, write_text)?);
    assert!(!step(&rig, write_text)?);
    assert_eq!(markers(&rig)?, ["e1", "f1"]);
    at_second(&rig, LANE_FORCED_REFILL_SECONDS * TWO as u64);
    assert!(step(&rig, write_text)?);
    assert_eq!(markers(&rig)?, ["e1", "f1", "e2"]);
    Ok(())
}


#[test]
fn a_segment_waits_while_the_whole_bound_has_no_room_and_an_empty_spool_takes_any_segment() -> TestResult {
    let rig = lane_rig_of(SMALL_WHOLE)?;
    fs::write(&rig.env.sending, vec![b'x'; usize::try_from(SMALL_WHOLE)?])?;
    send_one(&rig, &EXEC_LANE, "four")?;
    let segment = segment_path(&rig, &EXEC_LANE, 0);
    fs::write(&rig.env.sending, "xx")?;
    fs::write(&segment, format!("{}\n", "a".repeat(usize::try_from(SMALL_WHOLE)? - TWO)))?;
    at_second(&rig, LANE_FORCED_REFILL_SECONDS);
    assert!(!step(&rig, write_text)?);
    fs::write(&rig.env.sending, "x")?;
    assert!(step(&rig, write_text)?);
    fs::remove_file(&rig.env.spool)?;
    give_room(&rig)?;
    fs::write(&segment, format!("{}\n", big("large")))?;
    assert!(step(&rig, write_text)?);
    assert_eq!(markers(&rig)?, ["large"]);
    Ok(())
}


#[test]
fn a_batch_is_cut_where_a_segment_is_full() -> TestResult {
    let texts = [big("a"), "b".to_owned(), big("c")];
    let lengths = |filled: u64| pieces_of(&texts, filled).iter().map(Vec::len).collect::<Vec<_>>();
    assert_eq!(lengths(LANE_SEGMENT_BYTES), [0, 1, 1, 1]);
    assert_eq!(lengths(0), [1, 1, 1]);
    assert_eq!(pieces_of(&texts, 1).first().map(Vec::len), Some(0));
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "z")?;
    batch(&rig, &EXEC_LANE, &["y1".to_owned(), big("a"), "b".to_owned()])?;
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?, [0, 1, TWO as u64].map(segment_name));
    assert_eq!(fs::read_to_string(segment_path(&rig, &EXEC_LANE, 0))?, "z\ny1\n");
    assert_eq!(fs::read_to_string(segment_path(&rig, &EXEC_LANE, TWO as u64))?, "b\n");
    Ok(())
}


/// The refusal of one lane directory, made by `plant` at the path given.
fn start_refusal(plant: impl Fn(&Path) -> io::Result<()>, root: bool) -> Result<String, Box<dyn std::error::Error>> {
    let rig = lane_rig()?;
    let path = if root {
        lanes_root(&rig.env.spool)
    } else {
        fs::create_dir(lanes_root(&rig.env.spool))?;
        lane_path(&rig, &FILE_LANE)
    };
    plant(&path)?;
    take_up(&rig.env.lock, &rig.env.spool, whole(&rig))
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| "nothing refused".into())
}


#[test]
fn a_lane_directory_that_is_not_the_agents_alone_is_refused_by_name() -> TestResult {
    let elsewhere = tempdir()?;
    [true, false].into_iter().try_for_each(|root| {
        let link = start_refusal(|path| symlink(elsewhere.path(), path), root)?;
        assert!(link.contains("is not a directory, or is a symlink"), "{link}");
        let file = start_refusal(|path| fs::write(path, ""), root)?;
        assert!(file.contains("is not a directory, or is a symlink"), "{file}");
        let foreign = start_refusal(|path| fs::create_dir(path).and_then(|()| chown(path, Some(NOBODY), None)), root)?;
        assert!(foreign.contains("owned by neither"), "{foreign}");
        let open = start_refusal(
            |path| fs::create_dir(path).and_then(|()| fs::set_permissions(path, Permissions::from_mode(OPEN_TO_ALL))),
            root,
        )?;
        assert!(open.contains("writable by group or others"), "{open}");
        assert!(open.contains(if root { "spool.lanes" } else { "spool.lanes/file" }), "{open}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(names_in(elsewhere.path())?, Vec::<String>::new());
    let looped = open_fault(Path::new("lane"), Errno::LOOP).to_string();
    assert!(looped.contains("is not a directory, or is a symlink"), "{looped}");
    assert_eq!(
        open_fault(Path::new("lane"), Errno::MFILE).raw_os_error(),
        Some(Errno::MFILE.raw_os_error())
    );
    Ok(())
}


#[test]
fn a_start_tells_the_lanes_that_hold_something_and_no_other() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &FILE_LANE, "waits")?;
    let mut taken = Ok(());
    let logs = captured_logs(|| {
        taken = take_up(&SpoolLock::default(), &rig.env.spool, whole(&rig));
    })?;
    taken?;
    assert_eq!(logs.matches("taken up").count(), 1, "{logs}");
    assert!(logs.contains("lane=\"file\" segments=1"), "{logs}");
    Ok(())
}


#[test]
fn the_lanes_are_private_and_a_directory_that_cannot_be_made_is_an_error() -> TestResult {
    let rig = lane_rig()?;
    take_up(&rig.env.lock, &rig.env.spool, whole(&rig))?;
    [lanes_root(&rig.env.spool), lane_path(&rig, &EXEC_LANE)]
        .iter()
        .try_for_each(|path| fs::metadata(path).map(|found| assert_eq!(found.permissions().mode() & PERMISSION_BITS, PRIVATE)))?;
    let long = rig.dir.path().join("s".repeat(LONG_NAME));
    assert_eq!(
        take_up(&SpoolLock::default(), &long, whole(&rig)).map_err(|error| error.raw_os_error()),
        Err(Some(Errno::NAMETOOLONG.raw_os_error()))
    );
    Ok(())
}


/// `sysfs` takes no new directory from anyone, so the refusal must be told and not the absence that follows it.
#[test]
fn a_lane_directory_the_system_refuses_is_told_with_its_cause() -> TestResult {
    let refused = take_up(
        &SpoolLock::default(),
        Path::new("/sys/ostyr-spool"),
        SourceSettings::default().max_spool_bytes,
    );
    assert!(refused.is_err_and(|error| error.kind() != io::ErrorKind::NotFound));
    Ok(())
}


#[test]
fn entries_that_are_not_the_agents_are_left_alone_counted_and_told_once() -> TestResult {
    let rig = lane_rig()?;
    take_up(&rig.env.lock, &rig.env.spool, whole(&rig))?;
    let directory = lane_path(&rig, &EXEC_LANE);
    let outside = rig.dir.path().join("outside");
    fs::write(&outside, "secret\n")?;
    symlink(&outside, directory.join(segment_name(0)))?;
    fs::hard_link(&outside, directory.join(segment_name(1)))?;
    mknodat(CWD, directory.join(segment_name(TWO as u64)), FileType::Fifo, Mode::RWXU, 0)?;
    fs::write(directory.join(segment_name(THREE as u64)), "foreign\n")?;
    chown(directory.join(segment_name(THREE as u64)), Some(NOBODY), None)?;
    fs::write(directory.join("notes"), "x\n")?;
    fs::write(directory.join(format!("{}.other", segment_name(FOUR))), "x\n")?;
    fs::write(directory.join(format!("x{}", segment_name(FOUR))), "x\n")?;
    let planted = names_in(&directory)?;
    hold(&rig)?;
    let mut sent = Ok(false);
    let logs = captured_logs(|| {
        sent = send_one(&rig, &EXEC_LANE, "mine").and_then(|_| send_one(&rig, &FILE_LANE, "other"));
    })?;
    assert!(sent?);
    assert_eq!(logs.matches("left alone").count(), 1, "{logs}");
    assert!(logs.contains("lane=\"exec\" entries=7"), "{logs}");
    assert_eq!(fs::read_to_string(segment_path(&rig, &EXEC_LANE, FIVE as u64))?, "mine\n");
    give_room(&rig)?;
    lane_round(&rig.env)?;
    assert_eq!(lines(&rig.env.spool)?, ["mine", "other"]);
    assert_eq!(names_in(&directory)?, planted);
    assert_eq!(fs::read_to_string(&outside)?, "secret\n");
    Ok(())
}


#[test]
fn a_lane_with_too_many_entries_is_set_aside_whole_and_told_by_name() -> TestResult {
    let rig = lane_rig()?;
    take_up(&rig.env.lock, &rig.env.spool, whole(&rig))?;
    let directory = lane_path(&rig, &EXEC_LANE);
    (0..MAX_LANE_ENTRIES).try_for_each(|index| fs::write(directory.join(segment_name(index as u64)), "x\n"))?;
    let at_the_bound = listing_of(&mut rig.env.lock.lock(), &rig.env.spool, &EXEC_LANE, whole(&rig))?;
    assert_eq!(at_the_bound.segments.len(), MAX_LANE_ENTRIES);
    fs::write(directory.join("one more"), "x\n")?;
    let logs = captured_logs(|| lane_round(&rig.env).unwrap_or_else(|error| tracing::error!(%error, "round failed")))?;
    assert!(logs.contains("lane=\"exec\"") && logs.contains("set aside whole"), "{logs}");
    assert!(!rig.env.spool.exists());
    let left = names_in(&lanes_root(&rig.env.spool))?;
    let aside = left.iter().find(|name| name.starts_with("exec.refused-")).ok_or("nothing set aside")?;
    assert_eq!(names_in(&lanes_root(&rig.env.spool).join(aside))?.len(), MAX_LANE_ENTRIES + 1);
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "after")?;
    assert_eq!(names_in(&directory)?, [segment_name(0)]);
    Ok(())
}


#[test]
fn a_segment_too_large_is_set_aside_unread_told_once_and_the_next_one_leaves() -> TestResult {
    let rig = lane_rig()?;
    take_up(&rig.env.lock, &rig.env.spool, whole(&rig))?;
    let limit = lane_share(&EXEC_LANE, whole(&rig)) + agent_linux::model::MAX_LINE_BYTES_CEILING;
    let first = segment_path(&rig, &EXEC_LANE, 0);
    File::create(&first)?.set_len(limit)?;
    let bounded = listing_of(&mut rig.env.lock.lock(), &rig.env.spool, &EXEC_LANE, whole(&rig))?;
    assert_eq!(bounded.segments.len(), 1);
    File::create(&first)?.set_len(limit + 1)?;
    File::create(segment_path(&rig, &EXEC_LANE, 1))?.set_len(GIBIBYTE)?;
    fs::write(segment_path(&rig, &EXEC_LANE, TWO as u64), "next\n")?;
    let logs = captured_logs(|| {
        (0..TWO).for_each(|_| lane_round(&rig.env).unwrap_or_else(|error| tracing::error!(%error, "round failed")));
    })?;
    assert_eq!(logs.matches("too large, set aside unread").count(), TWO, "{logs}");
    assert!(!logs.contains("left alone") && !logs.contains("round failed"), "{logs}");
    assert_eq!(lines(&rig.env.spool)?, ["next"]);
    let refused = [0, 1].map(|number| format!("{}.refused", segment_name(number)));
    assert_eq!(names_in(&lane_path(&rig, &EXEC_LANE))?, refused);
    let after = listing_of(&mut rig.env.lock.lock(), &rig.env.spool, &EXEC_LANE, whole(&rig))?;
    assert_eq!(waiting_bytes(&after), 0);
    Ok(())
}


#[test]
fn a_lane_with_no_number_left_refuses_the_append_with_an_error() -> TestResult {
    let rig = lane_rig()?;
    take_up(&rig.env.lock, &rig.env.spool, whole(&rig))?;
    hold(&rig)?;
    fs::write(segment_path(&rig, &EXEC_LANE, u64::MAX), "last\n")?;
    assert!(send_one(&rig, &EXEC_LANE, "same segment")?);
    let refused = batch(&rig, &EXEC_LANE, &[big("a"), big("b")]);
    assert!(refused.is_err_and(|error| error.to_string().contains("no segment number left")));
    Ok(())
}


fn refuse_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(Errno::AGAIN.raw_os_error()))
}


#[tokio::test]
async fn a_refused_thread_skips_the_round_and_a_spool_that_cannot_be_cut_back_ends_the_agent() -> TestResult {
    let _log = scoped_logging();
    let rig = lane_rig()?;
    hold(&rig)?;
    send_one(&rig, &EXEC_LANE, "kept")?;
    give_room(&rig)?;
    let skipping = LaneEnv {
        spawn: refuse_thread,
        ..rig.env.clone()
    };
    run_lanes(Arc::new(skipping), 1, &|_| Box::pin(async {})).await?;
    assert!(!rig.env.spool.exists());
    let failing = LaneEnv {
        write: write_then_lose_the_handle,
        ..rig.env.clone()
    };
    assert!(run_lanes(Arc::new(failing), 1, &|_| Box::pin(async {})).await.is_err());
    Ok(())
}


fn injected() -> Injected {
    Injected {
        desktop_root: unused_root(),
        desktop_handoff: agent_linux::desktop::PRODUCTION_HANDOFF,
        read_cgroup: agent_linux::kill::read_proc_file,
        monotonic: agent_linux::sensor::monotonic_seconds,
        rules_date: agent_linux::suricata_rules::RULES_DATE_PATH.into(),
        block_dir: unused_root(),
        smartctl: unused_root(),
        smart_runner: crate::disk_health::no_smartctl,
        probe: agent_linux::exec_probe::PRODUCTION_PROBE,
        spawn: spawn_named,
        site: agent_linux::site_drain::production_site_config(),
        journal: agent_linux::journal::run_journalctl,
        install_root: PathBuf::from("/nonexistent/lanes"),
        update: UpdateInjection {
            unit_run: unit_reads_active,
            ..agent_linux::app::production_update()
        },
    }
}


#[tokio::test]
async fn the_running_agent_sends_what_the_last_run_left_in_every_lane() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let spool = dir.path().join("spool");
    take_up(&SpoolLock::default(), &spool, SourceSettings::default().max_spool_bytes)?;
    LANES.iter().try_for_each(|lane| {
        fs::write(
            lanes_root(&spool).join(lane.name).join(segment_name(0)),
            format!("{{\"left\":\"{}\"}}\n", lane.name),
        )
    })?;
    run_linux_with(&config, 1, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected()).await?;
    let spooled = lines(&spool)?;
    let left: Vec<&String> = spooled.iter().filter(|line| line.contains("\"left\"")).collect();
    assert_eq!(left.len(), LANES.len());
    Ok(())
}


#[tokio::test]
async fn a_lane_directory_open_to_others_ends_the_start_before_any_line_is_written() -> TestResult {
    let _log = scoped_logging();
    let dir = tempdir()?;
    let config = write_files(dir.path())?;
    let spool = dir.path().join("spool");
    let lane = lanes_root(&spool).join(EXEC_LANE.name);
    take_up(&SpoolLock::default(), &spool, SourceSettings::default().max_spool_bytes)?;
    fs::set_permissions(&lane, Permissions::from_mode(OPEN_TO_ALL))?;
    let ended = run_linux_with(&config, 1, &|_| Box::pin(async {}), no_systemctl, std::future::pending(), injected()).await;
    assert!(ended.is_err_and(|error| error.to_string().contains("writable by group or others")));
    assert!(!spool.exists());
    Ok(())
}


/// The share of each lane, written here apart from the code.
const SHARES: [(&str, u64); 15] = [
    ("exec", 8),
    ("file", 16),
    ("file-watched", 32),
    ("journal", 16),
    ("suricata", 16),
    ("remote", 32),
    ("docker", 16),
    ("packages", 4),
    ("tetragon", 4),
    ("syslog", 32),
    ("netflow", 32),
    ("snmp-trap", 32),
    ("kea", 32),
    ("redfish", 32),
    ("canary", 32),
];


#[test]
fn every_lane_is_named_once_with_its_share_and_every_collector_kind_has_one() -> TestResult {
    assert_eq!(LANES.map(|lane| (lane.name, lane.divisor)), SHARES);
    let collectors: Vec<&str> = agent_linux::site_drain::KINDS.iter().map(|site| site.name).collect();
    assert_eq!(
        LANES.map(|lane| lane.name).get(LANES.len() - collectors.len()..),
        Some(collectors.as_slice())
    );
    let silent: Vec<&str> = LANES.iter().filter(|lane| !lane.told).map(|lane| lane.name).collect();
    assert_eq!(silent, [EXEC_LANE.name, FILE_LANE.name, FILE_WATCHED_LANE.name]);
    Ok(())
}


#[test]
fn a_lane_at_its_share_refuses_one_byte_more_while_every_other_lane_writes() -> TestResult {
    SHARES.iter().zip(&LANES).try_for_each(|((name, divisor), lane)| {
        let rig = lane_rig()?;
        hold(&rig)?;
        let share = usize::try_from(whole(&rig) / divisor)?;
        assert!(send_one(&rig, lane, &"a".repeat(share - TWO))?, "{name}");
        assert!(send_one(&rig, lane, "")?, "{name}");
        assert!(!send_one(&rig, lane, "")?, "{name}");
        LANES
            .iter()
            .filter(|other| other.name != *name)
            .try_for_each(|other| send_one(&rig, other, "written").map(|written| assert!(written, "{name} against {}", other.name)))?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


fn second_59() -> u64 {
    MINUTE - 1
}


fn second_60() -> u64 {
    MINUTE
}


/// One round at a second of the clock.
fn round_at(rig: &Rig, monotonic: fn() -> u64) -> io::Result<()> {
    lane_round(&LaneEnv {
        monotonic,
        host: Some("pc-1".to_owned()),
        ..rig.env.clone()
    })
}


/// The name and the count of each refused source told so far.
fn told_sources(rig: &Rig) -> Result<Vec<(String, u64)>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(&rig.env.spool).or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Ok(String::new())
        } else {
            Err(error)
        }
    })?;
    text.lines()
        .filter(|line| line.contains("source_refused"))
        .map(|line| {
            let event: serde_json::Value = serde_json::from_str(line)?;
            let source = event.pointer("/ostyr/agent/source").ok_or("no source")?;
            let name = source.get("name").and_then(serde_json::Value::as_str).ok_or("no name")?;
            Ok((
                name.to_owned(),
                source.get("refused").and_then(serde_json::Value::as_u64).ok_or("no count")?,
            ))
        })
        .collect()
}


/// Refused batches of a lane that was filled before.
fn overfill(rig: &Rig, lane: &Lane, times: usize) -> TestResult {
    (0..times).try_for_each(|_| send_one(rig, lane, "no room").map(|written| assert!(!written)))?;
    Ok(())
}


#[test]
fn a_refused_source_is_told_by_its_name_once_a_minute_with_the_batches_since_its_last_line() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    crate::support::fill_lane(&rig.env.spool, &JOURNAL_LANE, lane_share(&JOURNAL_LANE, whole(&rig)))?;
    round_at(&rig, clock_zero)?;
    assert_eq!(told_sources(&rig)?, []);
    overfill(&rig, &JOURNAL_LANE, 1)?;
    round_at(&rig, clock_zero)?;
    assert_eq!(told_sources(&rig)?, [("journal".to_owned(), 1)]);
    overfill(&rig, &JOURNAL_LANE, LATE_REFUSALS)?;
    round_at(&rig, second_59)?;
    assert_eq!(told_sources(&rig)?.len(), 1);
    round_at(&rig, second_60)?;
    assert_eq!(
        told_sources(&rig)?,
        [("journal".to_owned(), 1), ("journal".to_owned(), LATE_REFUSALS as u64)]
    );
    round_at(&rig, second_60)?;
    assert_eq!(told_sources(&rig)?.len(), TWO);
    Ok(())
}


/// Exec and the two lanes of files.
const SILENT_LANES: usize = 3;


#[test]
fn each_source_is_told_by_its_own_name_and_exec_and_file_by_their_status_lines_only() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    LANES
        .iter()
        .try_for_each(|lane| crate::support::fill_lane(&rig.env.spool, lane, lane_share(lane, whole(&rig))))?;
    LANES.iter().try_for_each(|lane| overfill(&rig, lane, 1))?;
    round_at(&rig, clock_zero)?;
    let expected: Vec<(String, u64)> = SHARES.iter().skip(SILENT_LANES).map(|(name, _)| ((*name).to_owned(), 1)).collect();
    assert_eq!(told_sources(&rig)?, expected);
    Ok(())
}


#[test]
fn a_refused_line_keeps_its_count_for_the_next_one() -> TestResult {
    let rig = lane_rig_of(SMALL_WHOLE)?;
    fs::write(&rig.env.sending, vec![b'x'; usize::try_from(SMALL_WHOLE)?])?;
    crate::support::fill_lane(&rig.env.spool, &DOCKER_LANE, lane_share(&DOCKER_LANE, SMALL_WHOLE))?;
    overfill(&rig, &DOCKER_LANE, 1)?;
    round_at(&rig, clock_zero)?;
    assert!(!rig.env.spool.exists());
    overfill(&rig, &DOCKER_LANE, 1)?;
    let line = source_line(DOCKER_LANE.name, TWO as u64, &agent_linux::exec_events::now_text(), Some("pc-1"));
    let shorter = usize::try_from(SMALL_WHOLE)? - line.len() / TWO;
    fs::write(&rig.env.sending, vec![b'x'; shorter])?;
    round_at(&rig, clock_zero)?;
    assert_eq!(told_sources(&rig)?, []);
    fs::write(&rig.env.sending, vec![b'x'; usize::try_from(SMALL_WHOLE)? - line.len() - TWO * ONE_LINE])?;
    round_at(&rig, clock_zero)?;
    assert_eq!(told_sources(&rig)?, [("docker".to_owned(), TWO as u64)]);
    Ok(())
}


/// The length of the line changes with its time, so the free room is tried byte by byte around it.
#[test]
fn the_line_of_a_refused_source_never_takes_the_spool_over_the_whole_bound() -> TestResult {
    let length = source_line(DOCKER_LANE.name, 1, &agent_linux::exec_events::now_text(), None).len();
    let written = (length - ONE_LINE..length + ONE_LINE)
        .map(|free| {
            let rig = lane_rig_of(SMALL_WHOLE)?;
            let held = usize::try_from(SMALL_WHOLE)? - free;
            fs::write(&rig.env.sending, vec![b'x'; held])?;
            note_refused(&rig.env.lock, &rig.env.spool, &DOCKER_LANE)?;
            round_at(&rig, clock_zero)?;
            let told = fs::metadata(&rig.env.spool).map_or(0, |found| found.len());
            assert!(held as u64 + told <= SMALL_WHOLE, "{free} free, {told} written");
            Ok(told > 0)
        })
        .collect::<Result<Vec<bool>, Box<dyn std::error::Error>>>()?;
    assert_eq!((written.first(), written.last()), (Some(&false), Some(&true)));
    Ok(())
}


#[test]
fn a_line_that_cannot_be_written_is_logged_once_a_minute_and_keeps_its_count() -> TestResult {
    let rig = lane_rig()?;
    hold(&rig)?;
    crate::support::fill_lane(&rig.env.spool, &DOCKER_LANE, lane_share(&DOCKER_LANE, whole(&rig)))?;
    overfill(&rig, &DOCKER_LANE, 1)?;
    let elsewhere = rig.dir.path().join("elsewhere");
    fs::write(&elsewhere, "")?;
    symlink(&elsewhere, &rig.env.spool)?;
    let logs = captured_logs(|| {
        [clock_zero, clock_zero, second_59]
            .into_iter()
            .for_each(|clock| round_at(&rig, clock).unwrap_or_else(|error| tracing::error!(%error, "round failed")));
    })?;
    assert_eq!(logs.matches("source refused line not written").count(), 1, "{logs}");
    assert!(!logs.contains("round failed"), "{logs}");
    fs::remove_file(&rig.env.spool)?;
    round_at(&rig, second_60)?;
    assert_eq!(told_sources(&rig)?, [("docker".to_owned(), 1)]);
    assert_eq!(fs::read_to_string(&elsewhere)?, "");
    Ok(())
}


#[test]
fn the_line_of_a_refused_source_is_a_valid_event_that_says_refused() -> TestResult {
    let line = source_line(SURICATA_LANE.name, THREE as u64, "2026-12-25T10:00:00Z", Some("pc-1"));
    assert!(siem_ingest::parse::check_message(line.as_bytes(), LINE_LIMIT).is_ok());
    let event: serde_json::Value = serde_json::from_str(&line)?;
    let expected = serde_json::json!({
        "@timestamp": "2026-12-25T10:00:00Z",
        "ecs": {"version": core_audit::ecs::ECS_VERSION},
        "event": {"kind": "event", "category": ["host"], "type": ["info"], "dataset": "ostyr.agent.source", "action": "source_refused"},
        "host": {"name": "pc-1", "hostname": "pc-1"},
        "ostyr": {"agent": {"source": {"name": "suricata", "refused": THREE}}},
    });
    assert_eq!(event, expected);
    assert!(!line.contains("lost"));
    Ok(())
}


/// More of the journal than the channel takes, at every round.
fn many_long_lines(_spec: &JournalSpec, sink: &mut JournalSink<'_>) -> Result<JournalEnd, SourceError> {
    let cursor = "s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=5;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1".to_owned();
    let message = "m".repeat(LONG_MESSAGE);
    let line =
        format!("{{\"__CURSOR\":\"{cursor}\",\"__REALTIME_TIMESTAMP\":\"1797096084055697\",\"_TRANSPORT\":\"syslog\",\"MESSAGE\":\"{message}\"}}");
    let entry = JournalEntry {
        kept: line.into_bytes(),
        too_long: false,
        complete: true,
        cursor: Some(cursor),
    };
    (0..FLOOD_LINES).try_for_each(|_| sink(entry.clone()).map(|_| ()))?;
    Ok(JournalEnd::Exited(Some(0)))
}


#[test]
fn a_flood_of_the_journal_never_holds_back_the_segments_of_exec_and_file() -> TestResult {
    let rig = lane_rig_of(FLOODED_WHOLE)?;
    let journal = JournalEnv {
        run: many_long_lines,
        ..journal_env(&rig)?
    };
    let settings = JournalSettings {
        enabled: true,
        ..JournalSettings::default()
    };
    let cap = lane_share(&JOURNAL_LANE, FLOODED_WHOLE);
    let start = (String::new(), 0);
    let (sent, refused) = (0..FLOOD_ROUNDS).try_fold(start, |(mut taken, refused), round| {
        let counts = journal_round(&journal, &settings, cap, 1, false)?;
        assert!(send_one(&rig, &EXEC_LANE, &format!("exec {round}"))? && send_one(&rig, &FILE_LANE, &format!("file {round}"))?);
        lane_round(&rig.env)?;
        taken.push_str(&fs::read_to_string(&rig.env.spool)?);
        fs::remove_file(&rig.env.spool)?;
        Ok::<_, SourceError>((taken, refused + counts.spool_full))
    })?;
    assert!(refused > 0);
    let marked = |word: &str| sent.lines().filter(|line| line.starts_with(word)).count();
    assert!(
        marked("exec") >= FLOOD_ROUNDS - TWO && marked("file") >= FLOOD_ROUNDS - TWO,
        "{} {}",
        marked("exec"),
        marked("file")
    );
    Ok(())
}
