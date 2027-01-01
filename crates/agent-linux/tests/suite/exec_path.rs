use crate::types::TestResult;
use agent_linux::exec_events::{deliver, timestamp_text, Delivery, ExecSink, DATASET_EXEC, DATASET_STATUS};
use agent_linux::exec_path::{
    clean_path, cut_text, production_path_env, read_proc_link, read_program, system_boot_lead, PathEnv, MAX_PATH_TEXT_BYTES, NANOS_PER_TICK,
    START_TOLERANCE_TICKS,
};
use agent_linux::file_events::OwnProcess;
use agent_linux::kill::{MAX_STAT_BYTES, PATH_MAX};
use agent_linux::model::SourceSettings;
use agent_linux::spool::append_within;
use agent_linux::types::SpoolLock;
use arc_swap::ArcSwap;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, RecursionMisses};
use ebpf_probes::record::{ExecRecord, FilenameStatus};
use rustix::process::Pid;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use tempfile::{tempdir, TempDir};


const SECOND_NANOS: u64 = 1_000_000_000;


/// The tick of a record made one second after the boot.
const RECORD_TICK: u64 = 100;


const TICKS_AFTER: u64 = 3;


const SLEPT_TICKS: u64 = 500;


const ENVELOPE_LIMIT: usize = 1_048_576;


const FAR_FUTURE_NANOS: i128 = 400_000_000_000_000_000_000;


const OWN_PID: u32 = 1_000_000;


const TMP_X: i32 = 11;


const SCRIPT: i32 = 12;


const HOME_LINK: i32 = 13;


const HOME_U: i32 = 14;


const GONE: i32 = 15;


const REFUSED: i32 = 16;


const RAW_BYTES: i32 = 17;


const LONG_LINK: i32 = 18;


const OVER_LONG_LINK: i32 = 19;


const EMPTY_LINK: i32 = 20;


const ESCAPE_CODE: i32 = 21;


const CHANGED: i32 = 22;


const BORN_LATER: i32 = 23;


const BORN_AT_TOLERANCE: i32 = 24;


const BORN_PAST_TOLERANCE: i32 = 25;


const LONG_DIRECTORY: i32 = 26;


const BACKSLASH: i32 = 27;


const NO_DIRECTORY: i32 = 28;


const CUT_STAT: i32 = 29;


const ORDER: i32 = 30;


const ORDER_ABSOLUTE: i32 = 31;


const BAD_TIME: i32 = 32;


const FOREIGN: i32 = 33;


const RELATIVE_LINK: i32 = 34;


const LATE_FILTERED: i32 = 35;


const PROGRAM: i32 = 36;


const LATE_PROGRAM: i32 = 37;


const LONG_NAME: usize = 300;


/// Every read of the doubles in order, one file for each pid of this run.
static READS_DIR: LazyLock<Result<TempDir, String>> = LazyLock::new(|| tempdir().map_err(|error| error.to_string()));


fn reads_file(pid: i32) -> io::Result<PathBuf> {
    let dir = READS_DIR.as_ref().map_err(|reason| io::Error::other(reason.clone()))?;
    Ok(dir.path().join(pid.to_string()))
}


fn reads_of(pid: i32) -> io::Result<Vec<String>> {
    let path = reads_file(pid)?;
    let kept = if path.exists() { std::fs::read_to_string(path)? } else { String::new() };
    Ok(kept.lines().map(str::to_owned).collect())
}


/// Notes a read and tells how many reads of that name came before it.
fn note(pid: i32, name: &str) -> io::Result<usize> {
    let mut file = OpenOptions::new().create(true).append(true).open(reads_file(pid)?)?;
    let earlier = reads_of(pid)?.iter().filter(|known| *known == name).count();
    writeln!(file, "{name}")?;
    Ok(earlier)
}


fn stat_text(start: u64) -> Vec<u8> {
    format!("7 (a) b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {start} 0 0").into_bytes()
}


fn read_file(pid: Pid, name: &str, cap: usize) -> io::Result<Vec<u8>> {
    let number = pid.as_raw_nonzero().get();
    let earlier = note(number, name)?;
    match number {
        _ if name == "comm" => Ok(b"x\n".to_vec()),
        GONE => Err(io::Error::from(io::ErrorKind::NotFound)),
        CHANGED if earlier > 0 => Ok(stat_text(RECORD_TICK - 1)),
        BORN_LATER => Ok(stat_text(RECORD_TICK + TICKS_AFTER)),
        BORN_AT_TOLERANCE => Ok(stat_text(RECORD_TICK + START_TOLERANCE_TICKS)),
        BORN_PAST_TOLERANCE => Ok(stat_text(RECORD_TICK + START_TOLERANCE_TICKS + 1)),
        CUT_STAT => Ok([stat_text(RECORD_TICK), vec![b' '; cap]].concat()),
        _ => Ok(stat_text(RECORD_TICK)),
    }
}


fn long_directory() -> Vec<u8> {
    format!("/{}/../tmp", "d".repeat(LONG_NAME)).into_bytes()
}


fn read_link(pid: Pid, name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    let number = pid.as_raw_nonzero().get();
    note(number, name)?;
    match (number, name) {
        (SCRIPT, "exe") => Ok(b"/usr/bin/dash".to_vec()),
        (HOME_U | LONG_DIRECTORY | BACKSLASH, "exe") => Ok(b"/usr/bin/dash".to_vec()),
        (HOME_U, _) => Ok(b"/home/u".to_vec()),
        (REFUSED, _) => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        (RAW_BYTES, "exe") => Ok(b"/tmp/\xff\xfe".to_vec()),
        (LONG_LINK, "exe") => Ok([b"/".as_slice(), &vec![b'l'; PATH_MAX - 1]].concat()),
        (OVER_LONG_LINK, "exe") => Ok([b"/".as_slice(), &vec![b'l'; PATH_MAX]].concat()),
        (EMPTY_LINK, _) => Ok(Vec::new()),
        (RELATIVE_LINK, _) => Ok(b"tmp/x".to_vec()),
        (ESCAPE_CODE, "exe") => Ok(b"/tmp/\x1b[2J\"\n".to_vec()),
        (LONG_DIRECTORY, _) => Ok(long_directory()),
        (BACKSLASH, _) => Ok(b"/tmp/a\\b".to_vec()),
        (NO_DIRECTORY, "cwd") => Err(io::Error::from(io::ErrorKind::NotFound)),
        (_, "exe") => Ok(b"/tmp/x".to_vec()),
        _ => Ok(b"/tmp".to_vec()),
    }
}


fn no_lead() -> u64 {
    0
}


fn slept() -> u64 {
    SLEPT_TICKS * NANOS_PER_TICK
}


const DOUBLES: PathEnv = PathEnv {
    read_file,
    read_link,
    boot_lead: no_lead,
};


fn zero_offset() -> i128 {
    0
}


fn far_offset() -> i128 {
    FAR_FUTURE_NANOS
}


fn clock_zero() -> u64 {
    0
}


fn record(pid: i32, typed: &str) -> Result<ExecRecord, std::num::TryFromIntError> {
    Ok(ExecRecord {
        pid: u32::try_from(pid)?,
        ppid: 1,
        uid: 0,
        gid: 0,
        monotonic_ns: SECOND_NANOS,
        comm: "x".to_owned(),
        filename_status: FilenameStatus::Complete,
        filename_length: 0,
        filename: typed.to_owned(),
        cgroup_id: 0,
    })
}


struct Rig {
    dir: tempfile::TempDir,
    sink: ExecSink,
}


fn rig(paths: PathEnv) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let sink = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths,
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: dir.path().join("spool"),
        sending: dir.path().join("sending"),
        lock: SpoolLock::default(),
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        offset: zero_offset,
        monotonic: clock_zero,
        line_limit: ENVELOPE_LIMIT,
        host: None,
        own: OwnProcess {
            pid: OWN_PID,
            initial_namespace: true,
        },
    };
    Ok(Rig { dir, sink })
}


/// Delivers the records of one drain and gives their events, then the count of the status line.
fn delivered(held: &Rig, records: Vec<ExecRecord>) -> Result<(Vec<Value>, Value), Box<dyn std::error::Error>> {
    let drained = Drained {
        records,
        report: DrainReport {
            delivered: 0,
            refused: 0,
            first_refused_len: None,
            limited: 0,
            kernel_dropped: KernelDropped::Counted(0),
            recursion_misses: RecursionMisses::Counted(0),
            more_pending: false,
        },
    };
    deliver(&held.sink, Delivery::default(), &drained)?;
    let text = std::fs::read_to_string(held.dir.path().join("spool"))?;
    assert!(text
        .lines()
        .all(|line| siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok()));
    let events: Vec<Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let (starts, others): (Vec<Value>, Vec<Value>) = events
        .into_iter()
        .partition(|event| event.pointer("/event/dataset") == Some(&json!(DATASET_EXEC)));
    let unread = others
        .iter()
        .find(|event| event.pointer("/event/dataset") == Some(&json!(DATASET_STATUS)))
        .and_then(|event| event.pointer("/ostyr/exec_probe/path_unread"))
        .cloned()
        .ok_or("no status line with path_unread")?;
    Ok((starts, unread))
}


/// The `ostyr.exec` of one start by `pid`, null when absent, and whether the status line counts it.
fn told(pid: i32, typed: &str) -> Result<(Value, Value), Box<dyn std::error::Error>> {
    told_by(DOUBLES, record(pid, typed)?)
}


fn told_by(paths: PathEnv, start: ExecRecord) -> Result<(Value, Value), Box<dyn std::error::Error>> {
    let typed = start.filename.clone();
    let shown = matches!(start.filename_status, FilenameStatus::Complete | FilenameStatus::Cut);
    let (events, unread) = delivered(&rig(paths)?, vec![start])?;
    let event = events.first().ok_or("no exec event")?;
    assert_eq!(
        event.pointer("/process/executable").and_then(Value::as_str),
        shown.then_some(typed.as_str())
    );
    Ok((event.pointer("/ostyr/exec").cloned().unwrap_or(Value::Null), unread))
}


#[test]
fn a_relative_start_gives_its_real_path_once() -> TestResult {
    assert_eq!(told(TMP_X, "./x")?, (json!({"paths": ["/tmp/x"]}), json!(0)));
    assert_eq!(told(TMP_X, "../tmp/y")?, (json!({"paths": ["/tmp/x", "/tmp/y"]}), json!(0)));
    Ok(())
}


#[test]
fn a_script_gives_its_interpreter_and_its_own_path() -> TestResult {
    assert_eq!(told(SCRIPT, "./s.sh")?, (json!({"paths": ["/usr/bin/dash", "/tmp/s.sh"]}), json!(0)));
    Ok(())
}


#[test]
fn a_link_gives_its_target_beside_the_typed_name() -> TestResult {
    assert_eq!(told(HOME_LINK, "/home/m/link")?, (json!({"paths": ["/tmp/x"]}), json!(0)));
    Ok(())
}


#[test]
fn dots_and_empty_parts_go_away_as_text_and_never_above_the_root() -> TestResult {
    let typed = ["/usr/../tmp/x", "/../tmp/x", "/../../tmp/x", "/tmp/./x", "//tmp//x", "a/../../../tmp/x"];
    typed.iter().try_for_each(|name| {
        assert_eq!(told(HOME_U, name)?, (json!({"paths": ["/usr/bin/dash", "/tmp/x"]}), json!(0)), "{name}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(clean_path("/"), "/");
    assert_eq!(clean_path("/tmp/..x/...").as_str(), "/tmp/..x/...");
    Ok(())
}


#[test]
fn a_link_that_cannot_be_read_is_counted_and_never_told() -> TestResult {
    [GONE, REFUSED, EMPTY_LINK, RELATIVE_LINK, CUT_STAT].iter().try_for_each(|pid| {
        assert_eq!(told(*pid, "./x")?, (Value::Null, json!(1)), "{pid}");
        assert_eq!(told(*pid, "/tmp/x")?, (Value::Null, json!(1)), "{pid}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(told(OVER_LONG_LINK, "/x")?, (Value::Null, json!(1)));
    assert_eq!(told(NO_DIRECTORY, "./x")?, (json!({"paths": ["/tmp/x"]}), json!(1)));
    assert_eq!(told(NO_DIRECTORY, "/tmp/x")?, (json!({"paths": ["/tmp/x"]}), json!(0)));
    Ok(())
}


#[test]
fn the_typed_text_is_cleaned_even_when_its_process_is_gone() -> TestResult {
    assert_eq!(told(GONE, "/usr/../tmp/x")?, (json!({"paths": ["/tmp/x"]}), json!(1)));
    Ok(())
}


#[test]
fn a_link_is_escaped_and_bounded() -> TestResult {
    assert_eq!(told(RAW_BYTES, "/r")?, (json!({"paths": ["/tmp/\\xff\\xfe"]}), json!(0)));
    assert_eq!(told(ESCAPE_CODE, "/r")?, (json!({"paths": ["/tmp/\\x1b[2J\"\\x0a"]}), json!(0)));
    let kept = format!("/{}", "l".repeat(MAX_PATH_TEXT_BYTES - 1));
    assert_eq!(told(LONG_LINK, "/r")?, (json!({"paths": [kept], "paths_cut": 1}), json!(0)));
    Ok(())
}


#[test]
fn a_cut_never_leaves_half_an_escaped_byte() -> TestResult {
    let group = "\\x0a";
    let whole = format!("/{}", "b".repeat(MAX_PATH_TEXT_BYTES - group.len() - 1));
    let fits = format!("{whole}{group}");
    assert_eq!(cut_text(&fits), (fits.clone(), false));
    assert_eq!(cut_text(&format!("{fits}c")), (fits.clone(), true));
    let lone = format!("{whole}bbb\\");
    assert_eq!((lone.len(), cut_text(&lone)), (MAX_PATH_TEXT_BYTES, (lone.clone(), false)));
    let short = format!("{whole}b{group}");
    assert_eq!(cut_text(&short), (format!("{whole}b"), true));
    assert_eq!(
        cut_text(&format!("{group}{}", "b".repeat(MAX_PATH_TEXT_BYTES))).0.len(),
        MAX_PATH_TEXT_BYTES
    );
    Ok(())
}


#[test]
fn the_cut_comes_after_the_cleaning() -> TestResult {
    assert_eq!(told(LONG_DIRECTORY, "./x")?, (json!({"paths": ["/usr/bin/dash", "/tmp/x"]}), json!(0)));
    Ok(())
}


#[test]
fn a_backslash_is_escaped_once_on_both_sides() -> TestResult {
    assert_eq!(
        told(BACKSLASH, "./c\\x5cd")?,
        (json!({"paths": ["/usr/bin/dash", "/tmp/a\\x5cb/c\\x5cd"]}), json!(0))
    );
    Ok(())
}


#[test]
fn a_name_the_kernel_did_not_give_whole_is_not_joined() -> TestResult {
    let statuses = [FilenameStatus::Cut, FilenameStatus::ReadError, FilenameStatus::Unavailable];
    statuses.iter().try_for_each(|status| {
        let start = ExecRecord {
            filename_status: *status,
            ..record(SCRIPT, "./s")?
        };
        assert_eq!(told_by(DOUBLES, start)?, (json!({"paths": ["/usr/bin/dash"]}), json!(0)), "{status:?}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(told(SCRIPT, "")?, (json!({"paths": ["/usr/bin/dash"]}), json!(0)));
    Ok(())
}


#[test]
fn a_process_that_changes_between_the_two_reads_is_not_told() -> TestResult {
    assert_eq!(told(CHANGED, "./x")?, (Value::Null, json!(1)));
    Ok(())
}


#[test]
fn a_process_born_after_the_record_is_not_told() -> TestResult {
    assert_eq!(told(BORN_LATER, "./x")?, (Value::Null, json!(1)));
    assert_eq!(told(BORN_PAST_TOLERANCE, "./x")?, (Value::Null, json!(1)));
    assert_eq!(told(BORN_AT_TOLERANCE, "./x")?, (json!({"paths": ["/tmp/x"]}), json!(0)));
    Ok(())
}


#[test]
fn the_time_the_machine_slept_is_added_to_the_record() -> TestResult {
    let after_sleep = PathEnv { boot_lead: slept, ..DOUBLES };
    assert_eq!(
        told_by(after_sleep, record(BORN_LATER, "./x")?)?,
        (json!({"paths": ["/tmp/x"]}), json!(0))
    );
    Ok(())
}


#[test]
fn the_start_time_is_read_before_and_after_the_links() -> TestResult {
    told(ORDER, "./x")?;
    assert_eq!(reads_of(ORDER)?, ["stat", "exe", "cwd", "stat"]);
    told(ORDER_ABSOLUTE, "/tmp/x")?;
    assert_eq!(reads_of(ORDER_ABSOLUTE)?, ["stat", "exe", "stat"]);
    told(BORN_PAST_TOLERANCE, "/late")?;
    assert!(!reads_of(BORN_PAST_TOLERANCE)?.contains(&"exe".to_owned()));
    Ok(())
}


#[test]
fn the_name_and_the_file_of_a_program_are_read_between_two_reads_of_its_start_time() -> TestResult {
    let read = |pid: i32, moment: u64| -> Result<Option<(String, String)>, std::num::TryFromIntError> {
        Ok(read_program(&DOUBLES, u32::try_from(pid)?, moment, 0))
    };
    assert_eq!(read(PROGRAM, SECOND_NANOS)?, Some(("x".to_owned(), "/tmp/x".to_owned())));
    assert_eq!(reads_of(PROGRAM)?, ["stat", "comm", "exe", "stat"]);
    assert_eq!(read(LATE_PROGRAM, 0)?, None);
    assert_eq!(reads_of(LATE_PROGRAM)?, ["stat"]);
    Ok(())
}


#[test]
fn the_production_reads_name_the_program_of_this_test() -> TestResult {
    let env = production_path_env();
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let moment = now.tv_sec.unsigned_abs() * SECOND_NANOS + now.tv_nsec.unsigned_abs();
    let (name, file) = read_program(&env, std::process::id(), moment, (env.boot_lead)()).ok_or("not named")?;
    let kernel_name = std::fs::read_to_string("/proc/self/comm")?;
    assert_eq!(format!("{name}\n"), kernel_name);
    assert_eq!(Some(file.as_str()), std::env::current_exe()?.to_str());
    Ok(())
}


#[test]
fn a_record_refused_for_its_time_costs_no_read() -> TestResult {
    let mut held = rig(DOUBLES)?;
    held.sink.offset = far_offset;
    deliver(
        &held.sink,
        Delivery::default(),
        &Drained {
            records: vec![record(BAD_TIME, "./x")?],
            report: DrainReport {
                delivered: 1,
                refused: 0,
                first_refused_len: None,
                limited: 0,
                kernel_dropped: KernelDropped::Counted(0),
                recursion_misses: RecursionMisses::Counted(0),
                more_pending: false,
            },
        },
    )?;
    assert_eq!(timestamp_text(FAR_FUTURE_NANOS, SECOND_NANOS), None);
    assert!(reads_of(BAD_TIME)?.is_empty());
    told(LATE_FILTERED, "./x")?;
    assert!(!reads_of(LATE_FILTERED)?.is_empty());
    Ok(())
}


#[test]
fn a_pid_of_another_namespace_is_never_read() -> TestResult {
    let mut held = rig(DOUBLES)?;
    held.sink.own.initial_namespace = false;
    let (events, unread) = delivered(&held, vec![record(FOREIGN, "./x")?])?;
    assert_eq!((events.first().and_then(|event| event.pointer("/ostyr")), unread), (None, json!(1)));
    assert!(reads_of(FOREIGN)?.is_empty());
    Ok(())
}


#[test]
fn each_record_of_a_drain_keeps_its_own_paths() -> TestResult {
    let (events, unread) = delivered(
        &rig(DOUBLES)?,
        vec![
            record(GONE, "./a")?,
            record(SCRIPT, "./b")?,
            record(REFUSED, "./c")?,
            record(TMP_X, "./x")?,
        ],
    )?;
    let paths: Vec<Option<&Value>> = events.iter().map(|event| event.pointer("/ostyr/exec/paths")).collect();
    assert_eq!(paths, [None, Some(&json!(["/usr/bin/dash", "/tmp/b"])), None, Some(&json!(["/tmp/x"]))]);
    assert_eq!(unread, json!([GONE, REFUSED].len()));
    Ok(())
}


#[test]
fn the_production_reads_answer_for_this_process() -> TestResult {
    let env = production_path_env();
    let own = rustix::process::getpid();
    let exe = std::env::current_exe()?;
    assert_eq!((env.read_link)(own, "exe", PATH_MAX)?, exe.as_os_str().as_encoded_bytes());
    assert_eq!((env.read_link)(own, "exe", 1)?.len(), [0, 1].len());
    assert_eq!(
        read_proc_link(own, "cwd", PATH_MAX)?,
        std::env::current_dir()?.as_os_str().as_encoded_bytes()
    );
    assert_eq!(
        read_proc_link(own, "stat", PATH_MAX).map_err(|error| error.kind()),
        Err(io::ErrorKind::InvalidInput)
    );
    assert!((env.read_file)(own, "stat", MAX_STAT_BYTES)?.starts_with(own.as_raw_nonzero().to_string().as_bytes()));
    Ok(())
}


/// The boot lead against the two numbers the kernel prints: the uptime counts the sleep, the monotonic clock does not.
#[test]
fn the_production_lead_is_the_boot_clock_minus_the_monotonic_one() -> TestResult {
    let monotonic = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let uptime = std::fs::read_to_string("/proc/uptime")?;
    let seconds: u64 = uptime.split('.').next().ok_or("no uptime")?.parse()?;
    let after = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let lead = system_boot_lead() / SECOND_NANOS;
    assert!(lead + monotonic.tv_sec.unsigned_abs() <= seconds + 1);
    assert!(lead + after.tv_sec.unsigned_abs() + 1 >= seconds);
    Ok(())
}


const SLEPT_CHILD: &str = "AGENT_LINUX_EXEC_PATH_SLEPT_CHILD";


const SLEPT_TEST: &str = "exec_path::a_machine_that_slept_an_hour_has_a_lead_of_an_hour";


const HOUR_SECONDS: &str = "3600";


/// Its own program runs again where the boot clock is an hour ahead, as after a sleep; `timeout` ends one that hangs.
#[test]
fn a_machine_that_slept_an_hour_has_a_lead_of_an_hour() -> TestResult {
    if std::env::var_os(SLEPT_CHILD).is_some() {
        let elapsed = u64::from_str(HOUR_SECONDS)?;
        assert!(system_boot_lead() / SECOND_NANOS >= elapsed.saturating_sub(1));
    } else {
        let ended = Command::new("/usr/bin/timeout")
            .args([
                "-k",
                "5",
                "60",
                "/usr/bin/unshare",
                "--user",
                "--map-root-user",
                "--time",
                "--boottime",
                HOUR_SECONDS,
            ])
            .arg(std::env::current_exe()?)
            .args([SLEPT_TEST, "--exact", "--test-threads=1"])
            .env(SLEPT_CHILD, "1")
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


#[test]
fn a_batch_the_lane_refuses_still_counts_what_was_unread() -> TestResult {
    let held = rig(DOUBLES)?;
    held.sink.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: 1,
        ..SourceSettings::default()
    }));
    let drained = Drained {
        records: vec![record(GONE, "./x")?],
        report: DrainReport {
            delivered: 1,
            refused: 0,
            first_refused_len: None,
            limited: 0,
            kernel_dropped: KernelDropped::Counted(0),
            recursion_misses: RecursionMisses::Counted(0),
            more_pending: false,
        },
    };
    let first = deliver(&held.sink, Delivery::default(), &drained)?;
    assert_eq!((first.losses.path_unread, first.losses.spool_full), (1, 1));
    let second = deliver(&held.sink, first, &drained)?;
    assert_eq!(second.losses.path_unread, 1 + 1);
    assert!(append_within(
        &held.sink.lock,
        &held.sink.spool,
        &held.sink.sending,
        u64::MAX,
        &["{}".to_owned()]
    )?);
    Ok(())
}
