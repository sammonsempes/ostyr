use crate::types;
use agent_windows::metrics::{
    accept_host_name, busy_ratio, computer_name, host_name_of, metrics_line, mount_stat, per_mount, read_sample, stat_mounts, MetricsHooks,
    MountStat, MAX_HOST_NAME_BYTES,
};
use agent_windows::metrics_round::{run_metrics_step, spool_metrics};
use agent_windows::metrics_system::production_metrics;
use agent_windows::model::{PollEnv, MAX_EVENTS_PER_POLL, WEVTUTIL_PATH};
use agent_windows::round::{DefenderStep, RoundState};
use agent_windows::settings::{MetricsSettings, Settings, MAX_MOUNTS, MIN_SPOOL_BYTES};
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::LazyLock;
use sys_windows::host_metrics::{CpuTimes, DiskSpace, MemoryStatus, DRIVE_FIXED};
use types::TestResult;


const LINUX_TOP_KEYS: [&str; 5] = ["event", "host", "metrics", "metrics_omitted", "metrics_failed"];


const LINUX_HOST_KEYS: [&str; 4] = ["boot_id", "name", "hostname", "os"];


const LINUX_OS_KEYS: [&str; 4] = ["type", "platform", "name", "version"];


const LINUX_EVENT_KEYS: [&str; 4] = ["kind", "category", "type", "dataset"];


const LINUX_METRIC_NAMES: [&str; 13] = [
    "system.cpu.utilization",
    "system.memory.limit",
    "system.memory.available",
    "system.paging.limit",
    "system.paging.free",
    "system.cpu.load_average.1m",
    "system.cpu.load_average.5m",
    "system.cpu.load_average.15m",
    "system.oom_kills",
    "system.uptime",
    "system.filesystem.limit",
    "system.filesystem.free",
    "system.unused",
];


const NO_WINDOWS_COUNTERPART: [&str; 5] = [
    "system.cpu.load_average.1m",
    "system.cpu.load_average.5m",
    "system.cpu.load_average.15m",
    "system.oom_kills",
    "system.unused",
];


const REMOTE_DRIVE: u32 = 4;


const GIB: u64 = 1_073_741_824;


const LINE_LIMIT: usize = 524_288;


const LOCK_ATTEMPTS: u32 = 10;


const POLL: u64 = 10;


const HALF: f64 = 0.5;


const NONE_BUSY: f64 = 0.0;


const RAM: u64 = 8 * GIB;


const RAM_FREE: u64 = 3 * GIB;


const PAGE: u64 = 12 * GIB;


const PAGE_FREE: u64 = 5 * GIB;


const PAGING_LIMIT: u64 = PAGE - RAM;


const PAGING_FREE: u64 = PAGE_FREE - RAM_FREE;


const DISK: u64 = 500 * GIB;


const DISK_FREE: u64 = 120 * GIB;


const UPTIME_MS: u64 = 90_500;


const UPTIME_SECONDS: u64 = 90;


const ZERO: CpuTimes = CpuTimes { idle: 0, kernel: 0, user: 0 };


const SAMPLE: CpuTimes = CpuTimes {
    idle: 100,
    kernel: 150,
    user: 50,
};


const BASE: CpuTimes = CpuTimes {
    idle: 100,
    kernel: 300,
    user: 100,
};


const IDLE_BACK: CpuTimes = CpuTimes {
    idle: 99,
    kernel: 400,
    user: 150,
};


const KERNEL_BACK: CpuTimes = CpuTimes {
    idle: 150,
    kernel: 299,
    user: 150,
};


const USER_BACK: CpuTimes = CpuTimes {
    idle: 150,
    kernel: 400,
    user: 99,
};


const IDLE_ONLY: CpuTimes = CpuTimes {
    idle: 200,
    kernel: 400,
    user: 100,
};


const WRAPPED: CpuTimes = CpuTimes {
    idle: 0,
    kernel: u64::MAX,
    user: 0,
};


const TWO: u64 = 2;


const THREE: u64 = 3;


const SEVEN: usize = 7;


const HALF_MINUTE: u64 = 30;


#[cfg(unix)]
const BAD_BYTES: [u8; 2] = [0xff, 0xfe];


const THREE_LINES: usize = 3;


const FOUR_LINES: usize = 4;


const TINY_LIMIT: usize = 10;


const TIGHT_SPOOL: u64 = 2;


fn memory() -> MemoryStatus {
    MemoryStatus {
        total_physical: RAM,
        available_physical: RAM_FREE,
        total_page_file: PAGE,
        available_page_file: PAGE_FREE,
    }
}


fn cpu_ok() -> io::Result<CpuTimes> {
    Ok(SAMPLE)
}


fn cpu_down() -> io::Result<CpuTimes> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn memory_ok() -> io::Result<MemoryStatus> {
    Ok(memory())
}


fn memory_down() -> io::Result<MemoryStatus> {
    Err(io::Error::from(io::ErrorKind::Other))
}


fn uptime() -> u64 {
    UPTIME_MS
}


fn type_by_letter(root: &str) -> io::Result<u32> {
    match root {
        r"C:\" | r"E:\" => Ok(DRIVE_FIXED),
        r"D:\" => Ok(REMOTE_DRIVE),
        _ => Err(io::Error::from(io::ErrorKind::NotFound)),
    }
}


fn disk_by_letter(root: &str) -> io::Result<DiskSpace> {
    match root {
        r"C:\" | r"D:\" => Ok(DiskSpace {
            total_bytes: DISK,
            free_bytes: DISK_FREE,
        }),
        _ => Err(io::Error::from(io::ErrorKind::NotFound)),
    }
}


fn name() -> Option<String> {
    Some("PC-02".to_owned())
}


fn hooks() -> MetricsHooks {
    MetricsHooks {
        cpu: cpu_ok,
        memory: memory_ok,
        uptime_milliseconds: uptime,
        drive_type: type_by_letter,
        disk_space: disk_by_letter,
        computer_name: name,
    }
}


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn logging() -> tracing::subscriber::DefaultGuard {
    LazyLock::force(&ANCHOR);
    tracing::subscriber::set_default(tracing_subscriber::fmt().with_writer(io::sink).finish())
}


fn settings(mounts: &[&str]) -> MetricsSettings {
    MetricsSettings {
        mounts: mounts.iter().map(|mount| (*mount).to_owned()).collect(),
        ..MetricsSettings::default()
    }
}


fn parsed(line: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str(line)
}


fn keys_of(value: &Value) -> BTreeSet<String> {
    value.as_object().map_or_else(BTreeSet::new, |map| map.keys().cloned().collect())
}


fn strings(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|found| (*found).to_owned()).collect()
}


#[test]
fn a_normal_sample_carries_every_value() -> TestResult {
    let sample = read_sample(&hooks(), &settings(&["c"]));
    let line = parsed(&metrics_line(&sample, Some("PC-02"), busy_ratio(Some(ZERO), sample.cpu)))?;
    let values = line.pointer("/metrics").ok_or("no metrics")?;
    assert_eq!(values.pointer("/system.cpu.utilization").and_then(Value::as_f64), Some(HALF));
    assert_eq!(values.pointer("/system.memory.limit").and_then(Value::as_u64), Some(RAM));
    assert_eq!(values.pointer("/system.memory.available").and_then(Value::as_u64), Some(RAM_FREE));
    assert_eq!(values.pointer("/system.paging.limit").and_then(Value::as_u64), Some(PAGING_LIMIT));
    assert_eq!(values.pointer("/system.paging.free").and_then(Value::as_u64), Some(PAGING_FREE));
    assert_eq!(values.pointer("/system.uptime").and_then(Value::as_u64), Some(UPTIME_SECONDS));
    assert_eq!(
        values.pointer("/system.filesystem.limit/0/mountpoint").and_then(Value::as_str),
        Some(r"C:\")
    );
    assert_eq!(values.pointer("/system.filesystem.limit/0/value").and_then(Value::as_u64), Some(DISK));
    assert_eq!(values.pointer("/system.filesystem.free/0/value").and_then(Value::as_u64), Some(DISK_FREE));
    assert_eq!(line.pointer("/host/name").and_then(Value::as_str), Some("PC-02"));
    assert_eq!(line.pointer("/host/os/type").and_then(Value::as_str), Some("windows"));
    assert_eq!(line.pointer("/event/dataset").and_then(Value::as_str), Some("ostyr.host_metrics"));
    assert_eq!(line.pointer("/metrics_failed").and_then(Value::as_u64), Some(0));
    assert_eq!(line.pointer("/metrics_omitted").and_then(Value::as_u64), Some(0));
    Ok(())
}


#[test]
fn memory_available_and_limit_are_not_swapped() -> TestResult {
    let sample = read_sample(&hooks(), &settings(&["c"]));
    let memory = sample.memory.ok_or("no memory")?;
    assert!(memory.total_physical > memory.available_physical);
    let line = parsed(&metrics_line(&sample, None, None))?;
    let limit = line.pointer("/metrics/system.memory.limit").and_then(Value::as_u64).ok_or("limit")?;
    let available = line
        .pointer("/metrics/system.memory.available")
        .and_then(Value::as_u64)
        .ok_or("available")?;
    assert!(limit > available);
    Ok(())
}


#[test]
fn a_failed_reader_is_an_absent_key_never_zero() -> TestResult {
    let _log = logging();
    let broken = MetricsHooks {
        cpu: cpu_down,
        memory: memory_down,
        ..hooks()
    };
    let sample = read_sample(&broken, &settings(&["c"]));
    assert!(sample.cpu.is_none() && sample.memory.is_none());
    let line = parsed(&metrics_line(&sample, None, busy_ratio(Some(ZERO), sample.cpu)))?;
    let present = keys_of(line.pointer("/metrics").ok_or("no metrics")?);
    assert_eq!(present, strings(&["system.uptime", "system.filesystem.limit", "system.filesystem.free"]));
    assert!(line.pointer("/host/name").is_none() && line.pointer("/host/hostname").is_none());
    Ok(())
}


#[test]
fn the_first_cpu_sample_is_absent_and_the_next_present() -> TestResult {
    assert_eq!(busy_ratio(None, Some(SAMPLE)), None);
    assert_eq!(busy_ratio(Some(SAMPLE), None), None);
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let spool = directory.path().join("spool");
    let mut seen = SeenIds::new();
    let state = directory.path().to_path_buf();
    let mut runner = idle_runner;
    let mut env = env_of(&state, &spool, &mut runner, &mut seen);
    let (mut previous, mut blocked) = (None, false);
    assert_eq!(
        spool_metrics(&mut env, &hooks(), &settings(&["c"]), &mut previous, &mut blocked)?,
        DefenderStep::Appended
    );
    assert_eq!(previous, Some(SAMPLE));
    previous = Some(ZERO);
    assert_eq!(
        spool_metrics(&mut env, &hooks(), &settings(&["c"]), &mut previous, &mut blocked)?,
        DefenderStep::Appended
    );
    let text = fs::read_to_string(&spool)?;
    let mut lines = text.lines();
    let first = parsed(lines.next().ok_or("no first line")?)?;
    let second = parsed(lines.next().ok_or("no second line")?)?;
    assert!(first.pointer("/metrics/system.cpu.utilization").is_none());
    assert_eq!(second.pointer("/metrics/system.cpu.utilization").and_then(Value::as_f64), Some(HALF));
    Ok(())
}


#[test]
fn a_counter_that_goes_backwards_or_stands_still_gives_no_ratio() -> TestResult {
    assert_eq!(busy_ratio(Some(BASE), Some(IDLE_BACK)), None);
    assert_eq!(busy_ratio(Some(BASE), Some(KERNEL_BACK)), None);
    assert_eq!(busy_ratio(Some(BASE), Some(USER_BACK)), None);
    assert_eq!(busy_ratio(Some(BASE), Some(BASE)), None);
    assert_eq!(busy_ratio(Some(WRAPPED), Some(ZERO)), None);
    assert_eq!(busy_ratio(Some(BASE), Some(IDLE_ONLY)), Some(NONE_BUSY));
    Ok(())
}


#[test]
fn a_drive_that_is_not_fixed_is_counted_failed_and_never_measured() -> TestResult {
    let _log = logging();
    let (mounts, omitted, failed) = stat_mounts(&hooks(), &['c', 'd', 'e', 'z']);
    assert_eq!(
        mounts,
        vec![MountStat {
            mount: r"C:\".to_owned(),
            total_bytes: DISK,
            free_bytes: DISK_FREE
        }]
    );
    assert_eq!((omitted, failed), (0, THREE));
    assert!(mount_stat(&hooks(), 'd').is_none());
    assert!(mount_stat(&hooks(), '1').is_none());
    Ok(())
}


#[test]
fn a_drive_that_vanishes_leaves_the_others_and_a_count() -> TestResult {
    let _log = logging();
    let sample = read_sample(&hooks(), &settings(&["e", "c"]));
    assert_eq!(sample.mounts.len(), 1);
    assert_eq!(sample.failed, 1);
    let line = parsed(&metrics_line(&sample, None, None))?;
    assert_eq!(line.pointer("/metrics_failed").and_then(Value::as_u64), Some(1));
    let none = read_sample(&hooks(), &settings(&["e"]));
    let bare = parsed(&metrics_line(&none, None, None))?;
    assert!(bare.pointer("/metrics/system.filesystem.limit").is_none());
    assert!(per_mount(&none.mounts, |mount| mount.total_bytes).is_none());
    Ok(())
}


#[test]
fn only_max_mounts_drives_are_asked_and_the_rest_counted() -> TestResult {
    let many: Vec<char> = ('a'..='z').chain(['a', 'b']).collect();
    let (_, omitted, failed) = stat_mounts(&hooks(), &many);
    assert_eq!(omitted, TWO);
    assert_eq!(failed, u64::try_from(MAX_MOUNTS)? - 1);
    Ok(())
}


#[test]
fn the_event_keys_equal_the_linux_ones() -> TestResult {
    let sample = read_sample(&hooks(), &settings(&["c"]));
    let line = parsed(&metrics_line(&sample, Some("PC-02"), busy_ratio(Some(ZERO), sample.cpu)))?;
    assert_eq!(keys_of(&line), strings(&LINUX_TOP_KEYS));
    assert_eq!(keys_of(line.pointer("/event").ok_or("event")?), strings(&LINUX_EVENT_KEYS));
    let host = keys_of(line.pointer("/host").ok_or("host")?);
    assert!(host.is_subset(&strings(&LINUX_HOST_KEYS)));
    assert!(keys_of(line.pointer("/host/os").ok_or("os")?).is_subset(&strings(&LINUX_OS_KEYS)));
    let windows = keys_of(line.pointer("/metrics").ok_or("metrics")?);
    let expected: BTreeSet<String> = strings(&LINUX_METRIC_NAMES)
        .difference(&strings(&NO_WINDOWS_COUNTERPART))
        .cloned()
        .collect();
    assert_eq!(windows, expected);
    assert_eq!(line.pointer("/event/kind").and_then(Value::as_str), Some("metric"));
    assert_eq!(line.pointer("/event/category"), Some(&serde_json::json!(["host"])));
    assert_eq!(line.pointer("/event/type"), Some(&serde_json::json!(["info"])));
    Ok(())
}


#[test]
fn a_host_name_is_a_plain_label() -> TestResult {
    let _log = logging();
    assert_eq!(accept_host_name("PC-02.corp".to_owned()), Some("PC-02.corp".to_owned()));
    let long = "a".repeat(MAX_HOST_NAME_BYTES);
    assert_eq!(accept_host_name(long.clone()), Some(long));
    for bad in ["", "-x", ".x", "a b", "a;b", "é"] {
        assert_eq!(accept_host_name(bad.to_owned()), None, "{bad:?}");
    }
    assert_eq!(accept_host_name("a".repeat(MAX_HOST_NAME_BYTES + 1)), None);
    assert_eq!(host_name_of(None), None);
    assert_eq!(host_name_of(Some(OsString::from("PC-02"))), Some("PC-02".to_owned()));
    assert_eq!(computer_name(), host_name_of(std::env::var_os("COMPUTERNAME")));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_host_name_that_is_not_text_is_refused() -> TestResult {
    use std::os::unix::ffi::OsStringExt;
    assert_eq!(host_name_of(Some(OsString::from_vec(BAD_BYTES.to_vec()))), None);
    Ok(())
}


fn env_of<'a>(state: &'a PathBuf, spool: &'a std::path::Path, run: agent_windows::types::Runner<'a>, seen: &'a mut SeenIds) -> PollEnv<'a> {
    PollEnv {
        run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: state,
        spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: 1,
        deadline_seconds: 1,
        max_spool_bytes: MIN_SPOOL_BYTES,
        max_batch: MAX_EVENTS_PER_POLL,
        seen,
    }
}


fn idle_runner(
    _: &agent_windows::model::RunRequest<'_>,
    _: &mut dyn FnMut(&[u8]),
) -> Result<agent_windows::model::RunEnd, agent_windows::error::RunError> {
    Ok(agent_windows::model::RunEnd::Done)
}


#[test]
fn a_step_runs_when_due_waits_otherwise_and_forgets_when_disabled() -> TestResult {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let spool = directory.path().join("spool");
    let state = directory.path().to_path_buf();
    let mut seen = SeenIds::new();
    let mut runner = idle_runner;
    let mut env = env_of(&state, &spool, &mut runner, &mut seen);
    let mut round = RoundState {
        metrics: Some(hooks()),
        ..RoundState::default()
    };
    let snapshot = Settings {
        poll_interval_seconds: POLL,
        metrics: MetricsSettings {
            interval_seconds: HALF_MINUTE,
            ..MetricsSettings::default()
        },
        ..Settings::default()
    };
    let ran: Vec<bool> = (0..SEVEN)
        .map(|_| run_metrics_step(&mut env, &mut round, &snapshot))
        .collect::<Result<_, _>>()?;
    assert_eq!(ran, vec![true, false, false, true, false, false, true]);
    assert_eq!(fs::read_to_string(&spool)?.lines().count(), THREE_LINES);
    let off = Settings {
        metrics: MetricsSettings {
            enabled: false,
            ..snapshot.metrics.clone()
        },
        ..snapshot.clone()
    };
    assert!(!run_metrics_step(&mut env, &mut round, &off)?);
    assert!(round.metrics_waited.is_none() && round.metrics_cpu.is_none());
    assert!(run_metrics_step(&mut env, &mut round, &snapshot)?);
    assert_eq!(fs::read_to_string(&spool)?.lines().count(), FOUR_LINES);
    let mut unwired = RoundState::default();
    assert!(!run_metrics_step(&mut env, &mut unwired, &snapshot)?);
    Ok(())
}


#[test]
fn a_full_spool_reads_nothing_and_a_refused_line_is_not_appended() -> TestResult {
    let _log = logging();
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let spool = directory.path().join("spool");
    let state = directory.path().to_path_buf();
    let mut seen = SeenIds::new();
    let mut runner = idle_runner;
    let mut env = env_of(&state, &spool, &mut runner, &mut seen);
    fs::write(&spool, vec![b'x'; usize::try_from(MIN_SPOOL_BYTES)?])?;
    let (mut previous, mut blocked) = (None, false);
    assert_eq!(
        spool_metrics(&mut env, &hooks(), &settings(&["c"]), &mut previous, &mut blocked)?,
        DefenderStep::NoRoom
    );
    assert!(blocked && previous.is_none());
    assert_eq!(
        spool_metrics(&mut env, &hooks(), &settings(&["c"]), &mut previous, &mut blocked)?,
        DefenderStep::NoRoom
    );
    assert!(blocked);
    let mut round = RoundState {
        metrics: Some(hooks()),
        ..RoundState::default()
    };
    assert!(!run_metrics_step(&mut env, &mut round, &Settings::default())?);
    assert!(round.metrics_waited.is_none());
    fs::remove_file(&spool)?;
    env.line_limit = TINY_LIMIT;
    blocked = false;
    assert_eq!(
        spool_metrics(&mut env, &hooks(), &settings(&["c"]), &mut previous, &mut blocked)?,
        DefenderStep::Refused
    );
    assert!(blocked && !spool.exists());
    assert_eq!(
        spool_metrics(&mut env, &hooks(), &settings(&["c"]), &mut previous, &mut blocked)?,
        DefenderStep::Refused
    );
    assert!(blocked && !spool.exists());
    env.line_limit = LINE_LIMIT;
    fs::write(&spool, b"x")?;
    env.max_spool_bytes = TIGHT_SPOOL;
    blocked = false;
    assert_eq!(
        spool_metrics(&mut env, &hooks(), &settings(&["c"]), &mut previous, &mut blocked)?,
        DefenderStep::Refused
    );
    assert_eq!(fs::read(&spool)?, b"x");
    Ok(())
}


#[cfg(not(windows))]
#[test]
fn no_production_readers_exist_off_windows() -> TestResult {
    assert!(production_metrics().is_none());
    Ok(())
}


#[cfg(windows)]
#[test]
fn the_production_readers_answer_on_windows() -> TestResult {
    let wired = production_metrics().ok_or("no hooks")?;
    let sample = read_sample(&wired, &settings(&["c"]));
    assert!(sample.cpu.is_some());
    assert!(sample
        .memory
        .is_some_and(|found| found.total_physical >= found.available_physical && found.total_physical > 0));
    assert!(sample.uptime_seconds < u64::MAX);
    assert_eq!(sample.mounts.len() + usize::try_from(sample.failed)?, 1);
    let remote = read_sample(&wired, &settings(&["q"]));
    assert!(remote.mounts.is_empty());
    Ok(())
}


#[test]
fn the_production_rounds_start_with_the_metrics_hooks_of_the_platform() -> TestResult {
    let round = agent_windows::serve::production_round();
    assert!(round.winget.is_some());
    assert_eq!(round.metrics.is_some(), cfg!(windows));
    let source = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/serve.rs"))?;
    assert!(source.contains("let mut round = production_round();"));
    Ok(())
}


#[test]
fn an_unreadable_spool_is_an_error_not_a_skipped_round() -> TestResult {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let spool = directory.path().join("spool");
    fs::create_dir(&spool)?;
    let state = directory.path().to_path_buf();
    let mut seen = SeenIds::new();
    let mut runner = idle_runner;
    let mut env = env_of(&state, &spool, &mut runner, &mut seen);
    let (mut previous, mut blocked) = (None, false);
    assert!(spool_metrics(&mut env, &hooks(), &settings(&["c"]), &mut previous, &mut blocked).is_err());
    assert!(previous.is_none());
    let mut round = RoundState {
        metrics: Some(hooks()),
        ..RoundState::default()
    };
    assert!(run_metrics_step(&mut env, &mut round, &Settings::default()).is_err());
    Ok(())
}
