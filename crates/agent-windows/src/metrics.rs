//! Host metrics: one ECS line per round with the Linux agent's event shape (`crates/agent-linux/src/metrics.rs` `metrics_line`).

use crate::settings::{mount_letters, MetricsSettings, MAX_MOUNTS};
use serde_json::{json, Map, Value};
use std::ffi::OsString;
use std::io;
use sys_windows::host_metrics::{cpu_busy_ratio, drive_root, is_fixed_drive, uptime_seconds, CpuTimes, DiskSpace, MemoryStatus};
use tracing::warn;


pub const DATASET_HOST_METRICS: &str = "ostyr.host_metrics";


pub const MAX_HOST_NAME_BYTES: usize = 64;


pub const COMPUTER_NAME_VARIABLE: &str = "COMPUTERNAME";


/// The readers a round samples through; production wires `sys-windows`, tests wire doubles.
#[derive(Debug, Clone, Copy)]
pub struct MetricsHooks {
    pub cpu: fn() -> io::Result<CpuTimes>,
    pub memory: fn() -> io::Result<MemoryStatus>,
    pub uptime_milliseconds: fn() -> u64,
    pub drive_type: fn(&str) -> io::Result<u32>,
    pub disk_space: fn(&str) -> io::Result<DiskSpace>,
    pub computer_name: fn() -> Option<String>,
}


/// One fixed drive that answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountStat {
    pub mount: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}


/// One sample: a reader that failed is `None`, a drive that did not answer is counted in `failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSample {
    pub cpu: Option<CpuTimes>,
    pub memory: Option<MemoryStatus>,
    pub uptime_seconds: u64,
    pub mounts: Vec<MountStat>,
    pub omitted: u64,
    pub failed: u64,
}


/// A fixed drive's space; `None` for a drive that is not fixed, whose type cannot be read or whose space cannot be read. The space is never asked of any other drive.
pub fn mount_stat(hooks: &MetricsHooks, letter: char) -> Option<MountStat> {
    let root = drive_root(letter)?;
    let kind = (hooks.drive_type)(&root)
        .inspect_err(|error| warn!(kind = ?error.kind(), "drive type unreadable"))
        .ok()?;
    if is_fixed_drive(kind) {
        (hooks.disk_space)(&root)
            .inspect_err(|error| warn!(kind = ?error.kind(), "drive space unreadable"))
            .ok()
            .map(|space| MountStat {
                mount: root,
                total_bytes: space.total_bytes,
                free_bytes: space.free_bytes,
            })
    } else {
        warn!("drive is not a fixed disk, not measured");
        None
    }
}


/// At most `MAX_MOUNTS` drives are asked, the rest counted in `omitted`, a drive that did not answer in `failed`.
pub fn stat_mounts(hooks: &MetricsHooks, letters: &[char]) -> (Vec<MountStat>, u64, u64) {
    let outcomes: Vec<Option<MountStat>> = letters.iter().take(MAX_MOUNTS).map(|letter| mount_stat(hooks, *letter)).collect();
    let failed = outcomes.iter().filter(|outcome| outcome.is_none()).count() as u64;
    let omitted = letters.len().saturating_sub(MAX_MOUNTS) as u64;
    (outcomes.into_iter().flatten().collect(), omitted, failed)
}


/// Every reader once.
pub fn read_sample(hooks: &MetricsHooks, settings: &MetricsSettings) -> HostSample {
    let (mounts, omitted, failed) = stat_mounts(hooks, &mount_letters(settings));
    HostSample {
        cpu: (hooks.cpu)()
            .inspect_err(|error| warn!(kind = ?error.kind(), "cpu times unreadable"))
            .ok(),
        memory: (hooks.memory)()
            .inspect_err(|error| warn!(kind = ?error.kind(), "memory status unreadable"))
            .ok(),
        uptime_seconds: uptime_seconds((hooks.uptime_milliseconds)()),
        mounts,
        omitted,
        failed,
    }
}


/// The busy ratio between two readings; absent on the first sample, when either read failed, when a counter went backwards or when no time passed.
pub fn busy_ratio(previous: Option<CpuTimes>, current: Option<CpuTimes>) -> Option<f64> {
    previous.zip(current).and_then(|(before, after)| cpu_busy_ratio(&before, &after))
}


/// One value per mount, each with its `mountpoint`; absent when no mount answered.
pub fn per_mount(mounts: &[MountStat], value: fn(&MountStat) -> u64) -> Option<Value> {
    (!mounts.is_empty()).then(|| {
        Value::Array(
            mounts
                .iter()
                .map(|mount| json!({"mountpoint": mount.mount, "value": value(mount)}))
                .collect(),
        )
    })
}


/// The keys whose value is present.
pub fn present(pairs: Vec<(&str, Option<Value>)>) -> Map<String, Value> {
    pairs
        .into_iter()
        .filter_map(|(key, value)| value.map(|found| (key.to_owned(), found)))
        .collect()
}


/// The host keys of a line a rule folds by machine: `os.type`, and `name` when the PC has a usable one.
pub fn host_fields(name: Option<&str>) -> Map<String, Value> {
    present(vec![("name", name.map(|found| json!(found))), ("os", Some(json!({"type": "windows"})))])
}


/// The ECS line of one sample: a value that could not be read is an absent key, the survey counts always travel with it.
pub fn metrics_line(sample: &HostSample, name: Option<&str>, ratio: Option<f64>) -> String {
    let memory = sample.memory.as_ref();
    let values = present(vec![
        ("system.cpu.utilization", ratio.map(|value| json!(value))),
        ("system.memory.limit", memory.map(|found| json!(found.total_physical))),
        ("system.memory.available", memory.map(|found| json!(found.available_physical))),
        (
            "system.paging.limit",
            memory.map(|found| json!(found.total_page_file.saturating_sub(found.total_physical))),
        ),
        (
            "system.paging.free",
            memory.map(|found| json!(found.available_page_file.saturating_sub(found.available_physical))),
        ),
        ("system.uptime", Some(json!(sample.uptime_seconds))),
        ("system.filesystem.limit", per_mount(&sample.mounts, |mount| mount.total_bytes)),
        ("system.filesystem.free", per_mount(&sample.mounts, |mount| mount.free_bytes)),
    ]);
    let host: Map<String, Value> = host_fields(name)
        .into_iter()
        .chain(present(vec![("hostname", name.map(|found| json!(found)))]))
        .collect();
    json!({
        "event": {"kind": "metric", "category": ["host"], "type": ["info"], "dataset": DATASET_HOST_METRICS},
        "host": host,
        "metrics": values,
        "metrics_omitted": sample.omitted,
        "metrics_failed": sample.failed,
    })
    .to_string()
}


/// The computer name, kept only as a host label: letters, digits, `.` and `-`, no leading `.` or `-`, at most `MAX_HOST_NAME_BYTES`.
pub fn accept_host_name(name: String) -> Option<String> {
    let plain = name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
    let leading = name.starts_with(['.', '-']);
    if name.is_empty() || name.len() > MAX_HOST_NAME_BYTES || !plain || leading {
        warn!("computer name refused as a host label");
        None
    } else {
        Some(name)
    }
}


/// The name from the environment value, a value that is not text refused with a log.
pub fn host_name_of(value: Option<OsString>) -> Option<String> {
    match value.map(OsString::into_string) {
        Some(Ok(name)) => accept_host_name(name),
        Some(Err(_)) => {
            warn!("computer name is not text");
            None
        }
        None => None,
    }
}


pub fn computer_name() -> Option<String> {
    host_name_of(std::env::var_os(COMPUTER_NAME_VARIABLE))
}
