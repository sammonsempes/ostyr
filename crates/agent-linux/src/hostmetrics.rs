use crate::capabilities::{read_text, MAX_SMALL_BYTES};
use crate::disks::{statvfs_place, PLACE_CALLS};
use crate::model::{CpuTimes, DiskPlace, HostIdentity, HostSample, InterfaceSurvey, LinkState, LoadAverage, MountStat, MountSurvey};
use crate::types::{ExistsFn, ListFn, ReadFn, StatFn};
use rustix::fs::StatVfs;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt::Display;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::str::FromStr;


pub const MAX_PROC_BYTES: u64 = 1_048_576;


pub const MAX_MOUNTS: usize = 64;


/// Directory entries of `sys/class/net` looked at: a docker host holds one `veth` per container.
pub const MAX_NET_ENTRIES: usize = 4096;


/// Physical interfaces (those with a `device` entry) summed; more makes every network key absent.
pub const MAX_INTERFACES: usize = 64;


pub const NET_DIR: &str = "sys/class/net";


pub const NET_DEV_FILE: &str = "proc/net/dev";


/// IFNAMSIZ is 16 including the NUL.
pub const MAX_INTERFACE_NAME_BYTES: usize = 15;


/// 0-based index of `rx_bytes` among the whitespace separated fields after the colon of a `proc/net/dev` line.
pub const RX_BYTES_INDEX: usize = 0;


/// 0-based index of `tx_bytes` among the same fields.
pub const TX_BYTES_INDEX: usize = 8;


pub const STAT_FILE: &str = "proc/stat";


pub const MEMINFO_FILE: &str = "proc/meminfo";


pub const LOADAVG_FILE: &str = "proc/loadavg";


pub const VMSTAT_FILE: &str = "proc/vmstat";


pub const BOOT_ID_FILE: &str = "proc/sys/kernel/random/boot_id";


pub const UPTIME_FILE: &str = "proc/uptime";


pub const HOSTNAME_FILE: &str = "proc/sys/kernel/hostname";


pub const OS_RELEASE_FILE: &str = "etc/os-release";


pub const MAX_HOSTNAME_CHARS: usize = 64;


pub const MAX_HOSTNAME_READ_BYTES: u64 = 65;


pub const MAX_OS_VALUE_CHARS: usize = 64;


const BYTES_PER_KB: u64 = 1024;


const CPU_FIELDS: usize = 8;


const LOAD_FIELDS: usize = 3;


const BUSY_FIELDS: usize = 6;


const BOOT_ID_LENGTH: usize = 36;


const BOOT_ID_DASHES: [usize; 4] = [8, 13, 18, 23];


/// Parses a number, logging why it was refused; overflow and trailing text are refused.
pub fn parse_number<Number: FromStr>(text: &str) -> Option<Number>
where
    Number::Err: Display,
{
    text.parse()
        .inspect_err(|error| tracing::debug!(%error, text, "host metric field refused"))
        .ok()
}


pub fn parse_finite(text: &str) -> Option<f64> {
    parse_number::<f64>(text).filter(|value| value.is_finite())
}


pub fn parse_cpu(text: &str) -> Option<CpuTimes> {
    let line = text.lines().find(|line| line.split_whitespace().next() == Some("cpu"))?;
    let parsed: Option<Vec<u64>> = line.split_whitespace().skip(1).take(CPU_FIELDS).map(parse_number).collect();
    match parsed?.as_slice() {
        [user, nice, system, idle, iowait, irq, softirq, steal] => Some(CpuTimes {
            user: *user,
            nice: *nice,
            system: *system,
            idle: *idle,
            iowait: *iowait,
            irq: *irq,
            softirq: *softirq,
            steal: *steal,
        }),
        _ => None,
    }
}


/// A `Key:   value kB` line of `proc/meminfo` in bytes; `None` when absent, unparsable or overflowing.
pub fn meminfo_bytes(text: &str, key: &str) -> Option<u64> {
    let rest = text.lines().find_map(|line| line.strip_prefix(key))?;
    let kilobytes: Option<u64> = rest.split_whitespace().next().and_then(parse_number);
    kilobytes.and_then(|value| value.checked_mul(BYTES_PER_KB))
}


pub fn parse_load(text: &str) -> Option<LoadAverage> {
    let parsed: Option<Vec<f64>> = text.split_whitespace().take(LOAD_FIELDS).map(parse_finite).collect();
    match parsed?.as_slice() {
        [one, five, fifteen] => Some(LoadAverage {
            one: *one,
            five: *five,
            fifteen: *fifteen,
        }),
        _ => None,
    }
}


pub fn parse_oom_kill(text: &str) -> Option<u64> {
    let line = text.lines().find(|line| line.split_whitespace().next() == Some("oom_kill"))?;
    line.split_whitespace().nth(1).and_then(parse_number)
}


pub fn parse_uptime(text: &str) -> Option<f64> {
    text.split_whitespace().next().and_then(parse_finite)
}


/// A 36-character UUID text; anything else is not a boot id.
pub fn parse_boot_id(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let shaped = trimmed.chars().count() == BOOT_ID_LENGTH
        && trimmed.chars().enumerate().all(|(index, found)| {
            let dash = BOOT_ID_DASHES.contains(&index);
            (found == '-') == dash && (dash || found.is_ascii_hexdigit())
        });
    shaped.then(|| trimmed.to_string())
}


pub fn read_sample(root: &Path, read: ReadFn, survey: &MountSurvey) -> HostSample {
    let stat = read_text(root, STAT_FILE, read, MAX_PROC_BYTES);
    let meminfo = read_text(root, MEMINFO_FILE, read, MAX_SMALL_BYTES);
    let vmstat = read_text(root, VMSTAT_FILE, read, MAX_PROC_BYTES);
    let load = read_text(root, LOADAVG_FILE, read, MAX_SMALL_BYTES);
    let boot_id = read_text(root, BOOT_ID_FILE, read, MAX_SMALL_BYTES);
    let uptime = read_text(root, UPTIME_FILE, read, MAX_SMALL_BYTES);
    let memory = |key: &str| meminfo.as_deref().and_then(|text| meminfo_bytes(text, key));
    HostSample {
        cpu: stat.as_deref().and_then(parse_cpu),
        mem_total_bytes: memory("MemTotal:"),
        mem_available_bytes: memory("MemAvailable:"),
        swap_total_bytes: memory("SwapTotal:"),
        swap_free_bytes: memory("SwapFree:"),
        load: load.as_deref().and_then(parse_load),
        oom_kill: vmstat.as_deref().and_then(parse_oom_kill),
        boot_id: boot_id.as_deref().and_then(parse_boot_id),
        uptime_seconds: uptime.as_deref().and_then(parse_uptime),
        survey: survey.clone(),
        network: InterfaceSurvey::default(),
    }
}


/// Busy time over total time between two readings; `None` when no time passed or a counter went backwards.
pub fn cpu_busy_ratio(previous: &CpuTimes, current: &CpuTimes) -> Option<f64> {
    let deltas = [
        current.user.checked_sub(previous.user),
        current.nice.checked_sub(previous.nice),
        current.system.checked_sub(previous.system),
        current.irq.checked_sub(previous.irq),
        current.softirq.checked_sub(previous.softirq),
        current.steal.checked_sub(previous.steal),
        current.idle.checked_sub(previous.idle),
        current.iowait.checked_sub(previous.iowait),
    ];
    let collected: Option<Vec<u64>> = deltas.into_iter().collect();
    let all = collected?;
    let (busy_part, idle_part) = all.split_at(BUSY_FIELDS);
    let busy: u64 = busy_part.iter().fold(0, |sum: u64, delta| sum.saturating_add(*delta));
    let total = idle_part.iter().fold(busy, |sum: u64, delta| sum.saturating_add(*delta));
    (total > 0).then(|| busy as f64 / total as f64)
}


/// The real call, for production: the statistics of a path as it is, or of a disk through its place alone.
pub fn statvfs_path(path: &Path, place: Option<&DiskPlace>) -> io::Result<StatVfs> {
    match place {
        Some(known) => statvfs_place(path, known, &PLACE_CALLS),
        None => Ok(rustix::fs::statvfs(path)?),
    }
}


/// The figures of one path; none when the call fails or counts no block at all, which is how a FUSE mount answers anyone but its user.
pub fn mount_stat(path: &Path, place: Option<&DiskPlace>, stat: StatFn) -> Option<MountStat> {
    let usage = stat(path, place)
        .inspect_err(|error| tracing::warn!(%error, "mount statistics unavailable"))
        .ok()?;
    (usage.f_blocks > 0).then(|| MountStat {
        mount: path.to_string_lossy().into_owned(),
        total_bytes: usage.f_blocks.saturating_mul(usage.f_frsize),
        free_bytes: usage.f_bfree.saturating_mul(usage.f_frsize),
        available_bytes: usage.f_bavail.saturating_mul(usage.f_frsize),
    })
}


/// At most `MAX_MOUNTS` paths are asked; the rest is counted in `omitted`, a path that gave no figure in `failed`.
pub fn stat_mounts(paths: &[PathBuf], places: &HashMap<PathBuf, DiskPlace>, stat: StatFn) -> MountSurvey {
    let asked = paths.iter().take(MAX_MOUNTS);
    let outcomes: Vec<Option<MountStat>> = asked.map(|path| mount_stat(path, places.get(path), stat)).collect();
    let failed = outcomes.iter().filter(|outcome| outcome.is_none()).count() as u64;
    let omitted = paths.len().saturating_sub(MAX_MOUNTS) as u64;
    MountSurvey {
        mounts: outcomes.into_iter().flatten().collect(),
        failed,
        omitted,
    }
}


/// An RFC 1123 host name (letters, digits, `.` and `-`, no leading `.` or `-`) of at most `MAX_HOSTNAME_CHARS`; anything else is refused.
pub fn parse_hostname(text: &str) -> Option<String> {
    let name = text.strip_suffix('\n').unwrap_or(text);
    let shaped = !name.is_empty()
        && name.len() <= MAX_HOSTNAME_CHARS
        && !name.starts_with(['-', '.'])
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.');
    shaped.then(|| name.to_owned())
}


/// One `KEY=value` of `os-release` (quotes stripped) and its refusal count (0 or 1): a repeated key, an empty, long or non-printable value.
pub fn os_release_field(text: &str, key: &str) -> (Option<String>, u64) {
    let prefix = format!("{key}=");
    let found: Vec<&str> = text.lines().filter_map(|line| line.strip_prefix(prefix.as_str())).collect();
    let kept = match found.as_slice() {
        [single] => Some(unquoted(single)),
        _ => None,
    }
    .filter(|value| !value.is_empty() && value.len() <= MAX_OS_VALUE_CHARS && value.bytes().all(|byte| (b' '..=b'~').contains(&byte)))
    .map(str::to_owned);
    let refused = u64::from(kept.is_none() && !found.is_empty());
    (kept, refused)
}


fn unquoted(value: &str) -> &str {
    ['"', '\'']
        .iter()
        .find_map(|quote| value.strip_prefix(*quote).and_then(|rest| rest.strip_suffix(*quote)))
        .unwrap_or(value)
}


/// The identity under `root`; a refused or unreadable field is absent and the refusals are logged as a count, never the value.
pub fn read_identity(root: &Path, read: ReadFn) -> HostIdentity {
    let hostname = read_text(root, HOSTNAME_FILE, read, MAX_HOSTNAME_READ_BYTES);
    let release_text = read_text(root, OS_RELEASE_FILE, read, MAX_SMALL_BYTES);
    let release = release_text.as_deref().unwrap_or("");
    let name = hostname.as_deref().and_then(parse_hostname);
    let (os_id, id_refused) = os_release_field(release, "ID");
    let (os_name, name_refused) = os_release_field(release, "NAME");
    let (os_version, version_refused) = os_release_field(release, "VERSION_ID");
    let refused = id_refused + name_refused + version_refused + u64::from(hostname.is_some() && name.is_none());
    if refused > 0 {
        tracing::warn!(refused, "host identity fields refused");
    }
    HostIdentity {
        name,
        os_id,
        os_name,
        os_version,
    }
}


/// The real call, for production: whether a path exists, a final symlink not followed; a path below something that is not a directory does not exist, any other error is returned.
pub fn path_exists(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(false),
        Err(error) => Err(error),
    }
}


/// The real call, for production: at most `limit` entry names of a directory.
pub fn list_names(path: &Path, limit: usize) -> std::io::Result<Vec<OsString>> {
    std::fs::read_dir(path)?
        .take(limit)
        .map(|entry| entry.map(|found| found.file_name()))
        .collect()
}


/// An interface name the kernel can hold and that cannot build a path out of its directory: 1 to 15 of `[A-Za-z0-9._@-]`, an alphanumeric first.
pub fn valid_interface_name(name: &OsString) -> Option<&str> {
    name.to_str().filter(|text| {
        text.len() <= MAX_INTERFACE_NAME_BYTES
            && text.bytes().next().is_some_and(|first| first.is_ascii_alphanumeric())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'@' | b'-'))
    })
}


pub fn link_state(text: &str) -> LinkState {
    match text.trim() {
        "up" => LinkState::Up,
        "down" | "lowerlayerdown" => LinkState::Down,
        _ => LinkState::Other,
    }
}


/// The `rx_bytes` and `tx_bytes` of the interface named `name` in `proc/net/dev` text; the name is the trimmed text before the first colon.
pub fn net_dev_bytes(text: &str, name: &str) -> Option<(u64, u64)> {
    let rest = text.lines().find_map(|line| {
        line.split_once(':')
            .filter(|(found, _)| found.trim() == name)
            .map(|(_, counters)| counters)
    })?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let received = fields.get(RX_BYTES_INDEX).copied().and_then(parse_number::<u64>)?;
    let transmitted = fields.get(TX_BYTES_INDEX).copied().and_then(parse_number::<u64>)?;
    Some((received, transmitted))
}


/// The interface survey under `root`: physical interfaces (a `device` entry) counted by `operstate`, their bytes summed from one read of `proc/net/dev`; every key is absent over a cap or when `proc/net/dev` is unusable, a sum that overflows is absent.
pub fn read_interfaces(root: &Path, read: ReadFn, exists: ExistsFn, list: ListFn) -> InterfaceSurvey {
    let directory = root.join(NET_DIR);
    let names = list(&directory, MAX_NET_ENTRIES + 1).unwrap_or_else(|error| {
        tracing::warn!(%error, "network interface directory unreadable");
        Vec::new()
    });
    let valid: Vec<&str> = names.iter().filter_map(valid_interface_name).collect();
    let refused = (names.len() - valid.len()) as u64;
    let probes: Vec<(&str, std::io::Result<bool>)> = valid.iter().map(|name| (*name, exists(&directory.join(name).join("device")))).collect();
    let unprobed = probes.iter().filter(|(_, probe)| probe.is_err()).count() as u64;
    let physical: Vec<&str> = probes
        .iter()
        .filter(|(_, probe)| matches!(probe, Ok(true)))
        .map(|(name, _)| *name)
        .collect();
    let over_cap = names.len() > MAX_NET_ENTRIES || physical.len() > MAX_INTERFACES;
    let net_dev = read_text(root, NET_DEV_FILE, read, MAX_PROC_BYTES).filter(|_| !over_cap && !physical.is_empty());
    let result = net_dev
        .as_deref()
        .map_or_else(InterfaceSurvey::default, |text| sum_interfaces(root, read, text, &physical));
    let unread = result.unread + unprobed;
    let entries = names.len();
    let physical_count = physical.len();
    if over_cap {
        tracing::warn!(entries, physical_count, "network interface cap exceeded, no network keys");
    }
    let probe_error = probes
        .iter()
        .find_map(|(_, probe)| probe.as_ref().err())
        .map(|error| tracing::field::debug(error.kind()));
    if refused + unread > 0 {
        tracing::warn!(refused, unread, probe_error, "network interfaces refused or unread");
    }
    InterfaceSurvey {
        refused,
        unread,
        over_cap,
        ..result
    }
}


/// Gauges and byte sums of the named physical interfaces; an interface absent from `net_dev` or with an unparsable counter adds nothing and is counted in `unread`.
pub fn sum_interfaces(root: &Path, read: ReadFn, net_dev: &str, physical: &[&str]) -> InterfaceSurvey {
    let states: Vec<LinkState> = physical
        .iter()
        .map(|name| read_text(root, &format!("{NET_DIR}/{name}/operstate"), read, MAX_SMALL_BYTES).map_or(LinkState::Other, |text| link_state(&text)))
        .collect();
    let counters: Vec<Option<(u64, u64)>> = physical.iter().map(|name| net_dev_bytes(net_dev, name)).collect();
    let readings: Vec<(u64, u64)> = counters.iter().flatten().copied().collect();
    let received = readings.iter().try_fold(u64::MIN, |sum, (bytes, _)| sum.checked_add(*bytes));
    let transmitted = readings.iter().try_fold(u64::MIN, |sum, (_, bytes)| sum.checked_add(*bytes));
    let counted = |wanted: LinkState| states.iter().filter(|state| **state == wanted).count() as u64;
    InterfaceSurvey {
        up: Some(counted(LinkState::Up)),
        down: Some(counted(LinkState::Down)),
        receive_bytes: received,
        transmit_bytes: transmitted,
        unread: (counters.len() - readings.len()) as u64,
        ..InterfaceSurvey::default()
    }
}
