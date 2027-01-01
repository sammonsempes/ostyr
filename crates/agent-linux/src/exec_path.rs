//! The paths the kernel knows of a program that started, read from `/proc` after its record.

use crate::kill::{parse_stat, read_proc_file, MAX_STAT_BYTES, PATH_MAX};
use crate::types::{BootLeadFn, ReadLinkFn, ReadProcFn};
use ebpf_probes::record::{escape_comm, ExecRecord, FilenameStatus, COMM_BYTES};
use rustix::buffer::spare_capacity;
use rustix::fs::{readlinkat_raw, CWD};
use rustix::process::Pid;
use rustix::time::{clock_gettime, ClockId};
use std::io;
use std::path::Path;


/// The longest text of one path in an event, after the escape.
pub const MAX_PATH_TEXT_BYTES: usize = 256;


/// `starttime` of `/proc/<pid>/stat` counts hundredths of a second (`USER_HZ`) on every supported architecture.
pub const NANOS_PER_TICK: u64 = 10_000_000;


/// How many ticks after its record a process may have started: the two clocks are not read at the same instant.
pub const START_TOLERANCE_TICKS: u64 = 1;


/// The bytes of one escaped byte, `\xNN`.
const ESCAPED_BYTES: usize = 4;


const NANOS_PER_SECOND: u64 = 1_000_000_000;


const STAT_FILE: &str = "stat";


const COMM_FILE: &str = "comm";


const EXE_LINK: &str = "exe";


const CWD_LINK: &str = "cwd";


/// The injected reads: a file and a link of `/proc/<pid>`, and what the boot clock is ahead of the monotonic one.
#[derive(Clone, Copy, Debug)]
pub struct PathEnv {
    pub read_file: ReadProcFn,
    pub read_link: ReadLinkFn,
    pub boot_lead: BootLeadFn,
}


/// The real paths of one start: at most two texts, whether one was cut, and whether a link that was needed could not be read.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExecPaths {
    pub texts: Vec<String>,
    pub cut: bool,
    pub unread: bool,
}


/// The two links of a process, each escaped, absent when it could not be read.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Links {
    exe: Option<String>,
    cwd: Option<String>,
}


/// The production reads.
pub fn production_path_env() -> PathEnv {
    PathEnv {
        read_file: read_proc_file,
        read_link: read_proc_link,
        boot_lead: system_boot_lead,
    }
}


/// The text of a link of `/proc/<pid>`, at most the cap plus one byte; the kernel answers from memory and no file system is asked.
pub fn read_proc_link(pid: Pid, name: &str, cap: usize) -> io::Result<Vec<u8>> {
    let path = Path::new("/proc").join(pid.as_raw_nonzero().to_string()).join(name);
    let mut text = Vec::with_capacity(cap.saturating_add(1));
    readlinkat_raw(CWD, &path, spare_capacity(&mut text))?;
    Ok(text)
}


fn clock_nanos(clock: ClockId) -> u64 {
    let now = clock_gettime(clock);
    now.tv_sec
        .unsigned_abs()
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(now.tv_nsec.unsigned_abs())
}


/// The time the machine slept since its boot; the boot clock is read first, so a delay between the two reads only refuses more.
pub fn system_boot_lead() -> u64 {
    let boot = clock_nanos(ClockId::Boottime);
    boot.saturating_sub(clock_nanos(ClockId::Monotonic))
}


/// An absolute path without its empty, `.` and `..` parts, as text: nothing is looked up and nothing goes above `/`.
pub fn clean_path(path: &str) -> String {
    let parts = path.split('/').fold(Vec::new(), |mut kept: Vec<&str>, part| {
        match part {
            "" | "." => {}
            ".." => {
                kept.pop();
            }
            name => kept.push(name),
        }
        kept
    });
    format!("/{}", parts.join("/"))
}


/// At most `MAX_PATH_TEXT_BYTES` of an escaped text, never cut inside a `\xNN`, and whether it was cut.
pub fn cut_text(text: &str) -> (String, bool) {
    let head = text.get(..MAX_PATH_TEXT_BYTES).unwrap_or(text);
    let split = head
        .rfind('\\')
        .filter(|start| head.len() < text.len() && start + ESCAPED_BYTES > MAX_PATH_TEXT_BYTES);
    let kept = split.and_then(|start| head.get(..start)).unwrap_or(head);
    (kept.to_owned(), kept.len() < text.len())
}


/// The start time of a process in ticks since the boot, none when it cannot be read whole.
fn start_ticks(env: &PathEnv, pid: Pid) -> Option<u64> {
    (env.read_file)(pid, STAT_FILE, MAX_STAT_BYTES)
        .ok()
        .filter(|bytes| bytes.len() <= MAX_STAT_BYTES)
        .and_then(|bytes| parse_stat(&bytes))
        .map(|stat| stat.start_ticks)
}


/// One link as escaped text, none when it is gone, refused, longer than a path or no absolute path.
fn link_text(env: &PathEnv, pid: Pid, name: &str) -> Option<String> {
    (env.read_link)(pid, name, PATH_MAX)
        .ok()
        .filter(|bytes| bytes.len() <= PATH_MAX && bytes.starts_with(b"/"))
        .map(|bytes| escape_comm(&bytes))
}


/// The name of a process as escaped text without its line feed, none when it is gone, refused or longer than a name.
fn comm_text(env: &PathEnv, pid: Pid) -> Option<String> {
    (env.read_file)(pid, COMM_FILE, COMM_BYTES)
        .ok()
        .filter(|bytes| bytes.len() <= COMM_BYTES)
        .map(|bytes| escape_comm(bytes.strip_suffix(b"\n").unwrap_or(&bytes)))
}


/// The process of a record and its start time, none unless it was already there at the time of the record.
fn process_at(env: &PathEnv, pid: u32, monotonic_ns: u64, boot_lead_ns: u64) -> Option<(Pid, u64)> {
    let process = i32::try_from(pid).ok().and_then(Pid::from_raw)?;
    let latest = (monotonic_ns.saturating_add(boot_lead_ns) / NANOS_PER_TICK).saturating_add(START_TOLERANCE_TICKS);
    start_ticks(env, process).filter(|ticks| *ticks <= latest).map(|ticks| (process, ticks))
}


/// The name and the file of the process that has a pid since before a time, both or none; the same process must be there after the reads.
pub fn read_program(env: &PathEnv, pid: u32, monotonic_ns: u64, boot_lead_ns: u64) -> Option<(String, String)> {
    let (process, before) = process_at(env, pid, monotonic_ns, boot_lead_ns)?;
    let program = comm_text(env, process).zip(link_text(env, process, EXE_LINK));
    program.filter(|_| start_ticks(env, process) == Some(before))
}


/// The links of the process of a record, none unless it was already there at the time of the record and is the same one after the reads.
fn read_links(env: &PathEnv, record: &ExecRecord, boot_lead_ns: u64, relative: bool) -> Option<Links> {
    let (pid, before) = process_at(env, record.pid, record.monotonic_ns, boot_lead_ns)?;
    let links = Links {
        exe: link_text(env, pid, EXE_LINK),
        cwd: relative.then(|| link_text(env, pid, CWD_LINK)).flatten(),
    };
    (start_ticks(env, pid) == Some(before)).then_some(links)
}


/// The typed name of a record made absolute and clean, none when it was already both or when a relative one has no directory.
fn joined_text(typed: &str, directory: Option<&str>) -> Option<String> {
    if typed.starts_with('/') {
        Some(clean_path(typed)).filter(|clean| clean != typed)
    } else {
        directory.map(|start| clean_path(&format!("{start}/{typed}")))
    }
}


/// The real paths of one start: the file the process runs, then the typed name made absolute, equal ones once. `initial_namespace` false means the record's pid is another process here: nothing is read.
pub fn paths_of(env: &PathEnv, record: &ExecRecord, boot_lead_ns: u64, initial_namespace: bool) -> ExecPaths {
    let typed = Some(record.filename.as_str()).filter(|name| record.filename_status == FilenameStatus::Complete && !name.is_empty());
    let relative = typed.is_some_and(|name| !name.starts_with('/'));
    let links = initial_namespace
        .then(|| read_links(env, record, boot_lead_ns, relative))
        .flatten()
        .unwrap_or(Links { exe: None, cwd: None });
    let unread = links.exe.is_none() || (relative && links.cwd.is_none());
    let joined = typed.and_then(|name| joined_text(name, links.cwd.as_deref()));
    let (mut texts, cuts): (Vec<String>, Vec<bool>) = [links.exe, joined].into_iter().flatten().map(|text| cut_text(&text)).unzip();
    texts.dedup();
    ExecPaths {
        texts,
        cut: cuts.contains(&true),
        unread,
    }
}
