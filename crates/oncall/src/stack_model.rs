use crate::error::FileFault;
use crate::limits::{NOT_SERVING_AFTER_SECONDS, REPEAT_AFTER_SECONDS, SETTLED_AFTER_SECONDS, UNHEALTHY_AFTER_SECONDS};
use crate::types::{FreeFn, StackRecords};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    Created,
    Running,
    Paused,
    Restarting,
    Removing,
    Exited,
    Dead,
}


/// `Absent` is a container without a health check, printed `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Absent,
    Starting,
    Healthy,
    Unhealthy,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    No,
    OnFailure,
    Always,
    UnlessStopped,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    pub state: ContainerState,
    pub health: Health,
    pub exit_code: i64,
    pub restarts: u64,
    pub policy: RestartPolicy,
    pub service: String,
}


/// The lines Docker printed: the containers of the good ones, the count of the others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub containers: Vec<Container>,
    pub refused: usize,
}


/// A file that a job touches at each success, and the age past which that job is reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchedFile {
    pub name: String,
    pub path: String,
    pub max_age_seconds: u64,
}


/// A local disk, named by a path on it, and the free bytes under which it is reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchedDisk {
    pub name: String,
    pub path: String,
    pub min_free_bytes: u64,
}


/// One watched disk as this run sees it: its free bytes, or why they could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskView {
    pub name: String,
    pub path: String,
    pub min_free_bytes: u64,
    pub free: Result<u64, FileFault>,
}


/// One watched file as this run sees it; `fault` is `None` when its last success is recent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileView {
    pub name: String,
    pub path: String,
    pub fault: Option<FileFault>,
}


/// What one run saw; `docker` is `None` when Docker's state could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackView {
    pub docker: Option<Parsed>,
    pub settings_refused: bool,
    pub disks: Vec<DiskView>,
    pub files: Vec<FileView>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackSettings {
    pub expected: Vec<String>,
    pub ignored: Vec<String>,
    pub unhealthy_after_seconds: u64,
    pub not_serving_after_seconds: u64,
    pub settled_after_seconds: u64,
    pub repeat_after_seconds: u64,
    #[serde(default)]
    pub ca_file: Option<String>,
    /// Local disks only: the read of a dead network mount blocks, and `TimeoutStartSec` then ends the run before it tells anything.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<WatchedDisk>,
    /// Always the last field: `stack-watch.sh` reads `"accepted":{"expected":["` in the state file.
    #[serde(default)]
    pub files: Vec<WatchedFile>,
}


impl Default for StackSettings {
    fn default() -> Self {
        Self {
            expected: Vec::new(),
            ignored: Vec::new(),
            unhealthy_after_seconds: UNHEALTHY_AFTER_SECONDS,
            not_serving_after_seconds: NOT_SERVING_AFTER_SECONDS,
            settled_after_seconds: SETTLED_AFTER_SECONDS,
            repeat_after_seconds: REPEAT_AFTER_SECONDS,
            ca_file: None,
            disks: Vec::new(),
            files: Vec::new(),
        }
    }
}


/// What is remembered of one service between two runs; every time is in seconds since boot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRecord {
    pub container: Option<String>,
    pub restarts: u64,
    pub not_serving_since: Option<u64>,
    pub unhealthy_since: Option<u64>,
    pub serving_since: Option<u64>,
    pub reported_at: Option<u64>,
    /// Steady for long enough since the last report, so a new failure is a new report even if the recovery was never told.
    #[serde(default)]
    pub settled: bool,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    Unhealthy,
    NotSteady,
    NoContainer,
    DockerUnread,
    LinesRefused,
    SettingsRefused,
    FileOld,
    FileUnread,
    DiskLow,
    DiskUnread,
}


/// One name to report now: why, for how many seconds, and the restart count of its container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub name: String,
    pub cause: Cause,
    pub seconds: u64,
    pub restarts: u64,
}


/// The records to store before the send, and what the message tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub records: StackRecords,
    pub problems: Vec<Problem>,
    pub recovered: Vec<String>,
}


/// One name as this run sees it, once its record has taken the container of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub name: String,
    pub record: ServiceRecord,
    pub bad: bool,
    pub unhealthy: bool,
    pub cause: Cause,
}


/// What one run leaves to the next one; `send_tries` and `last_try` hold back a send whose delivery was not recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackState {
    pub records: StackRecords,
    pub accepted: Option<StackSettings>,
    pub started_sent: bool,
    pub send_tries: usize,
    pub last_try: u64,
}


/// How a run reads the host: the programs that read Docker, the seconds one command gets and the reader of the free space.
#[derive(Debug, Clone)]
pub struct Tools {
    pub timeout: PathBuf,
    pub docker: PathBuf,
    pub limit_seconds: u64,
    pub kill_after_seconds: u64,
    pub free_space: FreeFn,
}
