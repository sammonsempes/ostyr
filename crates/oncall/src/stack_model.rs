use crate::error::FileFault;
use crate::limits::{NOT_SERVING_AFTER_SECONDS, REPEAT_AFTER_SECONDS, SETTLED_AFTER_SECONDS, UNHEALTHY_AFTER_SECONDS};
use crate::model::Message;
use crate::types::{EndRecords, FreeFn, StackRecords};
use alert_meanings::model::Language;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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


/// The file of the end dates as this run sees it: the good lines, and why the file or a part of it cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndsView {
    pub path: String,
    pub ends: BTreeMap<String, u64>,
    pub fault: Option<FileFault>,
}


/// Whether NATS may have stopped storing events, as this run sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventsView {
    Stored,
    MaybeLost,
    BusStopped,
}


/// What one run saw; `docker` is `None` when Docker's state could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackView {
    pub docker: Option<Parsed>,
    pub settings_refused: bool,
    pub disks: Vec<DiskView>,
    /// `None` without the setting `restart_nats_after_full_disk`.
    pub events: Option<EventsView>,
    pub files: Vec<FileView>,
    /// `None` without the setting `ends_file`.
    pub ends: Option<EndsView>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackSettings {
    /// Always the first field: `stack-watch.sh` reads `"accepted":{"expected":["` in the state file.
    pub expected: Vec<String>,
    /// Not written when it is the default: an older binary put back still reads the state.
    #[serde(default, skip_serializing_if = "is_english")]
    pub language: Language,
    pub ignored: Vec<String>,
    pub unhealthy_after_seconds: u64,
    pub not_serving_after_seconds: u64,
    pub settled_after_seconds: u64,
    pub repeat_after_seconds: u64,
    #[serde(default)]
    pub ca_file: Option<String>,
    /// The entry of `disks` whose filling makes the watch restart NATS once it has room again; absent means never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_nats_after_full_disk: Option<String>,
    /// Local disks only: the read of a dead network mount blocks, and `TimeoutStartSec` then ends the run before it tells anything.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<WatchedDisk>,
    #[serde(default)]
    pub files: Vec<WatchedFile>,
    /// The file of the end dates, made by a root program of the host; absent means that no end is told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_file: Option<String>,
}


pub fn is_english(language: &Language) -> bool {
    *language == Language::English
}


impl Default for StackSettings {
    fn default() -> Self {
        Self {
            expected: Vec::new(),
            language: Language::English,
            ignored: Vec::new(),
            unhealthy_after_seconds: UNHEALTHY_AFTER_SECONDS,
            not_serving_after_seconds: NOT_SERVING_AFTER_SECONDS,
            settled_after_seconds: SETTLED_AFTER_SECONDS,
            repeat_after_seconds: REPEAT_AFTER_SECONDS,
            ca_file: None,
            restart_nats_after_full_disk: None,
            disks: Vec::new(),
            files: Vec::new(),
            ends_file: None,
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


/// What is remembered of one end date: its seconds since 1970, and the last step told, in days.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndRecord {
    pub end: u64,
    pub told: Option<u64>,
}


/// One end date to tell now: the days left, and the step that this reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueEnd {
    pub name: String,
    pub end: u64,
    pub days: u64,
    pub step: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    Unhealthy,
    NotSteady,
    /// Its container is there and does not run: a person stopped it, or Docker does not start it again.
    Stopped,
    NoContainer,
    DockerUnread,
    LinesRefused,
    SettingsRefused,
    FileOld,
    FileUnread,
    DiskLow,
    DiskUnread,
    EventsMaybeLost,
    BusStopped,
    EndsUnread,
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


/// The message of one run, and how many of its end dates have their line in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub message: Message,
    pub ends: usize,
}


/// The end dates of one run: the records to store before the send, and those to tell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JudgedEnds {
    pub records: EndRecords,
    pub due: Vec<DueEnd>,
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


/// What is remembered of NATS and its disk; every time is in seconds since boot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusState {
    /// The disk was full and NATS was not restarted since.
    pub armed: bool,
    pub room_since: Option<u64>,
    pub last_restart: Option<u64>,
    /// The container of a restart that was not seen to end with 0.
    pub tried: Option<String>,
}


/// What a run does about NATS: nothing, nothing for a reason, or one command on the container of that id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusAct {
    Unarmed,
    Wait(&'static str),
    Restart(String),
    Start(String),
}


/// One Docker command on NATS, without the id, and its lines of the journal.
#[derive(Debug, Clone, Copy)]
pub struct BusCommand {
    pub arguments: &'static [&'static str],
    pub begun: &'static str,
    pub ended: &'static str,
    pub failed: &'static str,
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
    /// `None` without the setting `restart_nats_after_full_disk`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bus: Option<BusState>,
    /// Not written when it is empty: an older binary put back still reads the state.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ends: EndRecords,
}


/// How a run reaches the host: the Docker programs, the seconds a reading and a restart get, and the reader of the free space.
#[derive(Debug, Clone)]
pub struct Tools {
    pub timeout: PathBuf,
    pub docker: PathBuf,
    pub limit_seconds: u64,
    pub restart_limit_seconds: u64,
    pub kill_after_seconds: u64,
    pub free_space: FreeFn,
}
