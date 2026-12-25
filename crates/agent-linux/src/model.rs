use crate::clamd::CLAMD_MAX_SCAN_BYTES;
use crate::types::{
    ExistsFn, JournalRunFn, ListFn, MonotonicFn, PackageRunFn, ReadFn, ReleaseFn, SharedSource, SpoolLock, StampFn, StatFn, UpdateRunFn,
};
use agent_channel::model::CommandKind;
use agent_channel::types::SpawnFn;
use agent_command::model::KeyClass;
use linux_fim::model::WatchSets;
use patch_inventory::model::Limits;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;


pub const SETTINGS_SECTION: &str = "agent_linux";


pub const LINUX_MODULE: &str = "agent_linux";


pub const DEFAULT_POLL_MILLIS: u64 = 500;


pub const DEFAULT_MAX_LINE_BYTES: u64 = ecs_normalise::stream::MAX_LINE_BYTES;


pub const MAX_POLL_MILLIS: u64 = 3_600_000;


pub const MAX_LINE_BYTES_CEILING: u64 = agent_channel::model::MAX_MESSAGE_BYTES_LIMIT as u64;


pub const MAX_SPOOL_BYTES_CEILING: u64 = 268_435_456;


pub const MAX_LINES_PER_POLL_CEILING: u64 = 1_000_000;


pub const DEFAULT_MAX_SPOOL_BYTES: u64 = 67_108_864;


pub const DEFAULT_MAX_LINES_PER_POLL: u64 = 10_000;


pub const OSQUERYI_PATH: &str = "/usr/bin/osqueryi";


pub const DEFAULT_OSQUERY_DEADLINE_SECONDS: u64 = 60;


pub const MAX_OSQUERY_DEADLINE_SECONDS: u64 = 600;


pub const PRLIMIT_PATH: &str = "/usr/bin/prlimit";


pub const MIN_OSQUERY_MEMORY_BYTES: u64 = 67_108_864;


pub const DEFAULT_OSQUERY_MEMORY_BYTES: u64 = 536_870_912;


pub const MAX_OSQUERY_MEMORY_BYTES: u64 = 2_147_483_648;


pub const MIN_OSQUERY_TEMP_BYTES: u64 = 65_536;


pub const DEFAULT_OSQUERY_TEMP_BYTES: u64 = 262_144;


pub const MAX_OSQUERY_TEMP_BYTES: u64 = 4_194_304;


pub const MIN_OSQUERY_TEMP_TOTAL_BYTES: u64 = 16_777_216;


pub const DEFAULT_OSQUERY_TEMP_TOTAL_BYTES: u64 = 33_554_432;


pub const MAX_OSQUERY_TEMP_TOTAL_BYTES: u64 = 67_108_864;


pub const TEMP_TOTAL_MEMORY_DIVISOR: u64 = 4;


pub const UNSHARE_PATH: &str = "/usr/bin/unshare";


pub const NSENTER_PATH: &str = "/usr/bin/nsenter";


pub const MOUNT_PATH: &str = "/usr/bin/mount";


pub const UMOUNT_PATH: &str = "/usr/bin/umount";


pub const SYSTEMCTL_PATH: &str = "/usr/bin/systemctl";


/// The unit the packages install; the resume of a Stop starts it.
pub const AGENT_UNIT_NAME: &str = "ostyr-agent-linux.service";


pub const AGENT_PACKAGE_NAME: &str = "ostyr-agent";


/// The exit status of an authorised end: the unit lists it in `RestartPreventExitStatus` and `SuccessExitStatus`.
pub const AUTHORISED_STOP_EXIT: u8 = 78;


/// The exit status of an authorised update restart: never 0, 1 or `AUTHORISED_STOP_EXIT`, so `Restart=always` starts the new binary now on disk.
pub const UPDATE_RESTART_EXIT: u8 = 75;


/// The seconds a new binary has, from its start, to get its heartbeat answered before it is rolled back.
pub const HEALTH_DEADLINE_SECONDS: u64 = 300;


/// The starts of a pending binary after which the next one rolls back (the count includes that start).
pub const MAX_PENDING_STARTS: u32 = 3;


/// Wall seconds allowed on top of the deadline between the install and the first start that sees the marker.
pub const RESTART_MARGIN_SECONDS: u64 = 120;


pub const DEFAULT_CREDENTIALS_PATH: &str = "/etc/tetragon/tetragon.conf.d/enable-process-cred";


pub const NFT_PATH: &str = "/usr/sbin/nft";


pub const MAX_ENDPOINTS: usize = 8;


pub const MAX_DNS_RESOLVERS: usize = 4;


pub const DEFAULT_SENSOR_WINDOW_SECONDS: u64 = 120;


pub const DEFAULT_SENSOR_INTERVAL_SECONDS: u64 = 10;


pub const DEFAULT_MAX_RESTARTS_PER_HOUR: u64 = 6;


pub const MAX_SENSOR_WINDOW_SECONDS: u64 = 240;


pub const MAX_SENSOR_INTERVAL_SECONDS: u64 = 30;


pub const MAX_RESTARTS_PER_HOUR_CEILING: u64 = 60;


pub const MIN_PACKAGES_INTERVAL_SECONDS: u64 = 3_600;


pub const DEFAULT_PACKAGES_INTERVAL_SECONDS: u64 = 86_400;


pub const MAX_PACKAGES_INTERVAL_SECONDS: u64 = 604_800;


pub const MIN_PACKAGES_DEADLINE_SECONDS: u64 = 10;


pub const DEFAULT_PACKAGES_DEADLINE_SECONDS: u64 = 120;


pub const MAX_PACKAGES_DEADLINE_SECONDS: u64 = 600;


pub const MIN_JOURNAL_INTERVAL_SECONDS: u64 = 10;


pub const DEFAULT_JOURNAL_INTERVAL_SECONDS: u64 = 60;


pub const MAX_JOURNAL_INTERVAL_SECONDS: u64 = 3_600;


pub const MIN_JOURNAL_DEADLINE_SECONDS: u64 = 30;


pub const DEFAULT_JOURNAL_DEADLINE_SECONDS: u64 = 30;


pub const MAX_JOURNAL_DEADLINE_SECONDS: u64 = 300;


pub const MIN_JOURNAL_ENTRIES_PER_ROUND: u64 = 1;


pub const DEFAULT_JOURNAL_ENTRIES_PER_ROUND: u64 = 1_000;


pub const MAX_JOURNAL_ENTRIES_PER_ROUND: u64 = 10_000;


pub const MIN_SURICATA_INTERVAL_SECONDS: u64 = 10;


pub const DEFAULT_SURICATA_INTERVAL_SECONDS: u64 = 10;


pub const MAX_SURICATA_INTERVAL_SECONDS: u64 = 3_600;


pub const MIN_SURICATA_EVENTS_PER_ROUND: u64 = 1;


pub const DEFAULT_SURICATA_EVENTS_PER_ROUND: u64 = 5_000;


pub const MAX_SURICATA_EVENTS_PER_ROUND: u64 = 100_000;


pub const DEFAULT_SURICATA_EVE_PATH: &str = "/var/log/suricata/eve.json";


/// The socket of the Debian and Ubuntu package, by its canonical path: `/var/run` is a link, which the scan refuses.
pub const DEFAULT_CLAMAV_SOCKET: &str = "/run/clamav/clamd.ctl";


pub const MIN_CLAMAV_SCAN_BYTES: u64 = 1_048_576;


pub const MIN_CLAMAV_DEADLINE_SECONDS: u64 = 10;


pub const DEFAULT_CLAMAV_DEADLINE_SECONDS: u64 = 600;


pub const MAX_CLAMAV_DEADLINE_SECONDS: u64 = 3_600;


pub const MIN_DOCKER_INTERVAL_SECONDS: u64 = 10;


pub const DEFAULT_DOCKER_INTERVAL_SECONDS: u64 = 10;


pub const MAX_DOCKER_INTERVAL_SECONDS: u64 = 3_600;


pub const MIN_DOCKER_EVENTS_PER_ROUND: u64 = 1;


pub const DEFAULT_DOCKER_EVENTS_PER_ROUND: u64 = 5_000;


pub const MAX_DOCKER_EVENTS_PER_ROUND: u64 = 100_000;


pub const MIN_DOCKER_FILES: u64 = 1;


pub const DEFAULT_DOCKER_FILES: u64 = 128;


pub const MAX_DOCKER_FILES: u64 = 512;


pub const MAX_DOCKER_EXCLUDE_IDS: usize = 64;


pub const DEFAULT_DOCKER_CONTAINERS_DIR: &str = "/var/lib/docker/containers";


pub const MIN_UPDATE_INTERVAL_SECONDS: u64 = 300;


pub const DEFAULT_UPDATE_INTERVAL_SECONDS: u64 = 21_600;


pub const MAX_UPDATE_INTERVAL_SECONDS: u64 = 604_800;


pub const DEFAULT_UPDATE_DEADLINE_SECONDS: u64 = 120;


pub const MIN_METRICS_INTERVAL_SECONDS: u64 = 10;


pub const DEFAULT_METRICS_INTERVAL_SECONDS: u64 = 60;


pub const MAX_METRICS_INTERVAL_SECONDS: u64 = 3_600;


pub const MAX_UPDATE_DEADLINE_SECONDS: u64 = 600;


/// The lines of a `planted.tsv` one token can add: the token and at most 127 directories above it (a path is at most 255 bytes).
pub const PLANTED_LINES_PER_TOKEN: u64 = 128;


/// The bytes of one `planted.tsv` line: a path of at most 255 bytes, two tabs, two decimal numbers of at most 20 digits, the newline.
pub const PLANTED_LINE_BYTES: u64 = 300;


/// The size cap of `planted.tsv`: 32 tokens per role (`MAX_HONEYTOKENS`) times 128 lines times 300 bytes, 1 228 800 bytes.
pub const MAX_PLANTED_BYTES: u64 = linux_fim::limits::MAX_HONEYTOKENS as u64 * PLANTED_LINES_PER_TOKEN * PLANTED_LINE_BYTES;


/// Upper bound of the polls and agent runs of one process; the cap exists because the rules forbid an unbounded loop.
pub const MAX_POLLS: u64 = u64::MAX;


/// The bounds of the source: the part of the file applied by a reload.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SourceSettings {
    pub poll_millis: u64,
    pub max_line_bytes: u64,
    pub max_spool_bytes: u64,
    pub max_lines_per_poll: u64,
    pub dedup: bool,
    #[serde(skip)]
    pub fim: Option<Arc<FimPlan>>,
}


/// The `fim` section of the settings file: the role table, the role to watch and the planter's `planted.tsv`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FimFile {
    pub table: PathBuf,
    pub role: String,
    pub planted: PathBuf,
}


/// One validated FIM snapshot, built from the bytes of the files in one read: policy names, declared sets with the planted identities, digests of the table and `planted.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FimPlan {
    pub role: String,
    pub policies: Vec<String>,
    pub sets: WatchSets,
    pub table_sha256: String,
    pub planted_sha256: String,
}


/// The part of an export line that says who acted (`process_kprobe.process`); a reader for the fields linux-fim does not keep.
#[derive(Debug, Deserialize)]
pub struct FimOriginLine {
    #[serde(default)]
    pub process_kprobe: FimOriginKprobe,
}


#[derive(Debug, Default, Deserialize)]
pub struct FimOriginKprobe {
    #[serde(default)]
    pub process: FimOrigin,
}


/// Who acted, as Tetragon wrote it: a field the line does not give, or that cannot be read, is absent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct FimOrigin {
    pub uid: Option<u32>,
    pub docker: Option<String>,
    pub ns: Option<FimNamespaces>,
}


#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct FimNamespaces {
    pub mnt: Option<FimNamespace>,
}


#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct FimNamespace {
    pub inum: Option<u32>,
    pub is_host: Option<bool>,
}


impl Default for SourceSettings {
    fn default() -> Self {
        Self {
            poll_millis: DEFAULT_POLL_MILLIS,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_spool_bytes: DEFAULT_MAX_SPOOL_BYTES,
            max_lines_per_poll: DEFAULT_MAX_LINES_PER_POLL,
            dedup: false,
            fim: None,
        }
    }
}


/// The bounds of the sensor supervisor: window of no export progress, seconds between checks, restart cap per hour (zero never restarts).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SensorSettings {
    pub window_seconds: u64,
    pub interval_seconds: u64,
    pub max_restarts_per_hour: u64,
}


impl Default for SensorSettings {
    fn default() -> Self {
        Self {
            window_seconds: DEFAULT_SENSOR_WINDOW_SECONDS,
            interval_seconds: DEFAULT_SENSOR_INTERVAL_SECONDS,
            max_restarts_per_hour: DEFAULT_MAX_RESTARTS_PER_HOUR,
        }
    }
}


/// The package manager whose missing updates are listed; `none` (the default) lists nothing, the agent never guesses the family.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Manager {
    Apt,
    Dnf,
    #[default]
    None,
}


/// The live-reloaded bounds of the update inventory: the manager, seconds between runs, and the deadline of each command.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct UpdateSettings {
    pub manager: Manager,
    pub interval_seconds: u64,
    pub deadline_seconds: u64,
}


impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            manager: Manager::None,
            interval_seconds: DEFAULT_UPDATE_INTERVAL_SECONDS,
            deadline_seconds: DEFAULT_UPDATE_DEADLINE_SECONDS,
        }
    }
}


/// The live-reloaded installed-package inventory: off until an operator turns it on, seconds between runs, and the deadline of the `dpkg-query` child.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct PackagesSettings {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub deadline_seconds: u64,
}


impl Default for PackagesSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: DEFAULT_PACKAGES_INTERVAL_SECONDS,
            deadline_seconds: DEFAULT_PACKAGES_DEADLINE_SECONDS,
        }
    }
}


/// The live-reloaded journald source: off until an operator turns it on, seconds between rounds, the deadline of one `journalctl` run and the entries read per round.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct JournalSettings {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub deadline_seconds: u64,
    pub max_entries_per_round: u64,
}


impl Default for JournalSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: DEFAULT_JOURNAL_INTERVAL_SECONDS,
            deadline_seconds: DEFAULT_JOURNAL_DEADLINE_SECONDS,
            max_entries_per_round: DEFAULT_JOURNAL_ENTRIES_PER_ROUND,
        }
    }
}


/// One `journalctl` run: the program, its arguments, the deadline, the lines it may deliver (the entries plus the cursor trailer) and the line cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalSpec {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub deadline: Duration,
    pub max_lines: usize,
    pub max_line_bytes: u64,
}


/// How a `journalctl` run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalEnd {
    Exited(Option<i32>),
    Deadline,
    Capped,
    Stopped,
    SpawnFailed,
    ReadFailed,
}


/// What one round counted; nothing here holds journal text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalCounts {
    pub spooled: u64,
    pub refused: u64,
    pub oversized: u64,
    pub no_cursor: u64,
    pub unusable: u64,
    pub over_cap: u64,
    pub spool_full: u64,
    pub deadline: u64,
    pub seek_failed: u64,
    pub spawn_failed: u64,
    pub exit_failed: u64,
    pub overrun: u64,
    pub read_failed: u64,
    pub cursor_invalid: u64,
    pub no_progress: u64,
}


/// The faulty states already logged, so a state is logged on entry and exit only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalMemory {
    pub seek_failed: bool,
    pub spawn_failed: bool,
    pub no_progress: bool,
}


/// Where the journald source reads and writes; `run` is injected, the program path is a constant of `journal.rs`.
#[derive(Clone, Debug)]
pub struct JournalEnv {
    pub program: PathBuf,
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub cursor_file: PathBuf,
    pub state: Arc<StateDir>,
    pub lock: SpoolLock,
    pub line_limit: usize,
    pub run: JournalRunFn,
    pub spawn: SpawnFn,
}


/// Where the scan of one line stands: before the object, at a top-level key, inside a string or after the closing brace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScanPhase {
    #[default]
    KeyWanted,
    InKey,
    AfterKey,
    ValueWanted,
    InCursorValue,
    Other,
}


/// The live-reloaded Suricata EVE source: off until an operator turns it on, the absolute path of `eve.json`, seconds between rounds and the lines read per round.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SuricataSettings {
    pub enabled: bool,
    pub eve_path: PathBuf,
    pub interval_seconds: u64,
    pub max_events_per_round: u64,
}


impl Default for SuricataSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            eve_path: PathBuf::from(DEFAULT_SURICATA_EVE_PATH),
            interval_seconds: DEFAULT_SURICATA_INTERVAL_SECONDS,
            max_events_per_round: DEFAULT_SURICATA_EVENTS_PER_ROUND,
        }
    }
}


/// The live-reloaded antivirus scan settings: off until an operator turns it on, the socket of clamd, the largest file scanned and the total time of one scan.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ClamavSettings {
    pub enabled: bool,
    pub socket: PathBuf,
    pub max_scan_bytes: u64,
    pub deadline_seconds: u64,
}


impl Default for ClamavSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            socket: PathBuf::from(DEFAULT_CLAMAV_SOCKET),
            max_scan_bytes: CLAMD_MAX_SCAN_BYTES,
            deadline_seconds: DEFAULT_CLAMAV_DEADLINE_SECONDS,
        }
    }
}


/// What the EVE source counted; nothing here holds EVE text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SuricataCounts {
    pub spooled: u64,
    pub skipped_anomaly: u64,
    pub skipped_drop: u64,
    pub skipped_other: u64,
    pub unparsed: u64,
    pub malformed: u64,
    pub oversized: u64,
    pub over_cap: u64,
    pub spool_full: u64,
    pub open_refused: u64,
    pub missing: u64,
    pub cursor_invalid: u64,
    pub cursor_failed: u64,
    pub rotations: u64,
    pub truncated: u64,
    pub rotated_while_down: u64,
    pub successors_refused: u64,
    pub successors_missed: u64,
    pub rotated_unread_bytes: u64,
    pub missed_bytes: u64,
    pub read_failed: u64,
}


/// The followed file kept between rounds, with the path it was opened from and the position its cursor file holds.
#[derive(Clone, Debug)]
pub struct SuricataHeld {
    pub path: PathBuf,
    pub follower: ndr::model::Follower,
    pub stored: (u64, u64, u64),
}


/// What one round gave: its counts and the follower to keep for the next round.
#[derive(Debug)]
pub struct SuricataRound {
    pub counts: SuricataCounts,
    pub held: Option<SuricataHeld>,
}


/// Where the EVE source writes: the cursor lives in the held state directory under the file name of `cursor_file`.
#[derive(Clone, Debug)]
pub struct SuricataEnv {
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub cursor_file: PathBuf,
    pub state: Arc<StateDir>,
    pub lock: SpoolLock,
    pub line_limit: usize,
    pub spawn: SpawnFn,
    pub host: Option<String>,
    pub store: crate::types::StoreCursorFn,
}


/// The live-reloaded Docker log source: off until an operator turns it on, the containers directory, seconds between rounds, lines per round, followers kept and container ids never followed.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct DockerLogsSettings {
    pub enabled: bool,
    pub containers_dir: PathBuf,
    pub interval_seconds: u64,
    pub max_events_per_round: u64,
    pub max_files: u64,
    pub exclude_ids: Vec<String>,
}


impl Default for DockerLogsSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            containers_dir: PathBuf::from(DEFAULT_DOCKER_CONTAINERS_DIR),
            interval_seconds: DEFAULT_DOCKER_INTERVAL_SECONDS,
            max_events_per_round: DEFAULT_DOCKER_EVENTS_PER_ROUND,
            max_files: DEFAULT_DOCKER_FILES,
            exclude_ids: Vec::new(),
        }
    }
}


/// What the Docker log source counted; nothing here holds log text, a path or a name a container chose.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DockerCounts {
    pub spooled: u64,
    pub unparsed: u64,
    pub too_long: u64,
    pub malformed: u64,
    pub oversized: u64,
    pub over_cap: u64,
    pub spool_full: u64,
    pub dir_missing: u64,
    pub dir_refused: u64,
    pub scan_truncated: u64,
    pub files_over_cap: u64,
    pub excluded: u64,
    pub no_log: u64,
    pub open_refused: u64,
    pub cursor_invalid: u64,
    pub cursor_failed: u64,
    pub cursors_dropped: u64,
    pub rotations: u64,
    pub truncated: u64,
    pub rotated_while_down: u64,
    pub successors_refused: u64,
    pub successors_missed: u64,
    pub rotated_unread_bytes: u64,
    pub missed_bytes: u64,
    pub read_failed: u64,
    pub names_unreadable: u64,
    pub names_too_big: u64,
    pub names_bad_json: u64,
    pub names_mismatch: u64,
    pub names_too_many_labels: u64,
    pub names_refused: u64,
}


/// The name and the Compose service a container's creator chose, the rounds since they were read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DockerNames {
    pub container: Option<String>,
    pub service: Option<String>,
    pub age: u32,
}


/// One followed container: its log follower, the directory handle every open of its log goes through, the rounds it has not grown and the position its cursor file holds.
#[derive(Clone, Debug)]
pub struct DockerFollowed {
    pub follower: ndr::model::Follower,
    pub dir: Arc<OwnedFd>,
    pub idle_rounds: u32,
    pub names: DockerNames,
    pub stored: (u64, u64, u64),
}


/// The followers kept between rounds by container id, the containers directory they came from, the rounds a cursor file has had no container and the rounds run (the drain start rotates by it).
#[derive(Clone, Debug)]
pub struct DockerHeld {
    pub containers_dir: PathBuf,
    pub rounds: u64,
    pub followers: BTreeMap<String, DockerFollowed>,
    pub gone: BTreeMap<String, u32>,
}


/// What one round gave: its counts and what to keep for the next round.
#[derive(Debug)]
pub struct DockerRound {
    pub counts: DockerCounts,
    pub held: DockerHeld,
}


/// A container directory the scan accepted: its id, its device and modification time (the handle is closed again, so a scan holds one descriptor at a time).
#[derive(Debug)]
pub struct DockerFound {
    pub id: String,
    pub device: u64,
    pub modified: i64,
}


/// Where the Docker source writes: one cursor file per container, named after `cursor_file` and the container id, in the held state directory.
#[derive(Clone, Debug)]
pub struct DockerEnv {
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub cursor_file: PathBuf,
    pub state: Arc<StateDir>,
    pub lock: SpoolLock,
    pub line_limit: usize,
    pub spawn: SpawnFn,
    pub host: Option<String>,
    pub store: crate::types::StoreDockerCursorFn,
}


/// The byte-by-byte state of one journal line: depth, string and escape state, the top-level key and the kept `__CURSOR` value (at most 256 bytes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CursorScan {
    pub depth: u32,
    pub opened: bool,
    pub closed: bool,
    pub malformed: bool,
    pub in_string: bool,
    pub escaped: bool,
    pub phase: ScanPhase,
    pub key: Vec<u8>,
    pub key_bad: bool,
    pub cursor_key: bool,
    pub cursor_keys: u32,
    pub cursor_invalid: bool,
    pub value: Vec<u8>,
    pub value_bad: bool,
    pub value_done: bool,
}


/// One line of a run as the reader saw it: the kept prefix, whether the rest was skipped, whether the newline arrived and the scanned cursor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalEntry {
    pub kept: Vec<u8>,
    pub too_long: bool,
    pub complete: bool,
    pub cursor: Option<String>,
}


/// A line being read: what is kept so far, the scan, whether a byte or the newline came, and a read error that ended it.
#[derive(Debug, Default)]
pub struct EntryRead {
    pub entry: JournalEntry,
    pub scan: CursorScan,
    pub seen: bool,
    pub ended: bool,
    pub error: Option<std::io::Error>,
}


/// One round in progress: the mapped lines waiting for their append, the cursor of the last line seen and the one on disk.
#[derive(Debug, Default)]
pub struct JournalRound {
    pub chunk: Vec<String>,
    pub chunk_bytes: usize,
    pub pending_cursor: Option<String>,
    pub saved_cursor: Option<String>,
    pub trailer: Option<String>,
    pub lines: usize,
    pub full: bool,
    pub counts: JournalCounts,
}


/// One installed package as `dpkg-query` lists it, every field already checked against its grammar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub architecture: String,
    pub version: String,
    pub source_name: String,
    pub source_version: String,
}


/// Why one `dpkg-query` line is not an event; the name is a key of the summary's `skipped`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PackageSkip {
    LineTooLong,
    Malformed,
    BadName,
    UnparsableVersion,
    BadSource,
    MultiLine,
    NotInstalled,
    ConfigFiles,
    UnknownStatus,
}


/// The kept packages (at most the event cap), the skipped lines per reason and the valid packages left out by the cap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageList {
    pub packages: Vec<Package>,
    pub skipped: BTreeMap<PackageSkip, usize>,
    pub truncated: usize,
}


/// Where the package inventory reads and writes; `run` is injected, the program path is a constant of `packages.rs`, `root` and `read` give the host identity.
#[derive(Clone, Debug)]
pub struct PackageEnv {
    pub root: PathBuf,
    pub read: ReadFn,
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub counter_file: PathBuf,
    pub state: Arc<StateDir>,
    pub lock: SpoolLock,
    pub line_limit: usize,
    pub max_events: usize,
    pub run: PackageRunFn,
    pub stamp: StampFn,
    pub spawn: SpawnFn,
}


/// The line being cut from the stream: at most `MAX_PACKAGE_LINE_BYTES + 1` bytes are kept, the first byte decides a continuation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineCut {
    pub buffer: Vec<u8>,
    pub first: Option<u8>,
}


/// One finished line: its bytes when within the cap, else only its first byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageLine {
    Kept(Vec<u8>),
    Long { first: Option<u8> },
}


/// The live-reloaded host-metric settings: seconds between samples and the absolute paths whose file system is measured (at most `MAX_MOUNTS`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsSettings {
    pub interval_seconds: u64,
    pub mounts: Vec<PathBuf>,
}


impl Default for MetricsSettings {
    fn default() -> Self {
        Self {
            interval_seconds: DEFAULT_METRICS_INTERVAL_SECONDS,
            mounts: vec![PathBuf::from("/")],
        }
    }
}


/// What one round remembers of the previous sample: the boot and the CPU counters the next ratio is taken against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetricsMemory {
    pub boot_id: Option<String>,
    pub cpu: Option<CpuTimes>,
    pub identity: HostIdentity,
    pub identity_read_at: Option<u64>,
}


/// The host identity read from the hostname file and `/etc/os-release`; each field is absent when refused.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostIdentity {
    pub name: Option<String>,
    pub os_id: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
}


/// What the metric rounds did: lines spooled, rounds refused by a full spool, rounds whose line exceeded the line limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MetricsTotals {
    pub published: u64,
    pub spool_full: u64,
    pub too_long: u64,
}


/// The injected world of the metric rounds: the root of `proc`, the spool files, the line limit, the file reader and the file system statistics call.
#[derive(Clone)]
pub struct MetricsEnv {
    pub root: PathBuf,
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub lock: SpoolLock,
    pub line_limit: usize,
    pub read: ReadFn,
    pub stat: StatFn,
    pub exists: ExistsFn,
    pub list: ListFn,
    pub spawn: SpawnFn,
}


/// The live-reloaded osquery settings: the deadline, the address-space limit, the largest temp file and the total temp space (one tmpfs) of one query; every program path is a `const`, never a setting.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct OsquerySettings {
    pub deadline_seconds: u64,
    pub max_memory_bytes: u64,
    pub max_temp_bytes: u64,
    pub max_temp_total_bytes: u64,
}


impl Default for OsquerySettings {
    fn default() -> Self {
        Self {
            deadline_seconds: DEFAULT_OSQUERY_DEADLINE_SECONDS,
            max_memory_bytes: DEFAULT_OSQUERY_MEMORY_BYTES,
            max_temp_bytes: DEFAULT_OSQUERY_TEMP_BYTES,
            max_temp_total_bytes: DEFAULT_OSQUERY_TEMP_TOTAL_BYTES,
        }
    }
}


/// Where one query runs: `state_dir` holds the private logger directory, `trusted_uid` is the owner every checked path must have, `tools` the programs judged before a run (the `const` ones in production, `tool_paths`), `run` and `release` are injected.
#[derive(Clone, Debug)]
pub struct OsqueryEnv {
    pub state_dir: PathBuf,
    pub trusted_uid: u32,
    pub run: UpdateRunFn,
    pub release: ReleaseFn,
    pub tools: Vec<PathBuf>,
    pub spawn: SpawnFn,
}


/// The rows of one query, each a column to value map, and how many rows were refused alone for breaking a bound.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryRows {
    pub rows: Vec<BTreeMap<String, String>>,
    pub refused_rows: usize,
}


/// What a consent dialog ended with; it deliberately has no `Debug`: `entry` is what the user typed, possibly a password, and is never logged.
pub struct PromptReply {
    pub exit: Option<i32>,
    pub entry: Vec<u8>,
}


/// One command of the generalised bounded runner: `environment` of `None` inherits the agent's, `Some` clears it and sets exactly those variables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub environment: Option<Vec<(String, String)>>,
    pub accepted_codes: Vec<i32>,
    pub max_output: u64,
}


/// Why a run listed nothing; the name is the `outcome` of the summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    TimedOut,
    TooLarge,
    Exit(Option<i32>),
    Spawn,
}


/// The facts of one run's summary line; `exit_code` is the status of a command that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SummaryFacts<'a> {
    pub run_id: u64,
    pub outcome: &'a str,
    pub count: usize,
    pub oversized: usize,
    pub truncated: usize,
    pub exit_code: Option<i32>,
    pub lists_age_seconds: Option<u64>,
    pub counter_reset: bool,
}


/// Where the update inventory reads and writes; `run` is injected, the program paths are constants of `updates.rs`.
#[derive(Clone, Debug)]
pub struct UpdateEnv {
    pub lists_dir: PathBuf,
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub counter_file: PathBuf,
    pub state: Arc<StateDir>,
    pub lock: SpoolLock,
    pub tenant: String,
    pub device_id: String,
    pub line_limit: usize,
    pub max_events: usize,
    pub limits: Limits,
    pub run: UpdateRunFn,
    pub stamp: StampFn,
    pub spawn: SpawnFn,
    pub host: Option<String>,
}


pub fn default_credentials_path() -> PathBuf {
    PathBuf::from(DEFAULT_CREDENTIALS_PATH)
}


/// A platform or relay endpoint the isolated host may still reach: a parsed address, so no setting text reaches the ruleset, and a TCP port.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub address: IpAddr,
    pub port: u16,
}


/// What network isolation still lets through: the endpoints, and the DNS resolvers only when named.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct IsolationSettings {
    pub endpoints: Vec<Endpoint>,
    pub dns: Vec<IpAddr>,
}


/// One action of the `agent_isolation` example.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationAction {
    Isolate,
    Release,
    Status,
}


/// The settings file; `settings`, `sensor` and `updates` are live-reloaded, the paths are read at start; no program path is a setting (`SYSTEMCTL_PATH`, `NFT_PATH` are consts).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxFile {
    pub agent_file: PathBuf,
    pub export_path: PathBuf,
    pub cursor_file: PathBuf,
    pub audit_file: PathBuf,
    #[serde(default)]
    pub settings: SourceSettings,
    #[serde(default)]
    pub sensor: SensorSettings,
    #[serde(default)]
    pub updates: UpdateSettings,
    #[serde(default)]
    pub packages: PackagesSettings,
    #[serde(default)]
    pub journal: JournalSettings,
    #[serde(default)]
    pub suricata: SuricataSettings,
    #[serde(default)]
    pub clamav: ClamavSettings,
    #[serde(default)]
    pub docker_logs: DockerLogsSettings,
    #[serde(default)]
    pub osquery: OsquerySettings,
    #[serde(default)]
    pub metrics: MetricsSettings,
    #[serde(default)]
    pub exec_probe: ExecProbeSettings,
    #[serde(default)]
    pub isolation: IsolationSettings,
    #[serde(default = "default_credentials_path")]
    pub credentials_path: PathBuf,
    #[serde(default)]
    pub fim: Option<FimFile>,
    #[serde(skip)]
    pub policy_sha256: Option<String>,
    #[serde(skip)]
    pub policy_refused: Option<&'static str>,
}


/// The `policy.yaml` overlay: exactly the live sections that name no path and no program, each optional; a section present replaces the same section whole.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub settings: Option<SourceSettings>,
    pub sensor: Option<SensorSettings>,
    pub updates: Option<UpdateSettings>,
    pub packages: Option<PackagesSettings>,
    pub metrics: Option<MetricsSettings>,
    pub exec_probe: Option<ExecProbeSettings>,
}


/// The exec probe switch, off until an operator turns it on because exec events duplicate Tetragon's `process_exec`, and the decoy files the file probe flags on every open, reads included: absolute paths of at most `ebpf_probes::decoy::MAX_DECOYS`, only in the settings file (the policy overlay cannot name a path).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ExecProbeSettings {
    pub enabled: bool,
    pub decoys: Vec<String>,
}


/// Where the reader is: file identity, offset of the first unread byte, and whether that offset is inside a skipped overlong line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    pub skipping: bool,
}


/// The followed export file: its persisted cursor and the handle kept open, so a rotated file is drained before the new one is opened.
#[derive(Debug, Default)]
pub struct Follower {
    pub cursor: Cursor,
    pub current: Option<File>,
    pub notes: Notes,
}


/// The state directory held open: the cursor and its temporary file are opened and renamed relative to this handle, never through the path.
#[derive(Debug)]
pub struct StateDir {
    pub handle: File,
}


/// Consecutive polls spent in each logged state (zero when not in it), so a state is logged on entry and exit only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Notes {
    pub full_polls: u64,
    pub unusable_polls: u64,
    pub dedup_full_polls: u64,
    pub losses: [LossState; LOSS_COUNT],
}


/// The number of causes that may hide a change of a watched file (`fim::LOSSES`).
pub const LOSS_COUNT: usize = 5;


/// One cause of a possible loss: whether its record is still to be written, and the monotonic second of the last one written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LossState {
    pub owed: bool,
    pub told_at: Option<u64>,
}


/// The causes of a possible loss one poll met.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Losses {
    pub line_too_long: bool,
    pub line_unreadable: bool,
    pub spool_full: bool,
    pub file_missed: bool,
    pub records_cut: bool,
}


/// The spool line of a classified export line and its `event.action`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FimRecord {
    pub action: &'static str,
    pub line: String,
}


#[derive(Clone, Debug)]
pub struct Paths {
    pub export: PathBuf,
    pub cursor_file: PathBuf,
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub lock: SpoolLock,
    pub spawn: SpawnFn,
    pub host: Option<String>,
    pub monotonic: MonotonicFn,
}


#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stop {
    #[default]
    Running,
    Eof,
    Full,
    Partial,
    Capped,
}


/// What one poll did; `fim_*` count file records only, `too_long` and `unreadable` the lines that may have hidden one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub spooled: u64,
    pub malformed: u64,
    pub unknown: u64,
    pub oversized: u64,
    pub fim: u64,
    pub fim_weak: u64,
    pub fim_unnamed: u64,
    pub fim_cut: u64,
    pub too_long: u64,
    pub unreadable: u64,
    pub collapsed: u64,
    pub dedup_table_full: u64,
    pub rotated: bool,
    pub truncated: bool,
    pub missing: bool,
    pub stop: Stop,
}


/// Why the agent ends on purpose; a Stop outranks an Update that falls in the same window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum EndReason {
    #[default]
    None,
    Update,
    Stop,
}


/// The two handles that end the agent on purpose: the reason and the wake-up of the main loop.
#[derive(Clone, Debug)]
pub struct EndHandles {
    pub reason: Arc<parking_lot::Mutex<EndReason>>,
    pub requested: Arc<tokio::sync::Notify>,
}


#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub polls: u64,
    pub spooled: u64,
    pub malformed: u64,
    pub unknown: u64,
    pub oversized: u64,
    pub fim: u64,
    pub collapsed: u64,
    pub dedup_table_full: u64,
    pub rotations: u64,
    pub failures: u64,
    pub agent_runs: u64,
    pub waiting: bool,
    pub refused: bool,
    pub end: EndReason,
}


/// Jiffies per CPU state from the aggregate `cpu ` line of `proc/stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}


#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LoadAverage {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}


#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MountStat {
    pub mount: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
}


/// The mounts that answered, how many failed and how many paths were left out by the `MAX_MOUNTS` cap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MountSurvey {
    pub mounts: Vec<MountStat>,
    pub failed: u64,
    pub omitted: u64,
}


/// One reading of the host counters; a value that could not be read is `None`, never a guess.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostSample {
    pub cpu: Option<CpuTimes>,
    pub mem_total_bytes: Option<u64>,
    pub mem_available_bytes: Option<u64>,
    pub swap_total_bytes: Option<u64>,
    pub swap_free_bytes: Option<u64>,
    pub load: Option<LoadAverage>,
    pub oom_kill: Option<u64>,
    pub boot_id: Option<String>,
    pub uptime_seconds: Option<f64>,
    pub survey: MountSurvey,
    pub network: InterfaceSurvey,
}


/// The `operstate` of an interface as the gauges read it: `lowerlayerdown` is down; `unknown`, `dormant` and the rest are neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Up,
    Down,
    Other,
}


/// The physical interfaces of one sample; a key is `None` when it could not be read whole, and every key is `None` over a cap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceSurvey {
    pub up: Option<u64>,
    pub down: Option<u64>,
    pub receive_bytes: Option<u64>,
    pub transmit_bytes: Option<u64>,
    pub refused: u64,
    pub unread: u64,
    pub over_cap: bool,
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}


/// One accept rule of the isolation table: loopback of the named hook, IPv6 neighbour discovery, a path-MTU error of one listed flow, a destination address and port, or the tracked replies of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Loopback(&'static str),
    Neighbour,
    PathError { address: IpAddr, protocol: Protocol, port: u16 },
    Destination { address: IpAddr, protocol: Protocol, port: u16 },
    Reply { address: IpAddr, protocol: Protocol, port: u16 },
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationStatus {
    Absent,
    Active,
}


#[derive(Debug, Deserialize)]
pub struct TableJson {
    pub family: String,
    pub name: String,
}


#[derive(Debug, Deserialize)]
pub struct ChainJson {
    pub family: String,
    pub table: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub hook: Option<String>,
    pub prio: Option<i64>,
    pub policy: Option<String>,
}


#[derive(Debug, Deserialize)]
pub struct RuleJson {
    pub family: String,
    pub table: String,
    pub chain: String,
    pub expr: Vec<serde_json::Value>,
}


/// One element of the `nftables` array of `nft -j`; an element holding none of the known keys is a mismatch.
#[derive(Debug, Deserialize)]
pub struct ItemJson {
    pub table: Option<TableJson>,
    pub chain: Option<ChainJson>,
    pub rule: Option<RuleJson>,
    pub metainfo: Option<Box<serde_json::value::RawValue>>,
}


#[derive(Debug, Deserialize)]
pub struct ListingJson {
    pub nftables: Vec<Box<serde_json::value::RawValue>>,
}


/// Where the admin worker appends its command outcome lines: the live cap, the shared spool lock and paths, the clock and the failure counter.
pub struct OutcomeSink {
    pub settings: SharedSource,
    pub lock: SpoolLock,
    pub spool: PathBuf,
    pub sending: PathBuf,
    pub now: fn() -> OffsetDateTime,
    pub failed: AtomicU64,
    pub spawn: SpawnFn,
}


/// What one order's outcome line needs: the sink and the order's own identity (kind, key class, sequence, signed `issued_at`).
pub struct OutcomeTicket<'a> {
    pub sink: &'a OutcomeSink,
    pub command: CommandKind,
    pub kind: &'static str,
    pub key_class: KeyClass,
    pub sequence: u64,
    pub issued_at: u64,
}
