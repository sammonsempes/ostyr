use crate::error::CapabilityError;
use crate::error::IsolationError;
use crate::error::SensorError;
use crate::error::SourceError;
use crate::model::{
    ArrayMemory, ClamavSettings, CommandSpec, Cursor, DiskHealth, DiskPlace, DisksSettings, DisksState, DockerLogsSettings, ExecProbeSettings,
    Failure, Follower, HostLook, JournalEnd, JournalSettings, JournalSpec, LaneBook, LinuxFile, MetricsSettings, OsquerySettings, Package,
    PackageList, PackageSkip, PackagesSettings, Paths, PromptReply, RemoteSettings, SensorSettings, SourceSettings, StateDir, SuricataSettings,
    UnitMemory, UpdateSettings, WatchedUnit,
};
use arc_swap::ArcSwap;
use core_config::reload::ReloadEngine;
#[cfg(target_os = "linux")]
use ebpf_probes::decoy_fs::{DecoyError, DecoyFile, DecoySet};
#[cfg(target_os = "linux")]
use ebpf_probes::drain::ProbeDrain;
#[cfg(target_os = "linux")]
use ebpf_probes::error::{FileProbeUnavailable, LoadError};
#[cfg(target_os = "linux")]
use ebpf_probes::types::DecoyKey;
use parking_lot::Mutex;
use patch_inventory::model::Inventory;
use std::collections::BTreeMap;
use std::future::Future;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;


/// The follower of the export file, locked by the poll thread so a refused start leaves it where it was.
pub type SharedFollower = Arc<std::sync::Mutex<Follower>>;


pub type SharedSource = Arc<ArcSwap<SourceSettings>>;


/// A step run by a poll between the detection of a rotation and the drain of the old file; a test double injects a failure or a write there.
pub type StepFn = fn(&Paths);


/// Reads a file under a byte cap: `None` when absent, an error when larger than the cap; a test double injects a failure.
pub type ReadFn = fn(&Path, u64) -> Result<Option<Vec<u8>>, CapabilityError>;


/// A step run between the anchor and the reopen of a regular file, given the directory handle and the name; a test double swaps the name there.
pub type NameSwapFn = fn(&OwnedFd, &str);


/// A step run between the anchor and the reopen of a path; a test double swaps the file there.
pub type PathSwapFn = fn(&Path) -> std::io::Result<()>;


pub type SharedSensor = Arc<ArcSwap<SensorSettings>>;


pub type RunFuture = Pin<Box<dyn Future<Output = Result<String, SensorError>> + Send>>;


/// Runs a program with arguments and returns its bounded standard output; a test double injects a canned answer.
pub type RunFn = fn(PathBuf, Vec<String>) -> RunFuture;


pub type KillFn = fn(rustix::process::Pid) -> rustix::io::Result<()>;


/// Held by every writer of the spool and of its lanes in this process, with the state of the lanes, so a call's lines are never interleaved with another's.
pub type SpoolLock = Arc<Mutex<LaneBook>>;


/// Writes a segment at the end of the locked spool; injected so a write that stops half-way is tested.
pub type SegmentWriteFn = fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>;


pub type NftFuture = Pin<Box<dyn Future<Output = Result<String, IsolationError>> + Send>>;


/// Runs `nft` with arguments and returns its bounded standard output; a test double injects a canned answer.
pub type NftFn = fn(PathBuf, Vec<String>) -> NftFuture;


/// Opens the mount table for one reading; a test double injects a failure, or one in the middle.
pub type TableFn = fn(&Path) -> std::io::Result<Box<dyn std::io::Read>>;


/// Looks at one line of a table; false when it is not understood.
pub type LineFn<'visit> = &'visit mut dyn FnMut(&[u8]) -> bool;


/// What is kept of each array of the last look, by its name.
pub type ArrayMemories = std::collections::BTreeMap<String, ArrayMemory>;


/// The state of each disk, by its device name.
pub type DiskHealths = std::collections::BTreeMap<String, DiskHealth>;


pub type SharedDisks = Arc<ArcSwap<DisksSettings>>;


/// The words told about the disks that still hold on the platform, and when each was.
pub type DisksTold = Vec<(DisksState, u64)>;


/// Reads the file system statistics of a path, of a disk only through its place; a test double injects a canned answer or a failure.
pub type StatFn = fn(&Path, Option<&DiskPlace>) -> std::io::Result<rustix::fs::StatVfs>;


/// Pins a path below a directory handle without following a final link or asking the filesystem; a test double counts the names.
pub type PinPathFn = fn(BorrowedFd<'_>, &Path) -> std::io::Result<OwnedFd>;


/// The mount id of a handle; a test double names another mount, or none.
pub type MountIdFn = fn(BorrowedFd<'_>) -> Result<u64, crate::quarantine::Fault>;


/// Reads the file system statistics behind a handle; a test double counts the questions.
pub type StatVfsFn = fn(BorrowedFd<'_>) -> std::io::Result<rustix::fs::StatVfs>;


/// Tells whether a path exists without following a final symlink; a test double injects a canned answer or a failure.
pub type ExistsFn = fn(&Path) -> std::io::Result<bool>;


/// Lists at most the given number of entry names of a directory; a test double injects a canned list or a failure.
pub type ListFn = fn(&Path, usize) -> std::io::Result<Vec<std::ffi::OsString>>;


pub type SharedUpdates = Arc<ArcSwap<UpdateSettings>>;


pub type SharedPackages = Arc<ArcSwap<PackagesSettings>>;


pub type SharedJournal = Arc<ArcSwap<JournalSettings>>;


pub type SharedSuricata = Arc<ArcSwap<SuricataSettings>>;


/// The units to look at, from one reading of the settings.
pub type SharedUnits = Arc<ArcSwap<Vec<WatchedUnit>>>;


pub type UnitMemories = BTreeMap<WatchedUnit, UnitMemory>;


pub type SharedRemote = Arc<ArcSwap<RemoteSettings>>;


/// Reads the addresses of the machine's own interfaces.
pub type OwnAddressesFn = fn() -> std::io::Result<std::collections::HashSet<std::net::IpAddr>>;


pub type SharedClamav = Arc<ArcSwap<ClamavSettings>>;


/// The uid of the process behind a connected unix socket, as the kernel recorded it; a test double names another one.
pub type PeerUidFn = fn(&UnixStream) -> std::io::Result<u32>;


pub type SharedDocker = Arc<ArcSwap<DockerLogsSettings>>;


/// Stores the cursor of an EVE follower and returns 1 when the store failed, 0 when it held.
pub type StoreCursorFn = fn(&crate::model::SuricataEnv, &crate::suricata::StateNames, &ndr::model::Follower) -> Result<u64, SourceError>;


/// Stores the cursor of a container's follower under the cursor base name and the container id, and returns 1 when the store failed, 0 when it held.
pub type StoreDockerCursorFn = fn(&crate::model::DockerEnv, &str, &str, &ndr::model::Follower) -> Result<u64, SourceError>;


/// Reads the names of a container from its held directory, given its id; a test double removes the directory just before the read.
pub type ReadDockerNamesFn = fn(&OwnedFd, &str) -> (crate::model::DockerNames, crate::model::DockerCounts);


/// Receives each line of a `journalctl` run; `Ok(false)` stops the run, an error ends it and is returned.
pub type JournalSink<'sink> = dyn FnMut(crate::model::JournalEntry) -> Result<bool, SourceError> + 'sink;


/// Runs `journalctl` for one round and feeds its lines to the sink; a test double injects canned lines and ends.
pub type JournalRunFn = fn(&JournalSpec, &mut JournalSink<'_>) -> Result<JournalEnd, SourceError>;


pub type SharedOsquery = Arc<ArcSwap<OsquerySettings>>;


pub type SharedMetrics = Arc<ArcSwap<MetricsSettings>>;


pub type SharedExecProbe = Arc<ArcSwap<ExecProbeSettings>>;


/// What the probe thread returns: the polls it made, or the fixed reason it never ran.
#[cfg(target_os = "linux")]
pub type ProbeResult = Result<u32, LoadError>;


/// The decoy keys the file probe should hold, asked once before the attach and at every poll: `Some` when a refresh is due, else `None`.
#[cfg(target_os = "linux")]
pub type DecoyWanted<'a> = &'a mut dyn FnMut() -> Option<Vec<DecoyKey>>;


/// The settings position and map key of each decoy the kernel holds, shared between the probe thread's two closures.
#[cfg(target_os = "linux")]
pub type SharedDecoyIndex = Arc<ArcSwap<Vec<(usize, DecoyKey)>>>;


/// Resolves the decoy paths of one snapshot (production: `file_decoy::real_resolve`); a test double injects any outcome.
#[cfg(target_os = "linux")]
pub type ResolveFn = fn(&[String], &[DecoyFile]) -> Result<DecoySet, DecoyError>;


/// Loads the probes (the third argument is the tgid the file program skips in the kernel, 0 for none; the fourth asks for the decoy keys), calls the first closure once attached (the file probes that did not load or attach, whether file creation by a read-only open goes unseen) and polls until the flag is set (production: `ebpf_probes::loader::run_exec_probe` when built with `ebpf`, else `not_built`); a test double injects any outcome.
#[cfg(target_os = "linux")]
pub type ProbeFn =
    fn(&AtomicBool, u32, u32, DecoyWanted<'_>, &mut dyn FnMut(&[FileProbeUnavailable], bool), &mut dyn FnMut(Vec<ProbeDrain>)) -> ProbeResult;


#[cfg(target_os = "linux")]
pub type ProbeJob = Box<dyn FnOnce() -> ProbeResult + Send>;


/// Realtime minus monotonic nanoseconds; a test double injects any offset.
#[cfg(target_os = "linux")]
pub type OffsetFn = fn() -> i128;


/// The `event.action` of a file event and the path it is about.
pub type FimVerdict<'a> = (&'static str, Option<&'a str>);


/// Looks at one path of the host without following it (production: `fim::look_at_host`); a test double injects any change time and clock.
pub type HostLookFn = fn(&Path) -> std::io::Result<HostLook>;


/// Monotonic seconds; a test double injects any clock.
pub type MonotonicFn = fn() -> u64;


/// Monotonic nanoseconds, given the cgroup root so a test double can keep its clock in the tree it owns.
#[cfg(target_os = "linux")]
pub type NanosFn = fn(&std::path::Path) -> u64;


/// Starts the probe thread (production: `exec_probe::spawn_thread`); a test double injects a refusal.
#[cfg(target_os = "linux")]
pub type SpawnFn = fn(ProbeJob) -> std::io::Result<JoinHandle<ProbeResult>>;


/// A settings engine with the shared handles its subscriber keeps current.
pub type SettingsEngine = (
    ReloadEngine<LinuxFile>,
    SharedSource,
    SharedSensor,
    SharedUpdates,
    SharedOsquery,
    SharedMetrics,
    SharedExecProbe,
    SharedPackages,
);


pub type UpdateFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, SensorError>> + Send>>;


/// Runs one command under a deadline and returns its bounded standard output; a test double injects a canned answer.
pub type StampFn = fn() -> String;


pub type UpdateRunFn = fn(CommandSpec, Duration) -> UpdateFuture;


/// What a consent prompt run ended with: its exit code (`None` for a death by signal) and what it printed.
pub type PromptFuture = Pin<Box<dyn Future<Output = Result<PromptReply, SensorError>> + Send>>;


/// Runs one prompt command under a deadline and returns its exit code; a test double injects a canned answer.
pub type PromptRunFn = fn(CommandSpec, Duration) -> PromptFuture;


/// Fills the buffer from a random source and returns how many bytes it filled; a test double injects a fixed or a failing draw.
pub type DrawFn = fn(&mut [u8]) -> std::io::Result<usize>;


/// What an update run found: the inventory, or why it found nothing.
pub type Collected = Result<Inventory, Failure>;


/// Builds one osquery row from its raw JSON text, or refuses it; the counter lets a test see how many rows were built.
pub type RowBuilderFn = fn(&str, &mut usize) -> Option<BTreeMap<String, String>>;


/// Drops one mount of the private namespace (the production function runs `umount`); a test double injects a failure.
pub type ReleaseFn = fn(&std::path::Path) -> std::io::Result<()>;


pub type ChildKillFn = fn(&mut std::process::Child) -> std::io::Result<()>;


/// Reads a regular file under a byte cap (production: `trusted::read_trusted_capped`); a test double injects bytes or a failure.
pub type ReadBytesFn = fn(&std::path::Path, u64) -> Result<Vec<u8>, core_config::error::ConfigError>;


/// Judges an opened FIM input from its facts: regular file, mode, owner, the agent's user; a refusal is a fixed reason.
pub type JudgeFn = fn(bool, u32, u32, u32) -> Result<(), &'static str>;


/// Runs between the open of a FIM input and its judgement; production does nothing, a test swaps the path there.
pub type AfterOpenFn = fn(&std::path::Path);


/// Reads the metadata of an opened switch handle; a test double injects a failure.
pub type InspectFn = fn(&std::fs::File) -> std::io::Result<std::fs::Metadata>;


/// Reads the boot id file, at most the cap plus one byte.
#[cfg(target_os = "linux")]
pub type ReadBootIdFn = fn(usize) -> std::io::Result<Vec<u8>>;


/// The inode of the pid namespace of this process.
#[cfg(target_os = "linux")]
pub type NamespaceFn = fn() -> std::io::Result<u64>;


/// Opens a pidfd for a process.
#[cfg(target_os = "linux")]
pub type OpenPidfdFn = fn(rustix::process::Pid) -> Result<OwnedFd, rustix::io::Errno>;


/// Reads a file of `/proc/<pid>` by name, at most the cap plus one byte.
#[cfg(target_os = "linux")]
pub type ReadProcFn = fn(rustix::process::Pid, &str, usize) -> std::io::Result<Vec<u8>>;


/// Reads a link of `/proc/<pid>` by name without following it, at most the cap plus one byte.
#[cfg(target_os = "linux")]
pub type ReadLinkFn = fn(rustix::process::Pid, &str, usize) -> std::io::Result<Vec<u8>>;


/// At most this many pids of `/proc`, the lowest first.
#[cfg(target_os = "linux")]
pub type ListPidsFn = fn(usize) -> std::io::Result<Vec<rustix::process::Pid>>;


/// The number of the mount namespace of a process.
#[cfg(target_os = "linux")]
pub type MountNumberFn = fn(rustix::process::Pid) -> std::io::Result<u32>;


/// The identity of the root directory of a process.
#[cfg(target_os = "linux")]
pub type RootOfFn = fn(rustix::process::Pid) -> std::io::Result<crate::mount_scan::RootId>;


/// The live list of the mount namespaces that see the disk of the host.
#[cfg(target_os = "linux")]
pub type SharedNamespaces = Arc<ArcSwap<crate::mount_scan::HostNamespaces>>;


/// The nanoseconds the boot clock is ahead of the monotonic one.
#[cfg(target_os = "linux")]
pub type BootLeadFn = fn() -> u64;


/// True when the pidfd is readable now.
#[cfg(target_os = "linux")]
pub type PollPidfdFn = Box<dyn Fn(&OwnedFd) -> Result<bool, rustix::io::Errno> + Send + Sync>;


/// Sends SIGKILL through a pidfd.
#[cfg(target_os = "linux")]
pub type SendKillFn = fn(&OwnedFd) -> Result<(), rustix::io::Errno>;


/// Reads the agent's own `/proc/self/cgroup`.
#[cfg(target_os = "linux")]
pub type ReadSelfCgroupFn = fn() -> std::io::Result<Vec<u8>>;


/// The wall clock in seconds since the epoch; none when it reads before the epoch.
#[cfg(target_os = "linux")]
pub type WallClockFn = Box<dyn Fn() -> Option<u64> + Send + Sync>;


/// Runs the one reboot command under the bounded runner.
#[cfg(target_os = "linux")]
pub type RebootRunFn = Box<dyn Fn(CommandSpec) -> UpdateFuture + Send + Sync>;


/// Reads a file, at most the cap plus one byte.
#[cfg(target_os = "linux")]
pub type ReadScheduledFn = fn(&Path, usize) -> std::io::Result<Vec<u8>>;


/// Starts the canary child on the canary file without waiting for it (production: `file_canary::spawn_touch`); a test double injects any program or a refusal.
#[cfg(target_os = "linux")]
pub type CanarySpawnFn = fn(&Path) -> std::io::Result<std::process::Child>;


/// The `(st_dev, st_ino)` of a file: the identity every quarantine step compares.
#[cfg(target_os = "linux")]
pub type FileId = (u64, u64);


/// Writes the bytes to a quarantine file and syncs it; a test double injects a failure.
#[cfg(target_os = "linux")]
pub type QuarantineWriteFn = fn(&std::fs::File, &[u8]) -> std::io::Result<()>;


/// Syncs the vault directory; a test double injects a failure.
#[cfg(target_os = "linux")]
pub type SyncDirFn = fn(&OwnedFd) -> std::io::Result<()>;


/// Opens an unnamed writable file in the directory (`O_TMPFILE`); a test double injects any errno.
#[cfg(target_os = "linux")]
pub type UnnamedFn = fn(&OwnedFd) -> rustix::io::Result<OwnedFd>;


/// Opens the leaf by name once its pin was judged (production: `quarantine::open_beneath`, an `openat2` refusing mounts and links); a test double injects any errno.
#[cfg(target_os = "linux")]
pub type LeafOpenFn = fn(&OwnedFd, &str) -> rustix::io::Result<OwnedFd>;


/// Runs around the rename of the original, given the parent directory and the name; a test double swaps or links the file there.
#[cfg(target_os = "linux")]
pub type QuarantineStepFn = fn(crate::quarantine::Step, &OwnedFd, &str);


/// Reads the type name of one mount from the mount table; a test double names any type.
#[cfg(target_os = "linux")]
pub type MountTypeFn = fn(u64) -> Result<String, crate::quarantine::Fault>;


/// Counts the processes that run a removed file (production: `quarantine::count_running`); a test double blocks or answers.
#[cfg(target_os = "linux")]
pub type CountFn = fn(&crate::quarantine::QuarantineEnv, FileId) -> Result<usize, crate::quarantine::Fault>;


/// Fills the random suffix of a staging name, given the attempt number; a test double names the suffix.
#[cfg(target_os = "linux")]
pub type FillFn = fn(usize, &mut [u8]) -> std::io::Result<()>;


/// Starts the count work on a thread (production: a named `std::thread`); a test double refuses.
#[cfg(target_os = "linux")]
pub type CountSpawnFn = fn(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>;


/// Starts an order on a thread of its own (production: a named `std::thread`); a test double refuses or drops the work.
#[cfg(target_os = "linux")]
pub type OrderSpawnFn = fn(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>;


pub type PackageFuture = Pin<Box<dyn Future<Output = Result<PackageList, SensorError>> + Send>>;


/// Runs the package listing under a deadline and returns its parsed packages (at most the event cap kept); a test double injects a canned list.
pub type PackageRunFn = fn(CommandSpec, Duration, usize) -> PackageFuture;


/// The fold of the listing: the list so far and the record waiting for its continuation lines.
pub type FoldState = (PackageList, Option<Result<Package, PackageSkip>>);


/// Pins one name below a directory handle with `openat2` (`O_PATH`, no link, no mount crossed; production: `scan_walk::pin_below`).
#[cfg(target_os = "linux")]
pub type PinFn = fn(std::os::fd::BorrowedFd<'_>, &std::ffi::CStr) -> Result<std::os::fd::OwnedFd, rustix::io::Errno>;


/// Opens the directory a pin names as a directory stream, from the pin itself (production: `scan_walk::open_directory`).
#[cfg(target_os = "linux")]
pub type OpenDirectoryFn = fn(std::os::fd::BorrowedFd<'_>) -> Result<rustix::fs::Dir, rustix::io::Errno>;


/// Opens a regular file below a handle by `openat2`, with `O_NOATIME` when the flag is true (production: `scan_walk::open_regular`).
#[cfg(target_os = "linux")]
pub type OpenRegularFn = fn(std::os::fd::BorrowedFd<'_>, &std::ffi::CStr, bool) -> Result<std::os::fd::OwnedFd, rustix::io::Errno>;


/// The `fstat` of an open handle (production: `scan_walk::stat_handle`).
#[cfg(target_os = "linux")]
pub type StatHandleFn = fn(BorrowedFd<'_>) -> Result<rustix::fs::Stat, rustix::io::Errno>;


/// The next name of a directory stream (production: `scan_walk::next_name`).
#[cfg(target_os = "linux")]
pub type NextNameFn = fn(&mut rustix::fs::Dir) -> Option<Result<std::ffi::CString, rustix::io::Errno>>;


/// One plain component of a scan root: its text and the same text as a C string.
#[cfg(target_os = "linux")]
pub type RootName = (String, std::ffi::CString);


/// Receives each file the walk offers.
#[cfg(target_os = "linux")]
pub type VisitFn<'visit> = dyn FnMut(crate::scan_walk::ScanFile) + 'visit;


/// Compiles the rules of a directory; production is `ndr::rules::load_rules`, a test double injects each failure.
pub type LoadRulesFn = fn(&ndr::model::Yr, &Path, &ndr::model::Limits) -> Result<ndr::rules::Rules, ndr::error::NdrError>;


/// Runs between the listing of a rule file and its open; a test double swaps the name there.
pub type BetweenFn = fn(&OwnedFd, &std::ffi::CStr);


/// A step run after a site outbox handle is opened and before it is judged; a test double swaps a name there.
#[cfg(target_os = "linux")]
pub type SiteHookFn = fn(&Path, crate::site_drain::Stage);


/// Writes one cursor file through the state directory; a test double fails.
#[cfg(target_os = "linux")]
pub type CursorWriteFn = fn(&StateDir, &Path, Cursor) -> Result<(), SourceError>;


/// The pause between two attempts to take an outbox lock; a test double does not sleep.
#[cfg(target_os = "linux")]
pub type LockPauseFn = fn();


/// A refusal word: fixed text, never a path or a byte of the collector's files.
#[cfg(target_os = "linux")]
pub type Fault = &'static str;


#[cfg(target_os = "linux")]
pub type Resolved = (&'static crate::site_drain::SiteKind, Result<Option<u32>, Fault>);


/// Builds the multi-thread runtime of the service for a worker count; production passes the core-config checked build.
pub type RuntimeFn = fn(usize) -> std::io::Result<tokio::runtime::Runtime>;


/// The SHA-256 of an event JSON with its time replaced by the epoch.
pub const DEDUP_KEY_BYTES: usize = 32;


/// The key of a dedup group.
pub type DedupKey = [u8; DEDUP_KEY_BYTES];


/// Judges a directory of the drain chain from its owner, its mode and the account uid.
pub type DirectoryJudge = fn(u32, u32, u32) -> Option<Fault>;


/// The monotonic clock of the policy confirmation, in milliseconds; a test double injects any clock.
pub type PolicyClockFn = Box<dyn Fn() -> u64 + Send + Sync>;


/// The pause between two confirmation polls; a test double advances its own clock instead of sleeping.
pub type PolicySleepFn = Box<dyn Fn(Duration) + Send + Sync>;


/// Renames one name to another inside the held settings directory; a test double injects a failure.
pub type PolicyRenameFn = Box<dyn Fn(&OwnedFd, &str, &str) -> std::io::Result<()> + Send + Sync>;


/// Runs after the new overlay is staged and before it is renamed into place, given the settings directory; a test double swaps a name there.
pub type PolicyStagedFn = Box<dyn Fn(&Path) + Send + Sync>;


/// Fetches the package of a digest and size into a directory on the runtime the worker captured; a test double injects a canned answer.
pub type StageFetchFn =
    Box<dyn Fn(&tokio::runtime::Handle, &str, u64, &Path) -> Result<agent_channel::model::Staged, agent_channel::error::FetchError> + Send + Sync>;


/// Writes one state file through the held directory handle; tests inject a writer that fails after it wrote.
pub type StateWriteFn = fn(&StateDir, &Path, &str) -> Result<(), SourceError>;


/// Takes the non-blocking exclusive lock of an open file; tests inject a refusal.
pub type LockFn = fn(&OwnedFd) -> Result<(), rustix::io::Errno>;


/// Opens the running executable under the injected root; production opens `/proc/self/exe` and ignores the root.
pub type OpenExeFn = fn(&Path) -> std::io::Result<std::fs::File>;


/// The bytes available to a writer on the filesystem of an open directory.
pub type SpaceFn = fn(&StateDir) -> std::io::Result<u64>;


/// Writes one chunk of a copy; a test double injects a full disk or swaps a path.
pub type ChunkFn = fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>;


/// Renames a name of one open directory to a name of another; a test double injects a failure.
pub type RenameFn = fn(&StateDir, &str, &StateDir, &str) -> std::io::Result<()>;


/// Flushes an open directory.
pub type FlushDirFn = fn(&StateDir) -> std::io::Result<()>;


/// The whole seconds since the machine booted, `None` when they cannot be read.
pub type UptimeFn = fn() -> Option<u64>;


/// Runs the one `systemctl kill` of the `rollback-check` mode under its deadline; tests inject a double.
pub type CheckRunFn = Box<dyn Fn(CommandSpec, Duration) -> UpdateFuture + Send + Sync>;


/// Rewrites the update environment `run_linux_with` built; production passes the identity.
pub type StageHookFn = Box<dyn FnOnce(crate::update_stage::StageEnv) -> crate::update_stage::StageEnv>;


/// Hands an open handoff file to a user id.
pub type ChownFn = fn(&std::fs::File, u32) -> Result<(), crate::error::HandoffError>;


/// Reads the stat of an open descriptor.
pub type HandoffStatFn = fn(std::os::fd::BorrowedFd<'_>) -> Result<rustix::fs::Stat, rustix::io::Errno>;


/// Removes the handoff entry of an open user directory.
pub type UnlinkFn = fn(&std::os::fd::OwnedFd) -> Result<(), rustix::io::Errno>;


/// Reads the first line of an opened handoff file.
pub type HandoffReadFn = fn(std::fs::File) -> std::io::Result<Vec<u8>>;


/// Rewrites the scan environment `run_linux_with` built; production passes the identity.
pub type ScanHookFn = Box<dyn FnOnce(crate::av_scan::AvScanEnv) -> crate::av_scan::AvScanEnv>;


/// Called with the executors the agent channel is handed, so a test can answer the heartbeat through the very `healthy` notify the channel holds.
pub type HealthHookFn = Box<dyn for<'a> Fn(&agent_channel::model::Executors<'a>) + Send + Sync>;


/// The claim future of one order, borrowing the channel and the call.
#[cfg(target_os = "linux")]
pub type ClaimFuture<'call> = Pin<Box<dyn Future<Output = Result<agent_channel::model::DesktopGranted, agent_channel::error::ChannelError>> + 'call>>;


/// Dials and claims for one order (production: `desktop::claim_over_channel`); a test double injects a grant, a failure or a hang.
#[cfg(target_os = "linux")]
pub type ClaimFn = for<'call> fn(&'call crate::desktop::DesktopChannel, &'call crate::desktop::ClaimCall<'call>) -> ClaimFuture<'call>;


/// Writes the handoff file of one user (production: `desktop_handoff::write_handoff`).
#[cfg(target_os = "linux")]
pub type HandoffWriteFn = fn(&Path, u32, &str, &agent_command::desktop_claim::Grant) -> Result<(), crate::error::HandoffError>;


/// Removes an unread handoff of one session (production: `desktop_handoff::expire_handoff`).
#[cfg(target_os = "linux")]
pub type HandoffExpireFn = fn(&Path, u32, &str) -> Result<crate::desktop_handoff::Expiry, crate::error::HandoffError>;


/// Removes the leftover handoff files of every user at start (production: `desktop::sweep_handoffs`).
#[cfg(target_os = "linux")]
pub type SweepFn = fn(&Path) -> crate::desktop::SweepReport;


/// The desktop worker as a boxed future owning its environment.
#[cfg(target_os = "linux")]
pub type DesktopWorker<'env> = Pin<Box<dyn Future<Output = Result<u64, SourceError>> + 'env>>;


/// Reads the start time of one process under a proc root (production: `desktop_indicator::start_time`).
#[cfg(target_os = "linux")]
pub type StartFn = fn(&Path, u32) -> Option<u64>;


/// How a deploy ended: a success with its audit note (`ok` or `already_installed`), or a failure word of `deploy_words`.
#[cfg(target_os = "linux")]
pub type DeployEnded = Result<&'static str, &'static str>;


/// What the deploy thread runs for one order; none when nothing was run and nothing may be reported. A test double passes its own function.
#[cfg(target_os = "linux")]
pub type DeployBodyFn =
    fn(&crate::deploy_slot::DeployEnv, &crate::deploy_slot::DeployOrder, &crate::deploy_slot::DeployProgress) -> Option<DeployEnded>;


/// Runs one step of a deploy (production: `deploy::run_step`); a test double never runs a package manager.
#[cfg(target_os = "linux")]
pub type DeployRunFn =
    fn(&crate::deploy_run::DeploySpec, crate::deploy_run::CaptureMode) -> Result<crate::deploy_run::StepResult, crate::error::DeployRunError>;


/// The protected packages dpkg records, by name and architecture, and how much of each is there.
pub type ProtectedLevels = std::collections::BTreeMap<(String, String), crate::deploy_records::Level>;


/// Waits before the health check (production: `std::thread::sleep`, on the monotonic clock).
#[cfg(target_os = "linux")]
pub type DeploySleepFn = Box<dyn Fn(std::time::Duration) + Send + Sync>;
