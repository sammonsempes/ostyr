use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;


/// A GUID as one 128-bit value, in the order of `GUID::from_u128`.
pub type Guid = u128;


/// A listed filter: its platform id and what is compared.
pub type FilterRow = (u64, crate::isolation_types::FilterSpec);


/// One access control entry reduced to what the judge reads: type byte, flag byte, SID string and access mask (deny and unknown types carry no SID).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ace {
    pub kind: u8,
    pub flags: u8,
    pub sid: String,
    pub mask: u32,
}


/// A security descriptor reduced to its owner SID string and its DACL (`None` is a NULL DACL).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedDescriptor {
    pub owner: String,
    pub dacl: Option<Vec<Ace>>,
}


/// The SID strings the agent trusts to hold rights on its directories.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Principals {
    pub trusted: Vec<String>,
}


/// An absolute local path split into its volume root (`C:\`) and its components, every one checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VolumePath {
    pub root: String,
    pub components: Vec<String>,
}


/// The identity of an opened file: volume serial number and 64-bit file index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    pub volume: u32,
    pub index: u64,
}


#[derive(Debug, Error)]
pub enum DirAclError {
    #[error("{} has a NULL DACL: everyone has full access", .path.display())]
    NullDacl { path: PathBuf },
    #[error("{} has an access control entry of unknown type {kind:#x}", .path.display())]
    UnknownAceType { path: PathBuf, kind: u8 },
    #[error("{} grants {bits:#010x} to {sid}, which is not a trusted principal", .path.display())]
    UntrustedAce { path: PathBuf, sid: String, bits: u32 },
    #[error("{} is owned by {sid}, which is not a trusted principal", .path.display())]
    UntrustedOwner { path: PathBuf, sid: String },
    #[error("{path} is not an absolute local path: {reason}")]
    BadPath { path: String, reason: &'static str },
    #[error("{} is a reparse point (junction, symbolic link or mount point)", .path.display())]
    ReparsePoint { path: PathBuf },
    #[error("{} exists and is not a regular file", .path.display())]
    NotRegularFile { path: PathBuf },
    #[error("{} is not the directory the walk judged", .path.display())]
    IdentityMismatch { path: PathBuf },
    #[error("cannot open {} for the walk: {kind:?}", .path.display())]
    Open { path: PathBuf, kind: std::io::ErrorKind },
    #[error("cannot open {} to read it: {kind:?}", .path.display())]
    FileOpen { path: PathBuf, kind: std::io::ErrorKind },
    #[error("cannot read {}: {kind:?}", .path.display())]
    FileRead { path: PathBuf, kind: std::io::ErrorKind },
    #[error("{} grants {bits:#010x} to {sid}, which is not a trusted principal and may not read it", .path.display())]
    UntrustedRead { path: PathBuf, sid: String, bits: u32 },
    #[error("{} is held open by another process", .path.display())]
    InUse { path: PathBuf },
    #[error("{} is larger than {max} bytes", .path.display())]
    TooLarge { path: PathBuf, max: u64 },
    #[error("invalid SID: {0}")]
    InvalidSid(&'static str),
    #[error("malformed security descriptor: {0}")]
    Malformed(&'static str),
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
}


/// A pseudo-console size already checked against the bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsoleSize {
    pub columns: u16,
    pub rows: u16,
}


/// Whether the console of a session is still to be closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseState {
    Open,
    Closed,
}


#[derive(Debug, Error)]
pub enum ConsoleError {
    #[error("console size {columns}x{rows} is outside 1..={max_columns} columns and 1..={max_rows} rows")]
    BadSize {
        columns: u32,
        rows: u32,
        max_columns: u16,
        max_rows: u16,
    },
    #[error("environment variable name is empty or outside [A-Za-z0-9_]")]
    BadEnvironmentName,
    #[error("environment variable {name} has a NUL in its value")]
    BadEnvironmentValue { name: String },
    #[error("environment variable {name} is defined twice")]
    DuplicateEnvironmentName { name: String },
    #[error("directory {0:?} is not an absolute drive path without quote, semicolon or NUL")]
    BadDirectory(String),
    #[error("session label is empty, longer than {max_bytes} bytes, starts with '-' or leaves [A-Za-z0-9._-]")]
    BadSessionLabel { max_bytes: usize },
    #[error("the console is already closed")]
    AlreadyClosed,
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
    #[error("{operation} failed: {kind:?}")]
    Io { operation: &'static str, kind: std::io::ErrorKind },
    #[error("{operation} returned no usable directory")]
    DirectoryRead { operation: &'static str },
    #[error("{bytes} input bytes exceed the {max_bytes} byte limit of one write")]
    InputTooLarge { bytes: usize, max_bytes: usize },
    #[error("the shell did not end within {millis} ms of the close")]
    CloseTimeout { millis: u32 },
    #[error("the output drain thread failed during the close")]
    DrainFailed,
    #[error("program {0:?} is not an absolute local path to an .exe without quote or slash")]
    BadProgram(String),
    #[error("argument {index} has a NUL")]
    BadArgument { index: usize },
    #[error("{what}: more than {max} entries")]
    TooMany { what: &'static str, max: usize },
    #[error("another read of the child output is already running")]
    ReaderBusy,
    #[error("a read of the child output needs a buffer of at least one byte")]
    EmptyBuffer,
    #[error("{what} is longer than {max_units} UTF-16 units")]
    TooLarge { what: &'static str, max_units: usize },
    #[error("the agent token does not hold {name}")]
    MissingPrivilege { name: &'static str },
    #[error("the shell account's window station or desktop could not be initialised (code {code:#010x}, desktop heap)")]
    DesktopUnavailable { code: u32 },
    #[error("the shell token check failed: {0}")]
    Token(#[from] crate::shell_token_types::ShellTokenError),
    #[error("the wait must be 1..={max_millis} ms")]
    BadDeadline { max_millis: u32 },
    #[error("the consent helper token is refused: {what}")]
    ConsentToken { what: &'static str },
}


/// How a consent helper run ended: its exit code, read only when the process ended before the deadline, or the deadline (the helper was terminated).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentOutcome {
    Ended(u32),
    Deadline,
}


/// The UTF-16, NUL terminated pieces of a job spawn, every one checked: program, command line, environment block and working directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobLaunch {
    pub program: Vec<u16>,
    pub command: Vec<u16>,
    pub environment: Vec<u16>,
    pub directory: Vec<u16>,
}


/// A step run right before the child joins its job: it gets the child's process id and returns a Windows error code to refuse the session.
pub type AssignHook = fn(u32) -> Result<(), u32>;


/// A switch of a test: when it returns true the consent wait reports a failure instead of waiting.
pub type WaitFault = fn() -> bool;


/// Where a shell session gets its token: production passes `open_shell_token`, a test passes a source of its own.
#[cfg(windows)]
pub type TokenSource = fn() -> Result<crate::shell_token::ShellToken, crate::shell_token_types::ShellTokenError>;


/// The injected steps of a job spawn: the assignment hook, an action right after `CreateProcessW` and one right after the inherit flags are cleared (tests start a sibling process in them).
#[derive(Clone, Copy)]
pub struct SpawnHooks {
    pub assign: AssignHook,
    pub after_create: fn(),
    pub after_clear: fn(),
}


#[doc = "A file opened by `open_for_verification` (deny-write share mode); the field is crate-private so a plain `File` cannot be passed to the check.\n\n```compile_fail,E0603\nfn f(file: std::fs::File) { let _held = sys_windows::types::VerificationFile(file); }\n```\n"]
#[derive(Debug)]
pub struct VerificationFile(pub(crate) std::fs::File);


/// The fields of the PE version resource a caller applies its name and version floor to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionInfo {
    pub original_file_name: Option<String>,
    pub internal_name: Option<String>,
    pub product_name: Option<String>,
    pub file_description: Option<String>,
    pub company_name: Option<String>,
    pub file_version: VersionParts,
    pub file_version_text: Option<String>,
}


/// What the judgement of a signed file carries: file SHA-256, version resource, leaf subject and root certificate SHA-256 (lower case hex).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedFile {
    pub file_sha256: String,
    pub version: VersionInfo,
    pub leaf_subject: String,
    pub root_sha256: String,
}


/// A good signature chained to a pinned root, or the same with revocation not checkable (offline): the caller decides by policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignatureOutcome {
    Trusted(SignedFile),
    RevocationUnknown(SignedFile),
}


/// The primary signer facts the pure judgement reads off the two certificates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerFacts {
    pub leaf_subject: String,
    pub root_sha256: String,
}


/// What `WinVerifyTrust` answered, reduced to the cases the judgement tells apart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustStatus {
    Valid,
    RevocationUnknown,
    Unsigned,
    Revoked,
    Refused(u32),
}


#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("the file is larger than {max_bytes} bytes")]
    FileTooLarge { max_bytes: u64 },
    #[error("cannot read the file: {kind:?}")]
    Read { kind: std::io::ErrorKind },
    #[error("the file has no readable PE version resource")]
    NoVersionInfo,
    #[error("the file has no embedded Authenticode signature")]
    Unsigned,
    #[error("a certificate of the signer chain is revoked")]
    Revoked,
    #[error("the signature is not trusted: WinVerifyTrust returned {code:#010x}")]
    Untrusted { code: u32 },
    #[error("the signer chain is missing or empty")]
    NoChain,
    #[error("the chain root {root_sha256} is not a pinned Microsoft root")]
    RootNotPinned { root_sha256: String },
    #[error("the signer certificate cannot be parsed")]
    BadCertificate,
    #[error("the signer certificate {field} is not an accepted Microsoft signer name")]
    WrongSubject { field: &'static str },
    #[error("the signer certificate does not allow code signing")]
    NoCodeSigning,
    #[error("the signature check did not answer within {millis} ms")]
    Timeout { millis: u64 },
    #[error("the signature check worker failed")]
    WorkerFailed,
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
}


/// The DER encoded leaf and root certificates of the primary signer chain and the error bits of its chain context (`CERT_TRUST_STATUS`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerChain {
    pub leaf_der: Vec<u8>,
    pub root_der: Vec<u8>,
    pub error_status: u32,
}


/// A unit of work run on a worker thread under a deadline.
pub type Work = Box<dyn FnOnce() -> Result<SignatureOutcome, SignatureError> + Send>;


/// How a bounded worker ended without an answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundedError {
    Timeout { millis: u64 },
    WorkerFailed,
}


/// Starts a boxed job on its own thread; a failure to start one is an error, never a panic.
pub type SpawnFn = fn(Box<dyn FnOnce() + Send>) -> std::io::Result<()>;


/// One registry value as read: name, raw `REG_*` type and the raw bytes (a `REG_EXPAND_SZ` is never expanded).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryValue {
    pub name: String,
    pub kind: u32,
    pub data: Vec<u8>,
}


/// What one registry enumeration call answered: an entry was written, or the enumeration is over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnumStep {
    Entry,
    Done,
}


/// A registry value, or the refusal of that one entry.
pub type ValueEntry = Result<RegistryValue, RefusedEntry>;


/// One value or subkey name refused alone (an embedded NUL or invalid UTF-16): what it was and its enumeration index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefusedEntry {
    pub what: &'static str,
    pub index: u32,
}


/// One full pass over a key: `LastWriteTime` (FILETIME ticks) before and after, every value and subkey name, and the refused entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryPass {
    pub before: u64,
    pub after: u64,
    pub values: Vec<RegistryValue>,
    pub subkeys: Vec<String>,
    pub refused: Vec<RefusedEntry>,
}


/// A consistent read of a key: two equal passes, the key's `LastWriteTime` and its owner and DACL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrySnapshot {
    pub last_write: u64,
    pub values: Vec<RegistryValue>,
    pub subkeys: Vec<String>,
    pub refused: Vec<RefusedEntry>,
    pub descriptor: ParsedDescriptor,
}


/// The state of a service as the service control manager reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    Other(u32),
}


/// The start type of a service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartType {
    Boot,
    System,
    Auto,
    Demand,
    Disabled,
    Other(u32),
}


/// A service: state, start type, service type bits and the raw `ImagePath` (never expanded).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceInfo {
    pub state: ServiceState,
    pub start_type: StartType,
    pub service_type: u32,
    pub image_path: String,
}


/// A fixed local volume: its volume GUID path, its mount points and its NT device name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixedVolume {
    pub guid_path: String,
    pub mount_points: Vec<String>,
    pub device: String,
}


/// An instance of a minifilter on a volume (the volume is its NT device name such as `\Device\HarddiskVolume3`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilterInstance {
    pub filter: String,
    pub instance: String,
    pub altitude: String,
    pub volume_device: String,
}


/// The minifilter instances of one filter, and the entries refused alone (bad text in a name).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstanceList {
    pub instances: Vec<FilterInstance>,
    pub refused: Vec<RefusedEntry>,
}


/// The loaded minifilters, and the entries refused alone (bad text in a name).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilterList {
    pub filters: Vec<LoadedFilter>,
    pub refused: Vec<RefusedEntry>,
}


/// A loaded minifilter with its altitude.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadedFilter {
    pub name: String,
    pub altitude: String,
    pub instances: u32,
}


/// The native machine type of the host (`IsWow64Process2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeMachine {
    X86,
    Amd64,
    Arm64,
    Other(u16),
}


#[derive(Debug, Error)]
pub enum SysmonReadError {
    #[error("{what} is not a valid name: ASCII letters, digits and `_.-` (key paths also space and backslash), no empty part")]
    BadName { what: &'static str },
    #[error("{what}: more than {max} entries")]
    TooMany { what: &'static str, max: usize },
    #[error("{what} is larger than {max} {unit}")]
    TooLarge { what: &'static str, max: usize, unit: &'static str },
    #[error("{what} grew while it was read")]
    Grew { what: &'static str },
    #[error("{what} is not valid UTF-16 text")]
    BadText { what: &'static str },
    #[error("{what} does not exist")]
    NotFound { what: &'static str },
    #[error("{what} has an unreadable layout")]
    Malformed { what: &'static str },
    #[error("the key kept changing across {attempts} attempts")]
    Changing { attempts: usize },
    #[error("the read did not answer within {millis} ms")]
    Timeout { millis: u64 },
    #[error("the read worker failed")]
    WorkerFailed,
    #[error("malformed security descriptor: {0}")]
    Descriptor(#[from] DirAclError),
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
}


pub const SHA256_BYTES: usize = 32;


pub const VERSION_PART_COUNT: usize = 4;


pub type Sha256Digest = [u8; SHA256_BYTES];


pub type VersionParts = [u16; VERSION_PART_COUNT];


/// The body of a service: it gets the control and returns its exit code (0 is a clean stop).
#[cfg(windows)]
pub type ServiceBody = fn(ServiceControl) -> u32;


/// A running stop-pending heartbeat: dropping `done` ends it, `thread` is joined by the dispatcher.
#[derive(Debug)]
pub struct Heartbeat {
    pub done: std::sync::mpsc::Sender<()>,
    pub thread: std::thread::JoinHandle<()>,
}


/// The mutable status of the service: the status handle value (0 before registration), phase, checkpoint and heartbeat.
#[derive(Debug)]
pub struct StatusState {
    pub handle: usize,
    pub phase: ServicePhase,
    pub checkpoint: u32,
    pub heartbeat: Option<Heartbeat>,
}


/// What the control handler and the body share: the stop channel and the status under one mutex.
#[derive(Debug)]
pub struct ServiceShared {
    pub beats: u32,
    pub stops: std::sync::mpsc::SyncSender<StopReason>,
    pub state: std::sync::Mutex<StatusState>,
}


#[cfg(windows)]
#[doc = "What a service body gets: the stop requests and, privately, the status reports (`report_running`, `report_stopping`). No handle crosses the API.\n\n```compile_fail,E0616\nfn shared(control: &sys_windows::types::ServiceControl) {\n    let _ = &control.shared;\n}\n```\n"]
#[derive(Debug)]
pub struct ServiceControl {
    pub stops: std::sync::mpsc::Receiver<StopReason>,
    pub(crate) shared: std::sync::Arc<ServiceShared>,
}


/// The outcome of `install_executable`: the file written now, or an identical judged one left in place.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Installed {
    Created(PathBuf),
    Reused(PathBuf),
}


/// Test seams of `install_executable_with`: each runs on the existing target's path, `after_judge` once the target is judged and open, `after_read` once its bytes are read.
#[derive(Clone, Copy, Debug)]
pub struct InstallHooks {
    pub after_judge: fn(&std::path::Path),
    pub after_read: fn(&std::path::Path),
}


/// A directory created or reused with the protected DACL: its path and the judged, open handle (held so it cannot be swapped).
#[derive(Debug)]
pub struct ProtectedDir {
    pub path: PathBuf,
    pub handle: std::fs::File,
}


/// Why the Service Control Manager asked the service to end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopReason {
    Stop,
    Shutdown,
}


/// What the handler does with a control code: ask for an end, re-report the status, or refuse the code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlAnswer {
    Request(StopReason),
    Interrogate,
    Unsupported,
}


/// The phase of the service as the status reports it; `Stopped` carries the exit code of the body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServicePhase {
    Starting,
    Running,
    Stopping,
    Stopped(u32),
}


/// The fields of one `SERVICE_STATUS` report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusFields {
    pub state: u32,
    pub accepted: u32,
    pub checkpoint: u32,
    pub wait_hint: u32,
    pub exit_code: u32,
    pub specific_code: u32,
}


/// What the installer registers: the service name, the absolute `.exe` and its arguments (absolute paths: the state directory, the spool).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceSpec {
    pub name: String,
    pub executable: String,
    pub arguments: Vec<String>,
}


/// The failure actions of a service: reset period, each action as (type, delay in milliseconds) and the non-crash flag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FailureReadback {
    pub reset_seconds: u32,
    pub actions: Vec<(u32, u32)>,
    pub on_non_crash: bool,
}


/// The configuration of a service as read back (or expected), field by field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigReadback {
    pub service_type: u32,
    pub start_type: u32,
    pub error_control: u32,
    pub binary_path: String,
    pub load_order_group: String,
    pub has_dependencies: bool,
    pub account: String,
    pub delayed_auto_start: bool,
    pub sid_type: u32,
    pub failure: FailureReadback,
}


#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("the process was not started by the Service Control Manager")]
    NotUnderScm,
    #[error("the service dispatcher was already started in this process")]
    AlreadyStarted,
    #[error("service name is empty, longer than {max_chars} characters, starts with '-' or leaves [A-Za-z0-9._-]")]
    BadName { max_chars: usize },
    #[error("{field} {path:?} is refused: {reason}")]
    BadPath { field: String, path: String, reason: &'static str },
    #[error("the stop-pending budget is zero or above {max_seconds} seconds")]
    BadStopBudget { max_seconds: u64 },
    #[error("the image path is longer than the {max_units} units the read-back buffer holds")]
    ImagePathTooLong { max_units: usize },
    #[error("the image path is refused")]
    ImagePath(#[from] ConsoleError),
    #[error("administrator rights are required")]
    NotElevated,
    #[error("the service is already installed")]
    AlreadyInstalled,
    #[error("the existing directory {path} is refused: {reason}")]
    ExistingRefused { path: String, reason: String },
    #[error("the parent of {path} does not exist")]
    ParentMissing { path: String },
    #[error("the executable {path} is refused: {reason}")]
    BinaryRefused { path: String, reason: String },
    #[error("service query answer is malformed: {what}")]
    Malformed { what: &'static str },
    #[error("the service {field} differs from what was registered")]
    Mismatch { field: String },
    #[error(transparent)]
    Judge(#[from] DirAclError),
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
    #[error("{operation} failed: {kind:?}")]
    Io { operation: &'static str, kind: std::io::ErrorKind },
}


/// Why the update file primitives refuse or fail: fixed texts and codes only, never a path.
#[derive(Debug, Error)]
pub enum UpdateFileError {
    #[error("the {role} name is refused: {reason}")]
    BadName { role: &'static str, reason: &'static str },
    #[error("the two names are the same file")]
    SameName,
    #[error("the {role} entry is not a regular file")]
    NotRegularFile { role: &'static str },
    #[error("the {role} entry is a reparse point")]
    ReparsePoint { role: &'static str },
    #[error("the program directory is refused: {reason}")]
    DirectoryRefused { reason: &'static str },
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
    #[error("{operation} failed: {kind:?}")]
    Io { operation: &'static str, kind: std::io::ErrorKind },
    #[error("the entry already exists")]
    Exists,
    #[error("the entry is held open by another handle")]
    InUse,
    #[error("the entry does not exist")]
    Absent,
    #[error("the entry is already marked for deletion")]
    DeletePending,
    #[error("access to the entry is denied (also what a delete-pending entry answers)")]
    AccessDenied,
}


/// What `GetFileInformationByHandleEx(FileStandardInfo)` says about an open handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStandard {
    pub links: u32,
    pub delete_pending: bool,
    pub directory: bool,
}


/// Judges a descriptor read from an opened file: the path shown in a refusal, the descriptor, the trusted principals.
pub type DescriptorJudge = fn(&std::path::Path, &ParsedDescriptor, &Principals) -> Result<(), DirAclError>;


/// The fixed result of a judged kill; the codes are Win32 error codes or wait results, nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    Killed,
    InvalidPid,
    ProtectedPid,
    AgentProcess,
    WrongPlatformIdentity,
    NoSuchProcess,
    AccessDenied,
    OpenFailed(u32),
    GoneBefore,
    WaitFailed(u32),
    QueryFailed(u32),
    ProcessChanged,
    CriticalProcess,
    CriticalUnknown(u32),
    ImageUnknown,
    CriticalImage,
    ExitedBeforeKill,
    TerminateFailed(u32),
    SignalledNotExited,
}


/// The identity a `Kill` command carries: creation time in milliseconds since 1970 and the boot id, which must be the nil UUID on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedProcess {
    pub start_millis: u64,
    pub boot_id: String,
}


/// What one open handle says about a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub creation_millis: u64,
    pub image: Option<String>,
}


/// One snapshot row; `parent_pid` and `name` come from the snapshot and are untrusted, the other fields are `None` when the process could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub creation_millis: Option<u64>,
    pub image: Option<String>,
}


/// At most `MAX_PROCESSES` rows; `omitted` counts the cut rows and `unreadable` the rows kept without a handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessList {
    pub entries: Vec<ProcessEntry>,
    pub omitted: usize,
    pub unreadable: usize,
}


/// One `MSFT_NetTCPSetting` row: the dynamic range start and port count, each absent on a row that holds no range (the `Automatic` row).
pub type SettingRow = (Option<u32>, Option<u32>);


/// How many port range reads may be in flight at once: the live slots and their cap, shared by every clone.
#[derive(Clone, Debug)]
pub struct RangeWorkers {
    pub(crate) slots: Arc<AtomicUsize>,
    pub(crate) cap: usize,
}


/// One claimed slot of a `RangeWorkers`; dropping it, which a late worker does only when it ends, frees the slot.
#[derive(Debug)]
pub struct WorkerClaim {
    pub(crate) slots: Arc<AtomicUsize>,
}


impl Drop for WorkerClaim {
    fn drop(&mut self) {
        self.slots.fetch_sub(1, Ordering::SeqCst);
    }
}


/// The one local user at the screen: session id, user SID string and the filtered account name (`DOMAIN\user`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSession {
    pub session_id: u32,
    pub sid: String,
    pub account: String,
}


/// What the native layer read about one session; `sid` is read only for an active session with a user, `logon_ui` is a `LogonUI.exe` in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFacts {
    pub session_id: u32,
    pub state: u32,
    pub domain: String,
    pub user: String,
    pub sid: Option<String>,
    pub logon_ui: bool,
}


#[derive(Debug, PartialEq, Eq, Error)]
pub enum ActiveSessionError {
    #[error("no interactive user session is active")]
    NoSession,
    #[error("more than one interactive user session is active")]
    Ambiguous,
    #[error("the process list is incomplete, so no session is trusted")]
    ProcessListTruncated,
    #[error("the host reports more sessions than the cap")]
    TooManySessions,
    #[error("{operation} failed with code {code:#010x}")]
    Unreadable { operation: &'static str, code: u32 },
}


/// What the user did in the code-entry dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Match,
    Mismatch,
    Cancel,
    Timeout,
    Other,
}


/// Why the code-entry dialog was refused or failed: fixed texts and codes, never the text or the code.
#[derive(Debug, Error)]
pub enum CodeDialogError {
    #[error("the code is not exactly 6 ASCII digits")]
    BadCode,
    #[error("the dialog {what} holds a NUL")]
    EmbeddedNul { what: &'static str },
    #[error("the dialog {what} is longer than {max} UTF-16 units")]
    TooLong { what: &'static str, max: usize },
    #[error("the dialog deadline is not between 1 and {max_seconds} seconds")]
    BadDeadline { max_seconds: u32 },
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
}


/// One size-then-read call of a table: fills the words it is given; `Ok(None)` is a full read, `Ok(Some(bytes))` a buffer too small for that many bytes.
pub type TableCall<'call> = &'call mut dyn FnMut(&mut [u64]) -> Result<Option<usize>, TableError>;


/// The byte cap on one `GetExtendedTcpTable` answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableCap {
    pub max_bytes: usize,
}


impl Default for TableCap {
    fn default() -> Self {
        Self {
            max_bytes: crate::relay_table::DEFAULT_TABLE_CAP_BYTES,
        }
    }
}


/// One TCP row of the endpoint: owning pid, state (`MIB_TCP_STATE`), local and remote address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayRow {
    pub pid: u32,
    pub state: u32,
    pub local: std::net::SocketAddr,
    pub remote: std::net::SocketAddr,
}


/// The kept rows of the system tables and how many rows of every user the tables held.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RelayRows {
    pub rows: Vec<RelayRow>,
    pub scanned: usize,
}


/// Why the TCP tables could not be read whole: never a cut list.
#[derive(Debug, Error)]
pub enum TableError {
    #[error("the TCP table needs {bytes} bytes, over the cap of {max}")]
    TooLarge { bytes: usize, max: usize },
    #[error("the TCP table kept changing between the size and the read")]
    Changing,
    #[error("the TCP table is malformed: {what}")]
    Malformed { what: &'static str },
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
}


/// What a process looks like to the endpoint identity rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Candidate {
    Endpoint,
    NotEndpoint,
    Skipped,
}


/// How an image path compares with the pinned endpoint path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageKind {
    Pinned,
    Other,
    Unusable,
}


/// The walk's running totals: rows looked at, processes skipped (counted outside the cap) and the endpoint pids found.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tally {
    pub scanned: usize,
    pub skipped: usize,
    pub pids: Vec<u32>,
}


/// Why the endpoint processes could not be listed: never a cut list.
#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("the pinned endpoint image is refused")]
    Image(#[from] ServiceError),
    #[error("the process snapshot holds more than {max} entries")]
    TooManyProcesses { max: usize },
    #[error("more than {max} processes match the endpoint")]
    TooManyEndpoints { max: usize },
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
}


/// The exact arguments of one `WTSSendMessageW` call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoticeCall {
    pub session: u32,
    pub title: Vec<u16>,
    pub text: Vec<u16>,
    pub style: u32,
    pub timeout_seconds: u32,
    pub wait: bool,
}


/// Why a notice was refused or failed: fixed texts and codes, never the text.
#[derive(Debug, Error)]
pub enum NoticeError {
    #[error("the notice text is refused")]
    Text(#[from] CodeDialogError),
    #[error("the notice {what} is empty")]
    Empty { what: &'static str },
    #[error("the notice {what} holds a control or format character")]
    Forbidden { what: &'static str },
    #[error("the notice timeout is not between {min} and {max} seconds")]
    BadTimeout { min: u32, max: u32 },
    #[error("the notice session is the current-session marker")]
    BadSession,
    #[error("{max} notice calls are already in flight")]
    Busy { max: usize },
    #[error("the notice call did not return within {millis} ms")]
    Timeout { millis: u64 },
    #[error("the notice worker could not run")]
    WorkerFailed,
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
}
