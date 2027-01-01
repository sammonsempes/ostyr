use std::io;
use std::path::PathBuf;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum CapabilityError {
    #[error("input or output failed: {0}")]
    Io(#[from] io::Error),
    #[error("{} is larger than {} bytes", .0.display(), .1)]
    TooLarge(PathBuf, u64),
    #[error("{} is not a regular file", .0.display())]
    NotRegular(PathBuf),
}


#[derive(Debug, Error)]
pub enum SensorError {
    #[error("the command could not run: {0}")]
    Io(#[from] io::Error),
    #[error("the command did not finish in time")]
    Timeout,
    #[error("the command wrote more than {0} bytes")]
    TooLarge(u64),
    #[error("the command failed with status {0:?}")]
    Exit(Option<i32>),
    #[error("the command output is not UTF-8")]
    Utf8(#[source] std::str::Utf8Error),
    #[error("the command output is not what systemctl show prints")]
    Parse,
}


#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum StateDirReason {
    #[error("the cursor path has no directory")]
    NoDirectory,
    #[error("the directory is missing")]
    Missing,
    #[error("the path is not a directory, or is a symlink")]
    NotDirectory,
    #[error("the directory is owned by neither the agent user nor root")]
    WrongOwner,
    #[error("the directory is writable by group or others")]
    Writable,
}


/// Why a segment did not leave its lane: it is kept and tried again, or the spool holds a part of it that could not be cut back.
#[derive(Debug, Error)]
pub enum RefillFault {
    #[error("the segment is kept: {0}")]
    Kept(#[from] std::io::Error),
    #[error("the spool could not be cut back: {0}")]
    Fatal(#[source] std::io::Error),
}


#[derive(Debug, Error)]
pub enum SourceError {
    #[error("input or output failed: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Config(#[from] core_config::error::ConfigError),
    #[error(transparent)]
    Audit(#[from] core_audit::error::AuditError),
    #[error(transparent)]
    Watch(#[from] core_config::error::WatchError),
    #[error(transparent)]
    App(#[from] agent_channel::error::AppError),
    #[error(transparent)]
    Export(#[from] core_export::error::ExportError),
    #[error("the export file could not be read: {0}")]
    Undrained(#[source] Box<SourceError>),
    #[error("state directory of {} is refused: {}", .0.display(), .1)]
    StateDir(PathBuf, StateDirReason),
    #[error("the {site} work could not run on its own thread: {source}")]
    Blocking {
        site: &'static str,
        #[source]
        source: agent_channel::error::BlockingError,
    },
    #[error("settings out of range: {0}")]
    Settings(String),
    #[error("{} is not a regular file", .0.display())]
    NotRegular(PathBuf),
    #[error("run counter file {} is not a decimal number below the maximum", .0.display())]
    Counter(PathBuf),
    #[error("cursor file {} does not hold `<dev> <ino> <offset>`", .0.display())]
    Cursor(PathBuf),
    #[error(transparent)]
    Follow(#[from] ndr::error::NdrError),
}


#[derive(Debug, Error)]
pub enum IsolationError {
    #[error("nft could not run: {0}")]
    Io(#[from] io::Error),
    #[error("nft did not finish in time")]
    Timeout,
    #[error("nft wrote more than {0} bytes")]
    TooLarge(u64),
    #[error("nft failed with status {code:?}: {stderr}")]
    Exit { code: Option<i32>, stderr: String },
    #[error("nft output is not UTF-8")]
    Utf8(#[source] std::str::Utf8Error),
    #[error("nft output is not a table listing: {0}")]
    Json(#[from] serde_json::Error),
    #[error("isolation needs at least one endpoint")]
    NoEndpoints,
    #[error("isolation would cut the agent's own channel: an endpoint of the agent file is not a listed isolation endpoint")]
    ChannelNotListed,
    #[error("the table is not the one that was applied: {0}")]
    Mismatch(String),
    #[error(transparent)]
    State(#[from] SourceError),
    #[error(transparent)]
    Config(#[from] core_config::error::ConfigError),
    #[error(transparent)]
    Audit(#[from] core_audit::error::AuditError),
    #[error(transparent)]
    App(#[from] agent_channel::error::AppError),
    #[error("settings out of range: {0}")]
    Settings(String),
    #[error("unknown action, expected isolate, release or status")]
    Usage,
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum OsqueryError {
    #[error("the query is refused: {0}")]
    BadQuery(&'static str),
    #[error("a path osquery needs is refused: {0}")]
    Untrusted(&'static str),
    #[error("osquery could not start: {0:?}")]
    Spawn(io::ErrorKind),
    #[error("osquery did not finish in time")]
    Deadline,
    #[error("osquery wrote more than the allowed output or rows")]
    TooLarge,
    #[error("osquery was stopped by a limit (memory, CPU time, temp file size or temp space) or by a signal")]
    ResourceLimit,
    #[error("the private temp space could not be prepared at step {step}")]
    Sandbox {
        step: &'static str,
        #[source]
        source: Box<OsqueryError>,
    },
    #[error("another osquery query holds the sandbox and did not finish within the deadline")]
    Busy,
    #[error("osquery failed with status {0}")]
    Exit(i32),
    #[error("osquery output is not a JSON array at line {line} column {column}")]
    NotJson { line: usize, column: usize },
    #[error("the mount release could not run on its own thread")]
    WorkerUnavailable,
}


/// Why a deploy step gave no exit code; sizes and fixed words only, never a byte the program wrote.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DeployRunError {
    #[error("the deploy program is refused")]
    Program(#[source] OsqueryError),
    #[error("the deploy output pipe could not be made: {0:?}")]
    Pipe(io::ErrorKind),
    #[error("the deploy program could not start: {0:?}")]
    Spawn(io::ErrorKind),
    #[error("the deploy program could not be reaped: {0:?}")]
    Wait(io::ErrorKind),
    #[error("the deploy program did not finish in time")]
    Deadline,
    #[error("the deploy probe wrote more than {0} bytes")]
    TooLarge(usize),
    #[error("the deploy program was ended by signal {0}")]
    Signalled(i32),
}


/// Why the deploy state file is not read; never a byte of it.
#[derive(Debug, Error)]
pub enum DeployStateError {
    #[error("the deploy state file cannot be opened: {0}")]
    Open(#[from] OsqueryError),
    #[error("the deploy state file cannot be read: {0}")]
    Io(#[from] io::Error),
    #[error("the deploy state file is not a private file of the agent, or has another name")]
    Untrusted,
    #[error("the deploy state file is too long")]
    TooLarge,
}


/// Why a FIM plan was refused; a fixed reason, never the text of a file.
#[derive(Debug, Error)]
pub enum FimError {
    #[error("the role table is not UTF-8")]
    TableNotUtf8,
    #[error("planted.tsv is not UTF-8")]
    PlantedNotUtf8,
    #[error("the role table is refused: {0}")]
    Table(#[source] linux_fim::error::TableError),
    #[error("the role is empty")]
    EmptyRole,
    #[error("the table has no role of that name")]
    NoRole,
    #[error("planted.tsv is refused: {0}")]
    Planted(#[source] linux_fim::error::CliError),
    #[error("planted.tsv entry {entry} names a path the role does not declare")]
    Undeclared { entry: usize },
    #[error("planted.tsv entry {entry} repeats the path of an earlier entry")]
    Duplicate { entry: usize },
}


#[derive(Debug, Error)]
pub enum ServeError {
    #[error("usage: ostyr-agent-linux <config.yaml> | ostyr-agent-linux rollback-check <absolute state directory> start|timer")]
    Usage,
    #[error(transparent)]
    Run(#[from] SourceError),
    #[error("the runtime could not start its workers: {0}")]
    Runtime(#[source] io::Error),
}


#[derive(Debug, Error)]
pub enum HandoffError {
    #[error("the user id is outside 1 to 4294967294")]
    Uid,
    #[error("a handoff field is not in its grammar")]
    Field,
    #[error("the user has no runtime directory")]
    NoSession,
    #[error("the runtime directory is not a directory of the user with mode 0700")]
    Directory,
    #[error("a handoff file of this user already exists")]
    Busy,
    #[error("the handoff entry is not a regular single-link file of the user")]
    NotOurs,
    #[error("handoff system call failed: {0}")]
    Errno(#[from] rustix::io::Errno),
    #[error("handoff input or output failed: {0}")]
    Io(#[from] io::Error),
}


#[derive(Debug, Error)]
pub enum SessionError {
    #[error("no local graphical session of a user is active")]
    NoActiveSession,
    #[error("more than one local user has an active graphical session")]
    Ambiguous,
    #[error("the screen of the active user is locked")]
    Locked,
    #[error("the session listing is not in the expected form")]
    Unreadable,
    #[error("the session lookup command failed: {0}")]
    Command(#[from] SensorError),
}


#[derive(Debug, Error)]
pub enum DesktopUnitError {
    #[error("the endpoint unit state is not in the expected form")]
    Unreadable,
    #[error("the remote desktop endpoint is not active: {0}")]
    NotActive(&'static str),
    #[error("the endpoint unit lookup failed: {0}")]
    Command(#[from] SensorError),
}


/// Why one `OpenDesktop` order was refused or failed; the audit and the log hold `desktop::error_word` only, never the text of a cause.
#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("the remote desktop is disabled")]
    Disabled,
    #[error("the remote desktop endpoint is not usable")]
    Endpoint(#[source] DesktopUnitError),
    #[error("a desktop order for this session was already seen")]
    Replayed,
    #[error("no single local user could be chosen")]
    Session(#[source] SessionError),
    #[error("the user refused the session")]
    RefusedConsent,
    #[error("the user at the screen changed")]
    SessionChanged,
    #[error("the claim window of the order is over")]
    Expired,
    #[error("the command keys are not readable")]
    KeysUnreadable(#[source] core_config::error::ConfigError),
    #[error("the claim channel could not be prepared at start")]
    NoChannel,
    #[error("the claim failed")]
    Claim(#[source] agent_channel::error::ChannelError),
    #[error("the handoff failed")]
    Handoff(#[source] HandoffError),
    #[error("the handoff did not finish in time")]
    HandoffTimeout,
    #[error("the handoff thread did not run")]
    HandoffThread(#[source] SourceError),
}


/// A refused or failed exchange with clamd: fixed words and an error kind only, never reply text.
#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum ClamdError {
    #[error("the file is larger than the scan limit")]
    TooLarge,
    #[error("the file changed size while it was sent")]
    SizeChanged,
    #[error("clamd closed the stream at its own size limit")]
    SizeLimit,
    #[error("the file could not be read: {0}")]
    Source(io::ErrorKind),
    #[error("clamd could not be written to: {0}")]
    Write(io::ErrorKind),
    #[error("the clamd reply could not be read: {0}")]
    Read(io::ErrorKind),
    #[error("the clamd reply is longer than its limit")]
    ReplyTooLong,
    #[error("the clamd reply ended before its terminator")]
    ReplyCut,
    #[error("clamd answered with an error")]
    Clamd,
    #[error("the clamd reply is not in a known form")]
    Unrecognised,
    #[error("the date of the signatures cannot be read")]
    UnreadableDate,
}
