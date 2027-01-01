pub type TestError = Box<dyn std::error::Error>;


pub type TestResult = Result<(), TestError>;


#[cfg(unix)]
pub type StandHandle = std::thread::JoinHandle<std::io::Result<Vec<String>>>;


/// Namespace and applied count of each "migrations checked" line.
#[cfg(unix)]
pub type Checked = Vec<(String, u64)>;


/// What the injected query of the database health route answers now.
#[cfg(unix)]
pub type Scripted = std::sync::Arc<std::sync::Mutex<Result<(), &'static str>>>;


pub type Captured = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;


#[cfg(unix)]
pub type CostReadStub = fn(
    &cloud_cost::settings::CostLoadConfig,
    &str,
    &cloud_cost::read::DailyQuery,
    cloud_cost::read::ReadCaps,
) -> Result<Vec<cloud_cost::read::DailyCost>, cloud_cost::read::ReadError>;


#[cfg(unix)]
pub type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, platform::command_requests::StoredCommand, i64)>>>;


#[cfg(unix)]
pub type Case = (fn() -> remote_shell::error::RequestError, u16, &'static str);


#[cfg(unix)]
pub type Failure = std::sync::Arc<std::sync::Mutex<Option<fn() -> remote_shell::error::RequestError>>>;


#[cfg(unix)]
pub type Cells = Vec<Vec<Option<Vec<u8>>>>;


#[cfg(unix)]
pub type Statements = std::sync::Arc<std::sync::Mutex<Vec<(String, &'static str, Vec<remote_shell::store_model::Param>)>>>;


/// The session id and the reason token of each row close a store double received.
#[cfg(unix)]
pub type ClosedRows = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;


/// The reads of the heartbeats a double was asked for: tenant, machines with the clock, and longest wait.
#[cfg(unix)]
pub type AskedReads = std::sync::Mutex<Vec<(String, platform::agents::SeenRequest, std::time::Duration)>>;


/// The two ends of a held read: it says that it began, then waits to be let go.
#[cfg(unix)]
pub type HeldRead = std::sync::Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>;


/// The status and body of a post sent by a task of its own.
#[cfg(unix)]
pub type PostedLater = tokio::task::JoinHandle<Result<(u16, serde_json::Value), String>>;


/// The closing time of each try of a row close.
#[cfg(unix)]
pub type RowTries = std::sync::Arc<std::sync::Mutex<Vec<i64>>>;


/// The run of one terminal socket under test.
#[cfg(unix)]
pub type Driven = std::pin::Pin<Box<dyn std::future::Future<Output = platform::terminal_socket::PumpEnd> + Send>>;


/// What the test route runs on the socket: production's `pump`, or one step of it.
#[cfg(unix)]
pub type Driver = fn(axum::extract::ws::WebSocket, platform::terminal_socket::PumpEnds, platform::terminal_socket::Revocation) -> Driven;


/// The register rows a recorder's store double answers with, and the closes it received.
#[cfg(unix)]
pub type RegisterSeen = std::sync::Arc<std::sync::Mutex<crate::terminal_record::Register>>;


/// The register double that answers as its SQL does.
#[cfg(unix)]
pub type SqlSeen = std::sync::Arc<std::sync::Mutex<crate::terminal_register::SqlRegister>>;


/// How a store double answers one try of a row close, by the number of the tries before it.
#[cfg(unix)]
pub type CloseAnswer = fn(usize) -> Result<Vec<remote_shell::types::Row>, remote_shell::error::StoreError>;


/// The run of one recorder under test.
#[cfg(unix)]
pub type Recorded = tokio::task::JoinHandle<Result<remote_shell::bridge_model::BridgeOutcome, platform::terminal_record::RecordError>>;


/// What makes the start of a bench's recording impossible.
#[cfg(unix)]
pub type Refuse = fn(&mut crate::terminal_record::Bench);


/// Reads one duration of a policy.
#[cfg(unix)]
pub type PolicyField = fn(&remote_shell::policy::ShellPolicy) -> u64;


/// What a planted issuer answers for one device, over the order it would have sent.
#[cfg(unix)]
pub type IssueOutcome = fn(command_issue::issue::Issued) -> command_issue::error::IssueError;


/// One stored deployment request of the memory double.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestCells {
    pub id: String,
    pub tenant: String,
    pub requester: String,
    pub deployment: String,
    pub digest: String,
    pub created_at: i64,
    pub used: bool,
}


/// The audited reason, the status, the code and the edit that makes a stored request refuse the advance.
#[cfg(unix)]
pub type RequestCase = (&'static str, u16, &'static str, fn(&mut RequestCells));


/// The counts of one confirm round that names `count` machines.
#[cfg(unix)]
pub type RoundOf = fn(usize, &[&str]) -> command_issue::confirm::Raised;


/// The tenant, the request and the wait of each read a double of the heartbeats was asked for.
#[cfg(unix)]
pub type ReadsSeen = std::sync::Arc<std::sync::Mutex<Vec<(String, platform::agents::SeenRequest, std::time::Duration)>>>;


/// What each statement of a double of the event store answers, in order.
#[cfg(unix)]
pub type StoreAnswers = std::cell::RefCell<std::collections::VecDeque<Result<String, hunt_packs::events::EventsError>>>;


/// The statements a double of the event store received, each with its own parameters.
#[cfg(unix)]
pub type StatementsAsked = std::cell::RefCell<Vec<(String, std::collections::BTreeMap<String, String>)>>;


/// The records a terminal route wrote, in their order.
#[cfg(unix)]
pub type Entries = std::sync::Arc<std::sync::Mutex<Vec<core_audit::model::NewEntry>>>;


/// Runs before each record is written; an error is a record that cannot be written.
#[cfg(unix)]
pub type EntryHook = std::sync::Arc<dyn Fn(&core_audit::model::NewEntry) -> Result<(), &'static str> + Send + Sync>;


/// Names and values of an audit record's parameters.
#[cfg(unix)]
pub type Pairs = Vec<(String, String)>;


/// A register failure, the status it answers and its code.
#[cfg(unix)]
pub type StoreCase = (fn() -> remote_shell::error::StoreError, &'static str, &'static str);


/// What a hook gives up: the client's end of a connection and a session's slot.
#[cfg(unix)]
pub type LeftBehind = std::sync::Arc<
    std::sync::Mutex<(
        Option<tokio::io::DuplexStream>,
        Option<std::sync::Arc<platform::terminal_caps::Reservation>>,
    )>,
>;


/// The answers a double of the caller's check gives in turn, and the requests it was asked about with their times.
#[cfg(unix)]
pub type AskedChecks = std::sync::Arc<std::sync::Mutex<Vec<(core_api::idp_check::HeldRequest, tokio::time::Instant)>>>;


/// Each statement the sweeps asked of their register double, by its word, with its time.
#[cfg(unix)]
pub type Asked = Vec<(&'static str, tokio::time::Instant)>;


/// Runs while the register double answers one kind of statement.
#[cfg(unix)]
pub type LedgerHook = std::sync::Arc<dyn Fn() + Send + Sync>;


/// The register the sweeps work on.
#[cfg(unix)]
pub type Ledger = std::sync::Arc<std::sync::Mutex<crate::terminal_sweeps::Register>>;


/// A statement of the sweeps and the fault it meets.
#[cfg(unix)]
pub type StatementFault = (&'static str, fn() -> remote_shell::error::StoreError);


/// Writes the files of some key pairs under a directory and gives their settings lines.
#[cfg(unix)]
pub type ScanWiring = fn(&std::path::Path) -> Result<String, TestError>;


/// The durations a policy file holds.
#[cfg(unix)]
pub const POLICY_DURATIONS: usize = 4;


/// One duration of a policy: its name in the file, its key in the audit, its ceiling and its reader.
#[cfg(unix)]
pub type PolicyFieldRow = (&'static str, &'static str, u64, PolicyField);


#[cfg(unix)]
pub type PolicyEngine = std::sync::Arc<core_config::reload::ReloadEngine<remote_shell::policy::ValidatedPolicy>>;


/// What the next call of an engine's reader gets.
#[cfg(unix)]
pub type ReadPolicy = Box<dyn Fn() -> remote_shell::policy::ValidatedPolicy>;


/// Runs after one duration was changed: its place and the values now in the file.
#[cfg(unix)]
pub type ReloadStep<'a> = dyn Fn(usize, &[u64; POLICY_DURATIONS]) -> TestResult + 'a;
