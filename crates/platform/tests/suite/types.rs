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


/// The closing time of each try of a row close.
#[cfg(unix)]
pub type RowTries = std::sync::Arc<std::sync::Mutex<Vec<i64>>>;


/// The run of one terminal socket under test.
#[cfg(unix)]
pub type Driven = std::pin::Pin<Box<dyn std::future::Future<Output = platform::terminal_socket::PumpEnd> + Send>>;


/// What the test route runs on the socket: production's `pump`, or one step of it.
#[cfg(unix)]
pub type Driver = fn(axum::extract::ws::WebSocket, platform::terminal_socket::PumpEnds) -> Driven;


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
