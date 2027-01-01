use remote_desktop::model::RelayClaims;
use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type ClaimsChange = fn(&mut RelayClaims);


pub type RefusalCase = (&'static str, ClaimsChange, u64);


pub type Far = std::sync::Arc<tokio::sync::Mutex<tokio::io::DuplexStream>>;


#[cfg(unix)]
pub type Serving = tokio::task::JoinHandle<Result<(), remote_desktop::error::AppError>>;


pub type Recorded = std::sync::Arc<std::sync::Mutex<Vec<core_audit::model::NewEntry>>>;


pub type Boxed = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<remote_shell::types::Row>, remote_shell::error::StoreError>> + Send>>;


pub type Outcome = Result<(), remote_desktop::register_model::RegisterError>;


pub type Failure = Box<dyn std::error::Error>;


#[cfg(unix)]
pub type Res<Value> = Result<Value, Box<dyn std::error::Error>>;


#[cfg(unix)]
pub type FailureMaker = fn() -> remote_shell::error::StoreError;


#[cfg(unix)]
pub type OrderOutcome = fn() -> Result<(), command_issue::error::IssueError>;
