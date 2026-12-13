use remote_desktop::model::RelayClaims;
use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type ClaimsChange = fn(&mut RelayClaims);


pub type RefusalCase = (&'static str, ClaimsChange, u64);


pub type Far = std::sync::Arc<tokio::sync::Mutex<tokio::io::DuplexStream>>;


#[cfg(unix)]
pub type Serving = tokio::task::JoinHandle<Result<(), remote_desktop::error::AppError>>;


#[cfg(unix)]
pub type Recorded = std::sync::Arc<std::sync::Mutex<Vec<core_audit::model::NewEntry>>>;
