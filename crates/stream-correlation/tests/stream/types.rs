use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error>>;


#[cfg(unix)]
pub type Recorded = std::sync::Arc<std::sync::Mutex<Vec<core_audit::model::NewEntry>>>;
