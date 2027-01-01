use std::error::Error;


/// The audit entries a test captured, as text.
pub type Entries = std::sync::Arc<std::sync::Mutex<Vec<String>>>;


pub type TestResult = Result<(), Box<dyn Error>>;


#[cfg(unix)]
pub type Recorded = std::sync::Arc<std::sync::Mutex<Vec<core_audit::model::NewEntry>>>;
