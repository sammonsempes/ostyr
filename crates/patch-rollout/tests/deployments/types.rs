#[cfg(unix)]
use core_audit::model::Record;
use std::error::Error;
#[cfg(unix)]
use std::sync::{Arc, Mutex};


pub type TestResult = Result<(), Box<dyn Error>>;


#[cfg(unix)]
pub type Recorded = Arc<Mutex<Vec<Record>>>;
