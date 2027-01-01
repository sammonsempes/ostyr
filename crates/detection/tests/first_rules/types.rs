use serde_json::Value;
use std::error::Error;


pub type TestError = Box<dyn Error + Send + Sync>;


pub type TestResult = Result<(), TestError>;


/// An event and how long after the start it was seen.
pub type Seen = (i64, Value);
