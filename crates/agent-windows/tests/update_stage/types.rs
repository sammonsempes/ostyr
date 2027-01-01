use agent_channel::error::FetchError;
use agent_channel::model::Staged;
use std::error::Error;
use std::path::Path;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Behaviour = Box<dyn Fn(&str, u64, &Path) -> Result<Staged, FetchError> + Send + Sync>;


pub type Failure = fn() -> FetchError;


/// One start of the installed image: its clock and its uptime.
pub type Start = (fn() -> u64, fn() -> u64);
