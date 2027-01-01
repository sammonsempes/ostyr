use agent_channel::error::FetchError;
use agent_channel::model::Staged;
use agent_windows::update_stage::StageEnv;
use std::error::Error;
use std::path::Path;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Behaviour = Box<dyn Fn(&str, u64, &Path) -> Result<Staged, FetchError> + Send + Sync>;


pub type Failure = fn() -> FetchError;


/// One start of the installed image: its clock and its uptime.
pub type Start = (fn() -> u64, fn() -> u64);


/// The fault a case puts in the update environment.
pub type Prepare = fn(&mut StageEnv);
