use agent_windows::model::RunEnd;
use std::error::Error;


pub type TestResult = Result<(), Box<dyn Error>>;


/// What the fake tool prints and how it ends; `None` when it cannot run at all.
pub type Reply = (Vec<u8>, Option<RunEnd>);
