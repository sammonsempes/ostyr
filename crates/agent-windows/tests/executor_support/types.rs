use agent_windows::deploy_run::{CaptureMode, StepResult};
use agent_windows::error::DeployRunError;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};


/// What one winget run ends with; an install may look at the machine first.
pub type Reply = Box<dyn FnOnce(&AtomicBool) -> Result<StepResult, DeployRunError> + Send>;


/// The runs asked for: the arguments, the mode and the deadline of each.
pub type Asked = Arc<Mutex<Vec<(String, CaptureMode, u64)>>>;


/// The directory of a test, known to its scripted replies once it is made.
pub type Place = Arc<Mutex<PathBuf>>;
