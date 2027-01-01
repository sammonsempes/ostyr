use agent_windows::deploy_run::{CaptureMode, StepResult};
use agent_windows::error::DeployRunError;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use sys_windows::types::{RegistrySnapshot, SysmonReadError};


/// What one winget run ends with; an install may look at the machine first.
pub type Reply = Box<dyn FnOnce(&AtomicBool) -> Result<StepResult, DeployRunError> + Send>;


/// The runs asked for: the arguments, the mode and the deadline of each.
pub type Asked = Arc<Mutex<Vec<(String, CaptureMode, u64)>>>;


/// The directory of a test, known to its scripted replies once it is made.
pub type Place = Arc<Mutex<PathBuf>>;


/// What one read of the registry answers.
pub type Read = Result<RegistrySnapshot, SysmonReadError>;


/// What happened, in order: the runs of winget and the reads of the registry.
pub type Seen = Arc<Mutex<Vec<String>>>;


/// The word, the notes, the steps, the forced installs and whether the marker is still there.
pub type Told = (String, String, String, usize, bool);


/// A machine that answers the same thing at each reading, and the notes it must leave.
pub type Machine = (fn() -> Reply, &'static str);


/// Whether the marker and the restart key of the package are there.
pub type Halves = (bool, bool);


/// The word, the notes, the steps, the reads of the list and both halves of the marker.
pub type Judged = (String, String, String, u64, Halves);


/// What the machine shows after a failed install, the note it leaves, and the word without an entry.
pub type Shown = (fn() -> Reply, &'static str, &'static str);
