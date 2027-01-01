use agent_windows::deploy_run::Look;
use std::cell::Cell;
use std::time::Duration;
use sys_windows::types::ConsoleError;


pub type SceneRead<'a> = &'a dyn Fn(&mut [u8], Duration, &Cell<u64>) -> Result<Look, ConsoleError>;


pub type SceneExit<'a> = &'a dyn Fn(Duration, &Cell<u64>) -> Result<Option<u32>, ConsoleError>;


/// How many processes the tree of a run still holds, on the clock of the scene.
pub type SceneTree<'a> = &'a dyn Fn(&Cell<u64>) -> Result<usize, ConsoleError>;
