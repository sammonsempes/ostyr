use crate::support::Platform;
use std::error::Error;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Calls = Arc<Mutex<Vec<&'static str>>>;


pub type PlatformHandover = Arc<Mutex<Option<oneshot::Sender<Platform>>>>;


pub type ClaimLog = Arc<Mutex<Vec<(String, String)>>>;
