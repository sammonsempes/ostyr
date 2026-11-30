use crate::tls::Answer;
use crate::tls::Seen;
use std::error::Error;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Handler = Arc<dyn Fn(&Seen) -> Answer + Send + Sync>;


pub type Log = Arc<Mutex<Vec<Seen>>>;


pub type Hold = Arc<Mutex<Receiver<()>>>;
