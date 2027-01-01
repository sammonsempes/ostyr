use std::error::Error;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};


pub type TestResult = Result<(), Box<dyn Error>>;


pub type Locked<Item> = (Arc<Mutex<Sender<Item>>>, Arc<Mutex<Receiver<Item>>>);
