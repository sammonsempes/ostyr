use core_audit::model::NewEntry;
use std::sync::{Arc, Mutex};


pub type Recorded = Arc<Mutex<Vec<NewEntry>>>;
