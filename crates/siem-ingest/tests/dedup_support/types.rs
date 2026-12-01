use siem_ingest::model::Identity;
use std::sync::{Arc, Mutex};


pub type Calls = Arc<Mutex<Vec<Vec<Option<Identity>>>>>;
