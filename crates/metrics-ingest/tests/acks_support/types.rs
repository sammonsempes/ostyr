use siem_ingest::model::AckAction;
use std::sync::{Arc, Mutex};


pub type Acks = Arc<Mutex<Vec<(u64, AckAction)>>>;
