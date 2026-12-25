use siem_ingest::model::Identity;
use std::sync::{Arc, Mutex};


pub type Calls = Arc<Mutex<Vec<Vec<Option<Identity>>>>>;


const TIMES_READ: usize = 3;


/// The date of a row, its receipt time and the sender's date beside it, in seconds.
pub type RowTimes = [Option<f64>; TIMES_READ];
