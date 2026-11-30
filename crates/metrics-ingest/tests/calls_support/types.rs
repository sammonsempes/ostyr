use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};


pub type Calls = Arc<Mutex<Vec<(String, BTreeMap<String, String>)>>>;
