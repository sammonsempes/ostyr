use std::sync::{Arc, Mutex};


pub type Sent = Arc<Mutex<Vec<String>>>;
