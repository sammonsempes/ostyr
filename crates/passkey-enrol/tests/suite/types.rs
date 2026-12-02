use openidconnect::HttpResponse;
use std::io;
use std::sync::{Arc, Mutex};


pub struct Seen {
    pub method: String,
    pub uri: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}


pub type Log = Arc<Mutex<Vec<Seen>>>;


pub type Answer = Box<dyn Fn() -> Result<HttpResponse, io::Error> + Send + Sync>;
