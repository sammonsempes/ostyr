#[cfg(unix)]
use core_audit::model::NewEntry;
use openidconnect::HttpResponse;
#[cfg(unix)]
use passkey_enrol::serve::Runtime;
use std::io;
#[cfg(unix)]
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};


pub struct Seen {
    pub method: String,
    pub uri: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}


pub type Log = Arc<Mutex<Vec<Seen>>>;


pub type Answer = Box<dyn Fn() -> Result<HttpResponse, io::Error> + Send + Sync>;


#[cfg(unix)]
pub type Built = (Arc<Runtime>, Vec<Receiver<NewEntry>>);


/// A Zitadel stand-in's answer to a method and a path: a status and a body, or a transport failure.
pub type Answerer = fn(&str, &str) -> Result<(openidconnect::http::StatusCode, Vec<u8>), io::Error>;


/// What the audit stand-in heard: the reason word, the user and the outcome.
#[cfg(unix)]
pub type Heard = Arc<Mutex<Vec<(String, String, core_audit::model::Outcome)>>>;
