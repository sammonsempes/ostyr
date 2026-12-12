use agent_command::model::TrustedKey;
use command_issue::order::Order;
use std::error::Error;
use std::path::Path;
use std::sync::{Arc, Mutex};


pub type Hook = dyn Fn() + Send + Sync;


pub type KeyChange = Box<dyn Fn(&mut TrustedKey)>;


pub type Plant = Box<dyn Fn(&Path) -> Result<(), Box<dyn Error>>>;


pub type Events = Arc<Mutex<Vec<String>>>;


pub type Orders = Arc<Mutex<Vec<Order>>>;
