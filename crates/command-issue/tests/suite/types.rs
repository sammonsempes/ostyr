use agent_command::model::TrustedKey;
use command_issue::order::Order;
use std::sync::{Arc, Mutex};


pub type Hook = dyn Fn() + Send + Sync;


pub type KeyChange = Box<dyn Fn(&mut TrustedKey)>;


pub type Events = Arc<Mutex<Vec<String>>>;


pub type Orders = Arc<Mutex<Vec<Order>>>;


/// Agent, class word, `last`, `confirmed`.
pub type StoredRow = (String, &'static str, i64, i64);
