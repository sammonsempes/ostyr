use agent_command::model::{TrustedKey, TrustedKeys};
use arc_swap::ArcSwap;
use command_issue::key::Pair;
use std::sync::{Arc, Mutex};


pub type Sent = Arc<Mutex<Vec<String>>>;


/// One change of a listed key.
pub type KeyEdit = fn(&mut TrustedKey);


#[derive(Debug, Clone, Copy)]
pub enum Kind {
    Ping,
    Shell,
    Deploy,
    Scan,
}


/// The keys file and the slots of one run, shared by every connection of it.
pub struct Slots {
    pub keys: TrustedKeys,
    pub routine: ArcSwap<Pair>,
    pub shell: ArcSwap<Pair>,
    pub deploy: ArcSwap<Pair>,
    pub av_scan: ArcSwap<Pair>,
}
