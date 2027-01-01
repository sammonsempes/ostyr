use agent_command::model::TrustedKeys;
use arc_swap::ArcSwap;
use command_issue::key::Pair;
use std::sync::{Arc, Mutex};


pub type Sent = Arc<Mutex<Vec<String>>>;


#[derive(Debug, Clone, Copy)]
pub enum Kind {
    Ping,
    Shell,
    Deploy,
}


/// The keys file and the slots of one run, shared by every connection of it.
pub struct Slots {
    pub keys: TrustedKeys,
    pub routine: ArcSwap<Pair>,
    pub shell: ArcSwap<Pair>,
    pub deploy: ArcSwap<Pair>,
}
