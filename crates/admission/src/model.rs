use crate::types::NotifyFn;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};


pub const IPV6_HOST_BITS: u32 = 64;


pub const MILLI: u64 = 1000;


pub const PRUNE_CAP: usize = 64;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Total,
    Source,
}


impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Total => formatter.write_str("the total connection cap is reached"),
            Self::Source => formatter.write_str("the per-source connection cap is reached"),
        }
    }
}


impl std::error::Error for Refusal {}


#[derive(Debug, Default)]
pub struct GateState {
    pub total: usize,
    pub sources: HashMap<IpAddr, usize>,
}


pub struct Gate {
    pub state: Mutex<GateState>,
    pub on_change: NotifyFn,
}


/// Held from before the work starts until it ends; dropping it frees the slot.
pub struct Permit {
    pub gate: Arc<Gate>,
    pub source: IpAddr,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bucket {
    pub tokens_milli: u64,
    pub last_millis: u64,
    pub full_millis: Option<u64>,
}


#[derive(Debug, Default)]
pub struct BucketState {
    pub buckets: HashMap<IpAddr, Bucket>,
    pub by_full: BTreeSet<(u64, IpAddr)>,
    pub examined: u64,
    pub settings: Option<(u32, u32)>,
}


#[derive(Debug)]
pub struct BucketTable {
    pub state: Mutex<BucketState>,
    pub max_keys: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    Allowed,
    Limited { retry_after_seconds: u64 },
    TableFull,
}
