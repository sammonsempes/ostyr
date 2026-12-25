use std::collections::BTreeMap;


/// The seconds at which each machine sent a point.
pub type Table = BTreeMap<String, Vec<u64>>;


/// What was told, with the second of the round that told it.
pub type Told = Vec<(u64, String)>;
