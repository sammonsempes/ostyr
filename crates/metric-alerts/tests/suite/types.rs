use std::collections::{BTreeMap, BTreeSet};


/// The seconds at which each machine sent a point.
pub type Table = BTreeMap<String, Vec<u64>>;


/// What was told, with the second of the round that told it.
pub type Told = Vec<(u64, String)>;


/// The tenant, the title and the start of every alert.
pub type Alerted = BTreeSet<(String, String, u64)>;


/// A triage row: its status, its actor and its note.
pub type Written = (String, String, String);


/// An alert: the seconds from the start of the test to its start, its title, and the actor and status of its triage.
pub type Closing = (u64, String, String);


/// How two values of one minute become one.
pub type Merge = fn(f64, f64) -> f64;


/// An alert as the page shows it: the rule, the machine, the level and who closed it.
pub type Shown = (String, String, String, String);
