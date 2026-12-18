use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;


/// The rules of one host, longest prefix first.
pub type RuleList = Vec<Rule>;


pub type HostRules = BTreeMap<String, RuleList>;


pub type GroupSet = BTreeSet<String>;


/// One service as validated: hosts and prefixes lowercased, groups exact.
#[derive(Debug, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub hosts: Vec<String>,
    pub prefixes: Vec<String>,
    pub groups: GroupSet,
}


/// One host and prefix pair of a service; the prefix has no trailing slash and the empty string is the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub prefix: String,
    pub service: Arc<Service>,
}


/// A validated rights file: the rules of each host, and the services in file order.
#[derive(Debug, PartialEq, Eq)]
pub struct Rights {
    pub services: Vec<Arc<Service>>,
    pub hosts: HostRules,
}


/// Why a request is denied: fixed words, never input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    BadHost,
    BadPath,
    NoService,
    NoGroup,
    NoRight,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { service: String },
    Deny(Reason),
}


#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFile {
    pub services: Vec<RawService>,
}


#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawService {
    pub name: String,
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    pub groups: Vec<String>,
}
