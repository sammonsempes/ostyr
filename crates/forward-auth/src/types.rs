use crate::limits::DEFAULT_SESSION_SECONDS;
use core_auth::types::StoreKey;
use core_config::error::ConfigError;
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


/// Unix wall-clock seconds, injected.
pub type WallFn = dyn Fn() -> u64 + Send + Sync;


/// The key files from the current settings, read again on every reload.
pub type KeyFilesFn = dyn Fn() -> Result<KeyFiles, ConfigError> + Send + Sync;


/// A session key, its operator label and the non-secret identity of its file (empty when not read from a file).
#[derive(Debug)]
pub struct SessionKey {
    pub id: String,
    pub key: StoreKey,
    pub identity: String,
}


/// `current` mints and verifies, `previous` only verifies.
#[derive(Debug)]
pub struct SessionKeys {
    pub current: SessionKey,
    pub previous: Option<SessionKey>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSettings {
    pub session_seconds: u64,
}


impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            session_seconds: DEFAULT_SESSION_SECONDS,
        }
    }
}


/// What a session says about its owner, as verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub subject: String,
    pub groups: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub key_id: String,
}


/// The sealed plaintext.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub sub: String,
    pub groups: Vec<String>,
    pub iat: u64,
    pub exp: u64,
    pub host: String,
}


/// What a login asks to be minted.
#[derive(Debug)]
pub struct MintRequest<'a> {
    pub subject: &'a str,
    pub groups: &'a [String],
    pub host: &'a str,
}


/// The three parts of a cookie value.
#[derive(Debug)]
pub struct CookieParts<'a> {
    pub key_id: &'a str,
    pub body: &'a str,
}


/// A key file: its label and path.
#[derive(Debug, Clone)]
pub struct KeyFile {
    pub id: String,
    pub path: std::path::PathBuf,
}


#[derive(Debug, Clone)]
pub struct KeyFiles {
    pub current: KeyFile,
    pub previous: Option<KeyFile>,
}
