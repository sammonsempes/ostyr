use crate::limits::{DEFAULT_SESSION_SECONDS, REDEEMED_COOKIES};
use core_auth::types::{RandomFn, StoreKey};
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
    /// The end of the sign-in this session comes from; `None` only for the sign-in itself, right after a passkey.
    pub sign_in_end: Option<u64>,
}


/// A fresh cookie value, the second its session ends and the seconds left until then, all from one reading of the clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minted {
    pub value: String,
    pub ends_at: u64,
    pub max_age: u64,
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


/// The one host, path (before `?`) and raw URI a verify request names, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub path: String,
    pub uri: String,
}


/// What one verify request is decided against: a single snapshot of the rights, the keys and the settings.
pub struct Context<'a> {
    pub rights: &'a Rights,
    pub keys: &'a SessionKeys,
    pub session: &'a SessionSettings,
    pub login: &'a str,
    pub clock: &'a WallFn,
    pub random: RandomFn,
}


/// The answer to a verify request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow { user: String, groups: String },
    Login { location: String, cookie: String },
    Redeemed { location: String, cookies: [String; REDEEMED_COOKIES] },
    NotAllowed(&'static str),
    Unauthorized(String),
    Forbidden(&'static str),
    BadRequest(&'static str),
    TooMany(&'static str),
    Unavailable,
}


/// Unix wall-clock seconds of the service, a plain function pointer so a test injects its own.
pub type ClockFn = fn() -> u64;


/// Counts per fixed word: the keys are string constants, so the map never grows past the words.
pub type Counts = std::sync::Mutex<BTreeMap<&'static str, u64>>;


/// Builds the multi-thread runtime of the binary for a worker count; a test injects a refusing one.
pub type RuntimeFn = fn(usize) -> std::io::Result<tokio::runtime::Runtime>;


/// The watch and the signal registration of one engine.
#[cfg(unix)]
pub type ReloadGuards = (core_config::types::WatchGuard, core_config::signal::SignalGuard);


/// One reload registration, run once at start.
#[cfg(unix)]
pub type ReloadJob = Box<dyn Fn() -> Result<ReloadGuards, crate::serve_error::ServeError> + Send + Sync>;


/// Registers the stop signals; a test injects a refusing one.
pub type StopFn = fn() -> std::io::Result<core_config::types::InterruptWait>;


/// One browser's login: the validated `rd` text, the folded source, its creation time and the challenge of its ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginContext {
    pub rd: Option<RdTarget>,
    pub source: String,
    pub created: time::OffsetDateTime,
    pub challenge_id: Option<String>,
}


/// The contexts by SHA-256 of the login cookie value.
pub type LoginContexts = std::sync::Mutex<BTreeMap<String, LoginContext>>;


/// The checked `rd` of a login (the target host, its path and query) and the `sb` binding value (the digest of that host's start cookie).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdTarget {
    pub host: String,
    pub target: String,
    pub sb: String,
}


/// One single-use code: what it was minted for, never the code itself (the table key is its digest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeEntry {
    pub host: String,
    pub subject: String,
    pub groups: Vec<String>,
    pub binding: String,
    pub target: String,
    pub source: String,
    pub expires: u64,
    pub session_end: u64,
}


/// The live codes by digest of the code.
pub type Codes = std::sync::Mutex<BTreeMap<String, CodeEntry>>;


/// What a finished login hands back: the auth-host cookie and, when the login came with an `rd`, the exchange address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    pub cookie: String,
    pub next: Option<String>,
}
