use crate::caddy::CaddyConfig;
use crate::limits::{BAD_CROWDSEC_INSTANCE, OWN_INSTANCE, PLATFORM_INSTANCE};
use crate::types::StopAction;
use secrecy::SecretString;
use serde::de::{Error as _, IgnoredAny};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeSet;
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, OnceLock};


/// First pass: only counts the routes, each one is skipped without being materialised.
#[derive(Debug, Deserialize)]
pub struct RouteCount {
    pub routes: Vec<IgnoredAny>,
}


/// Second pass: each route stays a value so that one malformed route refuses only itself.
#[derive(Debug, Deserialize)]
pub struct RawFile {
    pub routes: Vec<Value>,
    #[serde(default)]
    pub tls: Option<RawTls>,
    #[serde(default)]
    pub crowdsec: Option<RawCrowdsec>,
    #[serde(default)]
    pub forward_auth: Option<RawForwardAuth>,
}


/// The top-level `forward_auth:` section: the one forward-auth service, TLS pinned, every field required.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawForwardAuth {
    pub backend: String,
    pub ca_file: String,
    pub server_name: String,
}


/// The checked forward-auth service: its `host:port` and the TLS pinned to it.
#[derive(Debug, PartialEq, Eq)]
pub struct ForwardAuth {
    pub backend: String,
    pub tls: UpstreamTls,
}


/// The `crowdsec:` section holds `enabled` and nothing else: the URLs, the key and the mode are not settings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCrowdsec {
    pub enabled: bool,
}


#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RawIssuer {
    Acme,
    Internal,
    File,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTls {
    pub issuer: RawIssuer,
    pub directory: Option<String>,
    pub email: Option<String>,
    pub ca_root_file: Option<String>,
    pub certificate_file: Option<String>,
    pub key_file: Option<String>,
    pub hsts_max_age_seconds: Option<u64>,
    #[serde(default)]
    pub hsts_include_subdomains: bool,
}


/// The checked bytes of the private ACME CA root and the content-addressed file name they are written under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaRoot {
    pub name: String,
    pub pem: String,
}


/// A validated certificate issuer.
#[derive(Debug, PartialEq, Eq)]
pub enum Issuer {
    Acme {
        directory: String,
        email: String,
        ca_root: Option<CaRoot>,
    },
    Internal,
    File {
        certificate: String,
        names: BTreeSet<String>,
    },
}


/// A validated `tls:` section; `hsts` is the header value, none when the max age is 0.
#[derive(Debug, PartialEq, Eq)]
pub struct Tls {
    pub issuer: Issuer,
    pub hsts: Option<String>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRoute {
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    pub backends: Vec<String>,
    pub health: Option<RawHealth>,
    #[serde(default)]
    pub listen_port: Option<Value>,
    #[serde(default, deserialize_with = "present_upstream_tls")]
    pub upstream_tls: Option<RawUpstreamTls>,
    #[serde(default)]
    pub forward_auth: bool,
    #[serde(default)]
    pub large_transfers: bool,
}


/// The `upstream_tls:` key of a route: both fields required, and a `null` is a refusal, never a route without TLS.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawUpstreamTls {
    pub ca_file: String,
    pub server_name: String,
}


/// A written `upstream_tls` must be a whole section: `null` fails here instead of reading as an absent key.
pub fn present_upstream_tls<'de, Input: Deserializer<'de>>(deserializer: Input) -> Result<Option<RawUpstreamTls>, Input::Error> {
    RawUpstreamTls::deserialize(deserializer).map(Some)
}


/// The checked backend TLS of a route: the base64 DER of each pinned certificate and the name the backend must present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTls {
    pub root_ca_pool: Vec<String>,
    pub server_name: String,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawHealth {
    pub path: Option<String>,
    pub interval_seconds: Option<u64>,
}


/// A route that passed every check, ready to render.
#[derive(Debug, PartialEq, Eq)]
pub struct Route {
    pub hosts: Vec<String>,
    pub prefixes: Vec<String>,
    pub backends: Vec<String>,
    pub health_path: String,
    pub interval_seconds: u64,
    pub listen_port: Option<u16>,
    pub upstream_tls: Option<UpstreamTls>,
    pub protected: bool,
    pub auth: Option<Arc<ForwardAuth>>,
    pub large_transfers: bool,
}


/// A route left out, with a fixed-text reason that never holds text from the file.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub index: usize,
    pub reason: &'static str,
    pub shadowed_by: Option<usize>,
}


#[derive(Debug)]
pub struct Rendered {
    pub config: CaddyConfig,
    pub ca_root: Option<CaRoot>,
    pub front_key: Option<SecretString>,
    pub refused: Vec<Refusal>,
}


/// What the rendered Caddy configuration may cost: upstream handlers (routes x backends) and pretty JSON bytes.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    pub upstreams: usize,
    pub bytes: usize,
}


/// Where the files a render reads must sit: the routes file's directory, and `front_directory` for the front pair when it is set.
#[derive(Debug, Clone, Copy)]
pub struct Placement<'a> {
    pub routes: Option<&'a Path>,
    pub front: Option<&'a Path>,
}


/// Which CrowdSec judges the requests: a closed choice of the settings file, never an address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CrowdsecInstance {
    #[default]
    Platform,
    Own,
}


/// Where one CrowdSec answers: its local API and its AppSec, always taken together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrowdsecAddresses {
    pub lapi_url: &'static str,
    pub appsec_dial: &'static str,
}


/// What the settings decide for a render: names no route may use, the only names served without sign-in when given (both lowercased), and the CrowdSec asked.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostRules<'a> {
    pub refused: &'a [String],
    pub open: Option<&'a [String]>,
    pub crowdsec: CrowdsecInstance,
}


/// Device and inode of `front_directory` and of the directory above it.
#[derive(Debug, Clone, Copy)]
pub struct FrontIdentity {
    pub own: (u64, u64),
    pub parent: (u64, u64),
}


/// How a Caddy command ended; the exit code is the only thing kept of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandStatus {
    Success,
    Failed(Option<i32>),
    TimedOut,
    Refused,
}


/// The apply settings file, strict: the routes file to watch, where the rendered file goes, and how Caddy is reached.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplySettings {
    pub routes_file: String,
    pub out_dir: String,
    #[serde(default, rename = "caddy_program", deserialize_with = "key_present")]
    pub retired_caddy_program: bool,
    #[serde(default = "default_socket")]
    pub admin_socket: String,
    #[serde(default = "default_deadline")]
    pub deadline_seconds: u64,
    #[serde(default = "default_recheck")]
    pub recheck_seconds: u64,
    #[serde(default)]
    pub audit_file: Option<String>,
    #[serde(default)]
    pub front_directory: Option<String>,
    #[serde(default)]
    pub refused_hosts: Vec<String>,
    #[serde(default, deserialize_with = "present_names")]
    pub open_hosts: Option<Vec<String>>,
    #[serde(default, deserialize_with = "written_instance")]
    pub crowdsec_instance: CrowdsecInstance,
}


/// A written `crowdsec_instance` is one of its two texts; anything else, a `null` included, is one fixed refusal.
pub fn written_instance<'de, Input: Deserializer<'de>>(deserializer: Input) -> Result<CrowdsecInstance, Input::Error> {
    let written = String::deserialize(deserializer).map_err(|_| Input::Error::custom(BAD_CROWDSEC_INSTANCE))?;
    match written.as_str() {
        PLATFORM_INSTANCE => Ok(CrowdsecInstance::Platform),
        OWN_INSTANCE => Ok(CrowdsecInstance::Own),
        _ => Err(Input::Error::custom(BAD_CROWDSEC_INSTANCE)),
    }
}


/// A written key is a list whatever its value: with no value it is empty, never absent.
pub fn present_names<'de, Input: Deserializer<'de>>(deserializer: Input) -> Result<Option<Vec<String>>, Input::Error> {
    Option::<Vec<String>>::deserialize(deserializer).map(|names| names.or_else(|| Some(Vec::new())))
}


/// True whenever the key is written, whatever its value (a `null` included): the retired key is refused, never read.
pub fn key_present<'de, Input: Deserializer<'de>>(deserializer: Input) -> Result<bool, Input::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}


pub fn default_socket() -> String {
    crate::limits::DEFAULT_ADMIN_SOCKET.to_owned()
}


pub fn default_deadline() -> u64 {
    crate::limits::DEFAULT_DEADLINE_SECONDS
}


pub fn default_recheck() -> u64 {
    crate::limits::DEFAULT_RECHECK_SECONDS
}


/// What one recheck found: Caddy holds the configuration, lost it, did not answer, or the service is stopping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecheckOutcome {
    Stopping,
    Present,
    Missing,
    NoAnswer,
}


/// One rendered configuration ready for Caddy: the JSON bytes, the checked CA root and the routes left out.
#[derive(Debug)]
pub struct Applied {
    pub id: String,
    pub epoch: u64,
    pub settings: ApplySettings,
    pub program: PathBuf,
    pub json: String,
    pub ca_root: Option<CaRoot>,
    pub front_key: Option<SecretString>,
    pub refused: Vec<Refusal>,
}


/// How a delivery ended: Caddy answered, or its client failed and the daemon was later found to hold the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Confirmed,
    Late,
}


/// The queued process signals, the flag the signal thread raises before it queues a stop, and the hook it runs there once the service sets it.
pub struct SignalFeed {
    pub events: Receiver<c_int>,
    pub stopping: Arc<AtomicBool>,
    pub on_stop: Arc<OnceLock<Box<StopAction>>>,
}
