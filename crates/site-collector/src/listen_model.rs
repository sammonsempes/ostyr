use crate::flow_model::FlowLimits;
use crate::model::Collector;
use crate::spool_model::Spool;
use crate::template_model::TemplateCache;
use crate::types::Millis;
use arc_swap::ArcSwap;
use serde::Deserialize;
use std::net::{IpAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;


pub const SETTINGS_SECTION: &str = "listener";


pub const DEFAULT_RATE_PER_SECOND: u64 = 1000;


pub const DEFAULT_BURST: u64 = 2000;


pub const DEFAULT_SOURCE_SHARE_PERCENT: u64 = 50;


pub const DEFAULT_MAX_SOURCES: usize = 4096;


pub const DEFAULT_FORWARD_BATCH_RECORDS: usize = 500;


pub const READ_TIMEOUT_MS: u64 = 200;


pub const ERROR_BACKOFF_MS: u64 = 10;


pub const PRUNE_INTERVAL_MS: Millis = 60_000;


pub const IDLE_SOURCE_MS: Millis = 300_000;


pub const SEVERITY_MASK: u8 = 7;


pub const HIGH_SEVERITY_MAX: u8 = 3;


pub const MAX_CYCLES: u64 = u64::MAX;


pub fn default_rate_per_second() -> u64 {
    DEFAULT_RATE_PER_SECOND
}


pub fn default_burst() -> u64 {
    DEFAULT_BURST
}


pub fn default_source_share_percent() -> u64 {
    DEFAULT_SOURCE_SHARE_PERCENT
}


pub fn default_unknown_share_percent() -> u64 {
    crate::model::DEFAULT_UNKNOWN_SHARE_PERCENT
}


pub fn default_forward_batch_records() -> usize {
    DEFAULT_FORWARD_BATCH_RECORDS
}


pub fn default_max_sources() -> usize {
    DEFAULT_MAX_SOURCES
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerKind {
    #[default]
    Syslog,
    Netflow,
    #[serde(rename = "snmp_trap")]
    SnmpTrap,
}


#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerSettings {
    pub listen: String,
    #[serde(default)]
    pub kind: ListenerKind,
    #[serde(default)]
    pub flow: FlowLimits,
    pub tenant: String,
    #[serde(default = "default_rate_per_second")]
    pub rate_per_second: u64,
    #[serde(default = "default_burst")]
    pub burst: u64,
    #[serde(default = "default_source_share_percent")]
    pub source_share_percent: u64,
    #[serde(default = "default_unknown_share_percent")]
    pub unknown_share_percent: u64,
    #[serde(default = "default_max_sources")]
    pub max_sources: usize,
    #[serde(default = "default_forward_batch_records")]
    pub forward_batch_records: usize,
    #[serde(default)]
    pub drop_unknown: bool,
    #[serde(default)]
    pub sources: Vec<IpAddr>,
    #[serde(default)]
    pub audit_file: Option<String>,
    #[serde(default)]
    pub spool_dir: Option<String>,
    #[serde(default)]
    pub agent_spool_file: Option<String>,
    #[serde(default)]
    pub heartbeat_file: Option<String>,
    #[serde(skip)]
    pub bind_failed: Arc<AtomicBool>,
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerStats {
    pub received: u64,
    pub accepted: u64,
    pub dropped_rate: u64,
    pub dropped_table_full: u64,
    pub dropped_too_long: u64,
    pub dropped_parse: u64,
    pub dropped_unknown: u64,
    pub dropped_undeclared_rate: u64,
    pub flows_accepted: u64,
    pub flow_records: u64,
    pub flow_records_over_budget: u64,
    pub spool_errors: u64,
    pub receive_errors: u64,
}


#[derive(Debug)]
pub struct Bound {
    pub listen: String,
    pub socket: UdpSocket,
    pub named: AtomicU64,
}


#[derive(Debug)]
pub struct SharedSocket {
    pub bound: ArcSwap<Bound>,
    pub rebind_failures: AtomicU64,
    pub kind: ListenerKind,
    pub swap_lost: AtomicU64,
}


#[derive(Debug)]
pub struct Runtime {
    pub collector: Collector,
    pub spool: Spool,
    pub stats: ListenerStats,
    pub templates: TemplateCache,
    pub applied: Arc<ListenerSettings>,
    pub last_prune_ms: Millis,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePaths {
    pub audit_file: PathBuf,
    pub spool_dir: PathBuf,
    pub agent_spool_file: Option<PathBuf>,
    pub heartbeat_file: Option<PathBuf>,
}
