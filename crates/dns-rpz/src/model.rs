use core_config::heartbeat::HeartbeatState;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use thiserror::Error;


/// One trigger of the zone; a domain with `wildcard` also gets its `*.` subdomains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub owner: String,
    pub wildcard: bool,
    pub rdata: String,
    pub action: &'static str,
    pub confidence: u8,
    pub blocklist: bool,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SkipReason {
    #[error("unsupported IOC type")]
    UnsupportedType,
    #[error("expired")]
    Expired,
    #[error("TLP not allowed")]
    Tlp,
    #[error("confidence below the minimum")]
    LowConfidence,
    #[error("allowlisted")]
    Allowlisted,
    #[error("not a valid trigger name")]
    InvalidName,
    #[error("duplicate trigger")]
    Duplicate,
    #[error("malformed line")]
    MalformedLine,
    #[error("a label starts with rpz-")]
    RpzLabel,
    #[error("never-block name")]
    NeverBlocked,
    #[error("single label or public suffix")]
    TooBroad,
    #[error("local host name")]
    LocalName,
    #[error("all-numeric last label")]
    NumericName,
    #[error("address other than 0.0.0.0 and 127.0.0.1")]
    BadAddress,
    #[error("list over its name cap")]
    OverListCap,
    #[error("blocklists over the total name cap")]
    OverTotalCap,
}


#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct RunSummary {
    pub published: BTreeMap<&'static str, u64>,
    pub skipped: BTreeMap<&'static str, u64>,
    pub dropped_by_cap: u64,
    pub source_bad_rows: u64,
    pub lists_absent: u64,
    pub records: u64,
    pub serial: u32,
}


/// How the Unbound control command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandStatus {
    Success,
    Failed(Option<i32>),
    TimedOut,
}


/// What a command left: how it ended, its standard output up to the cap, and whether more output was cut off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub status: CommandStatus,
    pub output: Vec<u8>,
    pub cut: bool,
}


/// What Unbound was read to serve after a reload attempt: the new serial, another serial, or no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadVerdict {
    Applied,
    Failed,
    Unknown,
}


/// What a zone reload needs: the command runner, the read-back, the clock of the deadline, the audit sink and who is acting.
pub struct Reloader<'a> {
    pub runner: &'a crate::types::RunnerFn<'a>,
    pub readback: &'a crate::types::ReadbackFn<'a>,
    pub now: &'a crate::types::MonotonicFn<'a>,
    pub audit: &'a core_config::types::SharedAuditFn,
    pub context: &'a core_config::reload::ReloadContext,
}


/// One reload command and what Unbound served after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadAttempt {
    pub verdict: ReloadVerdict,
    pub observed: String,
    pub command: String,
}


/// The sinkhole page as served: the status and the HTML bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPage {
    pub status: u16,
    pub html: String,
}


/// Open connections in all and per source key, under one lock so the caps are checked and taken together.
#[derive(Debug, Default)]
pub struct Admission {
    pub total: usize,
    pub sources: std::collections::BTreeMap<std::net::IpAddr, usize>,
}


/// Shared by the accept loop and every connection: the admission table and the counters reported once per interval.
#[derive(Debug, Default)]
pub struct ServeState {
    pub admission: std::sync::Arc<std::sync::Mutex<Admission>>,
    pub refused: std::sync::atomic::AtomicU64,
    pub cut: std::sync::atomic::AtomicU64,
    pub failed: std::sync::atomic::AtomicU64,
    pub reported_at: std::sync::Mutex<Option<tokio::time::Instant>>,
}


/// Releases the connection's slot when dropped.
#[derive(Debug)]
pub struct ConnectionGuard {
    pub admission: std::sync::Arc<std::sync::Mutex<Admission>>,
    pub key: std::net::IpAddr,
}


/// How a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionClass {
    Closed,
    Failed,
    Deadline,
}


/// The service file: every path is absolute and read at start; only `interval_seconds` is live.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub policy_file: String,
    pub audit_file: String,
    pub ioc_source: String,
    pub counter_file: String,
    pub zone_file: String,
    pub interval_seconds: u64,
    #[serde(default)]
    pub heartbeat_file: Option<String>,
    #[serde(default)]
    pub split: Option<SplitSettings>,
}


/// The split-horizon zone: the Git file read each round and the Unbound include file written from it; both absolute and start-only.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitSettings {
    pub source_file: String,
    pub zone_file: String,
}


/// What a round needs to publish the split-horizon zone: the two files and the runner of the commands that read standard input.
pub struct SplitSession<'a> {
    pub source: &'a std::path::Path,
    pub output: &'a std::path::Path,
    pub runner: &'a crate::types::InputRunnerFn<'a>,
}


/// How the split-horizon part of a round ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitOutcome {
    Absent,
    Skipped,
    Refused,
    Published,
    ReloadFailed,
}


/// How one round ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundOutcome {
    Published,
    GenerationFailed,
    ZoneFileMismatch,
    ReloadFailed,
}


/// Why the round loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopEnd {
    Stopped,
    RoundCap,
}


/// What the loop needs besides the session: the live service settings and the audit sink for failed rounds.
pub struct RoundLoop<'a> {
    pub settings: &'a core_config::reload::ReloadEngine<ServiceSettings>,
    pub audit: &'a core_config::types::SharedAuditFn,
    pub context: &'a core_config::reload::ReloadContext,
}


/// The liveness file and the state of its touches; no path means no heartbeat, and `healthy` is the last round's verdict.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub healthy: bool,
}


/// The files the service reads or writes, and the directories of its secrets and audit log that a heartbeat file must stay out of.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Protected {
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
}


/// The name caps of the blocklists, injected so a test uses small ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub per_list: u64,
    pub total: u64,
    pub bytes: u64,
}


/// What judges a blocklist name: the zone, the allowlist domains and the never-block names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judge {
    pub zone: String,
    pub allowed: Vec<String>,
    pub never_block: Vec<String>,
}


/// What one list gave: names kept, refusals per reason and the first refused line numbers (never the text).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListReport {
    pub path: String,
    pub kept: u64,
    pub refused: BTreeMap<&'static str, u64>,
    pub first_lines: Vec<u64>,
}


/// A list that could not be loaded this round and whether its previous names stayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListIssue {
    pub path: String,
    pub reason: String,
    pub kept_previous: bool,
}


/// All blocklists of one round: names, refusal totals, a report per list, the lists that failed, how many are absent, the paths just withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Loaded {
    pub entries: BTreeMap<String, Entry>,
    pub skipped: BTreeMap<&'static str, u64>,
    pub reports: Vec<ListReport>,
    pub issues: Vec<ListIssue>,
    pub absent: u64,
    pub withdrawn: Vec<String>,
}
