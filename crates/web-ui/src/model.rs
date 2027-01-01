use crate::meanings::LoadedMeanings;
use crate::terminal::LoadedOrigin;
use crate::types::{AttemptTable, ClockFn, Random, SessionTable, SharedHandles, SharedRelays, WallFn};
use alert_meanings::model::Meanings;
use arc_swap::ArcSwap;
use core_api::types::Forwarders;
use rustls::ServerConfig;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    English,
    French,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}


/// One alert as the REST API returns it (contract of T168).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Alert {
    pub id: String,
    pub rule_id: String,
    pub rule_title: String,
    pub severity: Severity,
    pub event_time: String,
    pub created: String,
    pub host_name: Option<String>,
    pub user_name: Option<String>,
    pub event_ids: Vec<String>,
    pub summary: Map<String, Value>,
    pub summary_truncated: bool,
    /// Absent while no repeat was folded into the alert, like `last_seen`.
    pub hit_count: Option<u64>,
    pub last_seen: Option<String>,
    /// The list's triage word, absent while the alert is new; the detail carries `triage` instead.
    pub triage_status: Option<String>,
}


/// One line of an alert page: both texts are bounded and marked, and escaped when they are drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    pub label: String,
    pub value: String,
}


/// The type that the value of a known key must have to be shown in the open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactShape {
    Text,
    Texts,
    Count,
    /// Seconds after the event; a negative one is an event of the future and is not told as a delay.
    Delay,
    Millis,
    /// A time in one of the notations of `event_time`.
    Time,
}


/// The triage of one alert as `GET /alerts/{id}` returns it (contract of T671).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TriageView {
    pub status: String,
    pub actor: String,
    pub note: Option<String>,
    pub updated_at: String,
    pub version: i64,
}


/// `GET /alerts/{id}`: the alert flattened plus its triage (`null` while the alert is new).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct AlertDetailView {
    #[serde(flatten)]
    pub alert: Alert,
    pub triage: Option<TriageView>,
}


#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct AlertPage {
    pub items: Vec<Alert>,
    pub next_cursor: Option<String>,
}


/// How many entries each growing list of a case holds (contract of the cases module).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct CaseCountsView {
    pub tasks: u64,
    pub observables: u64,
    pub comments: u64,
    pub history: u64,
    pub alerts: u64,
}


/// One case of a list; `severity` and `status` stay text so an unknown value is shown as a fixed string, never refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CaseSummaryView {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub assignee: Option<String>,
    pub case_type: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub counts: CaseCountsView,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CaseTaskView {
    pub title: String,
    pub status: String,
    pub due: Option<i64>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CaseDetailView {
    #[serde(flatten)]
    pub summary: CaseSummaryView,
    pub description: Option<String>,
    pub resolution: Option<String>,
    pub template: Option<String>,
    pub tasks: Vec<CaseTaskView>,
}


/// One alert linked to a case; `linked_by` and `linked_at` of the API are not shown.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AlertLinkView {
    pub alert_id: String,
}


/// `GET /cases/{id}/alerts`: one page of links.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AlertLinkPageView {
    pub items: Vec<AlertLinkView>,
    pub next_cursor: Option<String>,
}


/// The linked-alerts panel of the case page: left out, our unavailable text, or one page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinksPanel {
    Absent,
    Unavailable,
    Shown(AlertLinkPageView),
}


/// One observable of a case as `GET /cases/{id}/observables` lists it; the enum names stay text until the fixed tables check them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ObservableView {
    pub kind: String,
    pub value: String,
    pub tlp: String,
    pub pap: String,
    pub ioc: String,
    pub seen_in: Vec<String>,
    pub seen_in_truncated: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ObservableListView {
    pub items: Vec<ObservableView>,
}


/// The observables panel of the case page: left out, our unavailable text, or the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservablesPanel {
    Absent,
    Unavailable,
    TooLarge,
    Shown(ObservableListView),
}


/// The five fields of a new observable, each already checked against its fixed table or shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewObservable<'form> {
    pub kind: &'static str,
    pub value: &'form str,
    pub tlp: &'static str,
    pub pap: &'static str,
    pub ioc: &'static str,
    pub source: &'form str,
}


/// The five fields of a new status incident, each already checked; `internal_note` holds the LF form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewStatusIncident<'form> {
    pub service: &'form str,
    pub title: &'form str,
    pub published: bool,
    pub started_at: i64,
    pub internal_note: String,
}


/// The API's reply to a created status incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct StatusIncidentView {
    pub id: i64,
    pub version: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CasePageView {
    pub items: Vec<CaseSummaryView>,
    pub next_cursor: Option<String>,
}


/// How many entries an asset holds; the CMDB's `version` field is ignored (the pages do not show it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct AssetCountsView {
    pub keys: u64,
    pub attributes: u64,
    pub open_conflicts: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AssetSummaryView {
    pub id: String,
    pub kind: String,
    pub lifecycle: String,
    pub counts: AssetCountsView,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AssetKeyView {
    pub key: String,
    pub value: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AssetAttributeView {
    pub name: String,
    pub value: String,
    pub source: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AssetDetailView {
    #[serde(flatten)]
    pub summary: AssetSummaryView,
    pub keys: Vec<AssetKeyView>,
    pub attributes: Vec<AssetAttributeView>,
    pub truncated: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AssetPageView {
    pub items: Vec<AssetSummaryView>,
    pub next_cursor: Option<String>,
}


/// One bucket of a `GET /metrics/series` reply: its start (Unix seconds) and its aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
pub struct SeriesPointView {
    pub ts: u64,
    pub value: f64,
}


/// The only part of a series reply the hosts page reads.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SeriesReplyView {
    pub points: Vec<SeriesPointView>,
}


/// One cell of the hosts page: a whole percentage, nothing to show, or the fixed word of the failed read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCell {
    Percent(u8),
    Missing,
    Failed(&'static str),
}


/// One machine of `GET /agents`: its last heartbeat and the version it says it runs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentSeenView {
    pub agent: String,
    pub last_seen: String,
    pub version: String,
}


/// The machines heard in the last 24 hours and the platform's clock at the read.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentsReplyView {
    pub agents: Vec<AgentSeenView>,
    pub now: String,
}


/// The two cells of a machine that was heard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeardAgent {
    pub seen: HostSeen,
    pub version: String,
}


/// The one read of the heartbeats: the machines heard by agent id, or the word of the failed read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heartbeats {
    Read(BTreeMap<String, HeardAgent>),
    Failed(&'static str),
}


/// The date of the last metric in the inventory (Unix seconds), none that can be read, or the word of the failed asset read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastMetric {
    At(u64),
    Absent,
    Failed(&'static str),
}


/// The last-seen cell: the age of the last heartbeat in seconds, no heartbeat in 24 hours, nothing to show, or a failed read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostSeen {
    Ago(u64),
    NotHeard(LastMetric),
    Missing,
    Failed(&'static str),
}


/// The agent version cell: what the agent says, nothing to show, or a failed read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostVersion {
    Known(String),
    Missing,
    Failed(&'static str),
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRow {
    pub id: String,
    pub seen: HostSeen,
    pub version: HostVersion,
    pub cpu: HostCell,
    pub memory: HostCell,
    pub disk: HostCell,
}


/// The operating system cell of a workstation: the two systems the page knows, any other text, no attribute, or the word of a failed read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostOs {
    Linux,
    Windows,
    Other(String),
    Unknown,
    Failed(&'static str),
}


/// The date of the last look for vulnerabilities in Unix seconds: recent, too old to vouch for today, or not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookDate {
    Recent(i64),
    Old(i64),
    Unknown,
}


/// What the findings list knows of the looks behind it; `machines` holds the machines with a date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListLook {
    Never,
    Complete { machines: u64, last: i64 },
    Partial { machines: u64, last: i64, oldest: i64 },
    Old(i64),
    Unknown,
}


/// The open vulnerabilities of a workstation: a count (`truncated` makes it a lower bound), an empty list, no look yet, a system never scanned, a failed read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VulnCell {
    Open {
        count: u64,
        truncated: bool,
        skipped: u64,
        look: LookDate,
    },
    Empty(LookDate),
    NeverChecked,
    NotScanned,
    Failed(&'static str),
}


/// The day the updates of a system end, as the API wrote it: still to come, that day or later, or not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemEnd {
    Until(String),
    Ended(String),
    Unknown,
}


/// The system of a machine: nothing to say (no answer about it), an answer without a readable system, or its two texts and the end of its updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemCell {
    Absent,
    Unknown,
    Known { platform: String, version: String, end: SystemEnd },
}


/// The last syslog of a network device (receipt time, Unix seconds): recent, old, none in the window, no address to ask for, or the word of a failed read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkSeen {
    Seen(u64),
    Silent(u64),
    NoEvents,
    Missing,
    Failed(&'static str),
}


/// What the asset read gives: the declared name, the first addresses (`None` for one that is not an address) and how many the asset lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDetail {
    pub name: String,
    pub addresses: Vec<Option<String>>,
    pub listed: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRow {
    pub id: String,
    pub detail: Result<NetworkDetail, &'static str>,
    pub seen: NetworkSeen,
}


/// The interface counts of an agent host, no shared bucket to show, or the word of a failed read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfacesCell {
    Counts { up: u32, down: u32 },
    Missing,
    Failed(&'static str),
}


/// The traffic of an agent host in one direction: whole bytes per second, a counter that went down, a bucket missing, or the word of a failed read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficCell {
    PerSecond(u64),
    Reset,
    Missing,
    Failed(&'static str),
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkHostRow {
    pub id: String,
    pub interfaces: InterfacesCell,
    pub receive: TrafficCell,
    pub transmit: TrafficCell,
}


/// The network devices and the agent hosts (ids) found, whether the page cap left assets unsearched, and the word of the asset page that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkListing {
    pub devices: Vec<AssetSummaryView>,
    pub hosts: Vec<String>,
    pub unsearched: bool,
    pub failed: Option<&'static str>,
}


/// The network page: its device rows, its host rows and every bound or stop the reader must be told about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkView {
    pub rows: Vec<NetworkRow>,
    pub over_cap: bool,
    pub unsearched: bool,
    pub list_failed: Option<&'static str>,
    pub stopped: Option<&'static str>,
    pub hosts: Vec<NetworkHostRow>,
    pub hosts_found: usize,
    pub hosts_stopped: Option<&'static str>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkstationRow {
    pub row: HostRow,
    pub os: HostOs,
    pub system: SystemCell,
    pub vulns: VulnCell,
}


/// The hosts page: `more` when assets were not read, `silent` when no machine at all was heard although the page has some.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsView {
    pub rows: Vec<HostRow>,
    pub more: bool,
    pub silent: bool,
}


/// The workstations page: the notices of `HostsView`, and how many workstations found are not shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkstationsView {
    pub rows: Vec<WorkstationRow>,
    pub more: bool,
    pub silent: bool,
    pub left_out: usize,
}


/// The bound that stopped a risk computation; `limit` stays text and is shown through a fixed table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RiskTruncatedView {
    pub limit: String,
    pub read: u64,
    pub cap: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RiskEntityView {
    pub kind: String,
    pub id: String,
    pub value: u64,
    pub contributions_used: u64,
    pub contributions_dropped: u64,
}


/// `GET /risk/entities`; the `informational` and `refused` fields of the API are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RiskListView {
    pub computed_at: i64,
    pub alerts_read: u64,
    pub truncated: Option<RiskTruncatedView>,
    pub entities: Vec<RiskEntityView>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RiskDetailView {
    pub computed_at: i64,
    pub truncated: Option<RiskTruncatedView>,
    pub entity: RiskEntityView,
}


/// `GET /certificates` items; every text is free text of a scanned file or a CT log.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CertView {
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    pub dns_names: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub first_seen: String,
    pub last_seen: String,
    pub key_type: String,
    pub key_bits: Option<u64>,
    pub self_signed: bool,
    pub expiry: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CertListView {
    pub items: Vec<CertView>,
    pub skipped: u64,
    pub next_cursor: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SightingView {
    pub kind: String,
    pub reference: String,
    pub last_seen: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CertDetailView {
    #[serde(flatten)]
    pub cert: CertView,
    pub sightings: Vec<SightingView>,
    pub sightings_skipped: u64,
    pub sightings_truncated: bool,
}


/// `GET /hunts/findings` items; the pack id and both window ends are checked before they are printed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FindingView {
    pub pack_id: String,
    pub window_start: String,
    pub window_end: String,
    pub matches: i64,
    pub max_matches: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OversizedView {
    pub count: i64,
    pub capped: bool,
}


/// `GET /compliance/state` and `GET /compliance/assets/{asset}` items; every field is checked before it is printed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StateView {
    pub baseline: String,
    pub control: String,
    pub asset: String,
    pub verdict: String,
    pub first_failed: Option<String>,
    pub last_seen: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StateListView {
    pub items: Vec<StateView>,
    pub skipped: u64,
    pub next_cursor: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StateAssetView {
    pub items: Vec<StateView>,
    pub skipped: u64,
    pub truncated: bool,
}


/// Whether the compliance module holds a readable result: asked only when a list that could prove it is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportState {
    Present,
    Absent,
    Unknown,
}


/// `GET /vulnerabilities/findings` and `GET /vulnerabilities/assets/{asset}` items; the scores stay raw so a forged one is a row marker.
#[derive(Debug, Clone, Deserialize)]
pub struct VulnView {
    pub asset: String,
    pub ecosystem: String,
    pub package: String,
    pub record_id: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub cvss: Box<RawValue>,
    pub epss: Box<RawValue>,
    pub kev: bool,
    pub priority: u32,
    pub first_seen: String,
    pub last_seen: String,
}


#[derive(Debug, Clone, Deserialize)]
pub struct VulnListView {
    pub items: Vec<VulnView>,
    pub skipped: u64,
    pub next_cursor: Option<String>,
    pub scanned_assets: Option<u64>,
    pub oldest_scan_at: Option<String>,
    pub last_scan_at: Option<String>,
}


#[derive(Debug, Clone, Deserialize)]
pub struct VulnAssetView {
    pub items: Vec<VulnView>,
    pub skipped: u64,
    pub truncated: bool,
    pub scanned_at: Option<String>,
    pub system: Option<Box<RawValue>>,
}


/// `GET /vulnerabilities/systems` items: a machine with a known system, the date of a complete look, or both.
#[derive(Debug, Clone, Deserialize)]
pub struct MachineView {
    pub asset: String,
    pub system: Option<Box<RawValue>>,
    pub scanned_at: Option<String>,
}


#[derive(Debug, Clone, Deserialize)]
pub struct MachinesView {
    pub items: Vec<MachineView>,
    pub skipped: u64,
    pub truncated: bool,
}


/// One machine of the table; `look` is `None` when no complete look is known, which is not "never checked".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineRow {
    pub asset: String,
    pub system: SystemCell,
    pub look: Option<LookDate>,
}


/// The machines under the findings: not asked for on a following page, a failed read, or the rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachinesTable {
    NotAsked,
    Failed,
    Read { rows: Vec<MachineRow>, skipped: u64, truncated: bool },
}


/// The `system` of an asset answer; it is read apart from the answer, so an odd one costs its own line and never the machine.
#[derive(Debug, Clone, Deserialize)]
pub struct SystemView {
    pub platform: String,
    pub version: String,
    pub end_of_updates: Option<Box<RawValue>>,
}


/// `GET /oncall/alerts` items and `GET /oncall/alerts/{id}`; every field is checked before it is printed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OncallAlertView {
    pub id: i64,
    pub fingerprint: String,
    pub state: String,
    pub level: u32,
    pub occurrences: i64,
    pub opened_at: String,
    pub acknowledged_at: Option<String>,
    pub resolved_at: Option<String>,
}


/// The two changes the on-call API accepts from a responder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OncallAction {
    Acknowledge,
    Resolve,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OncallListView {
    pub items: Vec<OncallAlertView>,
    pub skipped: u64,
}


/// One row of `GET /backups/restore-tests`: fixed words, names and RFC 3339 times, no tool output.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BackupItem {
    pub repository: String,
    pub host: String,
    pub path: String,
    pub outcome: String,
    pub snapshot_id: Option<String>,
    pub snapshot_at: Option<String>,
    pub tested_at: String,
    pub error_category: Option<String>,
}


/// `truncated` is true when the tenant holds more rows than the API returned.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BackupListView {
    pub items: Vec<BackupItem>,
    pub truncated: bool,
}


/// One row of `GET /grc/reports`: metadata only, the body is never listed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GrcReportItem {
    pub id: i64,
    pub framework: String,
    pub version: u32,
    pub generated: String,
    pub bytes: u64,
    pub stored_at: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GrcListView {
    pub items: Vec<GrcReportItem>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct GrcCounts {
    pub compliant: u64,
    pub partially_compliant: u64,
    pub non_compliant: u64,
    pub not_assessable: u64,
}


/// The stored report body read for its counts only: the lists are counted on raw slices, never decoded.
#[derive(Debug, Deserialize)]
pub struct GrcBodyScan<'a> {
    pub framework: String,
    pub version: u32,
    pub generated: String,
    pub counts: GrcCounts,
    #[serde(borrow)]
    pub controls: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub gaps: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub plan: Vec<&'a RawValue>,
}


/// What the report page shows: the summary fields and the sizes of the lists, never the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrcReportView {
    pub id: i64,
    pub framework: String,
    pub version: u32,
    pub generated: String,
    pub counts: GrcCounts,
    pub controls: usize,
    pub gaps: usize,
    pub plan: usize,
}


/// One row of `GET /attack-paths/reports`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AttackReportItem {
    pub id: i64,
    pub generated: String,
    pub bytes: u64,
    pub truncated: bool,
    pub budget_reached: bool,
    pub unsearched_count: u64,
    pub stored_at: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AttackListView {
    pub items: Vec<AttackReportItem>,
}


#[derive(Debug, Deserialize)]
pub struct AttackBodyScan<'a> {
    pub graph_digest: String,
    pub truncated: bool,
    pub budget_reached: bool,
    #[serde(borrow)]
    pub unsearched: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub paths: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub choke_points: Vec<&'a RawValue>,
    #[serde(borrow)]
    pub recommendations: Vec<&'a RawValue>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackReportView {
    pub id: i64,
    pub graph_digest: String,
    pub truncated: bool,
    pub budget_reached: bool,
    pub unsearched: usize,
    pub paths: usize,
    pub choke_points: usize,
    pub recommendations: usize,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FindingsView {
    pub items: Vec<FindingView>,
    pub skipped: u64,
    pub oversized: OversizedView,
    pub next_cursor: Option<String>,
}


/// One event of `GET /events/search`; every text is already cut by the API and carries the bytes it left out.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EventRowView {
    pub time_ms: i64,
    #[serde(default)]
    pub ingested_ms: i64,
    pub host: String,
    pub host_omitted: u64,
    pub kind: String,
    pub kind_omitted: u64,
    pub category: Vec<String>,
    pub category_omitted: u64,
    pub category_cut: u64,
    pub action: String,
    pub action_omitted: u64,
    pub outcome: String,
    pub outcome_omitted: u64,
    pub dataset: String,
    pub dataset_omitted: u64,
    pub user: String,
    pub user_omitted: u64,
    pub source_ip: String,
    pub source_ip_omitted: u64,
    pub destination_ip: String,
    pub destination_ip_omitted: u64,
    pub destination_port: u16,
    pub process: String,
    pub process_omitted: u64,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub message_omitted: u64,
}


/// `GET /events/search`: one page, newest first; `tie_overflow` says the rest of one millisecond is not listed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EventsPageView {
    pub items: Vec<EventRowView>,
    pub next_cursor: Option<String>,
    pub tie_overflow: bool,
    pub from_ms: i64,
    pub before_ms: i64,
}


/// A checked browser query: the window is one of the fixed names, the host and the cursor are inside the API's grammars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventsQuery {
    pub window: &'static str,
    pub host: Option<String>,
    pub cursor: Option<String>,
}


/// A checked search: the text can be a password looked for in a log, so its `Debug` never shows it.
#[derive(Debug, Clone)]
pub struct EventsSearch {
    pub query: EventsQuery,
    pub dataset: Option<String>,
    pub text: Option<SecretString>,
}


/// One group of `GET /alert-groups`; the alert id list is counted by the pre-scan and never typed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GroupView {
    pub rule_id: String,
    pub host_name: Option<String>,
    pub user_name: Option<String>,
    pub representative: String,
    pub omitted: bool,
    pub alert_count: u64,
    pub duplicates: u64,
    pub first_time: String,
    pub last_time: String,
    pub max_severity: String,
    pub cut_at_older: bool,
}


/// `GET /alert-groups`: `complete` is false when older alerts of the tenant remain unread.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GroupListView {
    pub groups: Vec<GroupView>,
    pub complete: bool,
    pub alerts_read: u64,
    pub oldest_read: Option<String>,
}


/// The API token stays on the server; the browser holds only the random session identifier.
pub struct Session {
    pub username: String,
    pub token: SecretString,
    pub csrf: String,
    pub expires: u64,
}


/// What a handler needs of a session, copied out of the table so no lock is held across a call.
pub struct Principal {
    pub key: String,
    pub token: SecretString,
    pub csrf: String,
    /// The menu links left out, as set when the request came.
    pub hidden: Arc<Vec<String>>,
}


/// What the bar of a signed-in page is drawn with: the session's form token and the links left out.
#[derive(Debug, Clone, Copy)]
pub struct Menu<'a> {
    pub csrf: &'a str,
    pub hidden: &'a [String],
}


#[derive(Debug, Clone, Copy)]
pub struct Window {
    pub started: u64,
    pub count: u32,
}


#[derive(Debug, Clone, Copy)]
pub struct WebLimits {
    pub session_seconds: u64,
    pub form_timeout: Duration,
    pub form_bytes: usize,
    pub login_max: u32,
    pub login_window_seconds: u64,
    pub max_sources: usize,
}


pub struct ApiClient {
    pub http: reqwest::Client,
    pub base: String,
    pub permits: Arc<Semaphore>,
    pub login_permits: Arc<Semaphore>,
    pub deadline: Duration,
}


/// A new session identifier and the API tokens of the sessions the per-account cap dropped.
pub struct Opened {
    pub id: String,
    pub evicted: Vec<SecretString>,
}


/// A validated runtime built before a reload swaps anything.
pub struct Prepared {
    pub client: ApiClient,
    pub tls: Option<Arc<ServerConfig>>,
    pub user_sessions: usize,
    pub sessions: usize,
    pub login: LoginMode,
    pub forwarders: Forwarders,
    pub workstations: Vec<String>,
    pub hidden_links: Vec<String>,
    pub absent_pages: Vec<String>,
    pub meanings: Meanings,
    pub public_origin: Option<String>,
}


pub struct WebState {
    pub api: ArcSwap<ApiClient>,
    pub sessions: SessionTable,
    pub attempts: AttemptTable,
    pub user_sessions_max: AtomicUsize,
    pub sessions_max: AtomicUsize,
    pub passkey: AtomicBool,
    pub forwarders: ArcSwap<Forwarders>,
    pub workstations: ArcSwap<Vec<String>>,
    /// Addresses of `NAV` without a link in the menu; their routes answer as before.
    pub hidden_links: ArcSwap<Vec<String>>,
    /// Addresses of `NAV` whose module is not switched on: a 403 there says so.
    pub absent_pages: ArcSwap<Vec<String>>,
    /// The words of the alerts; empty while no table was accepted.
    pub meanings: ArcSwap<Meanings>,
    /// The origin a browser must name to open a terminal; none, the terminal is off.
    pub public_origin: ArcSwap<Option<String>>,
    pub handles: SharedHandles,
    pub relays: SharedRelays,
    pub ignored_forwarding: AtomicU64,
    pub refused_forwarding: AtomicU64,
    pub limits: WebLimits,
    pub clock: ClockFn,
    pub wall: WallFn,
    pub random: Random,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    pub certificate: PathBuf,
    pub key: PathBuf,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawApiSection {
    pub base_url: String,
    pub ca: Option<PathBuf>,
    pub timeout_seconds: u64,
    #[serde(default = "default_api_connections")]
    pub max_connections: usize,
}


pub const DEFAULT_API_CONNECTIONS: usize = 16;


pub const DEFAULT_USER_SESSIONS: usize = 5;


pub const DEFAULT_SESSIONS: usize = 10_000;


pub fn default_api_connections() -> usize {
    DEFAULT_API_CONNECTIONS
}


pub fn default_user_sessions() -> usize {
    DEFAULT_USER_SESSIONS
}


pub fn default_sessions() -> usize {
    DEFAULT_SESSIONS
}


/// `base_url` is normalised to end with a slash.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawApiSection")]
pub struct ApiSection {
    pub base_url: String,
    pub ca: Option<PathBuf>,
    pub timeout_seconds: u64,
    pub max_connections: usize,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    pub listen: SocketAddr,
    pub tls: Option<TlsSection>,
    pub api: ApiSection,
    pub audit_file: PathBuf,
    #[serde(default = "default_user_sessions")]
    pub max_sessions_per_user: usize,
    #[serde(default = "default_sessions")]
    pub max_sessions: usize,
    #[serde(default)]
    pub login: LoginMode,
    #[serde(default)]
    pub trusted_forwarders: String,
    #[serde(default)]
    pub workstations: Vec<String>,
    #[serde(default)]
    pub hidden_links: Vec<String>,
    #[serde(default)]
    pub absent_pages: Vec<String>,
    #[serde(default)]
    pub meanings_file: Option<PathBuf>,
    /// The table that `meanings_file` names, never a key of the file.
    #[serde(skip)]
    pub meanings: LoadedMeanings,
    #[serde(default)]
    pub public_origin_file: Option<PathBuf>,
    /// The origin that `public_origin_file` holds, never a key of the settings.
    #[serde(skip)]
    pub public_origin: LoadedOrigin,
}


/// How the sign-in page authenticates: the password form, or a passkey through core-api's passwordless routes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoginMode {
    #[default]
    Password,
    Passkey,
}


/// One lease interval of `GET /dhcp/leases/at` and `GET /dhcp/leases/mac`; every field is checked before it is printed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LeaseView {
    pub address: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    #[serde(default)]
    pub hostname_refused: bool,
    pub starts: String,
    pub ends: String,
    pub action: String,
    pub subnet_id: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LookupView {
    pub intervals: Vec<LeaseView>,
    pub skipped: u64,
    pub truncated: bool,
}


/// A checked browser lookup: values already inside the API's grammar, so the path is built from typed values only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhcpQuery {
    At { address: IpAddr, at: i64 },
    Mac { mac: String, from: i64, to: i64 },
}


/// The run header of `GET /posture/accounts/{account}/findings`: counts and microsecond times, all integers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PostureRunView {
    pub finished_micros: Option<i64>,
    pub refused_micros: Option<i64>,
    pub refused_items: u64,
    pub items: u64,
    pub unparsable: u64,
    pub bad_field: u64,
    pub duplicate: u64,
    pub foreign_account: u64,
    pub refused_pass: u64,
    pub refused_muted: u64,
    pub refused_manual: u64,
    pub refused_fail: u64,
    pub store_refused: u64,
    pub refusal_pending: bool,
}


/// One finding: the texts are escaped by the API and still go through `clip` here.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PostureFindingView {
    pub check_id: String,
    pub status: String,
    pub severity: String,
    pub resource_uid: String,
    pub time_unix: i64,
    pub title: String,
    pub title_cut: u64,
    pub detail: String,
    pub detail_cut: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PostureView {
    pub run: Option<PostureRunView>,
    pub unservable: u64,
    pub items: Vec<PostureFindingView>,
    pub next_cursor: Option<String>,
}


/// One row of the remote-shell register; every field is checked before it is printed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ShellSessionView {
    pub session_id: String,
    pub requester: String,
    pub asset: String,
    pub ticket: String,
    pub opened_at: String,
    pub closed_at: Option<String>,
    pub close_reason: Option<String>,
    pub recording_frames: Option<i64>,
    pub recording_hash: Option<String>,
    pub recording_bytes: Option<i64>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ShellListView {
    pub items: Vec<ShellSessionView>,
    pub skipped: u64,
    pub next_cursor: Option<String>,
}


/// A checked browser query: every value is already inside the API's grammar; `open` is one of the two fixed words.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellQuery {
    pub asset: Option<String>,
    pub requester: Option<String>,
    pub open: Option<&'static str>,
    pub cursor: Option<String>,
}


/// How a closed session ended, every part checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellEnd {
    pub closed_at: String,
    pub reason_key: &'static str,
    pub frames: i64,
    pub hash: String,
    pub bytes: i64,
}


/// A readable register row: the open time and, once closed, how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellFacts {
    pub opened_at: String,
    pub end: Option<ShellEnd>,
}


/// One row of `GET /remote-desktop/sessions` as sent; every field is checked before it is printed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DesktopRowView {
    pub session_id: String,
    pub asset: String,
    pub requester: String,
    pub state: String,
    pub opened_at: String,
    pub live_until: String,
    pub issued_at: Option<String>,
    pub closed_at: Option<String>,
}


/// A page of the caller's sessions: a row that failed to parse is `None`, the rest are checked when rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopListView {
    pub rows: Vec<Option<DesktopRowView>>,
    pub skipped: u64,
    pub next_cursor: Option<String>,
}


/// The list answer without its rows: the rows are counted on raw slices first and parsed one by one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DesktopListWire {
    pub skipped: u64,
    pub next_cursor: Option<String>,
}


/// A readable row: every part inside its grammar, the times written as UTC RFC 3339.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopFacts {
    pub state_key: &'static str,
    pub opened_at: String,
    pub live_until: String,
    pub issued_at: Option<String>,
    pub closed_at: Option<String>,
}


/// One row of `GET /sla/reports`: metadata only, the figures are read with the report.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SlaReportItem {
    pub report_id: String,
    pub definition_id: String,
    pub period_start: i64,
    pub period_end: i64,
    pub stored_at: i64,
    pub bytes: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SlaListView {
    pub items: Vec<SlaReportItem>,
    pub next_cursor: Option<String>,
}


/// One service line of a stored SLA report.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SlaLineView {
    pub name: String,
    pub objective_percent: String,
    pub availability_percent: Option<String>,
    pub budget_used_seconds: i64,
    pub budget_allowed_seconds: i64,
    pub down_seconds: i64,
    pub unknown_seconds: i64,
    pub method: String,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct SlaTotalsView {
    pub services: u64,
    pub budget_used_seconds: i64,
    pub down_seconds: i64,
    pub unknown_seconds: i64,
}


/// The stored report body: the lines stay raw slices until their count is checked.
#[derive(Debug, Deserialize)]
pub struct SlaBodyScan<'a> {
    pub start: i64,
    pub end: i64,
    #[serde(borrow)]
    pub lines: Vec<&'a RawValue>,
    pub totals: SlaTotalsView,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaReportView {
    pub id: String,
    pub start: i64,
    pub end: i64,
    pub lines: Vec<SlaLineView>,
    pub totals: SlaTotalsView,
}


/// One row of `GET /playbooks/runs`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PlaybookRunItem {
    pub id: String,
    pub alert_id: String,
    pub playbook: String,
    pub mode: String,
    pub outcome: String,
    pub steps: u64,
    pub created: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PlaybookListView {
    pub items: Vec<PlaybookRunItem>,
    pub next_cursor: Option<String>,
}


/// The stored run: the trace stays raw slices until its length is checked.
#[derive(Debug, Deserialize)]
pub struct PlaybookRunScan<'a> {
    pub id: String,
    pub alert_id: String,
    pub playbook: String,
    pub mode: String,
    pub outcome: String,
    pub steps: u64,
    pub created: i64,
    #[serde(borrow)]
    pub trace: Vec<&'a RawValue>,
}


/// One trace element as the module rebuilds it: parameter names and kind words, never values.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceStepView {
    pub kind: Option<String>,
    pub outcome: Option<String>,
    pub path: Option<String>,
    pub action: Option<String>,
    pub connector: Option<String>,
    pub step: Option<String>,
    pub events: Option<u64>,
    pub params: Option<BTreeMap<String, String>>,
}


/// The trace of one run: every element decoded alone (`None` is an unreadable one), or only its length when it is too long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaybookTrace {
    Steps(Vec<Option<TraceStepView>>),
    TooLarge(usize),
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybookRunView {
    pub run: PlaybookRunItem,
    pub trace: PlaybookTrace,
}


/// The devices of one deployment by state, the closed words of the platform: another word makes the line unreadable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeploymentCounts {
    pub not_issued: u64,
    pub issuing: u64,
    pub issued: u64,
    pub succeeded: u64,
    pub failed: u64,
}


/// One checked line of the deployment list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentSummary {
    pub name: String,
    pub digest: String,
    pub counts: DeploymentCounts,
    pub stop_key: Option<&'static str>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentDevice {
    pub device: String,
    pub state_key: &'static str,
    pub reason: Option<String>,
    pub last_seen: LastSeen,
}


/// The last heartbeat of a machine as the reply gives it; `Never` is its null: not heard in 24 hours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LastSeen {
    At(String),
    Never,
    Unread,
}


/// A wave in file order; a device that failed its checks is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentWave {
    pub soak_seconds: u32,
    pub devices: Vec<Option<DeploymentDevice>>,
}


/// One deployment; `digest` is the full one, `None` when the reply's digest is not one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentDetail {
    pub name: String,
    pub digest: Option<String>,
    pub manager: String,
    pub package: String,
    pub version: String,
    pub service: Option<String>,
    pub settle_seconds: u32,
    pub stop_after_failures: u32,
    pub waves: Vec<DeploymentWave>,
    pub stop_key: Option<&'static str>,
    /// The machines the next wave waits for, a bad name `None`; no list at all when the presence cannot be read.
    pub held_by: Option<Vec<Option<String>>>,
}


/// The reply of `GET /agents/{agent}/software` with its two lists still raw; one without either key is refused, never read as null.
#[derive(Debug, Deserialize)]
pub struct SoftwareReplyScan<'a> {
    pub agent: String,
    #[serde(borrow)]
    pub programs: &'a RawValue,
    #[serde(borrow)]
    pub updates: &'a RawValue,
}


/// A list with its lines still raw, or a refusal, which has no `items`: `refused` is a number in the first and a word in the second.
#[derive(Debug, Deserialize)]
pub struct SoftwareScan<'a> {
    #[serde(borrow)]
    pub refused: &'a RawValue,
    pub count: Option<u64>,
    pub run_at: Option<String>,
    pub newest_failed: Option<String>,
    pub newest_failed_at: Option<String>,
    pub lists_age_seconds: Option<u64>,
    pub skipped: Option<u64>,
    pub truncated: Option<u64>,
    pub missing: Option<u64>,
    #[serde(borrow)]
    pub items: Option<Vec<&'a RawValue>>,
}


/// A program, or an update when it has a `candidate`; `security` is null when the package manager does not say.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SoftwareItemView {
    pub name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub version: Option<String>,
    pub candidate: Option<String>,
    pub security: Option<bool>,
    pub refused_by_deploy: bool,
}


/// The lines of the last complete run, an unreadable one `None`, and what is not among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareLines {
    pub run_at: String,
    pub lists_age_seconds: Option<u64>,
    pub skipped: u64,
    pub truncated: u64,
    pub missing: u64,
    pub refused: u64,
    pub rows: Vec<Option<SoftwareItemView>>,
}


/// No run, no list and why, or a list: three things a page never mixes up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoftwareState {
    NotSent,
    Refused { word: String, count: Option<u64> },
    Listed(SoftwareLines),
}


/// A run newer than the one shown: the platform's word and its date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareFailure {
    pub word: String,
    pub at: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareKind {
    pub state: SoftwareState,
    pub failure: Option<SoftwareFailure>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareView {
    pub agent: String,
    pub programs: SoftwareKind,
    pub updates: SoftwareKind,
}


/// One machine of an advance or a refresh, its reason still the platform's word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineLine {
    pub device: String,
    pub reason: Option<String>,
}


/// What one advance or one refresh did: the machines under the text key of each group, a bad one `None`, then the plain counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveReport {
    pub groups: Vec<(&'static str, Vec<Option<MachineLine>>)>,
    pub counts: Vec<(&'static str, u64)>,
    pub stopped: Option<String>,
    pub stopped_by: Option<String>,
}
