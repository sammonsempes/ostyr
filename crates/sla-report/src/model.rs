use std::collections::BTreeMap;


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub tenant: String,
    pub at: i64,
    pub ok: bool,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Impact {
    Outage,
    Degraded,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub tenant: String,
    pub start: i64,
    pub end: i64,
    pub impact: Impact,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceWindow {
    pub tenant: String,
    pub start: i64,
    pub end: i64,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Period {
    pub tenant: String,
    pub start: i64,
    pub end: i64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_results: usize,
    pub max_incidents: usize,
    pub max_windows: usize,
    pub max_gap_seconds: i64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub struct ErrorBudget {
    pub allowed_seconds: i64,
    pub consumed_seconds: i64,
    pub remaining_seconds: i64,
    pub exhausted: bool,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    pub excluded_seconds: i64,
    pub unknown_seconds: i64,
    pub down_seconds: i64,
    pub up_seconds: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct SlaFigure {
    pub up_seconds: i64,
    pub down_seconds: i64,
    pub unknown_seconds: i64,
    pub excluded_seconds: i64,
    pub availability_ppm: Option<u32>,
    pub budget: ErrorBudget,
    pub ignored: usize,
    pub method: String,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInput {
    pub tenant: String,
    pub name: String,
    pub objective_ppm: u32,
    pub figure: SlaFigure,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportLimits {
    pub max_services: usize,
    pub max_name_bytes: usize,
}


#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReportLine {
    pub name: String,
    pub objective_percent: String,
    pub availability_percent: Option<String>,
    pub budget_used_seconds: i64,
    pub budget_allowed_seconds: i64,
    pub down_seconds: i64,
    pub unknown_seconds: i64,
    pub method: String,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct ReportTotals {
    pub services: usize,
    pub budget_used_seconds: i64,
    pub down_seconds: i64,
    pub unknown_seconds: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Report {
    pub tenant: String,
    pub start: i64,
    pub end: i64,
    pub lines: Vec<ReportLine>,
    pub totals: ReportTotals,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cadence {
    Weekly,
    Monthly,
    Quarterly,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Csv,
    Json,
    Pdf,
}


#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportDefinition {
    pub id: String,
    pub tenant: String,
    pub title: String,
    pub services: Vec<String>,
    pub cadence: Cadence,
    pub utc_offset_minutes: i32,
    pub objective_ppm: u32,
    #[serde(default = "default_grace_seconds")]
    pub grace_seconds: i64,
    pub formats: Vec<ReportFormat>,
}


#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportFile {
    pub reports: Vec<ReportDefinition>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: i64,
    pub end: i64,
}


/// One finished report as the store takes it: the id is the file-name stem, the body is the `to_json` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReport {
    pub tenant: String,
    pub report_id: String,
    pub definition_id: String,
    pub start: i64,
    pub end: i64,
    pub body: String,
}


/// One stored report as the list shows it: metadata only, never the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportMeta {
    pub seq: i64,
    pub report_id: String,
    pub definition_id: String,
    pub period_start: i64,
    pub period_end: i64,
    pub stored_at: i64,
    pub bytes: u64,
}


/// One page of the list, newest first: `next` is the `seq` of the last row when older rows may remain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPage {
    pub items: Vec<ReportMeta>,
    pub next: Option<i64>,
}


/// What the store did with one report: `conflict` is an existing id whose period end differs (the cadence changed), kept as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOutcome {
    Stored { evicted: usize },
    AlreadyStored { conflict: bool },
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    Written,
    AlreadyWritten,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Progress {
    pub written: usize,
    pub already_written: usize,
    pub failed: usize,
    pub stored: usize,
    pub already_stored: usize,
    pub evicted: usize,
    pub unhealthy: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefinitionRun {
    pub progress: Progress,
    pub last_done: Option<i64>,
    pub stopped: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunSummary {
    pub written: usize,
    pub already_written: usize,
    pub failed: usize,
    pub stored: usize,
    pub already_stored: usize,
    pub evicted: usize,
    pub unhealthy: usize,
    pub last_done: BTreeMap<String, i64>,
}


pub const DEFAULT_GRACE_SECONDS: i64 = 3_600;


pub fn default_grace_seconds() -> i64 {
    DEFAULT_GRACE_SECONDS
}
