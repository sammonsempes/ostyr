//! Data model: OSV records, inventory packages and match results.

use crate::limits::MAGIC_BYTES;
use crate::types::{NameIndex, UnmatchedCounts};
use rpm_version::Evr;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};


#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    Debian,
    Rpm,
    SemVer,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Range {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<Event>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AffectedPackage {
    pub ecosystem: String,
    pub name: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Affected {
    pub package: AffectedPackage,
    #[serde(default)]
    pub ranges: Vec<Range>,
    #[serde(default)]
    pub versions: Vec<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OsvRecord {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub upstream: Vec<String>,
    #[serde(default)]
    pub affected: Vec<Affected>,
}


#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Package {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}


#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub package: String,
    pub installed_version: String,
    pub ecosystem: String,
    pub record_id: String,
    pub cve_aliases: Vec<String>,
    pub aliases_omitted: u64,
    pub fixed_version: Option<String>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnmatchedReason {
    UnknownEcosystem,
    UnparsableVersion,
    UnparsableRecordVersion,
}


#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unmatched {
    pub package: Package,
    pub record_id: Option<String>,
    pub reason: UnmatchedReason,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MatchReport {
    pub findings: Vec<Finding>,
    pub unmatched: Vec<Unmatched>,
    pub unmatched_counts: UnmatchedCounts,
}


#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ParsedVersion {
    Debian(debversion::Version),
    Rpm(Evr<'static>),
    SemVer(semver::Version),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Introduced,
    Fixed,
    LastAffected,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEvent {
    pub kind: EventKind,
    pub text: String,
    pub version: Option<ParsedVersion>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Affected { fixed: Option<String> },
    NotAffected,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Criticality {
    Low,
    Medium,
    High,
    Critical,
}


#[derive(Debug, Clone, PartialEq)]
pub struct ScoredFinding {
    pub finding: Finding,
    pub cvss: f64,
    pub epss: f64,
    pub kev: bool,
    pub criticality: Criticality,
}


/// Aliases a scan's findings left out of their lists, and how many of them were catalogue (KEV) ids.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Omitted {
    pub aliases: u64,
    pub kev: u64,
}


/// A scored finding on a named inventory asset.
#[derive(Debug, Clone, PartialEq)]
pub struct AssetFinding {
    pub asset: String,
    pub scored: ScoredFinding,
}


#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EolEntry {
    #[serde(deserialize_with = "crate::eol::text_only")]
    pub product: String,
    #[serde(deserialize_with = "crate::eol::text_only")]
    pub cycle: String,
    pub end_date: time::Date,
    pub source: String,
}


/// The dates after which a system gets no more free updates, and the day they were last read at their sources.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EolTable {
    pub checked: time::Date,
    pub entries: Vec<EolEntry>,
}


/// The entries of a table counted without being built.
#[derive(Debug, Deserialize)]
pub struct EolCount {
    #[serde(default)]
    pub entries: Vec<serde::de::IgnoredAny>,
}


/// How near the end date is: `Notice` before it, `Urgent` close to it and for ever after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EolStage {
    Notice,
    Urgent,
}


/// The system a machine says it runs (`host.os.platform`, `host.os.version`), as its agent sent it, and the stamp of the run that says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSystem {
    pub platform: String,
    pub version: String,
    pub stamp_ms: i64,
}


#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EolFinding {
    pub package: String,
    pub installed_version: String,
    pub ecosystem: String,
    pub cycle: String,
    pub end_date: time::Date,
}


#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSettings {
    pub sha256: String,
    #[serde(default)]
    pub prefix_licences: BTreeMap<String, String>,
    #[serde(default)]
    pub allowed_licences: Vec<String>,
    #[serde(default)]
    pub ecosystems: Vec<String>,
}


/// The `(ecosystem, package name)` pairs a fleet runs, as package name to ecosystems: `exact` as inventoried, `bare` with the family of the ecosystem, for entries without a release.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FleetNames {
    pub exact: NameIndex,
    pub bare: NameIndex,
    pub pairs: usize,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedLimits {
    pub max_archive_bytes: u64,
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_inflated_bytes: u64,
    pub max_ratio: u64,
    pub ratio_floor_bytes: u64,
    pub max_retained_items: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalHeader {
    pub flags: u16,
    pub method: u16,
    pub compressed: usize,
    pub uncompressed: usize,
    pub name_len: usize,
    pub extra_len: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRecord {
    pub record: OsvRecord,
    pub licence: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FeedReport {
    pub records: Vec<LoadedRecord>,
    pub bad_entries: usize,
    pub bad_entry_names: Vec<String>,
    pub dropped_by_licence: usize,
    pub dropped_by_ecosystem: usize,
    pub dropped_by_fleet: usize,
    pub fleet_names: usize,
    pub retained_items: u64,
    pub unmatched_ecosystems: Vec<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScanState {
    pub report: FeedReport,
    pub total: u64,
    pub inflated: u64,
    pub matched: BTreeSet<String>,
    pub entries: usize,
    pub done: bool,
    pub pending: Option<[u8; MAGIC_BYTES]>,
}


/// A source that hashes every byte it delivers and counts them.
pub struct Hashed<Source> {
    pub inner: Source,
    pub hasher: sha2::Sha256,
    pub count: u64,
}


/// Row caps of one scan: open rows per tenant, resolved rows per tenant, resolved rows per asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanCaps {
    pub max_open: u64,
    pub max_resolved: u64,
    pub max_asset_resolved: u64,
    pub max_scanned: u64,
}


/// What one scan of one asset did; `refused` findings were outside the grammar or ranges, `refused_no_room` hit the open cap, `evicted_resolved` oldest resolved rows were deleted, `duplicates` repeated keys of the scan were merged into one row, `scans_evicted` oldest look dates were deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanOutcome {
    pub inserted: u64,
    pub updated: u64,
    pub resolved: u64,
    pub refused_no_room: u64,
    pub evicted_resolved: u64,
    pub refused: u64,
    pub duplicates: u64,
    pub scans_evicted: u64,
}


/// An open finding as stored, times in microseconds since the Unix epoch.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredFinding {
    pub asset: String,
    pub ecosystem: String,
    pub package: String,
    pub record_id: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub cvss: f64,
    pub epss: f64,
    pub kev: bool,
    pub priority: u32,
    pub first_seen_micros: u64,
    pub last_seen_micros: u64,
}


/// One page of open findings, the rows skipped as unservable and the cursor of the next page when there is one.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingsPage {
    pub findings: Vec<StoredFinding>,
    pub skipped: usize,
    pub next: Option<String>,
}


/// The dated assets of a tenant: how many, and the oldest and the newest date of a complete look, in microseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanSummary {
    pub assets: u64,
    pub oldest_micros: Option<u64>,
    pub last_micros: Option<u64>,
}


/// One page of a tenant's open findings and the dates of its looks, read before the page.
#[derive(Debug, Clone, PartialEq)]
pub struct TenantFindings {
    pub scans: ScanSummary,
    pub page: FindingsPage,
}


/// The system held for one asset and the day its updates end, `YYYY-MM-DD`; `None` when the table of end dates does not know it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSystem {
    pub platform: String,
    pub version: String,
    pub end_date: Option<String>,
}


/// One machine of a tenant: its system and the date of its last complete look, each `None` when none is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMachine {
    pub asset: String,
    pub system: Option<StoredSystem>,
    pub scanned_micros: Option<u64>,
}


/// The machines of a tenant with a system or a date, the rows skipped as unservable, and whether more machines exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantMachines {
    pub machines: Vec<StoredMachine>,
    pub skipped: usize,
    pub truncated: bool,
}


/// The open findings of one asset, the date of its last complete look, read before them, and its system; each `None` when none is held.
#[derive(Debug, Clone, PartialEq)]
pub struct AssetFindings {
    pub scanned_micros: Option<u64>,
    pub system: Option<StoredSystem>,
    pub page: FindingsPage,
}


/// Counts of one KEV indicator computation; integers only, so they can go to a log or a source text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IndicatorCounts {
    pub kev_open: u64,
    pub kev_resolved: u64,
    pub kev_cleared: u64,
    pub bad_time_rows: u64,
    pub open_over_30: u64,
    pub oldest_open_days: u64,
}


/// One GRC indicator value, in the shape `grc::inputs::parse_indicators` reads.
#[derive(Debug, Clone, PartialEq)]
pub struct IndicatorRow {
    pub tenant: String,
    pub name: String,
    pub value: f64,
    pub observed_at: time::OffsetDateTime,
    pub source: String,
}


#[derive(Debug, Clone, PartialEq)]
pub struct IndicatorOutcome {
    pub row: Option<IndicatorRow>,
    pub counts: IndicatorCounts,
}
