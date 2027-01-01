//! The `ostyr-vuln` rounds: settings, the reload engine, the feed refresh and one scan round over the inventory directory.

use crate::alerting::{judge_systems, kev_alerts, store_kev_alerts};
use crate::eol::{day_number, day_of, load_eol_table};
use crate::epss::{parse_epss, EpssLimits, EpssScores};
use crate::error::{EolError, EpssError, FeedError, KevError, SourceError, SourceSettingError, StoreError};
use crate::feed::{default_limits, load_feed_stream};
use crate::feed::{retained_bytes, retained_items};
use crate::fleet::{add_packages, has_uncovered_package, is_covered, pair_selected, pairs_of_selection};
use crate::heartbeat::{validate_heartbeat, FEEDS_OR_CLOCK, INVENTORY_UNREADABLE};
use crate::inventory::{list_inventory, read_inventory, Listing};
use crate::kev::{parse_kev, KevCatalogue, KevLimits};
use crate::limits::{
    MAX_ALIASES_PER_FINDING, MAX_ECOSYSTEM_CHARS, MAX_EOL_TABLE_AGE_DAYS, MAX_FEEDS, MAX_FEED_ECOSYSTEMS, MAX_FINDINGS_PER_SCAN, MAX_FLEET_NAMES,
    MAX_LOGGED_NAME_CHARS, MAX_OPEN_FINDINGS_PER_TENANT, MAX_RESOLVED_FINDINGS_PER_ASSET, MAX_RESOLVED_FINDINGS_PER_TENANT, MAX_SCANNED_ASSETS,
};
use crate::matcher::match_inventory;
use crate::model::{
    AssetFinding, Criticality, EolEntry, EolTable, FeedLimits, FeedSettings, Finding, FleetNames, Omitted, OsvRecord, Package, ScanCaps, ScanOutcome,
    ScoredFinding,
};
use crate::pin::{is_plain_absolute, read_pin, PinError};
use crate::scoring::{cap_aliases_counted, score_findings};
use crate::source::{Scan, DEFAULT_MAX_AGE_SECONDS, MAX_MAX_AGE_SECONDS, MIN_MAX_AGE_SECONDS};
use crate::store::{finding_doc, open_findings_of_asset, rebuild_counters, record_scan_capped};
use crate::systems::{store_systems, system_rows};
use crate::text::bounded_text;
use crate::types::{DueFn, FeedKey, FindingKey, GapCounts, InventoryRead, Pulse, StopProbe};
use crate::version::{ecosystem_base, family_of};
use alerts::types::Executor;
use core_audit::tenant::AUDIT_TENANT;
use core_config::error::ConfigError;
use core_config::load::load_file;
use core_config::parse::open_regular;
use core_config::reload::{open_engine, ReloadContext, ReloadEngine};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::sync::watch::Receiver;
use tracing::{debug, info, warn};


pub const MIN_ROUND_SECONDS: u64 = 10;


pub const MAX_ROUND_SECONDS: u64 = 86_400;


pub const MAX_ROUNDS: u64 = 10_000_000;


pub const MODULE: &str = "vuln";


pub const SETTINGS_REQUEST: &str = "settings";


/// The feeds carry no CVSS and no CMDB criticality yet, so findings are scored on EPSS and KEV alone.
pub const UNSCORED_CVSS: f64 = 0.0;


pub const UNSCORED_EPSS: f64 = 0.0;


pub const DIR_PREFIX: &str = "dir:";


pub const CLICKHOUSE_PREFIX: &str = "clickhouse:";


pub const MICROS_PER_SECOND: u64 = 1_000_000;


/// The device gap reason of a device whose release the loaded feed selection leaves out.
pub const RELEASE_NOT_IN_FEED: &str = "release_not_in_feed";


/// The device gap reason of a device that runs a package the loaded records were not built for.
pub const PACKAGE_NOT_IN_FEED: &str = "package_not_in_feed";


/// Where a round reads the inventories: a directory of `<asset>.json` files, or the tenant's package events in ClickHouse through a reader settings file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum InventorySource {
    Dir(PathBuf),
    ClickHouse(PathBuf),
}


impl TryFrom<String> for InventorySource {
    type Error = SourceSettingError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let dir = text.strip_prefix(DIR_PREFIX).map(|path| InventorySource::Dir(PathBuf::from(path)));
        let clickhouse = text
            .strip_prefix(CLICKHOUSE_PREFIX)
            .map(|path| InventorySource::ClickHouse(PathBuf::from(path)));
        match dir.or(clickhouse) {
            Some(source) if source_path(&source).is_absolute() => Ok(source),
            Some(_relative) => Err(SourceSettingError::Relative),
            None => Err(SourceSettingError::Form),
        }
    }
}


pub fn source_path(source: &InventorySource) -> &Path {
    match source {
        InventorySource::Dir(path) | InventorySource::ClickHouse(path) => path,
    }
}


pub fn default_max_age_seconds() -> i64 {
    DEFAULT_MAX_AGE_SECONDS
}


/// Start-only: `tenant`, `pg_settings`, `audit_file` and `heartbeat_file`. Live: everything else. `inventory_source` absent reads `inventory_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub tenant: String,
    pub pg_settings: PathBuf,
    pub audit_file: PathBuf,
    pub inventory_dir: PathBuf,
    #[serde(default)]
    pub inventory_source: Option<InventorySource>,
    #[serde(default = "default_max_age_seconds")]
    pub inventory_max_age_seconds: i64,
    #[serde(default)]
    pub feeds: Vec<FeedSource>,
    pub kev_file: PathBuf,
    pub epss_file: PathBuf,
    pub round_seconds: u64,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
    #[serde(default)]
    pub eol_file: Option<PathBuf>,
    #[serde(default)]
    pub osv_archive: Option<serde_json::Value>,
    #[serde(default)]
    pub feed: Option<serde_json::Value>,
}


/// One OSV archive with its own digest, licences and ecosystems; one ecosystem has exactly one archive.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSource {
    pub osv_archive: PathBuf,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub sha256_file: Option<PathBuf>,
    #[serde(default)]
    pub prefix_licences: BTreeMap<String, String>,
    #[serde(default)]
    pub allowed_licences: Vec<String>,
    #[serde(default)]
    pub ecosystems: Vec<String>,
}


/// The digest of an entry whose pin file is not read yet: it matches no archive.
pub const UNRESOLVED_DIGEST: &str = "";


/// The loader's view of one archive entry.
pub fn feed_settings_of(source: &FeedSource) -> FeedSettings {
    FeedSettings {
        sha256: source.sha256.as_deref().unwrap_or(UNRESOLVED_DIGEST).to_owned(),
        prefix_licences: source.prefix_licences.clone(),
        allowed_licences: source.allowed_licences.clone(),
        ecosystems: source.ecosystems.clone(),
    }
}


/// The last good records of one archive, the selection and fleet pairs they were built for, and what they cost against the shared retained caps.
#[derive(Debug, Clone)]
pub struct ArchiveSet {
    pub archive: PathBuf,
    pub records: Vec<OsvRecord>,
    pub selection: Vec<String>,
    pub names: FleetNames,
    pub built_from: FeedKey,
    pub bytes: u64,
    pub items: u64,
    pub failed: bool,
}


/// The last good copy of each feed; a missing one stops the matching, so an absent feed never reads as "no findings".
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    pub sets: Vec<ArchiveSet>,
    pub osv_failed: bool,
    pub kev: Option<KevCatalogue>,
    pub epss: Option<EpssScores>,
    pub eol: Option<EolTable>,
}


/// What a round said of its machines' systems: those the table does not know, the alerts newly stored and whether their write failed; then the rows of the systems: texts outside the grammar, old rows the cap evicted and whether their write failed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemsReport {
    pub unknown: usize,
    pub first_unknown: Option<String>,
    pub alerts: usize,
    pub alerts_failed: bool,
    pub unreadable: usize,
    pub evicted: u64,
    pub rows_failed: bool,
}


/// What was already said about the table of end dates: the day of the table in use, and that the inventory names no system.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EolTold {
    pub checked: Option<time::Date>,
    pub no_system: bool,
}


/// Counts of one round: `stopped` when an interrupt left assets unreached, `left_out` the valid inventory files the file cap left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundReport {
    pub scanned: usize,
    pub refused_files: usize,
    pub failed_assets: usize,
    pub findings: u64,
    pub alerts: usize,
    pub alerts_failed: usize,
    pub refused_findings: u64,
    pub no_room: u64,
    pub scan_dates_evicted: u64,
    pub aliases_omitted: u64,
    pub kev_omitted: u64,
    pub skipped: bool,
    pub left_out: u64,
    pub first_left_out: Option<String>,
    pub stopped: bool,
    pub anonymous: u64,
    pub gaps: GapCounts,
    pub unhealthy: Option<&'static str>,
    pub osv_failed: usize,
    pub fleet_over_cap: bool,
    pub systems: SystemsReport,
}


/// The stores one round writes to: the scan executor, the one with the rebuild deadline and the tenant.
pub struct Store<'a, 'b, 'c> {
    pub exec: Executor<'a, 'b>,
    pub rebuild_exec: Executor<'a, 'b>,
    pub scope: &'c TenantScope,
    pub pulse: &'c Pulse<'c>,
}


/// The three feeds in force for one round.
pub struct Feeds<'a> {
    pub sets: &'a [ArchiveSet],
    pub kev: &'a KevCatalogue,
    pub epss: &'a EpssScores,
}


/// What one round reads: the settings snapshot and the ClickHouse reader.
pub struct Inputs<'a> {
    pub settings: &'a ServiceSettings,
    pub read_source: InventoryRead,
    pub pulse: &'a Pulse<'a>,
}


/// What one asset's scan stored: findings written, alerts newly stored, findings the store refused, look dates it evicted, and whether the alert write failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AssetScan {
    pub stored: u64,
    pub alerts: usize,
    pub alerts_failed: bool,
    pub refused: u64,
    pub no_room: u64,
    pub scans_evicted: u64,
}


#[derive(Debug, Error)]
pub enum LoadError {
    #[error("the feed file cannot be opened: {0}")]
    Open(#[source] ConfigError),
    #[error("the OSV archive is refused: {0}")]
    Osv(#[from] FeedError),
    #[error("the KEV catalogue is refused: {0}")]
    Kev(#[from] KevError),
    #[error("the EPSS file is refused: {0}")]
    Epss(#[from] EpssError),
    #[error("the table of end dates is refused: {0}")]
    Eol(#[from] EolError),
    #[error("the digest pin is refused: {0}")]
    Pin(#[from] PinError),
    #[error("the {feed} feed holds no usable entry, an empty feed is never used as no findings")]
    Empty { feed: &'static str },
}


pub fn setting_error(field: &str, reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: format!("settings.{field}"),
        reason: reason.to_owned(),
    }
}


/// ASCII, alphanumeric first, then alphanumerics, space and `.:_+-`, at most `MAX_ECOSYSTEM_CHARS` characters.
pub fn is_ecosystem_name(name: &str) -> bool {
    let mut characters = name.chars();
    name.chars().take(MAX_ECOSYSTEM_CHARS + 1).count() <= MAX_ECOSYSTEM_CHARS
        && characters.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|next| next.is_ascii_alphanumeric() || " .:_+-".contains(next))
}


pub fn validate_ecosystems(ecosystems: &[String]) -> Result<(), ConfigError> {
    if ecosystems.len() <= MAX_FEED_ECOSYSTEMS && ecosystems.iter().all(|name| is_ecosystem_name(name)) {
        Ok(())
    } else {
        Err(setting_error(
            "feeds.ecosystems",
            "at most 16 ASCII names of at most 64 characters, alphanumeric first",
        ))
    }
}


/// True when two selections name one ecosystem: equal names, or a bare family and a release of it.
pub fn selections_overlap(left: &[String], right: &[String]) -> bool {
    left.iter().any(|name| {
        right.iter().any(|other| {
            name == other || (!name.contains(':') && ecosystem_base(other) == name) || (!other.contains(':') && ecosystem_base(name) == other)
        })
    })
}


/// One to `MAX_FEEDS` absolute archive paths, each once, with ecosystems that no two entries share; several entries each name their ecosystems.
pub fn validate_feeds(feeds: &[FeedSource]) -> Result<(), ConfigError> {
    if feeds.is_empty() || feeds.len() > MAX_FEEDS {
        Err(setting_error(
            "feeds",
            &format!("one to {MAX_FEEDS} entries, each with osv_archive, sha256 and ecosystems"),
        ))
    } else if feeds.iter().any(|source| !source.osv_archive.is_absolute()) {
        Err(setting_error("feeds.osv_archive", "must be an absolute path"))
    } else if feeds.iter().any(|source| source.sha256.is_some() == source.sha256_file.is_some()) {
        Err(setting_error("feeds.sha256", "each entry takes exactly one of sha256 and sha256_file"))
    } else if feeds
        .iter()
        .any(|source| source.sha256_file.as_deref().is_some_and(|pin| !is_plain_absolute(pin)))
    {
        Err(setting_error("feeds.sha256_file", "must be an absolute path without `..`"))
    } else if feeds.len() > 1 && feeds.iter().any(|source| source.ecosystems.is_empty()) {
        Err(setting_error("feeds.ecosystems", "several archives each name their ecosystems"))
    } else {
        feeds.iter().try_for_each(|source| validate_ecosystems(&source.ecosystems))?;
        let shared = feeds.iter().enumerate().any(|(index, source)| {
            feeds
                .iter()
                .skip(index + 1)
                .any(|other| source.osv_archive == other.osv_archive || selections_overlap(&source.ecosystems, &other.ecosystems))
        });
        if shared {
            Err(setting_error("feeds", "one ecosystem and one archive path belong to exactly one entry"))
        } else {
            Ok(())
        }
    }
}


pub fn validate_max_age(seconds: i64) -> Result<(), ConfigError> {
    if (MIN_MAX_AGE_SECONDS..=MAX_MAX_AGE_SECONDS).contains(&seconds) {
        Ok(())
    } else {
        Err(setting_error(
            "inventory_max_age_seconds",
            &format!("must be between {MIN_MAX_AGE_SECONDS} and {MAX_MAX_AGE_SECONDS}"),
        ))
    }
}


pub fn validate_settings(settings: &ServiceSettings) -> Result<(), ConfigError> {
    if settings.osv_archive.is_some() || settings.feed.is_some() {
        Err(setting_error(
            "osv_archive",
            "the single osv_archive and feed form is replaced by `feeds:`, a list of entries each with osv_archive, sha256, prefix_licences, allowed_licences and ecosystems",
        ))
    } else {
        validate_paths(settings)
    }
}


pub fn validate_paths(settings: &ServiceSettings) -> Result<(), ConfigError> {
    let paths = [
        ("pg_settings", &settings.pg_settings),
        ("audit_file", &settings.audit_file),
        ("inventory_dir", &settings.inventory_dir),
        ("kev_file", &settings.kev_file),
        ("epss_file", &settings.epss_file),
    ];
    let optional = settings.eol_file.iter().map(|path| ("eol_file", path));
    paths.into_iter().chain(optional).try_for_each(|(field, path)| {
        if path.is_absolute() {
            Ok(())
        } else {
            Err(setting_error(field, "must be an absolute path"))
        }
    })?;
    validate_feeds(&settings.feeds)?;
    validate_max_age(settings.inventory_max_age_seconds)?;
    tenant_scope(&settings.tenant).map_err(|_bad| setting_error("tenant", "not a valid tenant name"))?;
    if (MIN_ROUND_SECONDS..=MAX_ROUND_SECONDS).contains(&settings.round_seconds) {
        Ok(())
    } else {
        Err(setting_error(
            "round_seconds",
            &format!("must be between {MIN_ROUND_SECONDS} and {MAX_ROUND_SECONDS}"),
        ))
    }
}


pub fn load_settings(file: &Path) -> Result<ServiceSettings, ConfigError> {
    let settings: ServiceSettings = load_file(file)?;
    validate_settings(&settings)?;
    validate_heartbeat(&settings, file)?;
    Ok(settings)
}


/// Everything except the live values must equal the start-up snapshot.
pub fn start_only_changed(baseline: &ServiceSettings, current: &ServiceSettings) -> bool {
    baseline.tenant != current.tenant
        || baseline.pg_settings != current.pg_settings
        || baseline.audit_file != current.audit_file
        || baseline.heartbeat_file != current.heartbeat_file
}


/// The source of this round: the setting, else the inventory directory.
pub fn effective_source(settings: &ServiceSettings) -> InventorySource {
    settings
        .inventory_source
        .clone()
        .unwrap_or_else(|| InventorySource::Dir(settings.inventory_dir.clone()))
}


pub fn settings_state(settings: &ServiceSettings) -> ConfigState {
    [
        ("tenant", settings.tenant.clone()),
        ("pg_settings", settings.pg_settings.display().to_string()),
        ("audit_file", settings.audit_file.display().to_string()),
        ("inventory_dir", settings.inventory_dir.display().to_string()),
        ("inventory_source", format!("{:?}", effective_source(settings))),
        ("inventory_max_age_seconds", settings.inventory_max_age_seconds.to_string()),
        ("feeds", format!("{:?}", settings.feeds)),
        ("kev_file", settings.kev_file.display().to_string()),
        ("epss_file", settings.epss_file.display().to_string()),
        ("round_seconds", settings.round_seconds.to_string()),
        ("heartbeat_file", format!("{:?}", settings.heartbeat_file)),
        ("eol_file", format!("{:?}", settings.eol_file)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


pub fn settings_loader(file: PathBuf, baseline: ServiceSettings) -> Box<LoaderFn<ServiceSettings>> {
    Box::new(move || {
        let current = load_settings(&file)?;
        if start_only_changed(&baseline, &current) {
            Err(setting_error(
                "start-only",
                "tenant, pg_settings, audit_file and heartbeat_file are read at start only, restart the service to change them",
            ))
        } else {
            Ok(current)
        }
    })
}


pub fn reload_context(file: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: file.display().to_string(),
        origin: SETTINGS_REQUEST.to_owned(),
    }
}


/// The engine of one settings snapshot: the caller read the file once and that value is the baseline.
pub fn open_service_settings_from(
    file: &Path,
    baseline: ServiceSettings,
    audit: Box<SharedAuditFn>,
) -> Result<ReloadEngine<ServiceSettings>, ConfigError> {
    open_engine(
        settings_loader(file.to_path_buf(), baseline),
        settings_state,
        Vec::new(),
        audit,
        reload_context(file),
    )
}


pub fn open_feed(path: &Path) -> Result<std::fs::File, LoadError> {
    open_regular(path, &path.display().to_string()).map_err(LoadError::Open)
}


/// True when the archive gave nothing usable: no record at all, or the fleet's records were all refused by licence.
pub fn nothing_usable(kept: usize, dropped_by_licence: usize, dropped_by_fleet: usize) -> bool {
    kept == 0 && (dropped_by_licence > 0 || dropped_by_fleet == 0)
}


pub fn load_osv(source: &FeedSource, stop: &StopProbe, names: &FleetNames, limits: &FeedLimits) -> Result<Vec<OsvRecord>, LoadError> {
    let mut archive = open_feed(&source.osv_archive)?;
    let report = load_feed_stream(&mut archive, &feed_settings_of(source), limits, stop, names)?;
    let (kept, bad_entries, dropped_by_licence) = (report.records.len(), report.bad_entries, report.dropped_by_licence);
    let (dropped_by_ecosystem, dropped_by_fleet) = (report.dropped_by_ecosystem, report.dropped_by_fleet);
    let (fleet_names, retained_items) = (report.fleet_names, report.retained_items);
    let archive_name = source.osv_archive.display().to_string();
    let counts = format!(
        "archive={archive_name} kept={kept} bad_entries={bad_entries} dropped_by_licence={dropped_by_licence} dropped_by_ecosystem={dropped_by_ecosystem} \
         dropped_by_fleet={dropped_by_fleet} fleet_names={fleet_names} retained_items={retained_items}"
    );
    info!(%counts, "OSV archive read");
    report
        .unmatched_ecosystems
        .iter()
        .for_each(|ecosystem| warn!(%ecosystem, "selected ecosystem matches no archive entry"));
    if nothing_usable(kept, dropped_by_licence, dropped_by_fleet) {
        Err(LoadError::Empty { feed: "osv" })
    } else {
        Ok(report.records.into_iter().map(|loaded| loaded.record).collect())
    }
}


pub fn load_kev(settings: &ServiceSettings) -> Result<KevCatalogue, LoadError> {
    let catalogue = parse_kev(open_feed(&settings.kev_file)?, &KevLimits::default())?;
    let (kept, bad_entries, duplicates, count_matches) = (catalogue.ids.len(), catalogue.bad_entries, catalogue.duplicates, catalogue.count_matches);
    info!(kept, bad_entries, duplicates, count_matches, "KEV catalogue read");
    if kept == 0 {
        Err(LoadError::Empty { feed: "kev" })
    } else {
        Ok(catalogue)
    }
}


pub fn load_epss(settings: &ServiceSettings) -> Result<EpssScores, LoadError> {
    let scores = parse_epss(BufReader::new(open_feed(&settings.epss_file)?), &EpssLimits::default())?;
    let (kept, bad_rows, duplicates) = (scores.scores.len(), scores.bad_rows, scores.duplicates);
    info!(kept, bad_rows, duplicates, "EPSS file read");
    if kept == 0 {
        Err(LoadError::Empty { feed: "epss" })
    } else {
        Ok(scores)
    }
}


/// The new set when the load worked, else the previous one and a counted, named degradation.
pub fn keep<Item>(feed: &'static str, loaded: Result<Item, LoadError>, previous: Option<Item>) -> (Option<Item>, usize) {
    match loaded {
        Ok(item) => (Some(item), 0),
        Err(error) => {
            warn!(feed, %error, "feed not loaded, keeping the previous set");
            (previous, 1)
        }
    }
}


/// What one archive's records are built from when `source` loads them.
pub fn feed_key(source: &FeedSource) -> FeedKey {
    (source.osv_archive.clone(), feed_settings_of(source))
}


/// The fleet pairs one archive is built for: the pairs its ecosystems select.
pub fn fleet_of_source(source: &FeedSource, fleet: &FleetNames) -> FleetNames {
    pairs_of_selection(fleet, &source.ecosystems)
}


/// True when the archive must be read again: never loaded, its last load failed, its path or feed settings changed, or the fleet runs a pair of its ecosystems it lacks.
pub fn needs_reload(held: Option<&ArchiveSet>, source: &FeedSource, fleet: &FleetNames) -> bool {
    held.is_none_or(|set| set.failed || set.built_from != feed_key(source) || !is_covered(&fleet_of_source(source, fleet), &set.names))
}


/// The limits one archive loads under: the retained caps less what the other archives hold, so the caps bind the sum over all archives.
pub fn remaining_limits(base: &FeedLimits, others: &[&ArchiveSet]) -> FeedLimits {
    let bytes: u64 = others.iter().map(|set| set.bytes).sum();
    let items: u64 = others.iter().map(|set| set.items).sum();
    FeedLimits {
        max_total_bytes: base.max_total_bytes.saturating_sub(bytes),
        max_retained_items: base.max_retained_items.saturating_sub(items),
        ..*base
    }
}


/// The set of a successful load of one archive.
pub fn set_of(source: &FeedSource, records: Vec<OsvRecord>, fleet: &FleetNames) -> ArchiveSet {
    let bytes = records.iter().map(retained_bytes).sum();
    let items = records.iter().map(retained_items).sum();
    ArchiveSet {
        archive: source.osv_archive.clone(),
        records,
        selection: source.ecosystems.clone(),
        names: fleet_of_source(source, fleet),
        built_from: feed_key(source),
        bytes,
        items,
        failed: false,
    }
}


/// The entry with its digest in line: the inline one, or the pin file read now.
pub fn resolve_source(source: &FeedSource) -> Result<FeedSource, PinError> {
    let digest = match (&source.sha256, &source.sha256_file) {
        (Some(inline), None) => Ok(inline.clone()),
        (None, Some(pin)) => read_pin(pin),
        _ => Err(PinError::Source),
    }?;
    Ok(FeedSource {
        sha256: Some(digest),
        sha256_file: None,
        ..source.clone()
    })
}


/// The pin is read once here, so the reload key and the archive check use the same digest.
pub fn reload_one(
    current: BTreeMap<PathBuf, ArchiveSet>,
    source: &FeedSource,
    stop: &StopProbe,
    fleet: &FleetNames,
    base: &FeedLimits,
    due: DueFn,
) -> (BTreeMap<PathBuf, ArchiveSet>, usize) {
    match resolve_source(source) {
        Ok(resolved) => reload_resolved(current, &resolved, stop, fleet, base, due),
        Err(error) => keep_failed(current, source, &LoadError::Pin(error)),
    }
}


/// A failure keeps the previous set of the archive, marked failed so the next round retries it.
pub fn keep_failed(mut current: BTreeMap<PathBuf, ArchiveSet>, source: &FeedSource, error: &LoadError) -> (BTreeMap<PathBuf, ArchiveSet>, usize) {
    let archive = source.osv_archive.display().to_string();
    warn!(%archive, %error, "OSV archive not loaded, keeping its previous set");
    current.entry(source.osv_archive.clone()).and_modify(|set| set.failed = true);
    (current, 1)
}


/// Loads one archive if it needs it, under the caps left by the others; a failure keeps its previous set, marked failed, and leaves the others alone.
pub fn reload_resolved(
    mut current: BTreeMap<PathBuf, ArchiveSet>,
    source: &FeedSource,
    stop: &StopProbe,
    fleet: &FleetNames,
    base: &FeedLimits,
    due: DueFn,
) -> (BTreeMap<PathBuf, ArchiveSet>, usize) {
    if due(current.get(&source.osv_archive), source, fleet) {
        let others: Vec<&ArchiveSet> = current.values().filter(|set| set.archive != source.osv_archive).collect();
        let limits = remaining_limits(base, &others);
        match load_osv(source, stop, &fleet_of_source(source, fleet), &limits) {
            Ok(records) => {
                current.insert(source.osv_archive.clone(), set_of(source, records, fleet));
                (current, 0)
            }
            Err(error) => keep_failed(current, source, &error),
        }
    } else {
        (current, 0)
    }
}


/// Loads each archive for the fleet's pairs under limits shared by all; the previous set of a failed archive stays and the others load normally. Answers the sets in force and how many archives failed.
pub fn reload_osv_with(
    previous: Loaded,
    settings: &ServiceSettings,
    stop: &StopProbe,
    fleet: &FleetNames,
    base: &FeedLimits,
    due: DueFn,
) -> (Loaded, usize) {
    let wanted: BTreeSet<&PathBuf> = settings.feeds.iter().map(|source| &source.osv_archive).collect();
    let held: BTreeMap<PathBuf, ArchiveSet> = previous
        .sets
        .into_iter()
        .filter(|set| wanted.contains(&set.archive))
        .map(|set| (set.archive.clone(), set))
        .collect();
    let (mut current, failed) = settings.feeds.iter().fold((held, 0), |(sets, failed_so_far), source| {
        let (next, failed_now) = reload_one(sets, source, stop, fleet, base, due);
        (next, failed_so_far + failed_now)
    });
    let sets = settings.feeds.iter().filter_map(|source| current.remove(&source.osv_archive)).collect();
    (
        Loaded {
            sets,
            osv_failed: failed > 0,
            ..previous
        },
        failed,
    )
}


/// Every archive is read again, whatever it holds.
pub fn always_due(_held: Option<&ArchiveSet>, _source: &FeedSource, _fleet: &FleetNames) -> bool {
    true
}


/// Reads every archive again under the default limits.
pub fn reload_osv(previous: Loaded, settings: &ServiceSettings, stop: &StopProbe, fleet: &FleetNames) -> (Loaded, usize) {
    reload_osv_with(previous, settings, stop, fleet, &default_limits(), always_due)
}


/// The table of end dates in force: none without the setting, the previous one when the file is refused.
pub fn refresh_eol(previous: Option<EolTable>, settings: &ServiceSettings) -> (Option<EolTable>, usize) {
    match &settings.eol_file {
        Some(path) => keep("eol", load_eol_table(path).map_err(LoadError::Eol), previous),
        None => (None, 0),
    }
}


/// Loads the KEV catalogue, the EPSS file and the table of end dates; the OSV archive is loaded by the round, which knows the fleet. Answers the sets in force and how many feeds failed.
pub fn refresh(previous: Loaded, settings: &ServiceSettings) -> (Loaded, usize) {
    let (kev, kev_failed) = keep("kev", load_kev(settings), previous.kev);
    let (epss, epss_failed) = keep("epss", load_epss(settings), previous.epss);
    let (eol, eol_failed) = refresh_eol(previous.eol, settings);
    let loaded = Loaded { kev, epss, eol, ..previous };
    (loaded, kev_failed + epss_failed + eol_failed)
}


pub fn stopped(stop: &Receiver<bool>) -> bool {
    *stop.borrow()
}


pub fn default_caps() -> ScanCaps {
    ScanCaps {
        max_open: MAX_OPEN_FINDINGS_PER_TENANT,
        max_resolved: MAX_RESOLVED_FINDINGS_PER_TENANT,
        max_asset_resolved: MAX_RESOLVED_FINDINGS_PER_ASSET,
        max_scanned: MAX_SCANNED_ASSETS,
    }
}


/// A tenant with no counter row is rebuilt once, then the scan is retried.
pub async fn scan_rebuilding(
    exec: Executor<'_, '_>,
    rebuild_exec: Executor<'_, '_>,
    scope: &TenantScope,
    asset: &str,
    findings: &[AssetFinding],
    now_micros: u64,
) -> Result<ScanOutcome, StoreError> {
    let caps = default_caps();
    match record_scan_capped(exec, scope, asset, findings, now_micros, &caps).await {
        Err(StoreError::CountersMissing) => {
            rebuild_counters(rebuild_exec, scope).await?;
            record_scan_capped(exec, scope, asset, findings, now_micros, &caps).await
        }
        other => other,
    }
}


/// The findings of one inventory, scored on EPSS and KEV (every alias counts), then each one's alias list cut to the store's cap.
pub fn findings_of(asset: &str, packages: &[Package], records: &[OsvRecord], epss: &EpssScores, kev: &KevCatalogue) -> Vec<AssetFinding> {
    findings_with_omissions(asset, packages, &[records], epss, kev).0
}


/// The findings of one inventory against each archive's records, sorted, and the count of entries left unmatched; the archives hold disjoint ecosystems.
pub fn match_sets(packages: &[Package], sets: &[&[OsvRecord]]) -> (Vec<Finding>, usize) {
    let reports: Vec<_> = sets.iter().map(|records| match_inventory(packages, records)).collect();
    let mut findings: Vec<Finding> = reports.iter().flat_map(|report| report.findings.iter().cloned()).collect();
    let mut unmatched: Vec<_> = reports.iter().flat_map(|report| report.unmatched.iter().cloned()).collect();
    findings.sort();
    findings.dedup();
    unmatched.sort();
    unmatched.dedup();
    (findings, unmatched.len())
}


/// `findings_of` and the aliases (and KEV ids among them) the cap left out.
pub fn findings_with_omissions(
    asset: &str,
    packages: &[Package],
    sets: &[&[OsvRecord]],
    epss: &EpssScores,
    kev: &KevCatalogue,
) -> (Vec<AssetFinding>, Omitted) {
    let (found, unmatched) = match_sets(packages, sets);
    if unmatched > 0 {
        warn!(unmatched, "packages with an unknown ecosystem or version produced no finding");
    }
    let unscored: Vec<ScoredFinding> = found
        .into_iter()
        .map(|finding| ScoredFinding {
            finding,
            cvss: UNSCORED_CVSS,
            epss: UNSCORED_EPSS,
            kev: false,
            criticality: Criticality::Medium,
        })
        .collect();
    let scored = score_findings(&unscored, epss, kev);
    let capped: Vec<(ScoredFinding, u64)> = scored
        .into_iter()
        .map(|item| cap_aliases_counted(item, kev, MAX_ALIASES_PER_FINDING))
        .collect();
    let omitted = Omitted {
        aliases: capped.iter().map(|(item, _kev)| item.finding.aliases_omitted).sum(),
        kev: capped.iter().map(|(_item, kev_omitted)| kev_omitted).sum(),
    };
    let findings = capped
        .into_iter()
        .map(|(item, _kev)| AssetFinding {
            asset: asset.to_owned(),
            scored: item,
        })
        .collect();
    (findings, omitted)
}


pub fn key_of(item: &AssetFinding) -> FindingKey {
    let finding = &item.scored.finding;
    (
        finding.ecosystem.clone(),
        finding.package.clone(),
        finding.record_id.clone(),
        finding.installed_version.clone(),
    )
}


/// The findings the store holds: grammar-valid ones, and after a room refusal or merged duplicates only those it lists with the same key and version.
pub async fn accepted_findings(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    asset: &str,
    findings: &[AssetFinding],
    no_room: u64,
    duplicates: u64,
) -> Vec<AssetFinding> {
    let admitted: Vec<AssetFinding> = findings.iter().filter(|item| finding_doc(asset, item).is_some()).cloned().collect();
    if no_room == 0 && duplicates == 0 {
        admitted
    } else {
        match open_findings_of_asset(exec, scope, asset, MAX_FINDINGS_PER_SCAN).await {
            Ok(page) => {
                let held: BTreeSet<FindingKey> = page
                    .findings
                    .into_iter()
                    .map(|stored| (stored.ecosystem, stored.package, stored.record_id, stored.installed_version))
                    .collect();
                admitted.into_iter().filter(|item| held.contains(&key_of(item))).collect()
            }
            Err(error) => {
                warn!(asset, %error, "the stored findings cannot be read back, no alert is raised for this asset");
                Vec::new()
            }
        }
    }
}


/// Stores one asset's full scan, then the KEV alerts of the findings the store accepted; a failed alert write leaves the committed scan and is retried next round.
pub async fn scan_asset(
    exec: Executor<'_, '_>,
    rebuild_exec: Executor<'_, '_>,
    scope: &TenantScope,
    asset: &str,
    findings: &[AssetFinding],
    kev: &KevCatalogue,
    now_micros: u64,
) -> Result<AssetScan, StoreError> {
    let outcome = scan_rebuilding(exec, rebuild_exec, scope, asset, findings, now_micros).await?;
    let accepted = accepted_findings(exec, scope, asset, findings, outcome.refused_no_room, outcome.duplicates).await;
    let alerts = kev_alerts(scope, &accepted, &kev.ids, now_micros);
    let (stored_alerts, alerts_failed) = match store_kev_alerts(exec, scope, &alerts).await {
        Ok(stored) => (stored, false),
        Err(error) => {
            warn!(asset, %error, "the scan is stored, its KEV alerts were not and are retried next round");
            (0, true)
        }
    };
    Ok(AssetScan {
        stored: outcome.inserted + outcome.updated,
        alerts: stored_alerts,
        alerts_failed,
        refused: outcome.refused,
        no_room: outcome.refused_no_room,
        scans_evicted: outcome.scans_evicted,
    })
}


/// Counts one device under a reason; the first device named is the first seen.
pub fn note_gap(gaps: &mut GapCounts, reason: &str, device: &str) {
    gaps.entry(reason.to_owned())
        .and_modify(|(devices, _first)| *devices += 1)
        .or_insert_with(|| (1, device.to_owned()));
}


/// True when a non-empty selection leaves out the release of a package of a family the matcher knows: no record of that release was loaded.
pub fn release_outside_selection(selection: &[String], packages: &[Package]) -> bool {
    packages
        .iter()
        .any(|package| family_of(&package.ecosystem).is_ok() && !pair_selected(selection, &package.ecosystem))
}


/// The selections of every loaded archive.
pub fn selection_of(sets: &[ArchiveSet]) -> Vec<String> {
    sets.iter().flat_map(|set| set.selection.iter().cloned()).collect()
}


/// True when a package of a known family is held by no loaded archive's names.
pub fn uncovered_by_sets(sets: &[ArchiveSet], packages: &[Package]) -> bool {
    packages
        .iter()
        .any(|package| sets.iter().all(|set| has_uncovered_package(&set.names, std::slice::from_ref(package))))
}


/// Stores one asset's inventory and adds its outcome to the report.
pub async fn scan_packages(
    store: &Store<'_, '_, '_>,
    asset: &str,
    packages: &[Package],
    feeds: &Feeds<'_>,
    now_micros: u64,
    report: &mut RoundReport,
) {
    let records: Vec<&[OsvRecord]> = feeds.sets.iter().map(|set| set.records.as_slice()).collect();
    let (findings, omitted) = findings_with_omissions(asset, packages, &records, feeds.epss, feeds.kev);
    report.aliases_omitted += omitted.aliases;
    report.kev_omitted += omitted.kev;
    match scan_asset(store.exec, store.rebuild_exec, store.scope, asset, &findings, feeds.kev, now_micros).await {
        Ok(scan) => {
            report.scanned += 1;
            (store.pulse)();
            report.findings += scan.stored;
            report.alerts += scan.alerts;
            report.alerts_failed += usize::from(scan.alerts_failed);
            report.refused_findings += scan.refused;
            report.no_room += scan.no_room;
            report.scan_dates_evicted += scan.scans_evicted;
        }
        Err(error) => {
            report.failed_assets += 1;
            warn!(asset, %error, "the asset scan failed, its findings are unchanged");
        }
    }
}


/// Stores one asset's inventory unless one of its releases is outside the loaded selection or one of its packages outside the loaded names: a named gap that leaves its findings as they are.
pub async fn scan_in_selection(
    store: &Store<'_, '_, '_>,
    asset: &str,
    packages: &[Package],
    feeds: &Feeds<'_>,
    now_micros: u64,
    report: &mut RoundReport,
) {
    if release_outside_selection(&selection_of(feeds.sets), packages) {
        note_gap(&mut report.gaps, RELEASE_NOT_IN_FEED, asset);
    } else if uncovered_by_sets(feeds.sets, packages) {
        note_gap(&mut report.gaps, PACKAGE_NOT_IN_FEED, asset);
    } else {
        scan_packages(store, asset, packages, feeds, now_micros, report).await;
    }
}


/// An operator stop that cut the read: nothing was scanned and the source is not unhealthy.
pub fn cut_report() -> RoundReport {
    RoundReport {
        skipped: true,
        stopped: true,
        ..RoundReport::default()
    }
}


pub fn skipped_report(class: &'static str) -> RoundReport {
    RoundReport {
        skipped: true,
        unhealthy: Some(class),
        ..RoundReport::default()
    }
}


/// One round over the inventory files listed; an asset whose file is missing or refused is not scanned, so its findings stay as they are.
pub async fn scan_directory(store: &Store<'_, '_, '_>, listing: &Listing, feeds: &Feeds<'_>, now_micros: u64, stop: &Receiver<bool>) -> RoundReport {
    let mut report = RoundReport {
        refused_files: listing.refused,
        left_out: listing.left_out as u64,
        first_left_out: listing.first_left_out.clone(),
        ..RoundReport::default()
    };
    let mut reached = 0;
    for (asset, path) in listing.files.iter().take_while(|_| !stopped(stop)) {
        reached += 1;
        match read_inventory(path) {
            Ok(packages) => scan_in_selection(store, asset, &packages, feeds, now_micros, &mut report).await,
            Err(error) => {
                report.refused_files += 1;
                warn!(asset, %error, "inventory file refused, the asset is not scanned");
            }
        }
    }
    report.stopped = reached < listing.files.len();
    report
}


/// One round over the devices read from ClickHouse; a device with a gap is not scanned (its findings stay) and is named in the report, as is a device whose newest run was passed over.
pub async fn scan_devices(store: &Store<'_, '_, '_>, scan: &Scan, feeds: &Feeds<'_>, now_micros: u64, stop: &Receiver<bool>) -> RoundReport {
    let mut report = RoundReport {
        left_out: scan.left_out,
        first_left_out: scan.first_left_out.clone(),
        anonymous: scan.anonymous,
        ..RoundReport::default()
    };
    let mut reached = 0;
    for device in scan.devices.iter().take_while(|_| !stopped(stop)) {
        reached += 1;
        device
            .newest_gap
            .iter()
            .for_each(|gap| note_gap(&mut report.gaps, &format!("newest_{gap}"), &device.agent));
        match &device.inventory {
            Ok(packages) => scan_in_selection(store, &device.agent, packages, feeds, now_micros, &mut report).await,
            Err(gap) => note_gap(&mut report.gaps, &gap.to_string(), &device.agent),
        }
    }
    report.stopped = reached < scan.devices.len();
    report
}


/// The inventories one round read.
pub enum Inventory {
    Directory(Listing),
    Devices(Scan),
}


/// What a round read before it loads anything: the pairs of its fleet, whether they fitted under `MAX_FLEET_NAMES`, and the inventories.
pub struct Fleet {
    pub names: FleetNames,
    pub fitted: bool,
    pub inventory: Inventory,
}


/// The pairs of the inventory files, read once without keeping them; a stop ends the read with the files reached.
pub fn names_of_files(listing: &Listing, stop: &Receiver<bool>) -> (FleetNames, bool, bool) {
    let mut names = FleetNames::default();
    let mut fitted = true;
    let mut reached = 0;
    for (asset, path) in listing.files.iter().take_while(|_| !stopped(stop)) {
        reached += 1;
        match read_inventory(path) {
            Ok(packages) => fitted = add_packages(&mut names, &packages, MAX_FLEET_NAMES) && fitted,
            Err(error) => debug!(asset, %error, "inventory file not counted into the fleet, the scan refuses it"),
        }
    }
    (names, fitted, reached == listing.files.len())
}


/// The pairs of the devices that have an inventory.
pub fn names_of_devices(scan: &Scan) -> (FleetNames, bool) {
    scan.devices
        .iter()
        .filter_map(|device| device.inventory.as_ref().ok())
        .fold((FleetNames::default(), true), |(mut names, fitted), packages| {
            let added = add_packages(&mut names, packages, MAX_FLEET_NAMES);
            (names, added && fitted)
        })
}


/// Reads the inventory of the source in force. A source that fails or is cut is the round's report: nothing is scanned and nothing is loaded.
pub async fn read_fleet(inputs: &Inputs<'_>, tenant: &str, now_micros: u64, stop: &Receiver<bool>) -> Result<Fleet, Box<RoundReport>> {
    let settings = inputs.settings;
    match effective_source(settings) {
        InventorySource::Dir(dir) => match list_inventory(&dir) {
            Ok(listing) => {
                let (names, fitted, complete) = names_of_files(&listing, stop);
                if complete {
                    Ok(Fleet {
                        names,
                        fitted,
                        inventory: Inventory::Directory(listing),
                    })
                } else {
                    Err(Box::new(cut_report()))
                }
            }
            Err(error) => {
                warn!(%error, "the inventory directory cannot be listed, nothing is scanned");
                Err(Box::new(skipped_report(INVENTORY_UNREADABLE)))
            }
        },
        InventorySource::ClickHouse(file) => {
            let now_secs = (now_micros / MICROS_PER_SECOND) as i64;
            let (read, tenant_name, max_age, probe) = (inputs.read_source, tenant.to_owned(), settings.inventory_max_age_seconds, stop.clone());
            match tokio::task::spawn_blocking(move || read(file, tenant_name, now_secs, max_age, probe)).await {
                Ok(Ok(scan)) => {
                    let (names, fitted) = names_of_devices(&scan);
                    Ok(Fleet {
                        names,
                        fitted,
                        inventory: Inventory::Devices(scan),
                    })
                }
                Ok(Err(SourceError::Stopped)) => {
                    warn!("a stop cut the inventory read, nothing is scanned");
                    Err(Box::new(cut_report()))
                }
                Ok(Err(error)) => {
                    warn!(%error, "the inventory cannot be read from ClickHouse, nothing is scanned");
                    Err(Box::new(skipped_report(INVENTORY_UNREADABLE)))
                }
                Err(_joined) => {
                    warn!("the inventory read task failed, nothing is scanned");
                    Err(Box::new(skipped_report(INVENTORY_UNREADABLE)))
                }
            }
        }
    }
}


/// The OSV records for this round's fleet: each archive is read again only when `needs_reload`; a fleet over the cap loads nothing and the previous sets stay. Answers the sets and how many loads failed.
pub fn load_for_fleet(previous: Loaded, settings: &ServiceSettings, fleet: &Fleet, stop: &StopProbe) -> (Loaded, usize) {
    if fleet.fitted {
        reload_osv_with(previous, settings, stop, &fleet.names, &default_limits(), needs_reload)
    } else {
        let (max, pairs) = (MAX_FLEET_NAMES, fleet.names.pairs);
        let detail = format!("max={max} pairs={pairs}");
        warn!(%detail, "fleet_names_over_cap: the fleet runs more packages than the cap, the loaded records stay");
        (previous, 0)
    }
}


/// Scans the inventories read against the feeds in force; a missing feed stops the matching.
pub async fn scan_loaded(store: &Store<'_, '_, '_>, loaded: &Loaded, inventory: &Inventory, now_micros: u64, stop: &Receiver<bool>) -> RoundReport {
    match (loaded.sets.is_empty(), &loaded.kev, &loaded.epss) {
        (false, Some(kev), Some(epss)) => {
            let feeds = Feeds {
                sets: &loaded.sets,
                kev,
                epss,
            };
            match inventory {
                Inventory::Directory(listing) => scan_directory(store, listing, &feeds, now_micros, stop).await,
                Inventory::Devices(scan) => scan_devices(store, scan, &feeds, now_micros, stop).await,
            }
        }
        _ if stopped(stop) => {
            warn!("a stop cut the feed load, nothing is scanned");
            cut_report()
        }
        _ => {
            warn!("a feed is not loaded, nothing is scanned");
            skipped_report(FEEDS_OR_CLOCK)
        }
    }
}


/// Warns once for each table in use that was checked too long ago, and once when an inventory of files leaves the table without a system to judge.
pub fn tell_eol(told: EolTold, settings: &ServiceSettings, table: Option<&EolTable>, now_micros: u64) -> EolTold {
    let checked = table.map(|held| held.checked);
    let age_days = checked.map_or(0, |date| day_of(now_micros) - day_number(date));
    if checked != told.checked && age_days > MAX_EOL_TABLE_AGE_DAYS {
        warn!(age_days, "the table of end dates was checked long ago, update Ostyr");
    }
    let no_system = settings.eol_file.is_some() && matches!(effective_source(settings), InventorySource::Dir(_));
    if no_system && !told.no_system {
        warn!("end of life not judged: this inventory names no system");
    }
    EolTold { checked, no_system }
}


/// The entries of the table in force, none without one.
pub fn entries_in(table: Option<&EolTable>) -> &[EolEntry] {
    table.map_or(&[][..], |held| held.entries.as_slice())
}


/// Judges the systems of the devices read and stores the alerts due; without a usable table every system is unknown. A failed write is retried next round.
pub async fn judge_inventory(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    settings: &ServiceSettings,
    table: Option<&EolTable>,
    inventory: &Inventory,
    now_micros: u64,
) -> SystemsReport {
    match (&settings.eol_file, inventory) {
        (Some(_), Inventory::Devices(scan)) => {
            let judged = judge_systems(scope, &scan.devices, entries_in(table), now_micros);
            let (alerts, alerts_failed) = match store_kev_alerts(exec, scope, &judged.alerts).await {
                Ok(stored) => (stored, false),
                Err(error) => {
                    warn!(%error, "the end-of-life alerts were not stored and are retried next round");
                    (0, true)
                }
            };
            SystemsReport {
                unknown: judged.unknown,
                first_unknown: judged.first_unknown,
                alerts,
                alerts_failed,
                ..SystemsReport::default()
            }
        }
        _ => SystemsReport::default(),
    }
}


/// Stores the system of each device read, with or without a table of end dates; files name no system. A failed write is retried next round.
pub async fn keep_systems(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    table: Option<&EolTable>,
    inventory: &Inventory,
    now_micros: u64,
    judged: SystemsReport,
) -> SystemsReport {
    match inventory {
        Inventory::Devices(scan) => {
            let read = system_rows(&scan.devices, entries_in(table), now_micros);
            let (evicted, rows_failed) = match store_systems(exec, scope, read.rows).await {
                Ok(left) => (left, false),
                Err(error) => {
                    warn!(%error, "the systems of the machines were not stored and are retried next round");
                    (0, true)
                }
            };
            SystemsReport {
                unreadable: read.unreadable,
                evicted,
                rows_failed,
                ..judged
            }
        }
        Inventory::Directory(_) => judged,
    }
}


/// One round: the clock must be set, then the inventory is read, its systems are judged and stored (no feed is needed), the OSV records are loaded for its fleet, and every asset is scanned. A source that fails scans nothing, loads nothing and leaves every finding as it is.
pub async fn scan_round<'a, 'b>(
    exec: Executor<'a, 'b>,
    rebuild_exec: Executor<'a, 'b>,
    scope: &TenantScope,
    inputs: &Inputs<'_>,
    previous: Loaded,
    now_micros: u64,
    stop: &Receiver<bool>,
) -> (RoundReport, Loaded) {
    if now_micros > 0 {
        match read_fleet(inputs, tenant_of(scope), now_micros, stop).await {
            Ok(fleet) => {
                let table = previous.eol.as_ref();
                let judged = judge_inventory(exec, scope, inputs.settings, table, &fleet.inventory, now_micros).await;
                let systems = keep_systems(exec, scope, table, &fleet.inventory, now_micros, judged).await;
                let (loaded, osv_failed) = load_for_fleet(previous, inputs.settings, &fleet, stop);
                let store = Store {
                    exec,
                    rebuild_exec,
                    scope,
                    pulse: inputs.pulse,
                };
                let report = scan_loaded(&store, &loaded, &fleet.inventory, now_micros, stop).await;
                (
                    RoundReport {
                        osv_failed,
                        fleet_over_cap: !fleet.fitted,
                        systems,
                        ..report
                    },
                    loaded,
                )
            }
            Err(report) => (*report, previous),
        }
    } else {
        warn!("the clock is unset, nothing is scanned");
        (skipped_report(FEEDS_OR_CLOCK), previous)
    }
}


/// `reason=devices first="id"` per reason, in reason order; `none` when no device has a gap.
pub fn gaps_text(gaps: &GapCounts) -> String {
    let listed: Vec<String> = gaps
        .iter()
        .map(|(reason, (devices, first))| format!("{reason}={devices} first={:?}", bounded_text(first, MAX_LOGGED_NAME_CHARS)))
        .collect();
    if listed.is_empty() {
        "none".to_owned()
    } else {
        listed.join(",")
    }
}


/// The part of the round's line about the systems; it names the first unknown machine, never the text the machine sent.
pub fn systems_text(systems: &SystemsReport) -> String {
    let first = bounded_text(systems.first_unknown.as_deref().unwrap_or("none"), MAX_LOGGED_NAME_CHARS);
    let (unknown, alerts, failed) = (systems.unknown, systems.alerts, systems.alerts_failed);
    let (unreadable, evicted, rows_failed) = (systems.unreadable, systems.evicted, systems.rows_failed);
    format!(
        "systems_unknown={unknown} first={first:?} system_alerts={alerts} system_alerts_failed={failed} systems_unreadable={unreadable} systems_evicted={evicted} \
         systems_failed={rows_failed}"
    )
}


pub fn log_round(report: &RoundReport, catalogues_failed: usize) {
    let degraded = catalogues_failed + report.osv_failed;
    let (scanned, refused, failed, findings, alerts) = (report.scanned, report.refused_files, report.failed_assets, report.findings, report.alerts);
    info!(scanned, refused, failed, findings, alerts, degraded, "round done");
    let (left_out, stopped, skipped) = (report.left_out, report.stopped, report.skipped);
    let first_left_out = report.first_left_out.as_deref().unwrap_or("none");
    let (refused_findings, no_room, alerts_failed) = (report.refused_findings, report.no_room, report.alerts_failed);
    let limits = format!("left_out={left_out} first_left_out={first_left_out:?} stopped={stopped} skipped={skipped}");
    let (aliases_omitted, kev_omitted) = (report.aliases_omitted, report.kev_omitted);
    let (anonymous, gaps, fleet_over_cap) = (report.anonymous, gaps_text(&report.gaps), report.fleet_over_cap);
    let scan_dates_evicted = report.scan_dates_evicted;
    let systems = systems_text(&report.systems);
    let refusals = format!(
        "refused_findings={refused_findings} no_room={no_room} scan_dates_evicted={scan_dates_evicted} alerts_failed={alerts_failed} aliases_omitted={aliases_omitted} kev_omitted={kev_omitted} \
         anonymous={anonymous} fleet_over_cap={fleet_over_cap} device_gaps={gaps} {systems}"
    );
    if left_out > 0
        || stopped
        || skipped
        || refused_findings > 0
        || no_room > 0
        || scan_dates_evicted > 0
        || alerts_failed > 0
        || kev_omitted > 0
        || !report.gaps.is_empty()
        || report.fleet_over_cap
        || report.systems.alerts_failed
        || report.systems.evicted > 0
        || report.systems.rows_failed
    {
        warn!("round incomplete {limits} {refusals}");
    } else {
        info!("round complete {limits} {refusals}");
    }
}
