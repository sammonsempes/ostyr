//! The `ostyr-vuln` rounds: settings, the reload engine, the feed refresh and one scan round over the inventory directory.

use crate::alerting::{kev_alerts, store_kev_alerts};
use crate::epss::{parse_epss, EpssLimits, EpssScores};
use crate::error::{EpssError, FeedError, KevError, SourceError, SourceSettingError, StoreError};
use crate::feed::{default_limits, load_feed_stream};
use crate::heartbeat::{validate_heartbeat, FEEDS_OR_CLOCK, INVENTORY_UNREADABLE};
use crate::inventory::{list_inventory, read_inventory};
use crate::kev::{parse_kev, KevCatalogue, KevLimits};
use crate::limits::{
    MAX_ALIASES_PER_FINDING, MAX_ECOSYSTEM_CHARS, MAX_FEED_ECOSYSTEMS, MAX_FINDINGS_PER_SCAN, MAX_LOGGED_NAME_CHARS, MAX_OPEN_FINDINGS_PER_TENANT,
    MAX_RESOLVED_FINDINGS_PER_ASSET, MAX_RESOLVED_FINDINGS_PER_TENANT,
};
use crate::matcher::match_inventory;
use crate::model::{AssetFinding, Criticality, FeedSettings, Omitted, OsvRecord, Package, ScanCaps, ScanOutcome, ScoredFinding};
use crate::scoring::{cap_aliases_counted, score_findings};
use crate::source::{Scan, DEFAULT_MAX_AGE_SECONDS, MAX_MAX_AGE_SECONDS, MIN_MAX_AGE_SECONDS};
use crate::store::{finding_doc, open_findings_of_asset, rebuild_counters, record_scan_capped};
use crate::text::bounded_text;
use crate::types::{FindingKey, GapCounts, InventoryRead, Pulse, StopProbe};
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
use std::collections::BTreeSet;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::sync::watch::Receiver;
use tracing::{info, warn};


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
    pub osv_archive: PathBuf,
    pub kev_file: PathBuf,
    pub epss_file: PathBuf,
    pub feed: FeedSettings,
    pub round_seconds: u64,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
}


/// The last good copy of each feed; a missing one stops the matching, so an absent feed never reads as "no findings".
#[derive(Debug, Default)]
pub struct Loaded {
    pub records: Option<Vec<OsvRecord>>,
    pub selection: Vec<String>,
    pub kev: Option<KevCatalogue>,
    pub epss: Option<EpssScores>,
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
    pub aliases_omitted: u64,
    pub kev_omitted: u64,
    pub skipped: bool,
    pub left_out: u64,
    pub first_left_out: Option<String>,
    pub stopped: bool,
    pub anonymous: u64,
    pub gaps: GapCounts,
    pub unhealthy: Option<&'static str>,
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
    pub records: &'a [OsvRecord],
    pub selection: &'a [String],
    pub kev: &'a KevCatalogue,
    pub epss: &'a EpssScores,
}


/// What one round reads: the settings snapshot, the feeds and the ClickHouse reader.
pub struct Inputs<'a> {
    pub settings: &'a ServiceSettings,
    pub loaded: &'a Loaded,
    pub read_source: InventoryRead,
    pub pulse: &'a Pulse<'a>,
}


/// What one asset's scan stored: findings written, alerts newly stored, findings the store refused, and whether the alert write failed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AssetScan {
    pub stored: u64,
    pub alerts: usize,
    pub alerts_failed: bool,
    pub refused: u64,
    pub no_room: u64,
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
            "feed.ecosystems",
            "at most 16 ASCII names of at most 64 characters, alphanumeric first",
        ))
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
    let paths = [
        ("pg_settings", &settings.pg_settings),
        ("audit_file", &settings.audit_file),
        ("inventory_dir", &settings.inventory_dir),
        ("osv_archive", &settings.osv_archive),
        ("kev_file", &settings.kev_file),
        ("epss_file", &settings.epss_file),
    ];
    paths.iter().try_for_each(|(field, path)| {
        if path.is_absolute() {
            Ok(())
        } else {
            Err(setting_error(field, "must be an absolute path"))
        }
    })?;
    validate_ecosystems(&settings.feed.ecosystems)?;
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
        ("osv_archive", settings.osv_archive.display().to_string()),
        ("kev_file", settings.kev_file.display().to_string()),
        ("epss_file", settings.epss_file.display().to_string()),
        ("osv_sha256", settings.feed.sha256.clone()),
        ("allowed_licences", format!("{:?}", settings.feed.allowed_licences)),
        ("ecosystems", format!("{:?}", settings.feed.ecosystems)),
        ("prefix_licences", format!("{:?}", settings.feed.prefix_licences)),
        ("round_seconds", settings.round_seconds.to_string()),
        ("heartbeat_file", format!("{:?}", settings.heartbeat_file)),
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


pub fn load_osv(settings: &ServiceSettings, stop: &StopProbe) -> Result<Vec<OsvRecord>, LoadError> {
    let mut archive = open_feed(&settings.osv_archive)?;
    let report = load_feed_stream(&mut archive, &settings.feed, &default_limits(), stop)?;
    let (kept, bad_entries, dropped_by_licence) = (report.records.len(), report.bad_entries, report.dropped_by_licence);
    let (dropped_by_ecosystem, retained_items) = (report.dropped_by_ecosystem, report.retained_items);
    info!(kept, bad_entries, dropped_by_licence, "OSV archive read");
    info!(dropped_by_ecosystem, retained_items, "OSV archive selection");
    report
        .unmatched_ecosystems
        .iter()
        .for_each(|ecosystem| warn!(%ecosystem, "selected ecosystem matches no archive entry"));
    if kept == 0 {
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


/// Loads the three feeds; answers the sets in force and how many feeds failed (the round is degraded when above 0).
pub fn refresh(previous: Loaded, settings: &ServiceSettings, stop: &StopProbe) -> (Loaded, usize) {
    let (records, osv_failed) = keep("osv", load_osv(settings, stop), previous.records);
    let selection = if osv_failed == 0 {
        settings.feed.ecosystems.clone()
    } else {
        previous.selection
    };
    let (kev, kev_failed) = keep("kev", load_kev(settings), previous.kev);
    let (epss, epss_failed) = keep("epss", load_epss(settings), previous.epss);
    (
        Loaded {
            records,
            selection,
            kev,
            epss,
        },
        osv_failed + kev_failed + epss_failed,
    )
}


pub fn stopped(stop: &Receiver<bool>) -> bool {
    *stop.borrow()
}


pub fn default_caps() -> ScanCaps {
    ScanCaps {
        max_open: MAX_OPEN_FINDINGS_PER_TENANT,
        max_resolved: MAX_RESOLVED_FINDINGS_PER_TENANT,
        max_asset_resolved: MAX_RESOLVED_FINDINGS_PER_ASSET,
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
    findings_with_omissions(asset, packages, records, epss, kev).0
}


/// `findings_of` and the aliases (and KEV ids among them) the cap left out.
pub fn findings_with_omissions(
    asset: &str,
    packages: &[Package],
    records: &[OsvRecord],
    epss: &EpssScores,
    kev: &KevCatalogue,
) -> (Vec<AssetFinding>, Omitted) {
    let matched = match_inventory(packages, records);
    let unmatched = matched.unmatched.len();
    if unmatched > 0 {
        warn!(unmatched, "packages with an unknown ecosystem or version produced no finding");
    }
    let unscored: Vec<ScoredFinding> = matched
        .findings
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
    !selection.is_empty()
        && packages.iter().any(|package| {
            let ecosystem = package.ecosystem.as_str();
            family_of(ecosystem).is_ok()
                && !selection.iter().any(|selected| selected == ecosystem)
                && !(!ecosystem.contains(':') && selection.iter().any(|selected| ecosystem_base(selected) == ecosystem))
        })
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
    let (findings, omitted) = findings_with_omissions(asset, packages, feeds.records, feeds.epss, feeds.kev);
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
        }
        Err(error) => {
            report.failed_assets += 1;
            warn!(asset, %error, "the asset scan failed, its findings are unchanged");
        }
    }
}


/// Stores one asset's inventory unless one of its releases is outside the loaded selection, which is a named gap and leaves its findings as they are.
pub async fn scan_in_selection(
    store: &Store<'_, '_, '_>,
    asset: &str,
    packages: &[Package],
    feeds: &Feeds<'_>,
    now_micros: u64,
    report: &mut RoundReport,
) {
    if release_outside_selection(feeds.selection, packages) {
        note_gap(&mut report.gaps, RELEASE_NOT_IN_FEED, asset);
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


/// One round over the inventory directory; an asset whose file is missing or refused is not scanned, so its findings stay as they are.
pub async fn scan_directory(store: &Store<'_, '_, '_>, dir: &Path, feeds: &Feeds<'_>, now_micros: u64, stop: &Receiver<bool>) -> RoundReport {
    match list_inventory(dir) {
        Ok(listing) => {
            let mut report = RoundReport {
                refused_files: listing.refused,
                left_out: listing.left_out as u64,
                first_left_out: listing.first_left_out,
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
        Err(error) => {
            warn!(%error, "the inventory directory cannot be listed, nothing is scanned");
            skipped_report(INVENTORY_UNREADABLE)
        }
    }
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


/// One round: the feeds must be loaded and the clock set, then the inventories come from the source in force; a source that fails scans nothing and leaves every finding as it is.
pub async fn scan_round<'a, 'b>(
    exec: Executor<'a, 'b>,
    rebuild_exec: Executor<'a, 'b>,
    scope: &TenantScope,
    inputs: &Inputs<'_>,
    now_micros: u64,
    stop: &Receiver<bool>,
) -> RoundReport {
    let settings = inputs.settings;
    match (&inputs.loaded.records, &inputs.loaded.kev, &inputs.loaded.epss) {
        (Some(records), Some(kev), Some(epss)) if now_micros > 0 => {
            let store = Store {
                exec,
                rebuild_exec,
                scope,
                pulse: inputs.pulse,
            };
            let feeds = Feeds {
                records,
                selection: &inputs.loaded.selection,
                kev,
                epss,
            };
            match effective_source(settings) {
                InventorySource::Dir(dir) => scan_directory(&store, &dir, &feeds, now_micros, stop).await,
                InventorySource::ClickHouse(file) => {
                    let now_secs = (now_micros / MICROS_PER_SECOND) as i64;
                    let (read, tenant, max_age, probe) = (
                        inputs.read_source,
                        tenant_of(scope).to_owned(),
                        settings.inventory_max_age_seconds,
                        stop.clone(),
                    );
                    match tokio::task::spawn_blocking(move || read(file, tenant, now_secs, max_age, probe)).await {
                        Ok(Ok(scan)) => scan_devices(&store, &scan, &feeds, now_micros, stop).await,
                        Ok(Err(SourceError::Stopped)) => {
                            warn!("a stop cut the inventory read, nothing is scanned");
                            cut_report()
                        }
                        Ok(Err(error)) => {
                            warn!(%error, "the inventory cannot be read from ClickHouse, nothing is scanned");
                            skipped_report(INVENTORY_UNREADABLE)
                        }
                        Err(_joined) => {
                            warn!("the inventory read task failed, nothing is scanned");
                            skipped_report(INVENTORY_UNREADABLE)
                        }
                    }
                }
            }
        }
        _ => {
            warn!("a feed is not loaded or the clock is unset, nothing is scanned");
            skipped_report(FEEDS_OR_CLOCK)
        }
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


pub fn log_round(report: &RoundReport, degraded: usize) {
    let (scanned, refused, failed, findings, alerts) = (report.scanned, report.refused_files, report.failed_assets, report.findings, report.alerts);
    info!(scanned, refused, failed, findings, alerts, degraded, "round done");
    let (left_out, stopped, skipped) = (report.left_out, report.stopped, report.skipped);
    let first_left_out = report.first_left_out.as_deref().unwrap_or("none");
    let (refused_findings, no_room, alerts_failed) = (report.refused_findings, report.no_room, report.alerts_failed);
    let limits = format!("left_out={left_out} first_left_out={first_left_out:?} stopped={stopped} skipped={skipped}");
    let (aliases_omitted, kev_omitted) = (report.aliases_omitted, report.kev_omitted);
    let (anonymous, gaps) = (report.anonymous, gaps_text(&report.gaps));
    let refusals = format!(
        "refused_findings={refused_findings} no_room={no_room} alerts_failed={alerts_failed} aliases_omitted={aliases_omitted} kev_omitted={kev_omitted} \
         anonymous={anonymous} device_gaps={gaps}"
    );
    if left_out > 0 || stopped || skipped || refused_findings > 0 || no_room > 0 || alerts_failed > 0 || kev_omitted > 0 || !report.gaps.is_empty() {
        warn!("round incomplete {limits} {refusals}");
    } else {
        info!("round complete {limits} {refusals}");
    }
}
