use crate::clamd::CLAMD_MAX_SCAN_BYTES;
use crate::docker_logs::is_container_id;
use crate::docker_names::is_docker_name;
use crate::error::SourceError;
use crate::hostmetrics::MAX_MOUNTS;
use crate::model::{
    ClamavSettings, DockerLogsSettings, ExecProbeSettings, JournalScope, JournalSettings, LinuxFile, MetricsSettings, OsquerySettings,
    PackagesSettings, RemoteSettings, SensorSettings, SourceSettings, SuricataSettings, UpdateSettings, MAX_CLAMAV_DEADLINE_SECONDS,
    MAX_CLAMAV_STALE_HOURS, MAX_CLAMAV_STATE_INTERVAL_SECONDS, MAX_DNS_RESOLVERS, MAX_DOCKER_EVENTS_PER_ROUND, MAX_DOCKER_EXCLUDE_IDS,
    MAX_DOCKER_EXCLUDE_NAMES, MAX_DOCKER_FILES, MAX_DOCKER_INTERVAL_SECONDS, MAX_ENDPOINTS, MAX_JOURNAL_DEADLINE_SECONDS,
    MAX_JOURNAL_ENTRIES_PER_ROUND, MAX_JOURNAL_INTERVAL_SECONDS, MAX_LINES_PER_POLL_CEILING, MAX_LINE_BYTES_CEILING, MAX_METRICS_INTERVAL_SECONDS,
    MAX_OSQUERY_DEADLINE_SECONDS, MAX_OSQUERY_MEMORY_BYTES, MAX_OSQUERY_TEMP_BYTES, MAX_OSQUERY_TEMP_TOTAL_BYTES, MAX_PACKAGES_DEADLINE_SECONDS,
    MAX_PACKAGES_INTERVAL_SECONDS, MAX_POLL_MILLIS, MAX_REMOTE_LINES_PER_ROUND, MAX_RESTARTS_PER_HOUR_CEILING, MAX_SENSOR_INTERVAL_SECONDS,
    MAX_SENSOR_WINDOW_SECONDS, MAX_SPOOL_BYTES_CEILING, MAX_SURICATA_EVENTS_PER_ROUND, MAX_SURICATA_INTERVAL_SECONDS, MAX_UPDATE_DEADLINE_SECONDS,
    MAX_UPDATE_INTERVAL_SECONDS, MIN_CLAMAV_DEADLINE_SECONDS, MIN_CLAMAV_SCAN_BYTES, MIN_CLAMAV_STALE_HOURS, MIN_CLAMAV_STATE_INTERVAL_SECONDS,
    MIN_DOCKER_EVENTS_PER_ROUND, MIN_DOCKER_FILES, MIN_DOCKER_INTERVAL_SECONDS, MIN_JOURNAL_DEADLINE_SECONDS, MIN_JOURNAL_ENTRIES_PER_ROUND,
    MIN_JOURNAL_INTERVAL_SECONDS, MIN_METRICS_INTERVAL_SECONDS, MIN_OSQUERY_MEMORY_BYTES, MIN_OSQUERY_TEMP_BYTES, MIN_OSQUERY_TEMP_TOTAL_BYTES,
    MIN_PACKAGES_DEADLINE_SECONDS, MIN_PACKAGES_INTERVAL_SECONDS, MIN_SURICATA_EVENTS_PER_ROUND, MIN_SURICATA_INTERVAL_SECONDS,
    MIN_UPDATE_INTERVAL_SECONDS, SETTINGS_SECTION, TEMP_TOTAL_MEMORY_DIVISOR,
};
use crate::policy::{load_with_policy, ABSENT_DIGEST};
use crate::trusted::read_trusted_capped;
use crate::types::{
    SettingsEngine, SharedClamav, SharedDisks, SharedDocker, SharedExecProbe, SharedJournal, SharedMetrics, SharedOsquery, SharedPackages,
    SharedRemote, SharedSensor, SharedSource, SharedSuricata, SharedUnits, SharedUpdates,
};
use crate::watched_units::{invalid_watched_units, units_of};
use agent_channel::relay::ipv4_embedding;
use arc_swap::ArcSwap;
use core_audit::model::Outcome;
use core_config::reload::{current_config, open_engine, reload_entry, ReloadContext, ReloadEngine, Subscriber};
use core_config::trusted_dir::check_trusted_path;
use core_config::types::{BoxError, ConfigState, LoaderFn, SharedAuditFn};
use ebpf_probes::decoy::MAX_DECOYS;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::{Component, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;


/// The refusal of a list left empty; the loader adds the name of the key.
pub const EMPTY_LIST: &str = "the list is empty, write [] for none";


/// The word that says a policy asked for the exec probe and the settings file kept it off.
pub const PROBE_KEPT_OFF: &str = "probe_kept_off_by_file";


/// Names of the settings that are zero or above their ceiling.
pub fn invalid_settings(settings: &SourceSettings) -> Vec<&'static str> {
    [
        ("poll_millis", settings.poll_millis == 0 || settings.poll_millis > MAX_POLL_MILLIS),
        (
            "max_line_bytes",
            settings.max_line_bytes == 0 || settings.max_line_bytes > MAX_LINE_BYTES_CEILING,
        ),
        (
            "max_spool_bytes",
            settings.max_spool_bytes == 0 || settings.max_spool_bytes > MAX_SPOOL_BYTES_CEILING,
        ),
        (
            "max_lines_per_poll",
            settings.max_lines_per_poll == 0 || settings.max_lines_per_poll > MAX_LINES_PER_POLL_CEILING,
        ),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// Names of the sensor settings that are zero (the restart cap may be zero) or above their ceiling.
pub fn invalid_sensor_settings(settings: &SensorSettings) -> Vec<&'static str> {
    [
        (
            "window_seconds",
            settings.window_seconds == 0 || settings.window_seconds > MAX_SENSOR_WINDOW_SECONDS,
        ),
        (
            "interval_seconds",
            settings.interval_seconds == 0 || settings.interval_seconds > MAX_SENSOR_INTERVAL_SECONDS,
        ),
        ("max_restarts_per_hour", settings.max_restarts_per_hour > MAX_RESTARTS_PER_HOUR_CEILING),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// Names of the update settings out of range: an interval under its minimum or above its ceiling, a zero deadline or one above its ceiling.
pub fn invalid_update_settings(settings: &UpdateSettings) -> Vec<&'static str> {
    [
        (
            "updates.interval_seconds",
            !(MIN_UPDATE_INTERVAL_SECONDS..=MAX_UPDATE_INTERVAL_SECONDS).contains(&settings.interval_seconds),
        ),
        (
            "updates.deadline_seconds",
            settings.deadline_seconds == 0 || settings.deadline_seconds > MAX_UPDATE_DEADLINE_SECONDS,
        ),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// Names of the package settings out of range: an interval or a deadline outside its range.
pub fn invalid_packages_settings(settings: &PackagesSettings) -> Vec<&'static str> {
    [
        (
            "packages.interval_seconds",
            !(MIN_PACKAGES_INTERVAL_SECONDS..=MAX_PACKAGES_INTERVAL_SECONDS).contains(&settings.interval_seconds),
        ),
        (
            "packages.deadline_seconds",
            !(MIN_PACKAGES_DEADLINE_SECONDS..=MAX_PACKAGES_DEADLINE_SECONDS).contains(&settings.deadline_seconds),
        ),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// Names of the journal settings out of range: an interval, a deadline or an entry count outside its range.
pub fn invalid_journal_settings(settings: &JournalSettings) -> Vec<&'static str> {
    [
        (
            "journal.interval_seconds",
            !(MIN_JOURNAL_INTERVAL_SECONDS..=MAX_JOURNAL_INTERVAL_SECONDS).contains(&settings.interval_seconds),
        ),
        (
            "journal.deadline_seconds",
            !(MIN_JOURNAL_DEADLINE_SECONDS..=MAX_JOURNAL_DEADLINE_SECONDS).contains(&settings.deadline_seconds),
        ),
        (
            "journal.max_entries_per_round",
            !(MIN_JOURNAL_ENTRIES_PER_ROUND..=MAX_JOURNAL_ENTRIES_PER_ROUND).contains(&settings.max_entries_per_round),
        ),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// Names of the Suricata settings out of range: a path that is not absolute or holds `..`, an interval or a line count outside its range.
pub fn invalid_suricata_settings(settings: &SuricataSettings) -> Vec<&'static str> {
    [
        (
            "suricata.eve_path",
            !settings.eve_path.is_absolute() || settings.eve_path.components().any(|part| part == Component::ParentDir),
        ),
        (
            "suricata.interval_seconds",
            !(MIN_SURICATA_INTERVAL_SECONDS..=MAX_SURICATA_INTERVAL_SECONDS).contains(&settings.interval_seconds),
        ),
        (
            "suricata.max_events_per_round",
            !(MIN_SURICATA_EVENTS_PER_ROUND..=MAX_SURICATA_EVENTS_PER_ROUND).contains(&settings.max_events_per_round),
        ),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// Names of the remote address settings out of range: the rules of the Suricata source under their own names, and a higher bound for the lines.
pub fn invalid_remote_settings(settings: &RemoteSettings) -> Vec<&'static str> {
    let names = [
        ("suricata.eve_path", "remote_addresses.eve_path"),
        ("suricata.interval_seconds", "remote_addresses.interval_seconds"),
    ];
    let invalid = invalid_suricata_settings(&SuricataSettings::from(settings));
    let lines = !(MIN_SURICATA_EVENTS_PER_ROUND..=MAX_REMOTE_LINES_PER_ROUND).contains(&settings.max_events_per_round);
    names
        .into_iter()
        .filter(|(rule, _)| invalid.contains(rule))
        .map(|(_, name)| name)
        .chain(lines.then_some("remote_addresses.max_events_per_round"))
        .collect()
}


/// Names of the antivirus settings out of range: a socket path that is not absolute and canonical, a size, a deadline, an interval or an age outside its range.
pub fn invalid_clamav_settings(settings: &ClamavSettings) -> Vec<&'static str> {
    [
        ("clamav.socket", check_trusted_path(&settings.socket).is_err()),
        (
            "clamav.max_scan_bytes",
            !(MIN_CLAMAV_SCAN_BYTES..=CLAMD_MAX_SCAN_BYTES).contains(&settings.max_scan_bytes),
        ),
        (
            "clamav.deadline_seconds",
            !(MIN_CLAMAV_DEADLINE_SECONDS..=MAX_CLAMAV_DEADLINE_SECONDS).contains(&settings.deadline_seconds),
        ),
        (
            "clamav.state_interval_seconds",
            !(MIN_CLAMAV_STATE_INTERVAL_SECONDS..=MAX_CLAMAV_STATE_INTERVAL_SECONDS).contains(&settings.state_interval_seconds),
        ),
        (
            "clamav.stale_after_hours",
            !(MIN_CLAMAV_STALE_HOURS..=MAX_CLAMAV_STALE_HOURS).contains(&settings.stale_after_hours),
        ),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// A list whose key is there must be written: a key left empty or `null` would read as no list at all.
pub fn written_list<'de, Source: Deserializer<'de>>(source: Source) -> Result<Vec<String>, Source::Error> {
    Option::<Vec<String>>::deserialize(source)?.ok_or_else(|| Source::Error::custom(EMPTY_LIST))
}


/// Names of the Docker log settings out of range: a directory that is not absolute or holds `..`, an interval, a line count or a follower count outside its range, too many or malformed excluded ids or names.
pub fn invalid_docker_logs_settings(settings: &DockerLogsSettings) -> Vec<&'static str> {
    [
        (
            "docker_logs.containers_dir",
            !settings.containers_dir.is_absolute() || settings.containers_dir.components().any(|part| part == Component::ParentDir),
        ),
        (
            "docker_logs.interval_seconds",
            !(MIN_DOCKER_INTERVAL_SECONDS..=MAX_DOCKER_INTERVAL_SECONDS).contains(&settings.interval_seconds),
        ),
        (
            "docker_logs.max_events_per_round",
            !(MIN_DOCKER_EVENTS_PER_ROUND..=MAX_DOCKER_EVENTS_PER_ROUND).contains(&settings.max_events_per_round),
        ),
        (
            "docker_logs.max_files",
            !(MIN_DOCKER_FILES..=MAX_DOCKER_FILES).contains(&settings.max_files),
        ),
        (
            "docker_logs.exclude_ids",
            settings.exclude_ids.len() > MAX_DOCKER_EXCLUDE_IDS || !settings.exclude_ids.iter().all(|id| is_container_id(id)),
        ),
        (
            "docker_logs.exclude_names",
            settings.exclude_names.len() > MAX_DOCKER_EXCLUDE_NAMES || !settings.exclude_names.iter().all(|name| is_docker_name(name)),
        ),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// Names of the metric settings out of range: an interval outside its range, too many mounts, or a mount that is not an absolute path.
pub fn invalid_metrics_settings(settings: &MetricsSettings) -> Vec<&'static str> {
    [
        (
            "metrics.interval_seconds",
            !(MIN_METRICS_INTERVAL_SECONDS..=MAX_METRICS_INTERVAL_SECONDS).contains(&settings.interval_seconds),
        ),
        ("metrics.mounts", settings.mounts.len() > MAX_MOUNTS),
        ("metrics.mounts.path", settings.mounts.iter().any(|mount| !mount.is_absolute())),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// Names of the exec probe settings out of range: more decoys than the kernel map holds refuses the whole snapshot, so the running set is kept.
pub fn invalid_exec_probe_settings(settings: &ExecProbeSettings) -> Vec<&'static str> {
    [("exec_probe.decoys", settings.decoys.len() > MAX_DECOYS)]
        .into_iter()
        .filter_map(|(name, invalid)| invalid.then_some(name))
        .collect()
}


/// Names of the osquery settings out of range: a zero deadline or one above its ceiling, a memory limit outside its range.
pub fn invalid_osquery_settings(settings: &OsquerySettings) -> Vec<&'static str> {
    [
        (
            "osquery.max_memory_bytes",
            !(MIN_OSQUERY_MEMORY_BYTES..=MAX_OSQUERY_MEMORY_BYTES).contains(&settings.max_memory_bytes),
        ),
        (
            "osquery.max_temp_bytes",
            !(MIN_OSQUERY_TEMP_BYTES..=MAX_OSQUERY_TEMP_BYTES).contains(&settings.max_temp_bytes),
        ),
        (
            "osquery.max_temp_total_bytes",
            !(MIN_OSQUERY_TEMP_TOTAL_BYTES..=MAX_OSQUERY_TEMP_TOTAL_BYTES).contains(&settings.max_temp_total_bytes)
                || settings.max_temp_total_bytes > settings.max_memory_bytes / TEMP_TOTAL_MEMORY_DIVISOR,
        ),
        (
            "osquery.deadline_seconds",
            settings.deadline_seconds == 0 || settings.deadline_seconds > MAX_OSQUERY_DEADLINE_SECONDS,
        ),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


/// An address no peer can have: unspecified, loopback, multicast or the IPv4 broadcast, an IPv4-mapped IPv6 form judged as the IPv4 address.
pub fn unusable_address(address: &IpAddr) -> bool {
    let canonical = address.to_canonical();
    canonical.is_unspecified() || canonical.is_loopback() || canonical.is_multicast() || matches!(canonical, IpAddr::V4(v4) if v4.is_broadcast())
}


/// True for an IPv6 address in an IPv4-embedding or translation range: the ruleset would render an `ip6` rule no IPv4 packet matches, so it is refused.
pub fn embedded_address(address: &IpAddr) -> bool {
    ipv4_embedding(address)
}


/// Names of the isolation settings that are out of range: too many endpoints or resolvers, a zero port, an unusable or IPv4-embedding address.
pub fn invalid_isolation_settings(file: &LinuxFile) -> Vec<&'static str> {
    [
        ("isolation.endpoints", file.isolation.endpoints.len() > MAX_ENDPOINTS),
        ("isolation.ports", file.isolation.endpoints.iter().any(|endpoint| endpoint.port == 0)),
        ("isolation.dns", file.isolation.dns.len() > MAX_DNS_RESOLVERS),
        (
            "isolation.endpoints.address",
            file.isolation.endpoints.iter().any(|endpoint| unusable_address(&endpoint.address)),
        ),
        ("isolation.dns.address", file.isolation.dns.iter().any(unusable_address)),
        (
            "isolation.endpoints.embedded",
            file.isolation.endpoints.iter().any(|endpoint| embedded_address(&endpoint.address)),
        ),
        ("isolation.dns.embedded", file.isolation.dns.iter().any(embedded_address)),
    ]
    .into_iter()
    .filter_map(|(name, invalid)| invalid.then_some(name))
    .collect()
}


pub fn validate_settings(settings: &SourceSettings) -> Result<(), SourceError> {
    let invalid = invalid_settings(settings);
    if invalid.is_empty() {
        Ok(())
    } else {
        Err(SourceError::Settings(invalid.join(", ")))
    }
}


pub fn validate_file(file: &LinuxFile) -> Result<(), SourceError> {
    validate_settings(&file.settings)?;
    let units = invalid_watched_units(file);
    let invalid: Vec<&str> = invalid_sensor_settings(&file.sensor)
        .into_iter()
        .chain(invalid_isolation_settings(file))
        .chain(invalid_update_settings(&file.updates))
        .chain(invalid_packages_settings(&file.packages))
        .chain(invalid_journal_settings(&file.journal))
        .chain(invalid_suricata_settings(&file.suricata))
        .chain(invalid_remote_settings(&file.remote_addresses))
        .chain(invalid_clamav_settings(&file.clamav))
        .chain(invalid_docker_logs_settings(&file.docker_logs))
        .chain(invalid_osquery_settings(&file.osquery))
        .chain(invalid_metrics_settings(&file.metrics))
        .chain(invalid_exec_probe_settings(&file.exec_probe))
        .chain(units.iter().map(String::as_str))
        .collect();
    if invalid.is_empty() {
        Ok(())
    } else {
        Err(SourceError::Settings(invalid.join(", ")))
    }
}


/// The word of the settings file for a scope of the journal.
pub fn scope_word(scope: JournalScope) -> &'static str {
    match scope {
        JournalScope::All => "all",
        JournalScope::System => "system",
    }
}


/// One entry per setting, so a reload's diff and audit entry show which bound changed; the paths of the file are not part of it.
pub fn settings_state(file: &LinuxFile) -> ConfigState {
    let settings = &file.settings;
    [
        ("poll_millis", settings.poll_millis),
        ("max_line_bytes", settings.max_line_bytes),
        ("max_spool_bytes", settings.max_spool_bytes),
        ("max_lines_per_poll", settings.max_lines_per_poll),
    ]
    .into_iter()
    .chain([
        ("sensor_window_seconds", file.sensor.window_seconds),
        ("sensor_interval_seconds", file.sensor.interval_seconds),
        ("sensor_max_restarts_per_hour", file.sensor.max_restarts_per_hour),
        ("updates_interval_seconds", file.updates.interval_seconds),
        ("updates_deadline_seconds", file.updates.deadline_seconds),
        ("packages_interval_seconds", file.packages.interval_seconds),
        ("packages_deadline_seconds", file.packages.deadline_seconds),
        ("journal_interval_seconds", file.journal.interval_seconds),
        ("journal_deadline_seconds", file.journal.deadline_seconds),
        ("journal_max_entries_per_round", file.journal.max_entries_per_round),
        ("suricata_interval_seconds", file.suricata.interval_seconds),
        ("suricata_max_events_per_round", file.suricata.max_events_per_round),
        ("remote_addresses_interval_seconds", file.remote_addresses.interval_seconds),
        ("remote_addresses_max_events_per_round", file.remote_addresses.max_events_per_round),
        ("clamav_max_scan_bytes", file.clamav.max_scan_bytes),
        ("clamav_deadline_seconds", file.clamav.deadline_seconds),
        ("clamav_state_interval_seconds", file.clamav.state_interval_seconds),
        ("clamav_stale_after_hours", file.clamav.stale_after_hours),
        ("docker_logs_interval_seconds", file.docker_logs.interval_seconds),
        ("docker_logs_max_events_per_round", file.docker_logs.max_events_per_round),
        ("docker_logs_max_files", file.docker_logs.max_files),
        ("metrics_interval_seconds", file.metrics.interval_seconds),
        ("osquery_deadline_seconds", file.osquery.deadline_seconds),
        ("osquery_max_memory_bytes", file.osquery.max_memory_bytes),
        ("osquery_max_temp_bytes", file.osquery.max_temp_bytes),
        ("osquery_max_temp_total_bytes", file.osquery.max_temp_total_bytes),
    ])
    .map(|(name, value)| (format!("{SETTINGS_SECTION}.{name}"), value.to_string()))
    .chain([(format!("{SETTINGS_SECTION}.updates_manager"), format!("{:?}", file.updates.manager))])
    .chain([(format!("{SETTINGS_SECTION}.dedup"), settings.dedup.to_string())])
    .chain([(format!("{SETTINGS_SECTION}.packages_enabled"), file.packages.enabled.to_string())])
    .chain([(format!("{SETTINGS_SECTION}.journal_enabled"), file.journal.enabled.to_string())])
    .chain([(format!("{SETTINGS_SECTION}.journal_scope"), scope_word(file.journal.scope).to_owned())])
    .chain([(format!("{SETTINGS_SECTION}.suricata_enabled"), file.suricata.enabled.to_string())])
    .chain([(
        format!("{SETTINGS_SECTION}.suricata_eve_path"),
        file.suricata.eve_path.display().to_string(),
    )])
    .chain([(
        format!("{SETTINGS_SECTION}.remote_addresses_enabled"),
        file.remote_addresses.enabled.to_string(),
    )])
    .chain([(
        format!("{SETTINGS_SECTION}.remote_addresses_eve_path"),
        file.remote_addresses.eve_path.display().to_string(),
    )])
    .chain([(format!("{SETTINGS_SECTION}.suricata_unit"), file.suricata.unit.clone())])
    .chain([(format!("{SETTINGS_SECTION}.watched_units"), file.watched_units.join(","))])
    .chain([(format!("{SETTINGS_SECTION}.disks_enabled"), file.disks.enabled.to_string())])
    .chain([(format!("{SETTINGS_SECTION}.clamav_enabled"), file.clamav.enabled.to_string())])
    .chain([(format!("{SETTINGS_SECTION}.clamav_socket"), file.clamav.socket.display().to_string())])
    .chain([(format!("{SETTINGS_SECTION}.docker_logs_enabled"), file.docker_logs.enabled.to_string())])
    .chain([(
        format!("{SETTINGS_SECTION}.docker_logs_containers_dir"),
        file.docker_logs.containers_dir.display().to_string(),
    )])
    .chain([(
        format!("{SETTINGS_SECTION}.docker_logs_exclude_ids"),
        file.docker_logs.exclude_ids.join(","),
    )])
    .chain([(
        format!("{SETTINGS_SECTION}.docker_logs_exclude_names"),
        file.docker_logs.exclude_names.len().to_string(),
    )])
    .chain([(
        format!("{SETTINGS_SECTION}.docker_logs_exclude_names_sha256"),
        format!("{:x}", Sha256::digest(file.docker_logs.exclude_names.join("\n"))),
    )])
    .chain([(format!("{SETTINGS_SECTION}.exec_probe_enabled"), file.exec_probe.enabled.to_string())])
    .chain([(format!("{SETTINGS_SECTION}.{PROBE_KEPT_OFF}"), file.probe_kept_off_by_file.to_string())])
    .chain([(format!("{SETTINGS_SECTION}.exec_probe_decoys"), file.exec_probe.decoys.len().to_string())])
    .chain([(format!("{SETTINGS_SECTION}.metrics_mounts"), format!("{:?}", file.metrics.mounts))])
    .chain([(format!("{SETTINGS_SECTION}.metrics_all_disks"), file.metrics.all_disks.to_string())])
    .chain([(
        format!("{SETTINGS_SECTION}.policy_sha256"),
        file.policy_sha256.clone().unwrap_or_else(|| ABSENT_DIGEST.to_owned()),
    )])
    .chain(fim_state(file))
    .collect()
}


/// The FIM entries of the state: the role and the digests of the table and `planted.tsv`, so a changed file is a change of the state; none without a `fim` section.
pub fn fim_state(file: &LinuxFile) -> Vec<(String, String)> {
    file.settings
        .fim
        .iter()
        .flat_map(|plan| {
            [
                ("fim_role", plan.role.clone()),
                ("fim_table_sha256", plan.table_sha256.clone()),
                ("fim_planted_sha256", plan.planted_sha256.clone()),
            ]
        })
        .map(|(name, value)| (format!("{SETTINGS_SECTION}.{name}"), value))
        .collect()
}


pub fn settings_loader(path: PathBuf) -> Box<LoaderFn<LinuxFile>> {
    let started = AtomicBool::new(false);
    Box::new(move || load_with_policy(&path, read_trusted_capped, !started.swap(true, Ordering::SeqCst)))
}


pub fn settings_subscriber(
    shared: SharedSource,
    sensor: SharedSensor,
    updates: SharedUpdates,
    osquery: SharedOsquery,
    metrics: SharedMetrics,
    exec_probe: SharedExecProbe,
    packages: SharedPackages,
) -> Subscriber<LinuxFile> {
    Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(|candidate| validate_file(candidate).map_err(BoxError::from)),
        apply: Box::new(move |applied| {
            shared.store(Arc::new(applied.settings.clone()));
            sensor.store(Arc::new(applied.sensor.clone()));
            updates.store(Arc::new(applied.updates.clone()));
            osquery.store(Arc::new(applied.osquery.clone()));
            metrics.store(Arc::new(applied.metrics.clone()));
            exec_probe.store(Arc::new(applied.exec_probe.clone()));
            packages.store(Arc::new(applied.packages.clone()));
        }),
    }
}


/// The first load must be valid; later reloads are validated, audited and swapped atomically, an invalid file keeps the old settings.
pub fn open_settings_engine(path: PathBuf, audit: Box<SharedAuditFn>, context: ReloadContext) -> Result<SettingsEngine, SourceError> {
    let engine = open_engine(settings_loader(path), settings_state, Vec::new(), audit, context)?;
    let first = current_config(&engine);
    validate_file(&first)?;
    first.policy_refused.iter().for_each(|word| audit_policy_refused(&engine, word));
    if first.probe_kept_off_by_file {
        tracing::info!("policy overlay: {PROBE_KEPT_OFF}");
    }
    let shared: SharedSource = Arc::new(ArcSwap::from_pointee(first.settings.clone()));
    let sensor: SharedSensor = Arc::new(ArcSwap::from_pointee(first.sensor.clone()));
    let updates: SharedUpdates = Arc::new(ArcSwap::from_pointee(first.updates.clone()));
    let osquery: SharedOsquery = Arc::new(ArcSwap::from_pointee(first.osquery.clone()));
    let metrics: SharedMetrics = Arc::new(ArcSwap::from_pointee(first.metrics.clone()));
    let exec_probe: SharedExecProbe = Arc::new(ArcSwap::from_pointee(first.exec_probe.clone()));
    let packages: SharedPackages = Arc::new(ArcSwap::from_pointee(first.packages.clone()));
    let subscribed = ReloadEngine {
        subscribers: vec![settings_subscriber(
            Arc::clone(&shared),
            Arc::clone(&sensor),
            Arc::clone(&updates),
            Arc::clone(&osquery),
            Arc::clone(&metrics),
            Arc::clone(&exec_probe),
            Arc::clone(&packages),
        )],
        ..engine
    };
    Ok((subscribed, shared, sensor, updates, osquery, metrics, exec_probe, packages))
}


/// Keeps the shared journal settings current: the first value is the loaded file's, a valid reload swaps it, an invalid one was already refused by the main subscriber.
pub fn add_journal_subscriber(engine: &mut ReloadEngine<LinuxFile>) -> SharedJournal {
    let shared: SharedJournal = Arc::new(ArcSwap::from_pointee(current_config(engine).journal.clone()));
    let applied = Arc::clone(&shared);
    engine.subscribers.push(Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |file| applied.store(Arc::new(file.journal.clone()))),
    });
    shared
}


/// Keeps the shared Suricata settings current, like the journal's: the main subscriber has already refused an invalid reload.
pub fn add_suricata_subscriber(engine: &mut ReloadEngine<LinuxFile>) -> SharedSuricata {
    let shared: SharedSuricata = Arc::new(ArcSwap::from_pointee(current_config(engine).suricata.clone()));
    let applied = Arc::clone(&shared);
    engine.subscribers.push(Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |file| applied.store(Arc::new(file.suricata.clone()))),
    });
    shared
}


/// Keeps the list of the units to look at current; the main subscriber has already refused an invalid reload.
pub fn add_units_subscriber(engine: &mut ReloadEngine<LinuxFile>) -> SharedUnits {
    let shared: SharedUnits = Arc::new(ArcSwap::from_pointee(units_of(&current_config(engine))));
    let applied = Arc::clone(&shared);
    engine.subscribers.push(Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |file| applied.store(Arc::new(units_of(file)))),
    });
    shared
}


/// Keeps the shared remote address settings current, like the Suricata ones.
pub fn add_remote_subscriber(engine: &mut ReloadEngine<LinuxFile>) -> SharedRemote {
    let shared: SharedRemote = Arc::new(ArcSwap::from_pointee(current_config(engine).remote_addresses.clone()));
    let applied = Arc::clone(&shared);
    engine.subscribers.push(Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |file| applied.store(Arc::new(file.remote_addresses.clone()))),
    });
    shared
}


/// Keeps the shared antivirus settings current, like the Suricata ones.
pub fn add_clamav_subscriber(engine: &mut ReloadEngine<LinuxFile>) -> SharedClamav {
    let shared: SharedClamav = Arc::new(ArcSwap::from_pointee(current_config(engine).clamav.clone()));
    let applied = Arc::clone(&shared);
    engine.subscribers.push(Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |file| applied.store(Arc::new(file.clamav.clone()))),
    });
    shared
}


/// Keeps the shared Docker log settings current, like the Suricata ones.
pub fn add_docker_subscriber(engine: &mut ReloadEngine<LinuxFile>) -> SharedDocker {
    let shared: SharedDocker = Arc::new(ArcSwap::from_pointee(current_config(engine).docker_logs.clone()));
    let applied = Arc::clone(&shared);
    engine.subscribers.push(Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |file| applied.store(Arc::new(file.docker_logs.clone()))),
    });
    shared
}


/// Keeps the switch of the health of the disks current.
pub fn add_disks_subscriber(engine: &mut ReloadEngine<LinuxFile>) -> SharedDisks {
    let shared: SharedDisks = Arc::new(ArcSwap::from_pointee(current_config(engine).disks));
    let applied = Arc::clone(&shared);
    engine.subscribers.push(Subscriber {
        section: SETTINGS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |file| applied.store(Arc::new(file.disks))),
    });
    shared
}


/// Audits the refusal of the overlay at start with its closed word; a failed audit is logged.
pub fn audit_policy_refused(engine: &ReloadEngine<LinuxFile>, word: &str) {
    let entry = reload_entry(
        &engine.context,
        Outcome::Denied,
        [
            ("result", "refused".to_owned()),
            ("reason", format!("policy overlay refused at start: {word}")),
        ],
    );
    if let Err(error) = (engine.audit)(entry) {
        tracing::error!(%error, "cannot audit the refused policy overlay");
    }
}
