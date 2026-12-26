#![cfg(unix)]
use crate::fake_store;
use crate::site;
use crate::types;
use core_pg::scope::tenant_scope;
use fake_store::{executor, FakeStore};
use site::{settings_text, write_site, Site, TENANT, VULNERABLE};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::tempdir;
use tokio::sync::watch::channel;
use tracing::Dispatch;
use types::TestResult;
use vuln_match::error::{SourceError, SourceSettingError};
use vuln_match::model::Package;
use vuln_match::service::{
    effective_source, gaps_text, load_settings, log_round, note_gap, refresh, scan_round, settings_state, source_path, validate_max_age, Inputs,
    InventorySource, Loaded, RoundReport, ServiceSettings, MICROS_PER_SECOND,
};
use vuln_match::source::{DeviceScan, Gap, Scan, DEFAULT_MAX_AGE_SECONDS, MAX_MAX_AGE_SECONDS, MIN_MAX_AGE_SECONDS};
use vuln_match::types::{GapCounts, StopProbe};


const NOW: u64 = 1_700_000_000_000_000;


const READER_NAME: &str = "reader.yaml";


const LEFT_OUT: u64 = 2;


const ANONYMOUS: u64 = 4;


const TWO: usize = 2;


const ROUND_SECONDS: u64 = 10;


fn vulnerable() -> Vec<Package> {
    vec![
        Package {
            ecosystem: "Debian:12".to_owned(),
            name: "curl".to_owned(),
            version: "7.88.1-10".to_owned(),
        },
        Package {
            ecosystem: "Debian:12".to_owned(),
            name: "bash".to_owned(),
            version: "5.2".to_owned(),
        },
    ]
}


fn upgraded() -> Vec<Package> {
    vec![Package {
        ecosystem: "Debian:12".to_owned(),
        name: "curl".to_owned(),
        version: "7.88.1-11".to_owned(),
    }]
}


fn device(agent: &str, newest_gap: Option<Gap>, inventory: Result<Vec<Package>, Gap>) -> DeviceScan {
    DeviceScan {
        agent: agent.to_owned(),
        system: None,
        newest_gap,
        inventory,
    }
}


fn clickhouse_settings(dir: &Path) -> Result<(Site, ServiceSettings), Box<dyn std::error::Error>> {
    let site = write_site(dir, 1, "ca")?;
    let settings = ServiceSettings {
        inventory_source: Some(InventorySource::ClickHouse(dir.join(READER_NAME))),
        inventory_max_age_seconds: MIN_MAX_AGE_SECONDS,
        ..load_settings(&site.settings)?
    };
    Ok((site, settings))
}


fn loaded_of(settings: &ServiceSettings) -> Result<Loaded, Box<dyn std::error::Error>> {
    let (loaded, degraded) = refresh(Loaded::default(), settings);
    assert_eq!(degraded, 0);
    Ok(loaded)
}


#[derive(Debug, Clone, PartialEq)]
struct Called {
    file: PathBuf,
    tenant: String,
    now_secs: i64,
    max_age: i64,
}


struct Seen {
    calls: Mutex<Vec<Called>>,
}


fn reader(file: PathBuf, tenant: String, now_secs: i64, max_age: i64, _stop: StopProbe) -> Result<Scan, SourceError> {
    let mut calls = OpenOptions::new()
        .create(true)
        .append(true)
        .open(file.with_extension("calls"))
        .map_err(|_error| SourceError::Setup)?;
    writeln!(calls, "{tenant} {now_secs} {max_age}").map_err(|_error| SourceError::Setup)?;
    let outcome = fs::read_to_string(file.with_extension("outcome")).map_err(|_error| SourceError::Setup)?;
    match outcome.as_str() {
        "mixed" => Ok(mixed_scan()),
        "limit" => Err(SourceError::SummaryScanLimit),
        _ => Err(SourceError::Setup),
    }
}


fn key_of(settings: &ServiceSettings) -> PathBuf {
    match &settings.inventory_source {
        Some(InventorySource::ClickHouse(file)) => file.clone(),
        _ => settings.audit_file.with_file_name("unused-reader.yaml"),
    }
}


fn calls_of(key: &Path, text: &str) -> Result<Vec<Called>, Box<dyn std::error::Error>> {
    text.lines()
        .map(|line| {
            let mut fields = line.split(' ');
            let tenant = fields.next().ok_or("no tenant")?.to_owned();
            let now_secs = fields.next().ok_or("no clock")?.parse()?;
            let max_age = fields.next().ok_or("no age")?.parse()?;
            Ok(Called {
                file: key.to_path_buf(),
                tenant,
                now_secs,
                max_age,
            })
        })
        .collect()
}


fn text_or_empty(path: &Path) -> Result<String, std::io::Error> {
    fs::read_to_string(path).or_else(|error| {
        if error.kind() == ErrorKind::NotFound {
            Ok(String::new())
        } else {
            Err(error)
        }
    })
}


async fn round_with(
    store: &FakeStore,
    settings: &ServiceSettings,
    outcome: Result<Scan, SourceError>,
    seen: &Seen,
    now: u64,
    stopped_first: bool,
) -> Result<RoundReport, Box<dyn std::error::Error>> {
    let key = key_of(settings);
    let name = match outcome {
        Ok(_scan) => "mixed",
        Err(SourceError::SummaryScanLimit) => "limit",
        Err(_other) => "setup",
    };
    fs::write(key.with_extension("outcome"), name)?;
    fs::write(key.with_extension("calls"), "")?;
    let loaded = loaded_of(settings)?;
    let inputs = Inputs {
        settings,
        read_source: reader,
        pulse: &|| (),
    };
    let (sender, stop) = channel(false);
    sender.send_replace(stopped_first);
    let exec = executor(store);
    let (report, _kept) = scan_round(&exec, &exec, &tenant_scope(TENANT)?, &inputs, loaded, now, &stop).await;
    let text = text_or_empty(&key.with_extension("calls"))?;
    seen.calls.lock().map_err(|_poisoned| "poisoned")?.extend(calls_of(&key, &text)?);
    Ok(report)
}


fn mixed_scan() -> Scan {
    Scan {
        devices: vec![
            device("dev-a", Some(Gap::Truncated), Ok(vulnerable())),
            device("dev-b", None, Err(Gap::Stale)),
            device("dev-c", None, Err(Gap::Stale)),
            device("dev-d", None, Ok(upgraded())),
        ],
        left_out: LEFT_OUT,
        first_left_out: Some("dev-z".to_owned()),
        anonymous: ANONYMOUS,
    }
}


#[tokio::test]
async fn a_clickhouse_round_scans_its_devices_and_names_every_gap() -> TestResult {
    let dir = tempdir()?;
    let (_site, settings) = clickhouse_settings(dir.path())?;
    let store = FakeStore::default();
    let seen = Seen {
        calls: Mutex::new(Vec::new()),
    };
    let report = round_with(&store, &settings, Ok(mixed_scan()), &seen, NOW, false).await?;
    assert_eq!(
        seen.calls.lock().map_err(|_poisoned| "poisoned")?.clone(),
        vec![Called {
            file: dir.path().join(READER_NAME),
            tenant: TENANT.to_owned(),
            now_secs: (NOW / MICROS_PER_SECOND) as i64,
            max_age: MIN_MAX_AGE_SECONDS
        }]
    );
    assert_eq!((report.scanned, report.findings, report.alerts), (TWO, 1, 1));
    assert_eq!(
        (report.left_out, report.first_left_out.as_deref(), report.anonymous),
        (LEFT_OUT, Some("dev-z"), ANONYMOUS)
    );
    assert!(!report.skipped && !report.stopped);
    assert_eq!(report.gaps.get("newest_truncated"), Some(&(1, "dev-a".to_owned())));
    assert_eq!(report.gaps.get("stale"), Some(&(TWO, "dev-b".to_owned())));
    let open = store.open.lock().map_err(|_poisoned| "poisoned")?;
    assert_eq!(open.get("dev-a").map(|keys| keys.len()), Some(1));
    assert_eq!(open.get("dev-d").map(|keys| keys.len()), Some(0));
    assert!(!open.contains_key("dev-b") && !open.contains_key("dev-c"));
    assert_eq!(store.tenants.lock().map_err(|_poisoned| "poisoned")?.iter().collect::<Vec<_>>(), [TENANT]);
    log_round(&report, 0);
    Ok(())
}


#[tokio::test]
async fn a_source_that_fails_scans_nothing_and_resolves_nothing() -> TestResult {
    let dir = tempdir()?;
    let (_site, settings) = clickhouse_settings(dir.path())?;
    let store = FakeStore::default();
    let seen = Seen {
        calls: Mutex::new(Vec::new()),
    };
    let report = round_with(&store, &settings, Err(SourceError::SummaryScanLimit), &seen, NOW, false).await?;
    assert!(report.skipped);
    assert_eq!(report.unhealthy, Some(vuln_match::heartbeat::INVENTORY_UNREADABLE));
    assert_eq!(report.scanned, 0);
    assert!(store.scans.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    let unset = round_with(&store, &settings, Ok(mixed_scan()), &seen, 0, false).await?;
    assert!(unset.skipped);
    assert_eq!(seen.calls.lock().map_err(|_poisoned| "poisoned")?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_stop_leaves_the_devices_unreached() -> TestResult {
    let dir = tempdir()?;
    let (_site, settings) = clickhouse_settings(dir.path())?;
    let store = FakeStore::default();
    let seen = Seen {
        calls: Mutex::new(Vec::new()),
    };
    let report = round_with(&store, &settings, Ok(mixed_scan()), &seen, NOW, true).await?;
    assert!(report.stopped);
    assert_eq!(report.scanned, 0);
    assert!(report.gaps.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_directory_source_never_calls_the_reader() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    fs::write(site.inventory.join("web-1.json"), VULNERABLE)?;
    let settings = load_settings(&site.settings)?;
    let store = FakeStore::default();
    let seen = Seen {
        calls: Mutex::new(Vec::new()),
    };
    let report = round_with(&store, &settings, Err(SourceError::Setup), &seen, NOW, false).await?;
    assert_eq!(report.scanned, 1);
    assert!(seen.calls.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    assert_eq!(effective_source(&settings), InventorySource::Dir(site.inventory.clone()));
    Ok(())
}


fn settings_with(site: &Site, extra: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let path = site.settings.with_file_name("extra.yaml");
    fs::write(&path, format!("{}{extra}", settings_text(site, &site_sha(site)?, ROUND_SECONDS)))?;
    Ok(path)
}


fn site_sha(site: &Site) -> Result<String, Box<dyn std::error::Error>> {
    Ok(site::sha_of(&fs::read(&site.archive)?))
}


#[test]
fn the_source_and_the_age_are_live_settings_checked_at_load() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    let plain = load_settings(&site.settings)?;
    assert_eq!(
        (plain.inventory_source.clone(), plain.inventory_max_age_seconds),
        (None, DEFAULT_MAX_AGE_SECONDS)
    );
    let clickhouse = load_settings(&settings_with(
        &site,
        "inventory_source: \"clickhouse:/etc/r.yaml\"\ninventory_max_age_seconds: 7200\n",
    )?)?;
    assert_eq!(effective_source(&clickhouse), InventorySource::ClickHouse(PathBuf::from("/etc/r.yaml")));
    assert_eq!(clickhouse.inventory_max_age_seconds, MIN_MAX_AGE_SECONDS);
    let dir_source = load_settings(&settings_with(&site, "inventory_source: \"dir:/srv/inv\"\n")?)?;
    assert_eq!(source_path(&effective_source(&dir_source)), Path::new("/srv/inv"));
    let state = |settings: &ServiceSettings| settings_state(settings);
    assert_ne!(state(&plain), state(&clickhouse));
    assert_ne!(state(&clickhouse).get("inventory_source"), state(&dir_source).get("inventory_source"));
    [
        "inventory_source: \"clickhouse:relative.yaml\"\n",
        "inventory_source: \"ftp:/x\"\n",
        "inventory_source: \"\"\n",
    ]
    .iter()
    .try_for_each(|extra| -> TestResult {
        assert!(load_settings(&settings_with(&site, extra)?).is_err(), "{extra}");
        Ok(())
    })?;
    ["inventory_max_age_seconds: 7199\n", "inventory_max_age_seconds: 7776001\n"]
        .iter()
        .try_for_each(|extra| -> TestResult {
            assert!(load_settings(&settings_with(&site, extra)?).is_err(), "{extra}");
            Ok(())
        })?;
    assert!(validate_max_age(MIN_MAX_AGE_SECONDS).is_ok() && validate_max_age(MAX_MAX_AGE_SECONDS).is_ok());
    Ok(())
}


#[test]
fn the_source_text_has_two_forms_and_an_absolute_path() -> TestResult {
    assert_eq!(
        InventorySource::try_from("dir:/a".to_owned()),
        Ok(InventorySource::Dir(PathBuf::from("/a")))
    );
    assert_eq!(
        InventorySource::try_from("clickhouse:/b".to_owned()),
        Ok(InventorySource::ClickHouse(PathBuf::from("/b")))
    );
    assert_eq!(InventorySource::try_from("dir:a".to_owned()), Err(SourceSettingError::Relative));
    assert_eq!(InventorySource::try_from("clickhouse:".to_owned()), Err(SourceSettingError::Relative));
    assert_eq!(InventorySource::try_from("/a".to_owned()), Err(SourceSettingError::Form));
    assert!(SourceSettingError::Form.to_string().contains("clickhouse:"));
    Ok(())
}


#[test]
fn gaps_are_counted_per_reason_and_printed_bounded() -> TestResult {
    let mut gaps = GapCounts::new();
    assert_eq!(gaps_text(&gaps), "none");
    note_gap(&mut gaps, "stale", "dev-b");
    note_gap(&mut gaps, "stale", "dev-c");
    note_gap(&mut gaps, "bad_agent_id", "\u{1b}[31m-x");
    assert_eq!(gaps.get("stale"), Some(&(TWO, "dev-b".to_owned())));
    assert_eq!(gaps_text(&gaps), "bad_agent_id=1 first=\"?[31m-x\",stale=2 first=\"dev-b\"");
    let only_gaps = RoundReport {
        gaps,
        ..RoundReport::default()
    };
    log_round(&only_gaps, 0);
    Ok(())
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


#[derive(Clone, Default)]
pub struct Capture {
    bytes: Arc<Mutex<Vec<u8>>>,
}


impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let mut bytes = self.bytes.lock().map_err(|_poisoned| std::io::Error::other("poisoned"))?;
        bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


pub fn round_log(report: &RoundReport) -> Result<String, Box<dyn std::error::Error>> {
    captured(&|| log_round(report, 0))
}


pub fn captured(run: &dyn Fn()) -> Result<String, Box<dyn std::error::Error>> {
    let (capture, dispatch) = capturing();
    tracing::dispatcher::with_default(&dispatch, run);
    text_of(&capture)
}


pub fn capturing() -> (Capture, Dispatch) {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish());
    (capture, dispatch)
}


pub fn text_of(capture: &Capture) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = capture.bytes.lock().map_err(|_poisoned| "poisoned")?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}


#[test]
fn a_device_gap_alone_makes_the_round_incomplete_and_is_named() -> TestResult {
    let mut gaps = GapCounts::new();
    note_gap(&mut gaps, "stale", "dev-b");
    let only_gap = RoundReport {
        gaps,
        ..RoundReport::default()
    };
    let text = round_log(&only_gap)?;
    assert!(text.contains("round incomplete"), "{text}");
    assert!(text.contains("device_gaps=stale=1 first=\"dev-b\""), "{text}");
    let clean = round_log(&RoundReport::default())?;
    assert!(clean.contains("round complete") && !clean.contains("round incomplete"), "{clean}");
    Ok(())
}
