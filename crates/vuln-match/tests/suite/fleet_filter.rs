#![cfg(unix)]
use crate::fake_store::{executor, FakeStore};
use crate::fleet::fleet_of;
use crate::loaded::{built_from_of, first_feed, names_of, records_of};
use crate::site::{build_archive, settings_text, sha_of, write_site, Site, OPEN, RECORD, ROUND_SECONDS, TENANT, VULNERABLE};
use crate::types::TestResult;
use core_pg::scope::tenant_scope;
use std::fs;
use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::tempdir;
use tokio::sync::watch::{channel, Receiver};
use tracing::dispatcher::{with_default, Dispatch};
use vuln_match::error::{FeedError, SourceError};
use vuln_match::feed::{default_limits, idle_probe, load_feed_reader};
use vuln_match::fleet::{add_name, add_packages, fleet_selected, has_uncovered_package, is_covered, restrict_to_fleet};
use vuln_match::heartbeat::{health_of, Health, INVENTORY_UNREADABLE};
use vuln_match::limits::MAX_FLEET_NAMES;
use vuln_match::model::{FeedSettings, FleetNames, OsvRecord, Package};
use vuln_match::osv::parse_record;
use vuln_match::service::names_of_devices;
use vuln_match::service::{
    feed_key, feed_settings_of, load_osv, load_settings, needs_reload, nothing_usable, refresh, reload_osv, scan_round, ArchiveSet, FeedSource,
    Inputs, LoadError, Loaded, RoundReport, ServiceSettings, PACKAGE_NOT_IN_FEED,
};
use vuln_match::source::{DeviceScan, Scan};
use vuln_match::types::StopProbe;


const NOW: u64 = 1_700_000_000_000_000;


const CURL: &str = r#"[{"ecosystem":"Debian:12","name":"curl","version":"7.88.1-10"}]"#;


const ZLIB: &str = r#"[{"ecosystem":"Debian:12","name":"zlib","version":"1"}]"#;


const ZLIB_RECORD: &str = r#"{"id":"DSA-2","affected":[{"package":{"ecosystem":"Debian:12","name":"zlib"},"versions":["1"]}]}"#;


const BIG_FILES: usize = 3;


const BIG_PACKAGES: usize = 50_000;


const TWO: usize = 2;


const SHA_CHARS: usize = 64;


const CURL_RECORD_ITEMS: u64 = 5;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


#[derive(Clone, Default)]
struct Capture {
    bytes: Arc<Mutex<Vec<u8>>>,
}


impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.bytes
            .lock()
            .map_err(|_poisoned| std::io::Error::other("poisoned"))?
            .extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn capturing() -> (Capture, Dispatch) {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish());
    (capture, dispatch)
}


fn text_of(capture: &Capture) -> String {
    String::from_utf8_lossy(&capture.bytes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)).into_owned()
}


fn package(ecosystem: &str, name: &str) -> Package {
    Package {
        ecosystem: ecosystem.to_owned(),
        name: name.to_owned(),
        version: "1".to_owned(),
    }
}


fn open_settings(bytes: &[u8]) -> FeedSettings {
    FeedSettings {
        sha256: sha_of(bytes),
        prefix_licences: [(String::new(), OPEN.to_owned())].into(),
        allowed_licences: vec![OPEN.to_owned()],
        ecosystems: Vec::new(),
    }
}


fn names_in(record: &OsvRecord) -> Vec<(String, String)> {
    record
        .affected
        .iter()
        .map(|entry| (entry.package.ecosystem.clone(), entry.package.name.clone()))
        .collect()
}


fn pair(ecosystem: &str, name: &str) -> (String, String) {
    (ecosystem.to_owned(), name.to_owned())
}


#[test]
fn only_the_records_of_the_fleet_are_kept_and_the_rest_is_counted() -> TestResult {
    let bytes = build_archive(&[("a.json", RECORD), ("b.json", ZLIB_RECORD)])?;
    let report = load_feed_reader(
        bytes.as_slice(),
        &open_settings(&bytes),
        &default_limits(),
        &fleet_of(&[("Debian:12", "curl")]),
    )?;
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.records.first().map(|loaded| loaded.record.id.as_str()), Some("DSA-1"));
    assert_eq!((report.dropped_by_fleet, report.fleet_names, report.dropped_by_ecosystem), (1, 1, 0));
    assert_eq!(report.retained_items, CURL_RECORD_ITEMS);
    Ok(())
}


#[test]
fn an_empty_fleet_keeps_nothing_and_counts_every_record() -> TestResult {
    let bytes = build_archive(&[("a.json", RECORD), ("b.json", ZLIB_RECORD)])?;
    let report = load_feed_reader(bytes.as_slice(), &open_settings(&bytes), &default_limits(), &FleetNames::default())?;
    assert!(report.records.is_empty());
    assert_eq!((report.dropped_by_fleet, report.fleet_names, report.retained_items), (TWO, 0, 0));
    Ok(())
}


#[test]
fn an_entry_is_kept_by_the_matchers_rule_and_by_nothing_else() -> TestResult {
    let record = concat!(
        r#"{"id":"DSA-3","affected":["#,
        r#"{"package":{"ecosystem":"Debian","name":"curl"}},"#,
        r#"{"package":{"ecosystem":"Debian:11","name":"curl"}},"#,
        r#"{"package":{"ecosystem":"Debian:12","name":"curl"}},"#,
        r#"{"package":{"ecosystem":"Debian:12","name":"zlib"}},"#,
        r#"{"package":{"ecosystem":"Ubuntu","name":"curl"}},"#,
        r#"{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"curl"}}"#,
        r#"]}"#
    );
    let bytes = build_archive(&[("a.json", record)])?;
    let report = load_feed_reader(
        bytes.as_slice(),
        &open_settings(&bytes),
        &default_limits(),
        &fleet_of(&[("Debian:12", "curl")]),
    )?;
    let kept: Vec<_> = report.records.iter().flat_map(|loaded| names_in(&loaded.record)).collect();
    assert_eq!(kept, [pair("Debian", "curl"), pair("Debian:12", "curl")]);
    Ok(())
}


#[test]
fn the_bare_family_of_a_release_less_package_and_of_a_ubuntu_pair_is_kept() -> TestResult {
    let parsed = parse_record(
        r#"{"id":"U-1","affected":[{"package":{"ecosystem":"Ubuntu","name":"curl"}},{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"curl"}},{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"curl"}}]}"#,
    )?;
    let kept = restrict_to_fleet(parsed, &fleet_of(&[("Ubuntu:22.04:LTS", "curl")])).ok_or("dropped")?;
    assert_eq!(names_in(&kept), [pair("Ubuntu", "curl"), pair("Ubuntu:22.04:LTS", "curl")]);
    let none = parse_record(r#"{"id":"U-2","affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"zlib"}}]}"#)?;
    assert!(restrict_to_fleet(none, &fleet_of(&[("Ubuntu:22.04:LTS", "curl")])).is_none());
    let release_less = fleet_of(&[("Debian", "curl")]);
    assert!(fleet_selected(&release_less, "Debian", "curl"));
    assert!(!fleet_selected(&release_less, "Debian:12", "curl"));
    Ok(())
}


#[test]
fn a_pair_is_added_once_and_the_cap_is_counted_while_inserting() -> TestResult {
    let mut names = FleetNames::default();
    assert!(add_name(&mut names, "Debian:12", "curl", TWO));
    assert!(add_name(&mut names, "Debian:12", "curl", TWO));
    assert!(add_name(&mut names, "Debian:11", "curl", TWO));
    assert_eq!(names.pairs, TWO);
    assert!(!add_name(&mut names, "Debian:12", "zlib", TWO));
    assert!(add_name(&mut names, "Debian:11", "curl", TWO));
    assert_eq!((names.pairs, names.exact.len()), (TWO, 1));
    assert_eq!(names.bare.get("curl").map(|bases| bases.len()), Some(1));
    Ok(())
}


#[test]
fn packages_of_an_unknown_family_are_not_names_and_a_full_set_reports_it() -> TestResult {
    let mut names = FleetNames::default();
    let packages = [
        package("Gentoo", "left-pad"),
        package("PyPI", "requests"),
        package("Debian:12", "curl"),
        package("Debian:12", "zlib"),
    ];
    assert!(add_packages(&mut names, &packages, TWO));
    assert_eq!(names.pairs, TWO);
    let mut small = FleetNames::default();
    assert!(!add_packages(&mut small, &packages, 1));
    assert_eq!(small.pairs, 1);
    Ok(())
}


#[test]
fn a_set_is_covered_when_every_pair_is_held_and_a_package_is_uncovered_when_one_is_not() -> TestResult {
    let held = fleet_of(&[("Debian:12", "curl"), ("Debian:12", "bash")]);
    assert!(is_covered(&fleet_of(&[("Debian:12", "curl")]), &held));
    assert!(is_covered(&FleetNames::default(), &held));
    assert!(!is_covered(&fleet_of(&[("Debian:11", "curl")]), &held));
    assert!(!is_covered(&fleet_of(&[("Debian:12", "zlib")]), &held));
    assert!(!is_covered(&held, &fleet_of(&[("Debian:12", "curl")])));
    assert!(!has_uncovered_package(
        &held,
        &[package("Debian:12", "curl"), package("PyPI", "requests")]
    ));
    assert!(has_uncovered_package(
        &held,
        &[package("Debian:12", "curl"), package("Debian:12", "zlib")]
    ));
    assert!(has_uncovered_package(&held, &[package("Debian:11", "curl")]));
    Ok(())
}


#[test]
fn a_fleet_over_the_cap_reports_it_while_every_package_is_tried() -> TestResult {
    let packages: Vec<Package> = (0..BIG_PACKAGES).map(|index| package("Debian:12", &format!("pkg-{index}"))).collect();
    let device = |name: &str| DeviceScan {
        agent: name.to_owned(),
        system: None,
        newest_gap: None,
        inventory: Ok(packages
            .iter()
            .map(|each| Package {
                name: format!("{name}-{}", each.name),
                ..each.clone()
            })
            .collect()),
    };
    let scan = Scan {
        devices: vec![device("a"), device("b"), device("c")],
        left_out: 0,
        first_left_out: None,
        anonymous: 0,
    };
    let (names, fitted) = names_of_devices(&scan);
    assert!(!fitted);
    assert_eq!(names.pairs, MAX_FLEET_NAMES);
    Ok(())
}


#[test]
fn nothing_is_usable_when_the_archive_was_empty_or_the_licences_refused_what_the_fleet_runs() -> TestResult {
    assert!(nothing_usable(0, 0, 0));
    assert!(nothing_usable(0, 1, 0));
    assert!(nothing_usable(0, 1, TWO));
    assert!(!nothing_usable(0, 0, 1));
    assert!(!nothing_usable(1, 0, 0));
    assert!(!nothing_usable(1, 1, 1));
    Ok(())
}


struct Fixture {
    site: Site,
    good: Vec<u8>,
    _dir: tempfile::TempDir,
}


fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    let good = fs::read(&site.archive)?;
    Ok(Fixture { site, good, _dir: dir })
}


fn inventory(fixture: &Fixture, files: &[(&str, &str)]) -> TestResult {
    fs::remove_dir_all(&fixture.site.inventory)?;
    fs::create_dir_all(&fixture.site.inventory)?;
    files
        .iter()
        .try_for_each(|(name, text)| fs::write(fixture.site.inventory.join(format!("{name}.json")), text))?;
    Ok(())
}


fn garble(fixture: &Fixture) -> TestResult {
    fs::write(&fixture.site.archive, b"not the pinned archive")?;
    Ok(())
}


fn no_reader(_file: std::path::PathBuf, _tenant: String, _now: i64, _max_age: i64, _stop: StopProbe) -> Result<Scan, SourceError> {
    Err(SourceError::Setup)
}


fn settings_of(fixture: &Fixture) -> Result<ServiceSettings, Box<dyn std::error::Error>> {
    Ok(load_settings(&fixture.site.settings)?)
}


fn rewritten(fixture: &Fixture, from: &str, to: &str) -> Result<ServiceSettings, Box<dyn std::error::Error>> {
    let base = fs::read_to_string(&fixture.site.settings)?;
    assert!(base.contains(from), "{from}");
    fs::write(&fixture.site.settings, base.replace(from, to))?;
    let settings = settings_of(fixture)?;
    fs::write(&fixture.site.settings, base)?;
    Ok(settings)
}


async fn round_with(
    store: &FakeStore,
    settings: &ServiceSettings,
    previous: Loaded,
    stop: &Receiver<bool>,
) -> Result<(RoundReport, Loaded), Box<dyn std::error::Error>> {
    let exec = executor(store);
    let inputs = Inputs {
        settings,
        read_source: no_reader,
        pulse: &|| (),
    };
    Ok(scan_round(&exec, &exec, &tenant_scope(TENANT)?, &inputs, previous, NOW, stop).await)
}


async fn round(store: &FakeStore, settings: &ServiceSettings, previous: Loaded) -> Result<(RoundReport, Loaded), Box<dyn std::error::Error>> {
    let (_sender, stop) = channel(false);
    round_with(store, settings, previous, &stop).await
}


fn start(settings: &ServiceSettings) -> Result<Loaded, Box<dyn std::error::Error>> {
    let (loaded, failed) = refresh(Loaded::default(), settings);
    assert_eq!(failed, 0);
    Ok(loaded)
}


fn open_findings(store: &FakeStore, asset: &str) -> Result<Option<usize>, Box<dyn std::error::Error>> {
    Ok(store.open.lock().map_err(|_poisoned| "poisoned")?.get(asset).map(|keys| keys.len()))
}


#[tokio::test]
async fn a_first_round_reads_the_inventory_then_loads_only_its_names() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", VULNERABLE)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (report, loaded) = round(&store, &settings, start(&settings)?).await?;
    assert_eq!((report.scanned, report.osv_failed, report.findings), (1, 0, 1));
    assert_eq!(names_of(&loaded), fleet_of(&[("Debian:12", "curl"), ("Debian:12", "bash")]));
    assert_eq!(built_from_of(&loaded), Some(feed_key(first_feed(&settings)?)));
    assert!(!loaded.osv_failed);
    assert_eq!(open_findings(&store, "web-1")?, Some(1));
    Ok(())
}


#[tokio::test]
async fn an_unchanged_archive_setting_and_fleet_are_not_loaded_again() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", VULNERABLE)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    garble(&fixture)?;
    let (second, kept) = round(&store, &settings, loaded.clone()).await?;
    assert_eq!((second.osv_failed, second.scanned), (0, 1));
    assert!(!kept.osv_failed);
    assert_eq!(records_of(&kept), records_of(&loaded));
    Ok(())
}


#[tokio::test]
async fn a_pair_the_loaded_records_lack_loads_again_and_a_removed_package_does_not() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", CURL)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    assert_eq!(names_of(&loaded), fleet_of(&[("Debian:12", "curl")]));
    inventory(&fixture, &[("web-1", VULNERABLE)])?;
    let (grown, widened) = round(&store, &settings, loaded).await?;
    assert_eq!((grown.osv_failed, grown.scanned), (0, 1));
    assert_eq!(names_of(&widened), fleet_of(&[("Debian:12", "curl"), ("Debian:12", "bash")]));
    garble(&fixture)?;
    inventory(&fixture, &[("web-1", CURL)])?;
    let (shrunk, kept) = round(&store, &settings, widened.clone()).await?;
    assert_eq!((shrunk.osv_failed, shrunk.scanned), (0, 1));
    assert_eq!(names_of(&kept), names_of(&widened));
    Ok(())
}


#[tokio::test]
async fn a_change_of_the_licence_or_any_feed_setting_loads_again() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", CURL)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    garble(&fixture)?;
    let variants = [
        rewritten(&fixture, "allowed_licences: [CC0-1.0]", "allowed_licences: [CC0-1.0, CC-BY-4.0]")?,
        rewritten(&fixture, "\"DSA-\": CC0-1.0", "\"DSA-\": CC0-1.0\n      \"DSB-\": CC0-1.0")?,
        rewritten(
            &fixture,
            "allowed_licences: [CC0-1.0]",
            "allowed_licences: [CC0-1.0]\n    ecosystems: [Debian:12]",
        )?,
        rewritten(&fixture, &sha_of(&fixture.good), &"0".repeat(SHA_CHARS))?,
    ];
    for changed in &variants {
        assert_ne!(feed_key(first_feed(changed)?), feed_key(first_feed(&settings)?));
        let (report, kept) = round(&store, changed, loaded.clone()).await?;
        assert_eq!(report.osv_failed, 1, "{:?}", changed.feed);
        assert!(kept.osv_failed);
        assert_eq!(built_from_of(&kept), built_from_of(&loaded));
    }
    Ok(())
}


#[tokio::test]
async fn a_change_of_the_archive_path_loads_again_from_the_new_path() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", CURL)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    garble(&fixture)?;
    let moved = fixture.site.archive.with_file_name("moved.zip");
    fs::write(&moved, &fixture.good)?;
    let changed = rewritten(&fixture, &fixture.site.archive.display().to_string(), &moved.display().to_string())?;
    let (report, kept) = round(&store, &changed, loaded).await?;
    assert_eq!((report.osv_failed, report.scanned), (0, 1));
    assert_eq!(built_from_of(&kept), Some(feed_key(first_feed(&changed)?)));
    Ok(())
}


#[test]
fn the_reload_rule_names_each_of_its_causes() -> TestResult {
    let fixture = fixture()?;
    let settings = settings_of(&fixture)?;
    let source = first_feed(&settings)?;
    let fleet = fleet_of(&[("Debian:12", "curl")]);
    let set = ArchiveSet {
        archive: source.osv_archive.clone(),
        records: Vec::new(),
        selection: Vec::new(),
        names: fleet.clone(),
        built_from: feed_key(source),
        bytes: 0,
        items: 0,
        failed: false,
    };
    assert!(!needs_reload(Some(&set), source, &fleet));
    assert!(!needs_reload(Some(&set), source, &FleetNames::default()));
    assert!(needs_reload(None, source, &fleet));
    assert!(needs_reload(Some(&ArchiveSet { failed: true, ..set.clone() }), source, &fleet));
    assert!(needs_reload(Some(&set), source, &fleet_of(&[("Debian:12", "bash")])));
    let other = FeedSource {
        osv_archive: source.osv_archive.with_extension("other"),
        ..source.clone()
    };
    assert!(needs_reload(Some(&set), &other, &fleet));
    Ok(())
}


#[tokio::test]
async fn a_failed_load_is_retried_every_round_and_a_device_with_a_new_package_is_a_gap_meanwhile() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", CURL)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    assert_eq!(open_findings(&store, "web-1")?, Some(1));
    inventory(&fixture, &[("web-1", ZLIB)])?;
    garble(&fixture)?;
    let (failed, kept) = round(&store, &settings, loaded).await?;
    assert_eq!(failed.osv_failed, 1);
    assert_eq!(failed.scanned, 0);
    assert_eq!(failed.gaps.get(PACKAGE_NOT_IN_FEED), Some(&(1, "web-1".to_owned())));
    assert_eq!(open_findings(&store, "web-1")?, Some(1));
    let (again, still) = round(&store, &settings, kept).await?;
    assert_eq!(again.osv_failed, 1);
    assert_eq!(again.gaps.get(PACKAGE_NOT_IN_FEED), Some(&(1, "web-1".to_owned())));
    fs::write(&fixture.site.archive, &fixture.good)?;
    let (healed, loaded_again) = round(&store, &settings, still).await?;
    assert_eq!((healed.osv_failed, healed.scanned), (0, 1));
    assert!(healed.gaps.is_empty());
    assert!(!loaded_again.osv_failed);
    assert_eq!(open_findings(&store, "web-1")?, Some(0));
    Ok(())
}


#[tokio::test]
async fn an_empty_fleet_loads_an_empty_set_and_is_healthy() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (report, loaded) = round(&store, &settings, start(&settings)?).await?;
    assert_eq!((report.osv_failed, report.scanned, report.skipped), (0, 0, false));
    assert_eq!(health_of(&report), Health::Healthy);
    assert_eq!(records_of(&loaded).as_ref().map(Vec::len), Some(0));
    assert_eq!(names_of(&loaded).pairs, 0);
    Ok(())
}


#[tokio::test]
async fn an_empty_archive_is_refused_even_for_an_empty_fleet() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[])?;
    let empty = build_archive(&[])?;
    fs::write(&fixture.site.archive, &empty)?;
    fs::write(&fixture.site.settings, settings_text(&fixture.site, &sha_of(&empty), ROUND_SECONDS))?;
    let settings = settings_of(&fixture)?;
    let outcome = load_osv(first_feed(&settings)?, &idle_probe(), &FleetNames::default(), &default_limits());
    assert!(matches!(outcome, Err(LoadError::Empty { feed: "osv" })), "{outcome:?}");
    let (report, loaded) = round(&FakeStore::default(), &settings, start(&settings)?).await?;
    assert_eq!(report.osv_failed, 1);
    assert!(records_of(&loaded).is_none());
    Ok(())
}


#[tokio::test]
async fn the_records_the_licences_refuse_to_the_fleet_are_a_refused_load_not_an_empty_set() -> TestResult {
    let fixture = fixture()?;
    let both = build_archive(&[("a.json", RECORD), ("b.json", ZLIB_RECORD)])?;
    fs::write(&fixture.site.archive, &both)?;
    let sha = sha_of(&both);
    fs::write(&fixture.site.settings, settings_text(&fixture.site, &sha, ROUND_SECONDS))?;
    let base = fs::read_to_string(&fixture.site.settings)?;
    fs::write(
        &fixture.site.settings,
        base.replace("    prefix_licences:\n      \"DSA-\": CC0-1.0\n", ""),
    )?;
    let unlicensed = settings_of(&fixture)?;
    let outcome = load_osv(
        first_feed(&unlicensed)?,
        &idle_probe(),
        &fleet_of(&[("Debian:12", "curl")]),
        &default_limits(),
    );
    assert!(matches!(outcome, Err(LoadError::Empty { feed: "osv" })), "{outcome:?}");
    let unrelated = load_osv(
        first_feed(&unlicensed)?,
        &idle_probe(),
        &fleet_of(&[("Debian:12", "bash")]),
        &default_limits(),
    )?;
    assert!(unrelated.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failed_inventory_read_changes_nothing_and_loads_nothing() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", CURL)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    garble(&fixture)?;
    fs::remove_dir_all(&fixture.site.inventory)?;
    let (report, kept) = round(&store, &settings, loaded.clone()).await?;
    assert_eq!(report.unhealthy, Some(INVENTORY_UNREADABLE));
    assert_eq!(report.osv_failed, 0);
    assert_eq!(
        (names_of(&kept).clone(), built_from_of(&kept).clone(), kept.osv_failed),
        (names_of(&loaded), built_from_of(&loaded), false)
    );
    assert_eq!(records_of(&kept), records_of(&loaded));
    Ok(())
}


#[tokio::test]
async fn a_stop_in_the_middle_of_the_inventory_read_changes_nothing_and_loads_nothing() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", CURL)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    inventory(&fixture, &[("web-1", ZLIB), ("web-2", ZLIB)])?;
    garble(&fixture)?;
    let (sender, stop) = channel(false);
    sender.send_replace(true);
    let (report, kept) = round_with(&store, &settings, loaded.clone(), &stop).await?;
    assert!(report.stopped && report.skipped);
    assert_eq!((report.osv_failed, report.scanned), (0, 0));
    assert_eq!((names_of(&kept), kept.osv_failed), (names_of(&loaded), false));
    Ok(())
}


#[tokio::test]
async fn a_fleet_over_the_cap_loads_nothing_keeps_the_loaded_set_and_gaps_its_uncovered_devices() -> TestResult {
    let fixture = fixture()?;
    let big_text = |file: usize| -> String {
        let entries: Vec<String> = (0..BIG_PACKAGES)
            .map(|index| format!(r#"{{"ecosystem":"Debian:12","name":"pkg-{file}-{index}","version":"1"}}"#))
            .collect();
        format!("[{}]", entries.join(","))
    };
    let big: Vec<(String, String)> = (0..BIG_FILES).map(|file| (format!("big-{file}"), big_text(file))).collect();
    let mut files: Vec<(&str, &str)> = big.iter().map(|(name, text)| (name.as_str(), text.as_str())).collect();
    files.push(("web-1", CURL));
    inventory(&fixture, &[("web-1", CURL)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    garble(&fixture)?;
    inventory(&fixture, &files)?;
    let (capture, dispatch) = capturing();
    let (report, kept) = {
        let _guard = tracing::dispatcher::set_default(&dispatch);
        round(&store, &settings, loaded.clone()).await?
    };
    assert!(report.fleet_over_cap);
    assert_eq!(report.osv_failed, 0);
    assert_eq!(report.gaps.get(PACKAGE_NOT_IN_FEED).map(|(devices, _name)| *devices), Some(BIG_FILES));
    assert_eq!(report.scanned, 1);
    assert_eq!(
        (names_of(&kept), built_from_of(&kept), kept.osv_failed),
        (names_of(&loaded), built_from_of(&loaded), false)
    );
    assert!(text_of(&capture).contains("fleet_names_over_cap"));
    Ok(())
}


#[test]
fn the_load_line_names_the_fleet_counts() -> TestResult {
    let fixture = fixture()?;
    let both = build_archive(&[("a.json", RECORD), ("b.json", ZLIB_RECORD)])?;
    fs::write(&fixture.site.archive, &both)?;
    fs::write(&fixture.site.settings, settings_text(&fixture.site, &sha_of(&both), ROUND_SECONDS))?;
    let settings = settings_of(&fixture)?;
    let (capture, dispatch) = capturing();
    let source = first_feed(&settings)?;
    let loaded = with_default(&dispatch, || {
        load_osv(source, &idle_probe(), &fleet_of(&[("Debian:12", "curl")]), &default_limits())
    })?;
    assert_eq!(loaded.len(), 1);
    let text = text_of(&capture);
    assert!(text.contains("OSV archive read"), "{text}");
    for field in ["kept=1", "dropped_by_fleet=1", "fleet_names=1", "retained_items=5"] {
        assert!(text.contains(field), "{field} in {text}");
    }
    Ok(())
}


#[test]
fn a_digest_mismatch_after_matching_entries_publishes_nothing_and_keeps_the_previous_set() -> TestResult {
    let fixture = fixture()?;
    let settings = settings_of(&fixture)?;
    let fleet = fleet_of(&[("Debian:12", "curl")]);
    let mut tampered = fixture.good.clone();
    tampered.extend_from_slice(b"appended");
    let outcome = load_feed_reader(tampered.as_slice(), &feed_settings_of(first_feed(&settings)?), &default_limits(), &fleet);
    assert!(matches!(outcome, Err(FeedError::ChecksumMismatch { .. })), "{outcome:?}");
    let (previous, failed) = reload_osv(Loaded::default(), &settings, &idle_probe(), &fleet);
    assert_eq!(failed, 0);
    fs::write(&fixture.site.archive, &tampered)?;
    let (kept, failed_again) = reload_osv(previous.clone(), &settings, &idle_probe(), &fleet_of(&[("Debian:12", "bash")]));
    assert_eq!(failed_again, 1);
    assert!(kept.osv_failed);
    assert_eq!(
        (records_of(&kept), names_of(&kept), built_from_of(&kept)),
        (records_of(&previous), names_of(&previous), built_from_of(&previous))
    );
    Ok(())
}


#[tokio::test]
async fn a_failed_load_is_retried_even_when_the_fleet_is_covered_again() -> TestResult {
    let fixture = fixture()?;
    inventory(&fixture, &[("web-1", CURL)])?;
    let settings = settings_of(&fixture)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, start(&settings)?).await?;
    inventory(&fixture, &[("web-1", ZLIB)])?;
    garble(&fixture)?;
    let (failed, kept) = round(&store, &settings, loaded).await?;
    assert_eq!(failed.osv_failed, 1);
    assert!(kept.osv_failed);
    inventory(&fixture, &[("web-1", CURL)])?;
    fs::write(&fixture.site.archive, &fixture.good)?;
    let (retried, healed) = round(&store, &settings, kept).await?;
    assert_eq!((retried.osv_failed, retried.scanned), (0, 1));
    assert!(!healed.osv_failed);
    Ok(())
}
