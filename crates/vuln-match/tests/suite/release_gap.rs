#![cfg(unix)]
use crate::fake_store;
use crate::fleet::fleet_of;
use crate::site;
use crate::types;
use core_pg::scope::tenant_scope;
use fake_store::{executor, FakeStore};
use site::{write_site, Site, OPEN, TENANT, VULNERABLE};
use std::fs;
use tempfile::tempdir;
use tokio::sync::watch::channel;
use types::TestResult;
use vuln_match::feed::idle_probe;
use vuln_match::model::Package;
use vuln_match::service::{
    load_settings, refresh, release_outside_selection, reload_osv, scan_devices, scan_round, Feeds, Inputs, Loaded, RoundReport, ServiceSettings,
    Store, RELEASE_NOT_IN_FEED,
};
use vuln_match::source::{DeviceScan, Gap, Scan};
use vuln_match::types::StopProbe;


const NOW: u64 = 1_700_000_000_000_000;


const DEBIAN_13: &str = r#"[{"ecosystem":"Debian:13","name":"curl","version":"7.88.1-10"}]"#;


const DEBIAN_12_AND_13: &str =
    r#"[{"ecosystem":"Debian:12","name":"curl","version":"7.88.1-10"},{"ecosystem":"Debian:13","name":"curl","version":"7.88.1-10"}]"#;


const PYPI_ONLY: &str = r#"[{"ecosystem":"PyPI","name":"django","version":"1.0"}]"#;


const NPM_ONLY: &str = r#"[{"ecosystem":"npm","name":"left-pad","version":"1.0.0"}]"#;


const BARE_DEBIAN: &str = r#"[{"ecosystem":"Debian","name":"curl","version":"7.88.1-10"}]"#;


fn no_reader(_file: std::path::PathBuf, _tenant: String, _now: i64, _max_age: i64, _stop: StopProbe) -> Result<Scan, vuln_match::error::SourceError> {
    Err(vuln_match::error::SourceError::Setup)
}


fn settings_selecting(site: &Site, names: &str) -> Result<ServiceSettings, Box<dyn std::error::Error>> {
    let base = fs::read_to_string(&site.settings)?;
    let plain = format!("allowed_licences: [{OPEN}]");
    let marker = format!("{plain}\n  ecosystems: ");
    let text = if base.contains(&marker) {
        base
    } else {
        base.replace(&plain, &format!("{marker}[]"))
    };
    let selecting = text
        .lines()
        .map(|line| {
            if line.starts_with("  ecosystems: ") {
                format!("  ecosystems: [{names}]")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&site.settings, selecting)?;
    Ok(load_settings(&site.settings)?)
}


fn loaded_under(settings: &ServiceSettings) -> Result<Loaded, Box<dyn std::error::Error>> {
    let (loaded, degraded) = refresh(Loaded::default(), settings);
    assert_eq!(degraded, 0);
    Ok(loaded)
}


fn loaded_for_devices(settings: &ServiceSettings) -> Result<Loaded, Box<dyn std::error::Error>> {
    let fleet = fleet_of(&[("Debian:12", "curl"), ("Debian:13", "curl")]);
    let (loaded, failed) = reload_osv(loaded_under(settings)?, settings, &idle_probe(), &fleet);
    assert_eq!(failed, 0);
    Ok(loaded)
}


async fn dir_round(store: &FakeStore, settings: &ServiceSettings, loaded: &Loaded) -> Result<RoundReport, Box<dyn std::error::Error>> {
    Ok(dir_round_keeping(store, settings, loaded).await?.0)
}


async fn dir_round_keeping(
    store: &FakeStore,
    settings: &ServiceSettings,
    loaded: &Loaded,
) -> Result<(RoundReport, Loaded), Box<dyn std::error::Error>> {
    let (_sender, stop) = channel(false);
    let exec = executor(store);
    let inputs = Inputs {
        settings,
        read_source: no_reader,
        pulse: &|| (),
    };
    Ok(scan_round(&exec, &exec, &tenant_scope(TENANT)?, &inputs, loaded.clone(), NOW, &stop).await)
}


fn package(ecosystem: &str) -> Package {
    Package {
        ecosystem: ecosystem.to_owned(),
        name: "curl".to_owned(),
        version: "7.88.1-10".to_owned(),
    }
}


fn selection_of(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}


fn scan_count(store: &FakeStore) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(store.scans.lock().map_err(|_poisoned| "poisoned")?.len())
}


fn open_count(store: &FakeStore, asset: &str) -> Result<Option<usize>, Box<dyn std::error::Error>> {
    Ok(store.open.lock().map_err(|_poisoned| "poisoned")?.get(asset).map(|keys| keys.len()))
}


#[tokio::test]
async fn a_directory_device_on_a_release_outside_the_selection_is_a_gap_and_keeps_its_finding() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    fs::write(site.inventory.join("web-1.json"), VULNERABLE)?;
    let store = FakeStore::default();
    let everything = settings_selecting(&site, "")?;
    let first = dir_round(&store, &everything, &loaded_under(&everything)?).await?;
    assert_eq!(first.scanned, 1);
    assert_eq!(open_count(&store, "web-1")?, Some(1));
    fs::write(site.inventory.join("web-1.json"), DEBIAN_13)?;
    let narrowed = settings_selecting(&site, "Debian:12")?;
    let report = dir_round(&store, &narrowed, &loaded_under(&narrowed)?).await?;
    assert_eq!(report.scanned, 0);
    assert_eq!(report.gaps.get(RELEASE_NOT_IN_FEED), Some(&(1, "web-1".to_owned())));
    assert_eq!(scan_count(&store)?, 1);
    assert_eq!(open_count(&store, "web-1")?, Some(1));
    Ok(())
}


#[tokio::test]
async fn a_directory_device_is_scanned_under_an_empty_selection_and_under_both_releases() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    fs::write(site.inventory.join("web-1.json"), DEBIAN_13)?;
    let store = FakeStore::default();
    let everything = settings_selecting(&site, "")?;
    let empty = dir_round(&store, &everything, &loaded_under(&everything)?).await?;
    assert!(empty.gaps.is_empty());
    assert_eq!(empty.scanned, 1);
    let both = settings_selecting(&site, "Debian:12, Debian:13")?;
    let wide = dir_round(&store, &both, &loaded_under(&both)?).await?;
    assert!(wide.gaps.is_empty());
    assert_eq!(wide.scanned, 1);
    assert_eq!(scan_count(&store)?, TWO);
    Ok(())
}


#[tokio::test]
async fn pypi_only_and_bare_debian_devices_are_scanned_under_a_release_selection() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    fs::write(site.inventory.join("web-1.json"), PYPI_ONLY)?;
    fs::write(site.inventory.join("web-2.json"), BARE_DEBIAN)?;
    let store = FakeStore::default();
    let narrowed = settings_selecting(&site, "Debian:12")?;
    let report = dir_round(&store, &narrowed, &loaded_under(&narrowed)?).await?;
    assert!(report.gaps.is_empty());
    assert_eq!(report.scanned, TWO);
    Ok(())
}


#[tokio::test]
async fn a_mixed_release_device_and_other_families_are_gaps_under_a_release_selection() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    fs::write(site.inventory.join("mixed.json"), DEBIAN_12_AND_13)?;
    fs::write(site.inventory.join("node.json"), NPM_ONLY)?;
    let store = FakeStore::default();
    let narrowed = settings_selecting(&site, "Debian:12")?;
    let report = dir_round(&store, &narrowed, &loaded_under(&narrowed)?).await?;
    assert_eq!(report.scanned, 0);
    assert_eq!(report.gaps.get(RELEASE_NOT_IN_FEED), Some(&(TWO, "mixed".to_owned())));
    assert_eq!(scan_count(&store)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_failed_widened_load_keeps_the_selection_that_loaded_the_records() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    fs::write(site.inventory.join("web-1.json"), VULNERABLE)?;
    let store = FakeStore::default();
    let narrow = settings_selecting(&site, "Debian:12")?;
    let (_first, loaded) = dir_round_keeping(&store, &narrow, &loaded_under(&narrow)?).await?;
    assert_eq!(open_count(&store, "web-1")?, Some(1));
    fs::write(site.inventory.join("web-1.json"), DEBIAN_13)?;
    let widened = settings_selecting(&site, "Debian:12, Debian:13")?;
    fs::write(&site.archive, "not an archive")?;
    let (report, kept) = dir_round_keeping(&store, &widened, &loaded).await?;
    assert_eq!(report.osv_failed, 1);
    assert_eq!(kept.selection, ["Debian:12"]);
    assert_eq!(report.gaps.get(RELEASE_NOT_IN_FEED), Some(&(1, "web-1".to_owned())));
    assert_eq!(report.scanned, 0);
    assert_eq!(open_count(&store, "web-1")?, Some(1));
    Ok(())
}


fn device(agent: &str, packages: Vec<Package>) -> DeviceScan {
    DeviceScan {
        agent: agent.to_owned(),
        newest_gap: None,
        inventory: Ok(packages),
    }
}


async fn device_round(store: &FakeStore, loaded: &Loaded, scan: &Scan) -> Result<RoundReport, Box<dyn std::error::Error>> {
    let (_sender, stop) = channel(false);
    let exec = executor(store);
    let scope = tenant_scope(TENANT)?;
    let pulse = || ();
    let store_handles = Store {
        exec: &exec,
        rebuild_exec: &exec,
        scope: &scope,
        pulse: &pulse,
    };
    let records = loaded.records.as_deref().ok_or("no records")?;
    let kev = loaded.kev.as_ref().ok_or("no kev")?;
    let epss = loaded.epss.as_ref().ok_or("no epss")?;
    let feeds = Feeds {
        records,
        selection: &loaded.selection,
        names: &loaded.names,
        kev,
        epss,
    };
    Ok(scan_devices(&store_handles, scan, &feeds, NOW, &stop).await)
}


fn device_scan() -> Scan {
    Scan {
        devices: vec![
            device("dev-12", vec![package("Debian:12")]),
            device("dev-13", vec![package("Debian:13")]),
            DeviceScan {
                agent: "dev-stale".to_owned(),
                newest_gap: None,
                inventory: Err(Gap::Stale),
            },
        ],
        left_out: 0,
        first_left_out: None,
        anonymous: 0,
    }
}


#[tokio::test]
async fn a_clickhouse_device_on_a_release_outside_the_selection_is_a_gap_and_keeps_its_finding() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    let store = FakeStore::default();
    let everything = settings_selecting(&site, "")?;
    let wide = device_round(&store, &loaded_for_devices(&everything)?, &device_scan()).await?;
    assert!(!wide.gaps.contains_key(RELEASE_NOT_IN_FEED));
    assert_eq!(wide.scanned, TWO);
    assert_eq!(open_count(&store, "dev-13")?, Some(0));
    store
        .open
        .lock()
        .map_err(|_poisoned| "poisoned")?
        .insert("dev-13".to_owned(), ["Debian:13/curl/DSA-1".to_owned()].into_iter().collect());
    let narrowed = settings_selecting(&site, "Debian:12")?;
    let report = device_round(&store, &loaded_for_devices(&narrowed)?, &device_scan()).await?;
    assert_eq!(report.scanned, 1);
    assert_eq!(report.gaps.get(RELEASE_NOT_IN_FEED), Some(&(1, "dev-13".to_owned())));
    assert_eq!(report.gaps.get("stale"), Some(&(1, "dev-stale".to_owned())));
    assert_eq!(scan_count(&store)?, TWO + 1);
    assert_eq!(open_count(&store, "dev-13")?, Some(1));
    Ok(())
}


const TWO: usize = 2;


#[test]
fn the_selection_test_names_each_case() -> TestResult {
    let debian_12 = selection_of(&["Debian:12"]);
    let bare = selection_of(&["Debian"]);
    let two = selection_of(&["Debian:12", "Debian:13"]);
    let none = selection_of(&[]);
    let ubuntu = selection_of(&["Ubuntu:22.04"]);
    let cases: Vec<(&[String], &str, bool)> = vec![
        (&debian_12, "Debian:13", true),
        (&debian_12, "Debian:12", false),
        (&debian_12, "Debian", false),
        (&debian_12, "Ubuntu:22.04", true),
        (&debian_12, "npm", true),
        (&debian_12, "crates.io", true),
        (&debian_12, "PyPI", false),
        (&debian_12, "debian:13", false),
        (&debian_12, "Debian:", true),
        (&bare, "Debian:12", true),
        (&bare, "Debian:13", true),
        (&bare, "Debian", false),
        (&two, "Debian:13", false),
        (&two, "Ubuntu", true),
        (&none, "Debian:13", false),
        (&ubuntu, "Debian", true),
    ];
    cases.iter().for_each(|(selection, ecosystem, expected)| {
        assert_eq!(
            release_outside_selection(selection, &[package(ecosystem)]),
            *expected,
            "{selection:?} {ecosystem}"
        );
    });
    Ok(())
}
