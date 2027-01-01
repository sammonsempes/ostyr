#![cfg(unix)]
use crate::fake_store::{executor, FakeStore};
use crate::fleet::fleet_of;
use crate::site::{build_archive, sha_of, write_site, Site, OPEN, RECORD, TENANT, VULNERABLE};
use crate::types::TestResult;
use core_pg::scope::tenant_scope;
use std::fs;
use std::path::Path;
use tempfile::tempdir;
use tokio::sync::watch::channel;
use vuln_match::error::FeedError;
use vuln_match::feed::{default_limits, idle_probe, retained_bytes, retained_items};
use vuln_match::osv::parse_record;
use vuln_match::service::{
    always_due, load_osv, load_settings, refresh, reload_osv, reload_osv_with, remaining_limits, scan_round, selections_overlap, Inputs, LoadError,
    Loaded, RoundReport, ServiceSettings, PACKAGE_NOT_IN_FEED, RELEASE_NOT_IN_FEED,
};
use vuln_match::source::Scan;
use vuln_match::types::StopProbe;


const NOW: u64 = 1_700_000_000_000_000;


const UBUNTU_RECORD: &str = r#"{"id":"USN-1","aliases":["CVE-2024-9999"],"affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.2-0ubuntu1.15"}]}]}]}"#;


const UBUNTU_DEVICE: &str = r#"[{"ecosystem":"Ubuntu:22.04:LTS","name":"openssl","version":"3.0.2-0ubuntu1.10"}]"#;


const UBUNTU_GROWN: &str = r#"[{"ecosystem":"Ubuntu:22.04:LTS","name":"openssl","version":"3.0.2-0ubuntu1.10"},{"ecosystem":"Ubuntu:22.04:LTS","name":"zlib","version":"1"}]"#;


const TWO: usize = 2;


const SHA_CHARS: usize = 64;


const FIRST_ARCHIVE_PREFIX: &str = "DSA-";


struct Pair {
    site: Site,
    ubuntu: std::path::PathBuf,
    debian_sha: String,
    ubuntu_sha: String,
}


fn no_reader(_file: std::path::PathBuf, _tenant: String, _now: i64, _max_age: i64, _stop: StopProbe) -> Result<Scan, vuln_match::error::SourceError> {
    Err(vuln_match::error::SourceError::Setup)
}


fn entry(path: &Path, sha: &str, prefix: &str, ecosystems: &str) -> String {
    format!(
        "  - osv_archive: {}\n    sha256: {sha}\n    prefix_licences:\n      \"{prefix}\": {OPEN}\n    allowed_licences: [{OPEN}]\n    ecosystems: {ecosystems}\n",
        path.display()
    )
}


fn header(site: &Site) -> String {
    format!(
        "tenant: {TENANT}\npg_settings: {}\naudit_file: {}\ninventory_dir: {}\nkev_file: {}\nepss_file: {}\nround_seconds: 10\n",
        site.pg.display(),
        site.audit.display(),
        site.inventory.display(),
        site.kev.display(),
        site.epss.display()
    )
}


fn settings_text(pair: &Pair) -> String {
    format!(
        "{}feeds:\n{}{}",
        header(&pair.site),
        entry(&pair.site.archive, &pair.debian_sha, FIRST_ARCHIVE_PREFIX, "[\"Debian:12\"]"),
        entry(&pair.ubuntu, &pair.ubuntu_sha, "USN-", "[\"Ubuntu:22.04:LTS\"]")
    )
}


fn pair_in(dir: &Path) -> Result<Pair, Box<dyn std::error::Error>> {
    let site = write_site(dir, 1, "ca")?;
    let ubuntu = dir.join("ubuntu.zip");
    let archive = build_archive(&[("USN-1.json", UBUNTU_RECORD)])?;
    fs::write(&ubuntu, &archive)?;
    fs::write(site.inventory.join("deb.json"), VULNERABLE)?;
    fs::write(site.inventory.join("ubu.json"), UBUNTU_DEVICE)?;
    let debian_sha = sha_of(&build_archive(&[("DSA-1.json", RECORD)])?);
    let pair = Pair {
        site,
        ubuntu,
        debian_sha,
        ubuntu_sha: sha_of(&archive),
    };
    fs::write(&pair.site.settings, settings_text(&pair))?;
    Ok(pair)
}


async fn round(store: &FakeStore, settings: &ServiceSettings, previous: Loaded) -> Result<(RoundReport, Loaded), Box<dyn std::error::Error>> {
    let (_sender, stop) = channel(false);
    let exec = executor(store);
    let inputs = Inputs {
        settings,
        read_source: no_reader,
        pulse: &|| (),
    };
    Ok(scan_round(&exec, &exec, &tenant_scope(TENANT)?, &inputs, previous, NOW, &stop).await)
}


fn started(settings: &ServiceSettings) -> Loaded {
    refresh(Loaded::default(), settings).0
}


fn open_count(store: &FakeStore, asset: &str) -> Result<Option<usize>, Box<dyn std::error::Error>> {
    Ok(store.open.lock().map_err(|_poisoned| "poisoned")?.get(asset).map(|keys| keys.len()))
}


fn tamper(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = fs::read(path)?;
    bytes.extend_from_slice(b"appended");
    fs::write(path, bytes)?;
    Ok(())
}


fn text_of(path: &Path, text: &str) -> Result<ServiceSettings, Box<dyn std::error::Error>> {
    fs::write(path, text)?;
    Ok(load_settings(path)?)
}


fn refusal_of(pair: &Pair, text: &str) -> Result<String, Box<dyn std::error::Error>> {
    fs::write(&pair.site.settings, text)?;
    Ok(load_settings(&pair.site.settings)
        .err()
        .map(|error| error.to_string())
        .ok_or("accepted")?)
}


#[tokio::test]
async fn two_archives_load_and_a_debian_and_an_ubuntu_device_both_get_findings() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let settings = load_settings(&pair.site.settings)?;
    let store = FakeStore::default();
    let (report, loaded) = round(&store, &settings, started(&settings)).await?;
    assert_eq!((report.scanned, report.osv_failed, report.findings), (TWO, 0, u64::try_from(TWO)?));
    assert!(report.gaps.is_empty(), "{:?}", report.gaps);
    assert_eq!(loaded.sets.len(), TWO);
    assert_eq!(open_count(&store, "deb")?, Some(1));
    assert_eq!(open_count(&store, "ubu")?, Some(1));
    Ok(())
}


#[tokio::test]
async fn a_wrong_digest_leaves_the_other_archive_loaded_and_keeps_its_own_previous_set() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let settings = load_settings(&pair.site.settings)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, started(&settings)).await?;
    tamper(&pair.ubuntu)?;
    let (kept, failed) = reload_osv(
        loaded.clone(),
        &settings,
        &idle_probe(),
        &fleet_of(&[("Debian:12", "curl"), ("Ubuntu:22.04:LTS", "openssl")]),
    );
    assert_eq!(failed, 1);
    assert!(kept.osv_failed);
    let flags: Vec<bool> = kept.sets.iter().map(|set| set.failed).collect();
    assert_eq!(flags, [false, true]);
    let before: Vec<_> = loaded.sets.iter().map(|set| set.records.clone()).collect();
    let after: Vec<_> = kept.sets.iter().map(|set| set.records.clone()).collect();
    assert_eq!(before, after);
    Ok(())
}


#[tokio::test]
async fn a_failed_archive_gaps_its_own_new_package_and_leaves_the_other_distribution_scanned() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let settings = load_settings(&pair.site.settings)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, started(&settings)).await?;
    fs::write(pair.site.inventory.join("ubu.json"), UBUNTU_GROWN)?;
    tamper(&pair.ubuntu)?;
    let (report, kept) = round(&store, &settings, loaded).await?;
    assert_eq!((report.osv_failed, report.scanned), (1, 1));
    assert_eq!(report.gaps.get(PACKAGE_NOT_IN_FEED), Some(&(1, "ubu".to_owned())));
    assert_eq!(open_count(&store, "ubu")?, Some(1));
    assert_eq!(open_count(&store, "deb")?, Some(1));
    assert_eq!(kept.sets.len(), TWO);
    let (again, _still) = round(&store, &settings, kept).await?;
    assert_eq!(again.osv_failed, 1);
    Ok(())
}


#[tokio::test]
async fn an_archive_that_never_loaded_is_a_named_gap_for_its_devices_and_the_other_is_scanned() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let settings = load_settings(&pair.site.settings)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, started(&settings)).await?;
    assert_eq!(open_count(&store, "ubu")?, Some(1));
    let only_debian = Loaded {
        sets: loaded.sets.iter().take(1).cloned().collect(),
        ..loaded
    };
    tamper(&pair.ubuntu)?;
    let (report, kept) = round(&store, &settings, only_debian).await?;
    assert_eq!((report.osv_failed, report.scanned), (1, 1));
    assert_eq!(report.gaps.get(RELEASE_NOT_IN_FEED), Some(&(1, "ubu".to_owned())));
    assert_eq!(open_count(&store, "ubu")?, Some(1));
    assert_eq!(kept.sets.len(), 1);
    Ok(())
}


#[tokio::test]
async fn changing_one_entry_reloads_that_archive_only() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let settings = load_settings(&pair.site.settings)?;
    let store = FakeStore::default();
    let (_first, loaded) = round(&store, &settings, started(&settings)).await?;
    tamper(&pair.site.archive)?;
    let changed = Pair {
        ubuntu_sha: "0".repeat(SHA_CHARS),
        ..pair
    };
    let moved = text_of(&changed.site.settings, &settings_text(&changed))?;
    let (report, kept) = round(&store, &moved, loaded).await?;
    assert_eq!(report.osv_failed, 1);
    let flags: Vec<bool> = kept.sets.iter().map(|set| set.failed).collect();
    assert_eq!(flags, [false, true]);
    Ok(())
}


#[test]
fn an_entry_left_out_of_the_settings_drops_its_set() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let settings = load_settings(&pair.site.settings)?;
    let fleet = fleet_of(&[("Debian:12", "curl"), ("Ubuntu:22.04:LTS", "openssl")]);
    let (both, failed) = reload_osv(started(&settings), &settings, &idle_probe(), &fleet);
    assert_eq!((failed, both.sets.len()), (0, TWO));
    let single = format!(
        "{}feeds:\n{}",
        header(&pair.site),
        entry(&pair.site.archive, &pair.debian_sha, FIRST_ARCHIVE_PREFIX, "[]")
    );
    let alone = text_of(&pair.site.settings, &single)?;
    let (kept, failed_alone) = reload_osv(both, &alone, &idle_probe(), &fleet);
    assert_eq!((failed_alone, kept.sets.len()), (0, 1));
    Ok(())
}


#[test]
fn the_retained_caps_bind_the_sum_over_all_archives_and_name_the_refused_one() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let settings = load_settings(&pair.site.settings)?;
    let fleet = fleet_of(&[("Debian:12", "curl"), ("Ubuntu:22.04:LTS", "openssl")]);
    let debian = parse_record(RECORD)?;
    let ubuntu = parse_record(UBUNTU_RECORD)?;
    let (bytes, items) = (
        retained_bytes(&debian) + retained_bytes(&ubuntu),
        retained_items(&debian) + retained_items(&ubuntu),
    );
    let by_bytes = vuln_match::model::FeedLimits {
        max_total_bytes: bytes - 1,
        ..default_limits()
    };
    let by_items = vuln_match::model::FeedLimits {
        max_retained_items: items - 1,
        ..default_limits()
    };
    for limits in [by_bytes, by_items] {
        let (loaded, failed) = reload_osv_with(started(&settings), &settings, &idle_probe(), &fleet, &limits, always_due);
        assert_eq!((failed, loaded.sets.len()), (1, 1), "{limits:?}");
        let held: Vec<&_> = loaded.sets.iter().collect();
        let source = settings.feeds.get(1).ok_or("no second entry")?;
        let remaining = remaining_limits(&limits, &held);
        let refused = load_osv(source, &idle_probe(), &fleet, &remaining);
        assert!(
            matches!(
                refused,
                Err(LoadError::Osv(FeedError::TotalTooLarge { .. } | FeedError::TooManyRetained { .. }))
            ),
            "{refused:?}"
        );
    }
    let (both, none_failed) = reload_osv(started(&settings), &settings, &idle_probe(), &fleet);
    assert_eq!((none_failed, both.sets.len()), (0, TWO));
    assert_eq!(both.sets.iter().map(|set| set.bytes).sum::<u64>(), bytes);
    Ok(())
}


#[test]
fn the_feed_entries_are_validated_as_one_list() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let head = header(&pair.site);
    let (debian, ubuntu) = (&pair.site.archive, &pair.ubuntu);
    let two = |first: &str, second: &str| {
        format!(
            "{head}feeds:\n{}{}",
            entry(debian, &pair.debian_sha, FIRST_ARCHIVE_PREFIX, first),
            entry(ubuntu, &pair.ubuntu_sha, "USN-", second)
        )
    };
    let refused = [
        two("[\"Debian:12\"]", "[\"Debian:12\"]"),
        two("[\"Debian\"]", "[\"Debian:12\"]"),
        two("[\"Debian:12\"]", "[\"Debian\"]"),
        two("[]", "[\"Ubuntu:22.04:LTS\"]"),
        two("[\"Debian:12\"]", "[\"-x\"]"),
        format!("{head}feeds: []\n"),
        head.clone(),
        format!(
            "{head}feeds:\n{}",
            entry(Path::new("relative.zip"), &pair.debian_sha, FIRST_ARCHIVE_PREFIX, "[]")
        ),
        format!(
            "{head}feeds:\n{}{}",
            entry(debian, &pair.debian_sha, FIRST_ARCHIVE_PREFIX, "[\"Debian:12\"]"),
            entry(debian, &pair.debian_sha, "USN-", "[\"Ubuntu:22.04:LTS\"]")
        ),
    ];
    refused.iter().try_for_each(|text| -> TestResult {
        let reason = refusal_of(&pair, text)?;
        assert!(reason.contains("feeds"), "{reason}");
        Ok(())
    })?;
    let many: String = (0..=vuln_match::limits::MAX_FEEDS)
        .map(|index| {
            entry(
                &dir.path().join(format!("{index}.zip")),
                &pair.debian_sha,
                "DSA-",
                &format!("[\"Debian:{index}\"]"),
            )
        })
        .collect();
    assert!(refusal_of(&pair, &format!("{head}feeds:\n{many}"))?.contains("feeds"));
    let accepted = text_of(&pair.site.settings, &two("[\"Debian:12\"]", "[\"Ubuntu:22.04:LTS\"]"))?;
    assert_eq!(accepted.feeds.len(), TWO);
    assert!(selections_overlap(&["Debian:12".to_owned()], &["Debian:12".to_owned()]));
    assert!(!selections_overlap(
        &["Debian:12".to_owned()],
        &["Debian:13".to_owned(), "Ubuntu:22.04".to_owned()]
    ));
    let named = |names: &[&str]| -> Vec<String> { names.iter().map(|name| (*name).to_owned()).collect() };
    assert!(!selections_overlap(&named(&["Debian"]), &named(&["Ubuntu:22.04:LTS"])));
    assert!(!selections_overlap(&named(&["Debian:12"]), &named(&["Ubuntu"])));
    assert!(!selections_overlap(&named(&["Debian"]), &named(&["Ubuntu"])));
    Ok(())
}


#[test]
fn the_single_archive_form_is_refused_with_its_migration() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let head = header(&pair.site);
    let old = format!(
        "{head}osv_archive: {}\nfeed:\n  sha256: {}\n  allowed_licences: [{OPEN}]\n",
        pair.site.archive.display(),
        pair.debian_sha
    );
    let reason = refusal_of(&pair, &old)?;
    assert!(reason.contains("replaced by `feeds:`"), "{reason}");
    let feed_only = format!(
        "{head}feeds:\n{}feed:\n  sha256: {}\n",
        entry(&pair.site.archive, &pair.debian_sha, "DSA-", "[]"),
        pair.debian_sha
    );
    assert!(refusal_of(&pair, &feed_only)?.contains("replaced by `feeds:`"));
    Ok(())
}


#[test]
fn the_heartbeat_file_is_kept_off_every_archive() -> TestResult {
    let dir = tempdir()?;
    let pair = pair_in(dir.path())?;
    let base = settings_text(&pair);
    [&pair.site.archive, &pair.ubuntu].iter().try_for_each(|archive| -> TestResult {
        let reason = refusal_of(&pair, &format!("{base}heartbeat_file: {}\n", archive.display()))?;
        assert!(reason.contains("heartbeat_file"), "{reason}");
        Ok(())
    })?;
    let elsewhere = tempdir()?;
    let beat = elsewhere.path().join("beat");
    let accepted = text_of(&pair.site.settings, &format!("{base}heartbeat_file: {}\n", beat.display()))?;
    assert_eq!(accepted.heartbeat_file, Some(beat));
    Ok(())
}
