#![cfg(unix)]
use crate::fake_store::{executor, FakeStore};
use crate::site::{build_archive, sha_of, write_site, Site, OPEN, RECORD, TENANT, VULNERABLE};
use crate::types::TestResult;
use core_pg::scope::tenant_scope;
use std::fs;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use tokio::sync::watch::channel;
use vuln_match::pin::{parse_pin, read_pin, PinError};
use vuln_match::service::{
    load_settings, refresh, resolve_source, scan_round, FeedSource, Inputs, Loaded, RoundReport, ServiceSettings, UNRESOLVED_DIGEST,
};
use vuln_match::source::Scan;
use vuln_match::types::StopProbe;


const NOW: u64 = 1_700_000_000_000_000;


const PIN_MODE: u32 = 0o644;


const WRITABLE_MODE: u32 = 0o664;


const NOBODY: u32 = 65534;


const SHA_CHARS: usize = 64;


const DIGEST: &str = "ab01";


fn no_reader(_file: PathBuf, _tenant: String, _now: i64, _max_age: i64, _stop: StopProbe) -> Result<Scan, vuln_match::error::SourceError> {
    Err(vuln_match::error::SourceError::Setup)
}


fn pin_in(dir: &Path, name: &str, text: &[u8]) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join(name);
    fs::write(&path, text)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(PIN_MODE))?;
    Ok(path)
}


fn refusal(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    Ok(read_pin(path).err().map(|error| error.to_string()).ok_or("accepted")?)
}


fn settings_with(site: &Site, feed_lines: &str) -> String {
    format!(
        "tenant: {TENANT}\npg_settings: {}\naudit_file: {}\ninventory_dir: {}\nkev_file: {}\nepss_file: {}\nround_seconds: 10\nfeeds:\n  - osv_archive: {}\n{feed_lines}    prefix_licences:\n      \"DSA-\": {OPEN}\n    allowed_licences: [{OPEN}]\n",
        site.pg.display(),
        site.audit.display(),
        site.inventory.display(),
        site.kev.display(),
        site.epss.display(),
        site.archive.display(),
    )
}


fn loaded_with(dir: &Path, feed_lines: &str) -> Result<(Site, ServiceSettings), Box<dyn std::error::Error>> {
    let site = write_site(dir, 1, "ca")?;
    fs::write(site.inventory.join("deb.json"), VULNERABLE)?;
    fs::write(&site.settings, settings_with(&site, feed_lines))?;
    let settings = load_settings(&site.settings)?;
    Ok((site, settings))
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


fn lines_of(pin: &Path) -> String {
    format!("    sha256_file: {}\n", pin.display())
}


#[test]
fn a_good_pin_is_read_with_or_without_its_line_feed() -> TestResult {
    let dir = tempdir()?;
    let digest = DIGEST.repeat(SHA_CHARS / DIGEST.len());
    assert_eq!(read_pin(&pin_in(dir.path(), "a", digest.as_bytes())?)?, digest);
    assert_eq!(read_pin(&pin_in(dir.path(), "b", format!("{digest}\n").as_bytes())?)?, digest);
    Ok(())
}


#[test]
fn a_pin_with_bad_text_is_refused() -> TestResult {
    let digest = DIGEST.repeat(SHA_CHARS / DIGEST.len());
    let bad: Vec<Vec<u8>> = vec![
        digest.to_uppercase().into_bytes(),
        "a".repeat(SHA_CHARS - 1).into_bytes(),
        format!("{digest}\n\n").into_bytes(),
        format!("{digest}\r\n").into_bytes(),
        format!(" {digest}").into_bytes(),
        format!("{digest}0").into_bytes(),
        format!("g{}", "a".repeat(SHA_CHARS - 1)).into_bytes(),
        Vec::new(),
    ];
    bad.iter().try_for_each(|bytes| match parse_pin(bytes) {
        Err(PinError::Text) => Ok(()),
        other => Err(format!("{other:?}")),
    })?;
    let dir = tempdir()?;
    assert!(refusal(&pin_in(dir.path(), "long", "a".repeat(SHA_CHARS + TWO_BYTES).as_bytes())?)?.contains("too_large"));
    Ok(())
}


const TWO_BYTES: usize = 2;


#[test]
fn a_pin_that_is_a_symlink_or_not_owned_by_root_or_writable_is_refused() -> TestResult {
    let dir = tempdir()?;
    let digest = DIGEST.repeat(SHA_CHARS / DIGEST.len());
    let real = pin_in(dir.path(), "real", digest.as_bytes())?;
    let link = dir.path().join("link");
    symlink(&real, &link)?;
    assert!(refusal(&link)?.contains("symlink"), "symlink");
    let foreign = pin_in(dir.path(), "foreign", digest.as_bytes())?;
    chown(&foreign, Some(NOBODY), None)?;
    assert!(refusal(&foreign)?.contains("owner"), "owner");
    let writable = pin_in(dir.path(), "writable", digest.as_bytes())?;
    fs::set_permissions(&writable, fs::Permissions::from_mode(WRITABLE_MODE))?;
    assert!(refusal(&writable)?.contains("mode"), "mode");
    assert!(refusal(&dir.path().join("absent"))?.contains("io"), "absent");
    Ok(())
}


#[test]
fn an_entry_takes_exactly_one_digest_source_and_a_plain_absolute_pin_path() -> TestResult {
    let dir = tempdir()?;
    let digest = DIGEST.repeat(SHA_CHARS / DIGEST.len());
    let pin = pin_in(dir.path(), "pin", digest.as_bytes())?;
    let site = write_site(dir.path(), 1, "ca")?;
    let refused = |lines: &str| -> Result<String, Box<dyn std::error::Error>> {
        fs::write(&site.settings, settings_with(&site, lines))?;
        Ok(load_settings(&site.settings).err().map(|error| error.to_string()).ok_or("accepted")?)
    };
    assert!(refused(&format!("    sha256: {digest}\n{}", lines_of(&pin)))?.contains("exactly one"));
    assert!(refused("")?.contains("exactly one"));
    assert!(refused("    sha256_file: relative/pin\n")?.contains("absolute path without"));
    assert!(refused(&format!("    sha256_file: {}/../pin\n", dir.path().display()))?.contains("absolute path without"));
    fs::write(&site.settings, settings_with(&site, &lines_of(&pin)))?;
    load_settings(&site.settings)?;
    Ok(())
}


#[test]
fn an_entry_with_both_or_neither_source_is_not_resolved() -> TestResult {
    let dir = tempdir()?;
    let (_site, settings) = loaded_with(dir.path(), &format!("    sha256: {}\n", "0".repeat(SHA_CHARS)))?;
    let source = settings.feeds.first().ok_or("no feed")?;
    let neither = FeedSource {
        sha256: None,
        ..source.clone()
    };
    assert!(matches!(resolve_source(&neither), Err(PinError::Source)));
    let both = FeedSource {
        sha256_file: Some(PathBuf::from("/pin")),
        ..source.clone()
    };
    assert!(matches!(resolve_source(&both), Err(PinError::Source)));
    assert_eq!(vuln_match::service::feed_settings_of(&neither).sha256, UNRESOLVED_DIGEST);
    Ok(())
}


#[tokio::test]
async fn a_pin_file_digest_loads_the_archive_and_is_read_again_every_round() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    let good = sha_of(&build_archive(&[("DSA-1.json", RECORD)])?);
    let pin = pin_in(dir.path(), "pin", good.as_bytes())?;
    fs::write(site.inventory.join("deb.json"), VULNERABLE)?;
    fs::write(&site.settings, settings_with(&site, &lines_of(&pin)))?;
    let settings = load_settings(&site.settings)?;
    let store = FakeStore::default();
    let (first, loaded_one) = round(&store, &settings, refresh(Loaded::default(), &settings).0).await?;
    assert_eq!((first.osv_failed, first.findings), (0, 1));
    fs::write(&pin, "0".repeat(SHA_CHARS))?;
    let (second, loaded_two) = round(&store, &settings, loaded_one).await?;
    assert_eq!(second.osv_failed, 1, "a changed pin is read without a settings reload");
    assert!(loaded_two.sets.iter().all(|set| set.failed));
    fs::write(&pin, "zz")?;
    let (third, loaded_three) = round(&store, &settings, loaded_two).await?;
    assert_eq!(third.osv_failed, 1, "a refused pin keeps the previous records");
    assert_eq!(loaded_three.sets.len(), 1);
    fs::write(&pin, &good)?;
    let (fourth, _loaded) = round(&store, &settings, loaded_three).await?;
    assert_eq!(fourth.osv_failed, 0, "the good pin is retried next round");
    Ok(())
}


#[tokio::test]
async fn a_new_pin_with_a_new_archive_reloads_that_archive() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1, "ca")?;
    let first = sha_of(&fs::read(&site.archive)?);
    let pin = pin_in(dir.path(), "pin", first.as_bytes())?;
    fs::write(site.inventory.join("deb.json"), VULNERABLE)?;
    fs::write(&site.settings, settings_with(&site, &lines_of(&pin)))?;
    let settings = load_settings(&site.settings)?;
    let store = FakeStore::default();
    let (_report, loaded_first) = round(&store, &settings, refresh(Loaded::default(), &settings).0).await?;
    let before = loaded_first.sets.first().map(|set| set.built_from.clone()).ok_or("no set")?;
    let newer = build_archive(&[("DSA-1.json", RECORD), ("DSA-2.json", RECORD)])?;
    fs::write(&site.archive, &newer)?;
    fs::write(&pin, sha_of(&newer))?;
    let (report, loaded_second) = round(&store, &settings, loaded_first).await?;
    assert_eq!(report.osv_failed, 0);
    let after = loaded_second.sets.first().map(|set| set.built_from.clone()).ok_or("no set")?;
    assert_ne!(before, after);
    assert_eq!(after.1.sha256, sha_of(&newer));
    Ok(())
}
