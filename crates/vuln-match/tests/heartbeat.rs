#![cfg(unix)]


#[path = "common/pg.rs"]
mod pg;
#[path = "common/site.rs"]
mod site;
#[path = "common/types.rs"]
mod types;


use core_config::heartbeat::{HeartbeatError, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS};
use core_pg::settings::load_settings as load_pg_settings;
use pg::{fake_with, scanning};
use site::{write_site, Site, OWNER_ONLY, VULNERABLE};
use std::fs::{self, OpenOptions};
use std::future::{pending, ready};
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, UNIX_EPOCH};
use tempfile::tempdir;
use tokio::sync::watch::channel;
use tracing::dispatcher::{with_default, Dispatch};
use types::TestResult;
use vuln_match::heartbeat::{
    adopt_health, conclude_round, health_of, pause_beating, pause_seconds, prepare_heartbeat, touch_after_asset, validate_heartbeat, Health,
    Heartbeat, SetupError, ALL_ASSETS_FAILED, MAX_PAUSE_STEPS, STORE_UNREACHABLE,
};
use vuln_match::serve::{plain_hooks, serving_with};
use vuln_match::service::{load_settings, settings_state, start_only_changed, RoundReport, ServiceSettings};
use vuln_match::types::InterruptWait;


const NOW: u64 = 1_700_000_000_000_000;


const MICROS_PER_SECOND: u64 = 1_000_000;


const HANG_GUARD: Duration = Duration::from_secs(120);


const LONG_PAUSE: u64 = 150;


const THREE_STEPS: usize = 3;


const TWO_LINES: usize = 2;


const MAX_ROUND_SECONDS: u64 = 86_400;


const TWO_PERIODS: u64 = 120;


const ONE_ROUND: u64 = 1;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);


impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_poisoned| std::io::Error::other("poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn captured_run(run: impl FnOnce()) -> Result<String, Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let sink = Captured::default();
    let writer = sink.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish());
    with_default(&dispatch, run);
    let bytes = sink.0.lock().map_err(|_poisoned| std::io::Error::other("poisoned"))?.clone();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}


fn beating(path: &Path) -> Heartbeat {
    Heartbeat {
        path: Some(path.to_path_buf()),
        ..Heartbeat::default()
    }
}


fn cell_of(heartbeat: Heartbeat) -> Mutex<Heartbeat> {
    Mutex::new(heartbeat)
}


fn read_cell(cell: &Mutex<Heartbeat>) -> Result<Heartbeat, Box<dyn std::error::Error>> {
    Ok(cell.lock().map_err(|_poisoned| std::io::Error::other("poisoned"))?.clone())
}


fn unreachable_round() -> RoundReport {
    RoundReport {
        skipped: true,
        unhealthy: Some(STORE_UNREACHABLE),
        ..RoundReport::default()
    }
}


fn healthy_round() -> RoundReport {
    RoundReport {
        scanned: 1,
        ..RoundReport::default()
    }
}


fn failing_round() -> RoundReport {
    RoundReport {
        failed_assets: 1,
        ..RoundReport::default()
    }
}


fn make_old(path: &Path) -> TestResult {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_modified(UNIX_EPOCH)?;
    Ok(())
}


fn modified_is_old(path: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(fs::metadata(path)?.modified()? == UNIX_EPOCH)
}


fn site_with(dir: &Path, extra: &str) -> Result<(Site, ServiceSettings), Box<dyn std::error::Error>> {
    let site = write_site(dir, 1, "ca")?;
    let base = fs::read_to_string(&site.settings)?;
    fs::write(&site.settings, format!("{base}{extra}"))?;
    let settings = load_settings(&site.settings)?;
    Ok((site, settings))
}


fn refused_text(settings_file: &Path) -> Result<String, Box<dyn std::error::Error>> {
    match load_settings(settings_file) {
        Ok(_accepted) => Err("the settings were accepted".into()),
        Err(error) => Ok(error.to_string()),
    }
}


fn private_file(path: &Path, bytes: &[u8]) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn at_once(_duration: Duration) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(ready(()))
}


#[test]
fn health_follows_the_round_report() -> TestResult {
    assert_eq!(health_of(&healthy_round()), Health::Healthy);
    assert_eq!(health_of(&RoundReport::default()), Health::Healthy);
    assert_eq!(health_of(&unreachable_round()), Health::Unhealthy(STORE_UNREACHABLE));
    assert_eq!(health_of(&failing_round()), Health::Unhealthy(ALL_ASSETS_FAILED));
    assert_eq!(
        health_of(&RoundReport {
            scanned: 1,
            failed_assets: 1,
            ..RoundReport::default()
        }),
        Health::Healthy
    );
    assert_eq!(Health::default(), Health::NotRead);
    Ok(())
}


#[test]
fn a_change_of_health_is_logged_once_in_fixed_words() -> TestResult {
    let cell = cell_of(Heartbeat::default());
    let text = captured_run(|| {
        [
            unreachable_round(),
            unreachable_round(),
            failing_round(),
            failing_round(),
            healthy_round(),
            healthy_round(),
        ]
        .iter()
        .for_each(|report| conclude_round(&cell, report, NOW));
    })?;
    assert_eq!(text.matches("heartbeat paused").count(), TWO_LINES, "{text}");
    assert_eq!(text.matches("heartbeat resumed").count(), 1, "{text}");
    assert_eq!(text.matches("store_unreachable").count(), 1, "{text}");
    assert_eq!(text.matches("all_assets_failed").count(), 1, "{text}");
    assert_eq!(adopt_health(Health::Healthy, Health::NotRead), Health::NotRead);
    Ok(())
}


#[test]
fn the_pause_is_capped_while_the_service_is_not_healthy() -> TestResult {
    let cell = cell_of(Heartbeat::default());
    assert_eq!(pause_seconds(&cell, LONG_PAUSE * LONG_PAUSE), UNREACHED_RETRY_SECONDS);
    conclude_round(&cell, &unreachable_round(), NOW);
    assert_eq!(pause_seconds(&cell, LONG_PAUSE * LONG_PAUSE), UNREACHED_RETRY_SECONDS);
    assert_eq!(pause_seconds(&cell, LONG_PAUSE), LONG_PAUSE);
    conclude_round(&cell, &healthy_round(), NOW);
    assert_eq!(pause_seconds(&cell, LONG_PAUSE * LONG_PAUSE), LONG_PAUSE * LONG_PAUSE);
    assert_eq!(read_cell(&cell)?.health, Health::Healthy);
    Ok(())
}


#[test]
fn nothing_is_touched_before_a_healthy_round_and_a_failing_round_touches_nothing() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    let cell = cell_of(beating(&path));
    assert_eq!(read_cell(&cell)?.health, Health::NotRead);
    conclude_round(&cell, &unreachable_round(), NOW);
    conclude_round(&cell, &failing_round(), NOW);
    assert!(!path.exists());
    conclude_round(&cell, &healthy_round(), NOW);
    assert!(path.exists());
    make_old(&path)?;
    conclude_round(&cell, &failing_round(), NOW);
    assert!(modified_is_old(&path)?);
    conclude_round(&cell, &healthy_round(), NOW);
    assert!(!modified_is_old(&path)?);
    Ok(())
}


#[test]
fn a_service_without_a_heartbeat_file_touches_nothing() -> TestResult {
    let cell = cell_of(Heartbeat::default());
    conclude_round(&cell, &healthy_round(), NOW);
    touch_after_asset(&cell, NOW);
    assert_eq!(read_cell(&cell)?.last_touch_micros, None);
    Ok(())
}


#[test]
fn an_accepted_asset_touches_at_most_once_per_period() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    let cell = cell_of(beating(&path));
    touch_after_asset(&cell, NOW);
    assert!(path.exists());
    make_old(&path)?;
    touch_after_asset(&cell, NOW + MICROS_PER_SECOND);
    assert!(modified_is_old(&path)?, "touched inside the period");
    touch_after_asset(&cell, NOW + HEARTBEAT_PERIOD_SECONDS * MICROS_PER_SECOND - 1);
    assert!(modified_is_old(&path)?, "touched one microsecond early");
    touch_after_asset(&cell, NOW + HEARTBEAT_PERIOD_SECONDS * MICROS_PER_SECOND);
    assert!(!modified_is_old(&path)?, "not touched after a period");
    assert_eq!(read_cell(&cell)?.state.failures, 0);
    Ok(())
}


#[tokio::test]
async fn a_pause_touches_each_period_while_healthy_and_stops_on_a_stop() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    let waits = Mutex::new(Vec::new());
    let wait = |duration: Duration| -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        if let Ok(mut seen) = waits.lock() {
            seen.push(duration.as_secs());
        }
        Box::pin(ready(()))
    };
    let reads = Mutex::new(0);
    let now = || {
        if let Ok(mut count) = reads.lock() {
            *count += 1;
        }
        NOW
    };
    let (_sender, mut stop) = channel(false);
    let healthy = cell_of(Heartbeat {
        health: Health::Healthy,
        ..beating(&path)
    });
    tokio::time::timeout(HANG_GUARD, pause_beating(&wait, &now, &healthy, &mut stop, LONG_PAUSE)).await?;
    assert_eq!(
        *waits.lock().map_err(|_poisoned| "poisoned")?,
        vec![HEARTBEAT_PERIOD_SECONDS, HEARTBEAT_PERIOD_SECONDS, LONG_PAUSE - TWO_PERIODS]
    );
    assert_eq!(*reads.lock().map_err(|_poisoned| "poisoned")?, THREE_STEPS);
    assert!(path.exists());
    fs::remove_file(&path)?;
    let waiting = cell_of(Heartbeat {
        health: Health::Unhealthy(STORE_UNREACHABLE),
        ..beating(&path)
    });
    tokio::time::timeout(HANG_GUARD, pause_beating(&wait, &now, &waiting, &mut stop, LONG_PAUSE)).await?;
    assert!(!path.exists(), "touched while unhealthy");
    let (sender, mut stopped) = channel(false);
    sender.send_replace(true);
    let held = |_duration: Duration| -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> { Box::pin(pending()) };
    tokio::time::timeout(HANG_GUARD, pause_beating(&held, &now, &healthy, &mut stopped, LONG_PAUSE)).await?;
    assert!(!path.exists(), "touched after a stop");
    assert_eq!(MAX_PAUSE_STEPS, MAX_ROUND_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS));
    Ok(())
}


#[test]
fn the_heartbeat_path_is_refused_when_it_would_touch_a_file_or_a_directory_the_service_uses() -> TestResult {
    let dir = tempdir()?;
    let other = tempdir()?;
    let (site, _settings) = site_with(dir.path(), "")?;
    let base = fs::read_to_string(&site.settings)?;
    let beat_ok = other.path().join("beat");
    let refused = [
        "relative-beat".to_owned(),
        site.settings.display().to_string(),
        site.pg.display().to_string(),
        site.audit.display().to_string(),
        site.archive.display().to_string(),
        site.kev.display().to_string(),
        site.epss.display().to_string(),
        dir.path().join("pg.pass").display().to_string(),
        dir.path().join("ca.pem").display().to_string(),
        dir.path().join("fresh-beat").display().to_string(),
        site.inventory.join("beat").display().to_string(),
        format!("{}/../beat", other.path().display()),
    ];
    refused.iter().try_for_each(|path| -> TestResult {
        fs::write(&site.settings, format!("{base}heartbeat_file: {path}\n"))?;
        assert!(load_settings(&site.settings).is_err(), "{path}");
        Ok(())
    })?;
    fs::write(&site.settings, format!("{base}heartbeat_file: {}\n", beat_ok.display()))?;
    assert_eq!(load_settings(&site.settings)?.heartbeat_file, Some(beat_ok));
    Ok(())
}


#[test]
fn a_secret_directory_is_refused_even_for_a_new_file_and_the_unreadable_files_refuse_the_setting() -> TestResult {
    let dir = tempdir()?;
    let other = tempdir()?;
    let (site, _settings) = site_with(dir.path(), "")?;
    let base = fs::read_to_string(&site.settings)?;
    let beat = other.path().join("beat");
    fs::write(
        &site.settings,
        format!("{base}heartbeat_file: {}\n", dir.path().join("sub/beat").display()),
    )?;
    let text = refused_text(&site.settings)?;
    assert!(text.contains("inside a directory"), "{text}");
    fs::write(&site.settings, format!("{base}heartbeat_file: {}\n", beat.display()))?;
    fs::remove_file(&site.pg)?;
    let missing = refused_text(&site.settings)?;
    assert!(missing.contains("pg_settings is unusable"), "{missing}");
    fs::write(
        &site.pg,
        "host: 127.0.0.1\nport: 1\ndatabase: ostyr\nuser: ostyr\npassword_file: pg.pass\nca_file: ca.pem\n",
    )?;
    let relative = refused_text(&site.settings)?;
    assert!(relative.contains("absolute secret"), "{relative}");
    Ok(())
}


#[test]
fn the_reader_settings_file_and_its_secrets_are_protected_when_the_source_is_clickhouse() -> TestResult {
    let dir = tempdir()?;
    let other = tempdir()?;
    let secrets = tempdir()?;
    let reader = dir.path().join("reader.yaml");
    let reader_pass = secrets.path().join("reader.pass");
    private_file(&reader_pass, b"p")?;
    fs::write(
        &reader,
        format!(
            "url: https://127.0.0.1:8443\nuser: inv\npassword_file: {}\nca_file: {}\n",
            reader_pass.display(),
            secrets.path().join("ca.pem").display()
        ),
    )?;
    let source = format!("inventory_source: \"clickhouse:{}\"\n", reader.display());
    let (site, _settings) = site_with(dir.path(), &source)?;
    let base = fs::read_to_string(&site.settings)?;
    let inside = [
        reader.clone(),
        reader_pass.clone(),
        secrets.path().join("new-beat"),
        site.inventory.join("new-beat"),
    ];
    inside.iter().try_for_each(|path| -> TestResult {
        fs::write(&site.settings, format!("{base}heartbeat_file: {}\n", path.display()))?;
        assert!(load_settings(&site.settings).is_err(), "{}", path.display());
        Ok(())
    })?;
    let beat = other.path().join("beat");
    fs::write(&site.settings, format!("{base}heartbeat_file: {}\n", beat.display()))?;
    assert_eq!(load_settings(&site.settings)?.heartbeat_file, Some(beat.clone()));
    fs::remove_file(&reader)?;
    let broken = refused_text(&site.settings)?;
    assert!(broken.contains("reader settings file is unusable"), "{broken}");
    fs::write(&site.settings, base)?;
    assert!(load_settings(&site.settings)?.heartbeat_file.is_none());
    Ok(())
}


#[test]
fn the_heartbeat_file_is_start_only_and_part_of_the_state() -> TestResult {
    let dir = tempdir()?;
    let other = tempdir()?;
    let (_site, settings) = site_with(dir.path(), "")?;
    let moved = ServiceSettings {
        heartbeat_file: Some(other.path().join("beat")),
        ..settings.clone()
    };
    assert!(start_only_changed(&settings, &moved));
    assert!(!start_only_changed(&moved, &moved.clone()));
    assert_ne!(settings_state(&settings), settings_state(&moved));
    validate_heartbeat(&settings, &dir.path().join("service.yaml"))?;
    Ok(())
}


#[test]
fn a_stale_heartbeat_is_removed_at_start_and_a_planted_link_never_reaches_a_secret() -> TestResult {
    let dir = tempdir()?;
    let other = tempdir()?;
    let beat = other.path().join("beat");
    let (site, settings) = site_with(dir.path(), &format!("heartbeat_file: {}\n", beat.display()))?;
    let pg = load_pg_settings(&site.pg)?;
    let secret = dir.path().join("pg.pass");
    assert_eq!(prepare_heartbeat(&settings, &site.settings, &pg)?.path, Some(beat.clone()));
    private_file(&beat, b"")?;
    prepare_heartbeat(&settings, &site.settings, &pg)?;
    assert!(!beat.exists(), "a stale empty file stays");
    symlink(&secret, &beat)?;
    prepare_heartbeat(&settings, &site.settings, &pg)?;
    assert!(beat.symlink_metadata().is_err(), "the planted link stays");
    assert_eq!(fs::read_to_string(&secret)?, "p");
    assert!(Command::new("mkfifo").arg(&beat).status()?.success());
    prepare_heartbeat(&settings, &site.settings, &pg)?;
    assert!(beat.symlink_metadata().is_err(), "the planted FIFO stays");
    fs::hard_link(&secret, &beat)?;
    let linked = prepare_heartbeat(&settings, &site.settings, &pg);
    assert!(matches!(linked, Err(SetupError::Stale(HeartbeatError::Shared))), "{linked:?}");
    assert_eq!(fs::read_to_string(&secret)?, "p");
    assert!(beat.exists());
    fs::remove_file(&beat)?;
    private_file(&beat, b"data")?;
    assert!(matches!(
        prepare_heartbeat(&settings, &site.settings, &pg),
        Err(SetupError::Stale(HeartbeatError::NotEmpty))
    ));
    assert_eq!(fs::read_to_string(&beat)?, "data");
    assert!(Heartbeat::default().path.is_none());
    assert!(prepare_heartbeat(
        &ServiceSettings {
            heartbeat_file: None,
            ..settings
        },
        &site.settings,
        &pg
    )?
    .path
    .is_none());
    Ok(())
}


#[test]
fn a_heartbeat_inside_a_secret_directory_is_refused_before_anything_is_removed() -> TestResult {
    let dir = tempdir()?;
    let other = tempdir()?;
    let (site, settings) = site_with(dir.path(), "")?;
    let pg = load_pg_settings(&site.pg)?;
    let secret = dir.path().join("pg.pass");
    let planted = dir.path().join("beat");
    symlink(&secret, &planted)?;
    let inside = ServiceSettings {
        heartbeat_file: Some(planted.clone()),
        ..settings.clone()
    };
    let refused = prepare_heartbeat(&inside, &site.settings, &pg);
    assert!(matches!(refused, Err(SetupError::Refused(_))), "{refused:?}");
    assert!(planted.symlink_metadata()?.file_type().is_symlink(), "the link was removed");
    assert_eq!(fs::read_to_string(&secret)?, "p");
    let relative = ServiceSettings {
        heartbeat_file: Some(PathBuf::from("beat")),
        ..settings
    };
    assert!(matches!(prepare_heartbeat(&relative, &site.settings, &pg), Err(SetupError::Refused(_))));
    drop(other);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_serving_service_touches_its_heartbeat_after_a_healthy_round() -> TestResult {
    let dir = tempdir()?;
    let other = tempdir()?;
    let beat = other.path().join("beat");
    let (fake, ca_pem) = fake_with(scanning()).await?;
    let site = write_site(dir.path(), fake.port, &ca_pem)?;
    fs::write(site.inventory.join("web-1.json"), VULNERABLE)?;
    let base = fs::read_to_string(&site.settings)?;
    fs::write(&site.settings, format!("{base}heartbeat_file: {}\n", beat.display()))?;
    private_file(&beat, b"")?;
    make_old(&beat)?;
    let interrupt: InterruptWait = Box::pin(pending());
    let now = || NOW;
    let ended = tokio::time::timeout(
        HANG_GUARD,
        serving_with(load_settings, &site.settings, ONE_ROUND, &now, &at_once, interrupt, &plain_hooks()),
    )
    .await??;
    assert_eq!(ended, vuln_match::serve::Stop::Capped);
    assert!(!modified_is_old(&beat)?, "the heartbeat was not touched");
    Ok(())
}


#[test]
fn the_directory_of_the_audit_log_is_refused_on_its_own() -> TestResult {
    let dir = tempdir()?;
    let audit_dir = tempdir()?;
    let other = tempdir()?;
    let (site, _settings) = site_with(dir.path(), "")?;
    let base = fs::read_to_string(&site.settings)?;
    let moved = base.replace(
        &site.audit.display().to_string(),
        &audit_dir.path().join("audit.log").display().to_string(),
    );
    fs::write(
        &site.settings,
        format!("{moved}heartbeat_file: {}\n", audit_dir.path().join("beat").display()),
    )?;
    let text = refused_text(&site.settings)?;
    assert!(text.contains("inside a directory"), "{text}");
    fs::write(
        &site.settings,
        format!("{moved}heartbeat_file: {}\n", other.path().join("beat").display()),
    )?;
    assert!(load_settings(&site.settings)?.heartbeat_file.is_some());
    Ok(())
}


#[test]
fn the_inventory_directory_is_refused_on_its_own_whatever_the_source() -> TestResult {
    let dir = tempdir()?;
    let inventory = tempdir()?;
    let reader_dir = tempdir()?;
    let other = tempdir()?;
    let reader = reader_dir.path().join("reader.yaml");
    let reader_pass = reader_dir.path().join("reader.pass");
    private_file(&reader_pass, b"p")?;
    fs::write(
        &reader,
        format!("url: https://127.0.0.1:8443\nuser: inv\npassword_file: {}\n", reader_pass.display()),
    )?;
    let (site, _settings) = site_with(dir.path(), "")?;
    let base = fs::read_to_string(&site.settings)?;
    let moved = base.replace(&site.inventory.display().to_string(), &inventory.path().display().to_string());
    let source = format!("inventory_source: \"clickhouse:{}\"\n", reader.display());
    fs::write(
        &site.settings,
        format!("{moved}{source}heartbeat_file: {}\n", inventory.path().join("beat").display()),
    )?;
    let text = refused_text(&site.settings)?;
    assert!(text.contains("inside a directory"), "{text}");
    fs::write(
        &site.settings,
        format!("{moved}{source}heartbeat_file: {}\n", other.path().join("beat").display()),
    )?;
    assert!(load_settings(&site.settings)?.heartbeat_file.is_some());
    Ok(())
}
