#![cfg(unix)]


mod common;
#[path = "support/site.rs"]
mod site;


use common::types::TestResult;
use core_config::heartbeat::HeartbeatState;
use metric_alerts::fetch::FetchError;
use site::{start_clickhouse, write_site, Site, Stub};
use sla_report::error::{FigureError, RunError, SlaError, StoreError};
use sla_report::heartbeat::{
    absolute_of, adopt_class, check_against, check_heartbeat, class_label, classify, guards_of, is_healthy, lexical, parent_of, pause_beating,
    prepare_heartbeat, steps, touch_if_healthy, wait_for, Guards, Health, HealthClass, INSIDE,
};
use sla_report::run::failure_unhealthy;
use sla_report::serve::{early_reload, serving, PassReport};
use sla_report::settings::load_settings;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::{tempdir, TempDir};
use tracing::Dispatch;


const NOW: u64 = 1_792_976_400;


const PERIOD: u64 = 60;


const LAST_STEP: u64 = 30;


const STEP_COUNT: usize = 3;


const NONE: usize = 0;


const SOME: usize = 2;


const SOME_PPM: u32 = 2;


const LOG_LINES: usize = 2;


const SOME_FAILURES: u64 = 2;


const THREE_STEPS: u64 = 150;


const LONG_ROUND: u64 = 900;


const RETRY_CAP: u64 = 300;


const RETRY_STEPS: usize = 5;


const SCATTERED: usize = 5;


const OWNER_ONLY: u32 = 0o600;


const STAMP: u64 = 1_700_000_000;


const REPORTS: &str = "reports:\n  - id: weekly-web\n    tenant: acme\n    title: Weekly\n    services: [web]\n    cadence: weekly\n    utc_offset_minutes: 0\n    objective_ppm: 999000\n    grace_seconds: 0\n    formats: [csv]\n";


struct Fixture {
    _directory: TempDir,
    beat_directory: TempDir,
    stub: Stub,
    site: Site,
}


fn rows(_request: &str) -> String {
    String::new()
}


fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let beat_directory = tempdir()?;
    let stub = start_clickhouse(rows)?;
    let site = write_site(directory.path(), stub.port, REPORTS)?;
    Ok(Fixture {
        _directory: directory,
        beat_directory,
        stub,
        site,
    })
}


fn beat_of(fixture: &Fixture) -> PathBuf {
    fixture.beat_directory.path().join("beat")
}


fn site_dir(site: &Site) -> Result<PathBuf, Box<dyn std::error::Error>> {
    Ok(site.out_dir.parent().ok_or("no parent")?.to_path_buf())
}


fn set_settings(site: &Site, heartbeat: &Path, round: u64) -> Result<(), Box<dyn std::error::Error>> {
    let text = fs::read_to_string(&site.settings_file)?;
    let base = text
        .split("heartbeat_file:")
        .next()
        .ok_or("no text")?
        .replace("round_seconds: 60", &format!("round_seconds: {round}"));
    fs::write(&site.settings_file, format!("{base}heartbeat_file: {}\n", heartbeat.display()))?;
    Ok(())
}


fn private_empty(path: &Path) -> TestResult {
    fs::write(path, b"")?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn health(class: HealthClass) -> Health {
    Health {
        class,
        touch: HeartbeatState::default(),
    }
}


fn report(unavailable: usize, unhealthy: usize, state_failed: usize) -> PassReport {
    PassReport {
        unavailable,
        unhealthy,
        state_failed,
        ..PassReport::default()
    }
}


#[test]
fn the_first_state_is_unhealthy_and_each_round_class_is_named() -> TestResult {
    assert_eq!(Health::default().class, HealthClass::NotReadYet);
    assert!(!is_healthy(Health::default()));
    assert_eq!(classify(&report(0, 0, 0)), HealthClass::Healthy);
    assert_eq!(classify(&report(1, 0, 0)), HealthClass::RoundNotRun);
    assert_eq!(classify(&report(0, 1, 0)), HealthClass::StoreFailed);
    assert_eq!(classify(&report(0, 0, 1)), HealthClass::StateNotSaved);
    assert_eq!(classify(&report(1, 1, 1)), HealthClass::RoundNotRun);
    let data_failure = PassReport {
        failed: SOME,
        ..PassReport::default()
    };
    assert_eq!(classify(&data_failure), HealthClass::Healthy);
    let labels = [
        HealthClass::NotReadYet,
        HealthClass::Healthy,
        HealthClass::RoundNotRun,
        HealthClass::StoreFailed,
        HealthClass::StateNotSaved,
    ]
    .map(class_label);
    assert_eq!(labels, ["not_read_yet", "healthy", "round_not_run", "store_failed", "state_not_saved"]);
    Ok(())
}


#[test]
fn adopting_a_class_keeps_the_touch_state() -> TestResult {
    let failing = Health {
        class: HealthClass::NotReadYet,
        touch: HeartbeatState {
            failing: true,
            failures: SOME_FAILURES,
        },
    };
    let healthy = adopt_class(failing, HealthClass::Healthy);
    assert_eq!(healthy.class, HealthClass::Healthy);
    assert_eq!(healthy.touch, failing.touch);
    assert_eq!(adopt_class(healthy, HealthClass::Healthy), healthy);
    assert_eq!(adopt_class(healthy, HealthClass::StoreFailed).class, HealthClass::StoreFailed);
    Ok(())
}


#[test]
fn an_unhealthy_round_retries_within_the_cap_and_a_healthy_one_waits_the_interval() -> TestResult {
    let long = Duration::from_secs(LONG_ROUND);
    let short = Duration::from_secs(PERIOD);
    assert_eq!(wait_for(health(HealthClass::Healthy), long), long);
    assert_eq!(wait_for(health(HealthClass::StoreFailed), long), Duration::from_secs(RETRY_CAP));
    assert_eq!(wait_for(health(HealthClass::NotReadYet), long), Duration::from_secs(RETRY_CAP));
    assert_eq!(wait_for(health(HealthClass::StoreFailed), short), short);
    Ok(())
}


#[test]
fn a_pause_is_cut_in_steps_of_one_period() -> TestResult {
    let seconds = |list: Vec<Duration>| list.iter().map(Duration::as_secs).collect::<Vec<u64>>();
    assert_eq!(seconds(steps(Duration::from_secs(THREE_STEPS))), [PERIOD, PERIOD, LAST_STEP]);
    assert_eq!(seconds(steps(Duration::from_secs(PERIOD))), [PERIOD]);
    assert!(steps(Duration::ZERO).is_empty());
    Ok(())
}


#[test]
fn every_step_of_a_pause_is_followed_by_one_call_until_the_stop_flag() -> TestResult {
    let waited = Mutex::new(Vec::new());
    let done = Mutex::new(NONE);
    let stop = AtomicBool::new(false);
    let wait = |step: Duration, _stop: &AtomicBool| {
        if let Ok(mut list) = waited.lock() {
            list.push(step.as_secs());
        }
    };
    let step_done = || {
        if let Ok(mut count) = done.lock() {
            *count += 1;
        }
    };
    pause_beating(Duration::from_secs(THREE_STEPS), &stop, &wait, &step_done);
    assert_eq!(*waited.lock().map_err(|_| "poisoned")?, [PERIOD, PERIOD, LAST_STEP]);
    assert_eq!(*done.lock().map_err(|_| "poisoned")?, STEP_COUNT);
    stop.store(true, Ordering::SeqCst);
    pause_beating(Duration::from_secs(THREE_STEPS), &stop, &wait, &step_done);
    assert_eq!(waited.lock().map_err(|_| "poisoned")?.len(), STEP_COUNT);
    Ok(())
}


#[test]
fn a_touch_needs_a_healthy_state_and_a_path() -> TestResult {
    let directory = tempdir()?;
    let beat = directory.path().join("beat");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(STAMP);
    let unhealthy = health(HealthClass::StoreFailed);
    assert_eq!(touch_if_healthy(unhealthy, Some(&beat), now), unhealthy);
    assert!(!beat.exists());
    let ready = health(HealthClass::Healthy);
    assert_eq!(touch_if_healthy(ready, None, now), ready);
    assert!(!beat.exists());
    assert_eq!(touch_if_healthy(ready, Some(&beat), now), ready);
    assert_eq!(fs::metadata(&beat)?.modified()?, now);
    Ok(())
}


#[test]
fn a_failing_touch_is_counted_and_never_stops() -> TestResult {
    let directory = tempdir()?;
    let beat = directory.path().join("missing").join("deeper").join("beat");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(STAMP);
    let next = touch_if_healthy(health(HealthClass::Healthy), Some(&beat), now);
    assert_eq!(next.touch.failures, 1);
    assert!(next.touch.failing);
    Ok(())
}


#[test]
fn a_spelling_cannot_hide_a_directory() -> TestResult {
    assert_eq!(lexical(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
    assert_eq!(lexical(Path::new("/a/b/")), PathBuf::from("/a/b"));
    Ok(())
}


#[test]
fn the_heartbeat_is_refused_equal_to_a_file_or_inside_a_directory() -> TestResult {
    let guards = Guards {
        files: vec![PathBuf::from("/srv/secrets/pw")],
        directories: vec![PathBuf::from("/srv/secrets"), PathBuf::from("/srv/out")],
    };
    let settings = Path::new("/etc/sla/service.yaml");
    assert_eq!(check_against(Path::new("/srv/secrets/beat"), settings, &guards), Err(INSIDE));
    assert_eq!(check_against(Path::new("/srv/out/deep/beat"), settings, &guards), Err(INSIDE));
    assert_eq!(check_against(Path::new("/srv/out"), settings, &guards), Err(INSIDE));
    assert!(check_against(Path::new("/srv/secrets/pw"), settings, &guards).is_err());
    assert!(check_against(Path::new("/etc/sla/service.yaml"), settings, &guards).is_err());
    assert!(check_against(Path::new("rel/beat"), settings, &guards).is_err());
    assert!(check_against(Path::new("/srv/secretsx/beat"), settings, &guards).is_ok());
    assert!(check_against(Path::new("/run/sla/beat"), settings, &guards).is_ok());
    Ok(())
}


#[test]
fn the_guards_name_every_secret_its_directory_and_every_written_directory() -> TestResult {
    let fixture = fixture()?;
    let settings = load_settings(&fixture.site.settings_file)?;
    let guards = guards_of(&settings)?;
    let dir = site_dir(&fixture.site)?;
    for name in [
        "pg.pass",
        "ca.pem",
        "ch.pass",
        "fetch.yaml",
        "reports.yaml",
        "state.yaml",
        "audit.log",
        "pg.yaml",
    ] {
        assert!(guards.files.contains(&dir.join(name)), "{name} missing");
    }
    assert!(guards.files.contains(&fixture.site.out_dir));
    assert!(guards.directories.contains(&dir));
    assert!(guards.directories.contains(&fixture.site.out_dir));
    Ok(())
}


#[test]
fn a_heartbeat_inside_the_secret_or_output_directory_is_refused_at_load() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    let dir = site_dir(site)?;
    for beat in [
        dir.join("beat"),
        site.out_dir.join("beat"),
        dir.join("sub").join("beat"),
        dir.join("pg.pass"),
    ] {
        set_settings(site, &beat, PERIOD)?;
        assert!(load_settings(&site.settings_file).is_err(), "{} accepted", beat.display());
    }
    set_settings(site, &beat_of(&fixture), PERIOD)?;
    assert_eq!(load_settings(&site.settings_file)?.heartbeat_file, Some(beat_of(&fixture)));
    Ok(())
}


#[test]
fn a_dotdot_spelling_of_the_secret_directory_is_refused() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    let dir = site_dir(site)?;
    let name = dir.file_name().ok_or("no name")?;
    let fetch = fs::read_to_string(&site.fetch_file)?;
    let spelled = dir.join("..").join(name).join("ch.pass");
    fs::write(
        &site.fetch_file,
        fetch.replace(&dir.join("ch.pass").display().to_string(), &spelled.display().to_string()),
    )?;
    set_settings(site, &dir.join("beat"), PERIOD)?;
    assert!(load_settings(&site.settings_file).is_err());
    Ok(())
}


#[test]
fn a_relative_secret_path_is_read_from_the_working_directory() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    let fetch = fs::read_to_string(&site.fetch_file)?;
    let secret = site_dir(site)?.join("ch.pass");
    fs::write(&site.fetch_file, fetch.replace(&secret.display().to_string(), "relative-secrets/ch.pass"))?;
    let here = std::env::current_dir()?;
    set_settings(site, &here.join("relative-secrets").join("beat"), PERIOD)?;
    assert!(load_settings(&site.settings_file).is_err());
    set_settings(site, &here.join("elsewhere").join("beat"), PERIOD)?;
    assert!(load_settings(&site.settings_file).is_ok());
    Ok(())
}


#[test]
fn unreadable_secret_files_refuse_a_heartbeat_but_not_a_start_without_one() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    assert!(load_settings(&site.settings_file).is_ok());
    set_settings(site, &beat_of(&fixture), PERIOD)?;
    fs::remove_file(&site.fetch_file)?;
    assert!(load_settings(&site.settings_file).is_err());
    Ok(())
}


#[test]
fn a_heartbeat_that_cannot_be_checked_is_refused_by_check_heartbeat() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    set_settings(site, &beat_of(&fixture), PERIOD)?;
    let settings = load_settings(&site.settings_file)?;
    fs::remove_file(&site.pg_file)?;
    assert!(check_heartbeat(&settings, &site.settings_file).is_err());
    Ok(())
}


#[test]
fn each_protected_directory_alone_refuses_a_heartbeat_below_it() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    let dir = site_dir(site)?;
    let scattered: Vec<TempDir> = (0..SCATTERED).map(|_| tempdir()).collect::<Result<_, _>>()?;
    let place =
        |index: usize| -> Result<PathBuf, Box<dyn std::error::Error>> { Ok(scattered.get(index).ok_or("no directory")?.path().to_path_buf()) };
    let mut places = (0..SCATTERED).map(place);
    let mut next = || places.next().ok_or("no directory");
    let (fetch_password, fetch_ca, pg_password, pg_ca, state) = (next()??, next()??, next()??, next()??, next()??);
    fs::write(fetch_ca.join("fetch-ca.pem"), "x")?;
    let fetch = fs::read_to_string(&site.fetch_file)?;
    let fetch_new = fetch.replace(
        &dir.join("ch.pass").display().to_string(),
        &fetch_password.join("ch.pass").display().to_string(),
    );
    fs::write(
        &site.fetch_file,
        format!("{fetch_new}ca_file: {}\n", fetch_ca.join("fetch-ca.pem").display()),
    )?;
    let pg = fs::read_to_string(&site.pg_file)?;
    let pg_new = pg
        .replace(
            &dir.join("pg.pass").display().to_string(),
            &pg_password.join("pg.pass").display().to_string(),
        )
        .replace(&dir.join("ca.pem").display().to_string(), &pg_ca.join("ca.pem").display().to_string());
    fs::write(&site.pg_file, pg_new)?;
    let settings_text = fs::read_to_string(&site.settings_file)?;
    fs::write(
        &site.settings_file,
        settings_text.replace(&site.state_file.display().to_string(), &state.join("state.yaml").display().to_string()),
    )?;
    set_settings(site, &dir.join("beat"), PERIOD)?;
    assert!(load_settings(&site.settings_file).is_ok(), "control refused");
    for (name, below) in [
        ("fetch password", &fetch_password),
        ("fetch ca", &fetch_ca),
        ("pg password", &pg_password),
        ("pg ca", &pg_ca),
        ("state", &state),
        ("output", &site.out_dir),
    ] {
        set_settings(site, &below.join("sub").join("beat"), PERIOD)?;
        assert!(load_settings(&site.settings_file).is_err(), "{name} directory did not refuse");
    }
    Ok(())
}


#[test]
fn a_ca_file_named_in_the_fetch_settings_is_guarded() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    let other = tempdir()?;
    fs::write(other.path().join("fetch-ca.pem"), "x")?;
    let fetch = fs::read_to_string(&site.fetch_file)?;
    fs::write(
        &site.fetch_file,
        format!("{fetch}ca_file: {}\n", other.path().join("fetch-ca.pem").display()),
    )?;
    set_settings(site, &other.path().join("beat"), PERIOD)?;
    assert!(load_settings(&site.settings_file).is_err());
    set_settings(site, &beat_of(&fixture), PERIOD)?;
    assert!(load_settings(&site.settings_file).is_ok());
    Ok(())
}


#[test]
fn no_heartbeat_file_means_no_preparation() -> TestResult {
    let fixture = fixture()?;
    let settings = load_settings(&fixture.site.settings_file)?;
    assert!(prepare_heartbeat(&settings, &fixture.site.settings_file)?.is_none());
    Ok(())
}


#[test]
fn a_stale_heartbeat_is_removed_and_an_absent_one_is_fine() -> TestResult {
    let fixture = fixture()?;
    let beat = beat_of(&fixture);
    set_settings(&fixture.site, &beat, PERIOD)?;
    let settings = load_settings(&fixture.site.settings_file)?;
    assert_eq!(prepare_heartbeat(&settings, &fixture.site.settings_file)?, Some(beat.clone()));
    private_empty(&beat)?;
    assert_eq!(prepare_heartbeat(&settings, &fixture.site.settings_file)?, Some(beat.clone()));
    assert!(!beat.exists());
    Ok(())
}


#[test]
fn a_symlink_planted_at_the_heartbeat_path_is_unlinked_and_its_secret_target_is_intact() -> TestResult {
    let fixture = fixture()?;
    let beat = beat_of(&fixture);
    let secret = site_dir(&fixture.site)?.join("pg.pass");
    symlink(&secret, &beat)?;
    set_settings(&fixture.site, &beat, PERIOD)?;
    let settings = load_settings(&fixture.site.settings_file)?;
    prepare_heartbeat(&settings, &fixture.site.settings_file)?;
    assert!(fs::symlink_metadata(&beat).is_err());
    assert_eq!(fs::read(&secret)?, b"p");
    Ok(())
}


#[test]
fn a_secret_that_is_a_symlink_is_never_unlinked_by_the_heartbeat_start() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    let dir = site_dir(site)?;
    let links = tempdir()?;
    let link = links.path().join("ch.link");
    symlink(dir.join("ch.pass"), &link)?;
    let fetch = fs::read_to_string(&site.fetch_file)?;
    fs::write(
        &site.fetch_file,
        fetch.replace(&dir.join("ch.pass").display().to_string(), &link.display().to_string()),
    )?;
    set_settings(site, &beat_of(&fixture), PERIOD)?;
    let settings = load_settings(&site.settings_file)?;
    let moved = sla_report::settings::ServiceSettings {
        heartbeat_file: Some(link.clone()),
        ..settings
    };
    assert!(prepare_heartbeat(&moved, &site.settings_file).is_err());
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    Ok(())
}


#[test]
fn a_symlink_to_a_dangling_target_is_removed() -> TestResult {
    let fixture = fixture()?;
    let beat = beat_of(&fixture);
    symlink(fixture.beat_directory.path().join("nowhere"), &beat)?;
    set_settings(&fixture.site, &beat, PERIOD)?;
    let settings = load_settings(&fixture.site.settings_file)?;
    prepare_heartbeat(&settings, &fixture.site.settings_file)?;
    assert!(fs::symlink_metadata(&beat).is_err());
    Ok(())
}


#[test]
fn a_hard_link_to_a_secret_at_the_heartbeat_path_is_refused_and_kept() -> TestResult {
    let fixture = fixture()?;
    let beat = beat_of(&fixture);
    let secret = site_dir(&fixture.site)?.join("pg.pass");
    fs::hard_link(&secret, &beat)?;
    set_settings(&fixture.site, &beat, PERIOD)?;
    let settings = load_settings(&fixture.site.settings_file)?;
    assert!(prepare_heartbeat(&settings, &fixture.site.settings_file).is_err());
    assert_eq!(fs::read(&beat)?, b"p");
    assert_eq!(fs::read(&secret)?, b"p");
    Ok(())
}


#[test]
fn a_fifo_planted_at_the_heartbeat_path_is_removed_without_being_opened() -> TestResult {
    let fixture = fixture()?;
    let beat = beat_of(&fixture);
    assert!(Command::new("mkfifo").arg(&beat).status()?.success());
    assert!(fs::symlink_metadata(&beat)?.file_type().is_fifo());
    set_settings(&fixture.site, &beat, PERIOD)?;
    let settings = load_settings(&fixture.site.settings_file)?;
    prepare_heartbeat(&settings, &fixture.site.settings_file)?;
    assert!(fs::symlink_metadata(&beat).is_err());
    Ok(())
}


#[test]
fn a_relative_heartbeat_path_is_refused() -> TestResult {
    let fixture = fixture()?;
    set_settings(&fixture.site, Path::new("relative/beat"), PERIOD)?;
    assert!(load_settings(&fixture.site.settings_file).is_err());
    Ok(())
}


#[test]
fn a_healthy_round_touches_and_every_step_of_the_pause_touches_again() -> TestResult {
    let fixture = fixture()?;
    let beat = beat_of(&fixture);
    set_settings(&fixture.site, &beat, THREE_STEPS)?;
    let seen = Mutex::new(Vec::new());
    let wait = |step: Duration, _stop: &AtomicBool| {
        let present = fs::remove_file(&beat).is_ok();
        if let Ok(mut list) = seen.lock() {
            list.push((step.as_secs(), present));
        }
    };
    serving(&fixture.site.settings_file, 1, early_reload()?, &|| NOW, &wait)?;
    assert_eq!(*seen.lock().map_err(|_| "poisoned")?, [(PERIOD, true), (PERIOD, true), (LAST_STEP, true)]);
    assert!(!fixture.stub.requests.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(beat.exists());
    assert_eq!(fs::metadata(&beat)?.len(), 0);
    Ok(())
}


#[test]
fn an_unhealthy_round_never_touches_and_retries_within_the_cap() -> TestResult {
    let fixture = fixture()?;
    let beat = beat_of(&fixture);
    private_empty(&beat)?;
    set_settings(&fixture.site, &beat, LONG_ROUND)?;
    let seen = Mutex::new(Vec::new());
    let wait = |step: Duration, _stop: &AtomicBool| {
        if let Ok(mut list) = seen.lock() {
            list.push((step.as_secs(), beat.exists()));
        }
    };
    let fetch = fixture.site.fetch_file.clone();
    let now = || fs::remove_file(&fetch).map_or(0, |()| NOW);
    serving(&fixture.site.settings_file, 1, early_reload()?, &now, &wait)?;
    assert_eq!(*seen.lock().map_err(|_| "poisoned")?, [(PERIOD, false); RETRY_STEPS]);
    assert!(!beat.exists());
    assert!(fixture.stub.requests.lock().map_err(|_| "poisoned")?.is_empty());
    Ok(())
}


#[test]
fn a_heartbeat_symlinked_to_a_secret_is_replaced_and_the_secret_is_intact() -> TestResult {
    let fixture = fixture()?;
    let beat = beat_of(&fixture);
    let secret = site_dir(&fixture.site)?.join("ch.pass");
    symlink(&secret, &beat)?;
    set_settings(&fixture.site, &beat, PERIOD)?;
    serving(&fixture.site.settings_file, 1, early_reload()?, &|| NOW, &|_, _| {})?;
    assert!(fs::symlink_metadata(&beat)?.file_type().is_file());
    assert_eq!(fs::read(&secret)?, b"pw\n");
    Ok(())
}


fn figures(error: FigureError) -> RunError {
    RunError::Figures(Box::new(error))
}


#[test]
fn only_a_store_that_cannot_be_reached_makes_a_failure_unhealthy() -> TestResult {
    let unhealthy = [
        figures(FigureError::Fetch(FetchError::Timeout)),
        figures(FigureError::Fetch(FetchError::Database)),
        figures(FigureError::Fetch(FetchError::ReaderProfileChanged(1))),
        figures(FigureError::Fetch(FetchError::Body(std::io::Error::from(std::io::ErrorKind::TimedOut)))),
        RunError::Store(StoreError::Deadline),
        RunError::Store(StoreError::Unavailable),
        RunError::Store(StoreError::Database { code: "57P03".to_owned() }),
    ];
    unhealthy.iter().for_each(|error| assert!(failure_unhealthy(error), "{error:?}"));
    let healthy = [
        figures(FigureError::Fetch(FetchError::TooLarge)),
        figures(FigureError::Fetch(FetchError::TooManyPoints)),
        figures(FigureError::Fetch(FetchError::Stopped)),
        figures(FigureError::Sla(SlaError::InvalidObjective { objective_ppm: SOME_PPM })),
        RunError::Store(StoreError::TooLarge { bytes: SOME, max: 1 }),
        RunError::Store(StoreError::BadRow),
        RunError::Store(StoreError::Stopped),
        RunError::Store(StoreError::TenantMismatch),
        RunError::InvalidId,
    ];
    healthy.iter().for_each(|error| assert!(!failure_unhealthy(error), "{error:?}"));
    Ok(())
}


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[test]
fn a_change_of_class_is_logged_once_with_a_fixed_label() -> TestResult {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let shared = Arc::clone(&buffer);
            move || Capture(Arc::clone(&shared))
        })
        .with_ansi(false)
        .finish();
    tracing::dispatcher::with_default(&Dispatch::new(subscriber), || {
        let healthy = adopt_class(Health::default(), HealthClass::Healthy);
        let same = adopt_class(healthy, HealthClass::Healthy);
        adopt_class(same, HealthClass::StoreFailed)
    });
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("round health changed").count(), LOG_LINES, "{text}");
    assert!(text.contains("INFO") && text.contains("label=\"healthy\""), "{text}");
    assert!(text.contains("WARN") && text.contains("label=\"store_failed\""), "{text}");
    Ok(())
}


#[test]
fn a_dot_prefix_and_a_root_have_fixed_spellings() -> TestResult {
    assert_eq!(lexical(Path::new("./a/b")), PathBuf::from("a/b"));
    assert_eq!(parent_of(Path::new("/")), PathBuf::from("/"));
    assert_eq!(parent_of(Path::new("/a/b")), PathBuf::from("/a"));
    assert!(absolute_of(Path::new("")).is_err());
    Ok(())
}


#[test]
fn an_empty_path_in_the_settings_refuses_the_guards() -> TestResult {
    let fixture = fixture()?;
    let settings = load_settings(&fixture.site.settings_file)?;
    let variants = [
        sla_report::settings::ServiceSettings {
            output_dir: PathBuf::new(),
            ..settings.clone()
        },
        sla_report::settings::ServiceSettings {
            state_file: PathBuf::new(),
            ..settings.clone()
        },
        sla_report::settings::ServiceSettings {
            reports_file: PathBuf::new(),
            ..settings.clone()
        },
    ];
    variants.iter().for_each(|variant| assert!(guards_of(variant).is_err()));
    assert!(guards_of(&settings).is_ok());
    let guards = guards_of(&settings)?;
    assert!(check_against(Path::new("/run/sla/beat"), Path::new(""), &guards).is_err());
    Ok(())
}


#[test]
fn an_unparsable_database_file_refuses_the_guards_and_the_preparation() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    set_settings(site, &beat_of(&fixture), PERIOD)?;
    let settings = load_settings(&site.settings_file)?;
    fs::write(&site.pg_file, "garbage: 1\n")?;
    assert!(guards_of(&settings).is_err());
    assert!(prepare_heartbeat(&settings, &site.settings_file).is_err());
    Ok(())
}


#[test]
fn a_preparation_against_an_empty_settings_path_is_refused() -> TestResult {
    let fixture = fixture()?;
    let site = &fixture.site;
    set_settings(site, &beat_of(&fixture), PERIOD)?;
    let settings = load_settings(&site.settings_file)?;
    assert!(prepare_heartbeat(&settings, Path::new("")).is_err());
    Ok(())
}


const A_DAY_SECONDS: u64 = 86_400;


const TWO_PERIODS_AND_A_SECOND: u64 = 121;


fn waited_steps(pause: Duration) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    let waited = Mutex::new(Vec::new());
    let stop = AtomicBool::new(false);
    let wait = |step: Duration, _stop: &AtomicBool| {
        if let Ok(mut list) = waited.lock() {
            list.push(step.as_secs());
        }
    };
    pause_beating(pause, &stop, &wait, &|| {});
    let seen = waited.lock().map_err(|_| "poisoned")?.clone();
    Ok(seen)
}


#[test]
fn the_waited_steps_sum_to_the_planned_pause_each_within_one_period() -> TestResult {
    let healthy_day = waited_steps(wait_for(health(HealthClass::Healthy), Duration::from_secs(A_DAY_SECONDS)))?;
    assert_eq!(healthy_day.iter().sum::<u64>(), A_DAY_SECONDS);
    assert!(healthy_day.iter().all(|step| *step <= PERIOD && *step > 0));
    let remainder = waited_steps(Duration::from_secs(TWO_PERIODS_AND_A_SECOND))?;
    assert_eq!(remainder, [PERIOD, PERIOD, 1]);
    let capped = waited_steps(wait_for(health(HealthClass::StoreFailed), Duration::from_secs(A_DAY_SECONDS)))?;
    assert_eq!(capped.iter().sum::<u64>(), RETRY_CAP);
    assert!(capped.iter().all(|step| *step <= PERIOD && *step > 0));
    Ok(())
}
