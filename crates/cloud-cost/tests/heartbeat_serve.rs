#![cfg(unix)]


#[path = "common/logging.rs"]
mod logging;
#[path = "common/rig.rs"]
mod rig_support;
#[path = "common/s3.rs"]
mod s3;
#[path = "common/site.rs"]
mod site_support;
#[path = "common/types.rs"]
mod types;


use cloud_cost::load::LoadOutcome;
use cloud_cost::read::DailyQuery;
use cloud_cost::serve::{boxed_reload_audit, start_with, Finish, RunControl, Tools, PAUSE_SLICE};
use cloud_cost::service::{load_service, open_live, ServiceSettings};
use core_audit::log::open_file_log;
use core_config::heartbeat::UNREACHED_RETRY_SECONDS;
use core_config::reload::{reload, ReloadOutcome};
use logging::captured;
use rig_support::{at, clickhouse_text, put, service_text, settings_of, source_text, sources_text, SOURCE_ID, TENANT};
use s3::http;
use site_support::{count, site, statements, Site};
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::{tempdir, TempDir};
use types::TestResult;


const NOW_MS: u64 = 1_768_867_200_000;


const OLD_SECONDS: u64 = 1000;


const SHORT_INTERVAL: u64 = 60;


const BEAT_INTERVAL: u64 = 120;


const LONG_INTERVAL: u64 = 3600;


const SLICES_PER_MINUTE: usize = 600;


const CAPPED_SLICES: usize = 3000;


const THREE_ROUNDS: usize = 3;


const TWO_ROUNDS: usize = 2;


const PRIVATE: u32 = 0o600;


const TWO_PERIODS: usize = 2 * SLICES_PER_MINUTE;


const FIRST: usize = 1;


const REFUSING: &str = "SELECT * FROM cloud_cost_sync_seen";


struct Run {
    dir: TempDir,
    site: Site,
}


fn heartbeat_of(run: &Run) -> PathBuf {
    run.dir.path().join("hb")
}


fn run_site(interval: u64, refusing: &'static str) -> Result<Run, Box<dyn Error>> {
    let built = site(refusing)?;
    let dir = tempdir()?;
    let settings = ServiceSettings {
        heartbeat_file: Some(dir.path().join("hb")),
        ..settings_of(&built.rig, interval)
    };
    put(&built.rig, "service.yaml", &service_text(&settings))?;
    Ok(Run { dir, site: built })
}


fn old() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(OLD_SECONDS)
}


fn age(path: &Path) -> bool {
    fs::File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(old()))
        .is_ok()
}


fn recent(path: &Path) -> Option<bool> {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .map(|modified| modified > old())
}


fn serve_recorded(run: &Run, rounds: usize, stop: &AtomicBool, on_slice: &dyn Fn(usize)) -> Result<(Finish, Vec<Duration>), Box<dyn Error>> {
    let durations = RefCell::new(Vec::new());
    let slices = Cell::<usize>::default();
    let load = |_config: &_, _export: &_, _version: u64, _elapsed: &dyn Fn() -> Duration| Ok(LoadOutcome::default());
    let read = |_config: &_, _tenant: &str, _query: &DailyQuery| Ok(Vec::new());
    let now = || NOW_MS;
    let sleep = |slice: Duration| {
        durations.borrow_mut().push(slice);
        slices.set(slices.get() + 1);
        on_slice(slices.get());
    };
    let tools = Tools {
        http: &http,
        load: &load,
        read: &read,
        now_ms: &now,
        sleep: &sleep,
    };
    let finish = start_with(load_service, &at(&run.site.rig, "service.yaml"), &RunControl { rounds, stop }, &tools)?;
    Ok((finish, durations.take()))
}


fn serve_hooked(run: &Run, rounds: usize, stop: &AtomicBool, on_slice: &dyn Fn(usize)) -> Result<Finish, Box<dyn Error>> {
    Ok(serve_recorded(run, rounds, stop, on_slice)?.0)
}


fn count_slices(run: &Run, rounds: usize) -> Result<(Finish, usize), Box<dyn Error>> {
    let slices = Cell::<usize>::default();
    let stop = AtomicBool::new(false);
    let finish = serve_hooked(run, rounds, &stop, &|_count| slices.set(slices.get() + 1))?;
    Ok((finish, slices.get()))
}


#[test]
fn a_healthy_service_creates_and_keeps_the_heartbeat_through_the_production_entry_point() -> TestResult {
    logging::anchor();
    let mut run = run_site(SHORT_INTERVAL, "")?;
    let heartbeat = heartbeat_of(&run);
    let first_slice = RefCell::new(None);
    let stop = AtomicBool::new(false);
    let finish = serve_hooked(&run, 1, &stop, &|count| {
        if count == 1 {
            *first_slice.borrow_mut() = Some(fs::metadata(&heartbeat).map(|metadata| metadata.len()).ok());
        }
    })?;
    assert_eq!(finish, Finish::RoundCap);
    assert_eq!(*first_slice.borrow(), Some(Some(0)));
    assert_eq!(fs::metadata(&heartbeat)?.len(), 0);
    assert!(count(&statements(&mut run.site), "cloud_cost_ddl") >= 1);
    Ok(())
}


#[test]
fn a_failing_source_never_creates_the_heartbeat_and_removes_a_stale_one_at_start() -> TestResult {
    logging::anchor();
    let run = run_site(SHORT_INTERVAL, REFUSING)?;
    let heartbeat = heartbeat_of(&run);
    fs::write(&heartbeat, "")?;
    fs::set_permissions(&heartbeat, PermissionsExt::from_mode(PRIVATE))?;
    let seen = RefCell::new(Vec::new());
    let stop = AtomicBool::new(false);
    let finish = serve_hooked(&run, TWO_ROUNDS, &stop, &|_count| {
        seen.borrow_mut().push(fs::metadata(&heartbeat).is_ok())
    })?;
    assert_eq!(finish, Finish::RoundCap);
    assert_eq!(seen.borrow().len(), TWO_ROUNDS * SLICES_PER_MINUTE);
    assert!(seen.borrow().iter().all(|present| !present));
    assert!(fs::metadata(&heartbeat).is_err());
    Ok(())
}


#[test]
fn the_wait_after_a_failed_round_is_capped_and_after_a_healthy_one_is_the_interval() -> TestResult {
    logging::anchor();
    let failing = run_site(LONG_INTERVAL, REFUSING)?;
    assert_eq!(count_slices(&failing, TWO_ROUNDS)?, (Finish::RoundCap, TWO_ROUNDS * CAPPED_SLICES));
    let healthy = run_site(BEAT_INTERVAL, "")?;
    assert_eq!(count_slices(&healthy, 1)?, (Finish::RoundCap, TWO_PERIODS));
    Ok(())
}


#[test]
fn a_healthy_pause_touches_once_per_period_and_not_before() -> TestResult {
    logging::anchor();
    let run = run_site(BEAT_INTERVAL, "")?;
    let heartbeat = heartbeat_of(&run);
    let observed = RefCell::new(Vec::new());
    let stop = AtomicBool::new(false);
    let finish = serve_hooked(&run, 1, &stop, &|count| {
        let at_edge = [FIRST, SLICES_PER_MINUTE, SLICES_PER_MINUTE + 1, TWO_PERIODS].contains(&count);
        if at_edge {
            observed.borrow_mut().push((count, recent(&heartbeat)));
            age(&heartbeat);
        }
    })?;
    assert_eq!(finish, Finish::RoundCap);
    assert_eq!(
        *observed.borrow(),
        vec![
            (FIRST, Some(true)),
            (SLICES_PER_MINUTE, Some(false)),
            (SLICES_PER_MINUTE + 1, Some(true)),
            (TWO_PERIODS, Some(false)),
        ]
    );
    assert_eq!(recent(&heartbeat), Some(true));
    Ok(())
}


#[test]
fn a_stop_during_the_slice_that_ends_a_period_does_not_touch() -> TestResult {
    logging::anchor();
    let run = run_site(BEAT_INTERVAL, "")?;
    let heartbeat = heartbeat_of(&run);
    let stop = AtomicBool::new(false);
    let finish = serve_hooked(&run, THREE_ROUNDS, &stop, &|count| {
        if count == 1 {
            age(&heartbeat);
        }
        if count == SLICES_PER_MINUTE {
            stop.store(true, Ordering::SeqCst);
        }
    })?;
    assert_eq!(finish, Finish::Interrupted);
    assert_eq!(recent(&heartbeat), Some(false));
    Ok(())
}


#[test]
fn health_changes_are_logged_once_each_over_many_rounds() -> TestResult {
    logging::anchor();
    let healthy = run_site(SHORT_INTERVAL, "")?;
    let (finish, text) = captured(|| count_slices(&healthy, THREE_ROUNDS));
    assert_eq!(finish?.0, Finish::RoundCap);
    assert_eq!(text.matches("heartbeat resumed").count(), 1);
    assert_eq!(text.matches("heartbeat paused").count(), 0);
    let failing = run_site(SHORT_INTERVAL, REFUSING)?;
    let (failed, failed_text) = captured(|| count_slices(&failing, THREE_ROUNDS));
    assert_eq!(failed?.0, Finish::RoundCap);
    assert_eq!(failed_text.matches("heartbeat paused").count(), 1);
    assert!(failed_text.contains("failed_source"));
    assert_eq!(failed_text.matches("heartbeat resumed").count(), 0);
    Ok(())
}


fn refuses_start(run: &Run, heartbeat: &Path) -> TestResult {
    let settings = ServiceSettings {
        heartbeat_file: Some(heartbeat.to_path_buf()),
        ..settings_of(&run.site.rig, SHORT_INTERVAL)
    };
    put(&run.site.rig, "service.yaml", &service_text(&settings))?;
    let stop = AtomicBool::new(false);
    let rounds = Cell::<usize>::default();
    let outcome = serve_hooked(run, 1, &stop, &|_count| rounds.set(rounds.get() + 1));
    assert!(outcome.is_err());
    assert_eq!(rounds.get(), 0);
    Ok(())
}


#[test]
fn a_start_with_a_heartbeat_inside_a_protected_place_is_refused_before_any_round() -> TestResult {
    logging::anchor();
    let run = run_site(SHORT_INTERVAL, "")?;
    let rig_dir = run.site.rig.dir.path().to_path_buf();
    refuses_start(&run, &rig_dir.join("audit.log"))?;
    refuses_start(&run, &rig_dir.join("hb"))?;
    refuses_start(&run, &rig_dir.join("secrets/acme/hb"))?;
    refuses_start(&run, &rig_dir.join("pg.pass"))?;
    refuses_start(&run, Path::new("hb"))?;
    Ok(())
}


#[test]
fn a_heartbeat_path_through_a_symlinked_directory_into_the_secrets_is_refused_and_nothing_is_written() -> TestResult {
    logging::anchor();
    let run = run_site(SHORT_INTERVAL, "")?;
    let secrets = run.site.rig.dir.path().join("secrets/acme");
    let link = run.dir.path().join("link");
    std::os::unix::fs::symlink(&secrets, &link)?;
    refuses_start(&run, &link.join("hb"))?;
    assert!(fs::symlink_metadata(secrets.join("hb")).is_err());
    Ok(())
}


const ENDPOINT: &str = "http://127.0.0.1:9";


#[test]
fn a_reload_that_moves_a_secret_or_a_ca_file_to_the_heartbeat_directory_is_refused() -> TestResult {
    logging::anchor();
    let run = run_site(SHORT_INTERVAL, "")?;
    let rig = &run.site.rig;
    let settings = load_service(&at(rig, "service.yaml"))?;
    let log = Arc::new(open_file_log(&settings.audit_file)?);
    let engine = open_live(&at(rig, "service.yaml"), settings.clone(), boxed_reload_audit(&log))?;
    let inside = run.dir.path().join("ca.pem").display().to_string();
    let original_clickhouse = clickhouse_text(rig, ENDPOINT, TENANT);
    put(rig, "clickhouse.yaml", &format!("{original_clickhouse}ca_file: {inside}\n"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")));
    put(rig, "clickhouse.yaml", &original_clickhouse)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Unchanged));
    let own = format!("{}    ca_file: {inside}\n", source_text(ENDPOINT, SOURCE_ID, TENANT));
    put(rig, "sources.yaml", &sources_text(rig, &[own], "secrets"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")));
    let elsewhere = at(rig, "ca.pem").display().to_string();
    let allowed = format!("{}    ca_file: {elsewhere}\n", source_text(ENDPOINT, SOURCE_ID, TENANT));
    put(rig, "sources.yaml", &sources_text(rig, &[allowed], "secrets"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    put(
        rig,
        "sources.yaml",
        &sources_text(rig, &[source_text(ENDPOINT, SOURCE_ID, TENANT)], "secrets"),
    )?;
    let moved = ServiceSettings {
        heartbeat_file: Some(run.dir.path().join("other")),
        ..settings
    };
    put(rig, "service.yaml", &service_text(&moved))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("start-only")));
    Ok(())
}


fn assert_slices(durations: &[Duration], planned: Duration) {
    assert!(durations.iter().all(|slice| *slice == PAUSE_SLICE));
    assert_eq!(durations.iter().sum::<Duration>(), planned);
}


#[test]
fn every_sleep_is_one_slice_and_they_add_up_to_the_planned_wait() -> TestResult {
    logging::anchor();
    let stop = AtomicBool::new(false);
    let healthy = run_site(BEAT_INTERVAL, "")?;
    let (_finish, durations) = serve_recorded(&healthy, 1, &stop, &|_count| ())?;
    assert_slices(&durations, Duration::from_secs(BEAT_INTERVAL));
    let failing = run_site(LONG_INTERVAL, REFUSING)?;
    let (_failed, capped) = serve_recorded(&failing, 1, &stop, &|_count| ())?;
    assert_slices(&capped, Duration::from_secs(UNREACHED_RETRY_SECONDS));
    Ok(())
}


#[test]
fn a_ca_file_below_a_symlinked_directory_protects_the_real_directory_and_is_kept() -> TestResult {
    logging::anchor();
    let run = run_site(SHORT_INTERVAL, "")?;
    let real = run.dir.path().join("real");
    fs::create_dir(&real)?;
    let link = run.dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link)?;
    let ca_real = real.join("ca.pem");
    let target = run.dir.path().join("target.pem");
    fs::write(&target, "ca")?;
    std::os::unix::fs::symlink(&target, &ca_real)?;
    let ca_link = link.join("ca.pem");
    let original = clickhouse_text(&run.site.rig, ENDPOINT, TENANT);
    put(&run.site.rig, "clickhouse.yaml", &format!("{original}ca_file: {}\n", ca_link.display()))?;
    refuses_start(&run, &ca_real)?;
    assert!(fs::symlink_metadata(&ca_real)?.file_type().is_symlink());
    Ok(())
}


#[test]
fn a_heartbeat_beside_a_credentials_file_behind_a_symlinked_tenant_directory_is_refused_at_start() -> TestResult {
    logging::anchor();
    let run = run_site(SHORT_INTERVAL, "")?;
    let secrets = run.site.rig.dir.path().join("secrets");
    let real = run.dir.path().join("real-acme");
    fs::rename(secrets.join("acme"), &real)?;
    std::os::unix::fs::symlink(&real, secrets.join("acme"))?;
    refuses_start(&run, &real.join("hb"))?;
    refuses_start(&run, &secrets.join("acme/hb"))?;
    assert!(fs::symlink_metadata(real.join("hb")).is_err());
    let accepted = run.dir.path().join("elsewhere");
    fs::create_dir(&accepted)?;
    let settings = ServiceSettings {
        heartbeat_file: Some(accepted.join("hb")),
        ..settings_of(&run.site.rig, SHORT_INTERVAL)
    };
    put(&run.site.rig, "service.yaml", &service_text(&settings))?;
    let stop = AtomicBool::new(false);
    assert!(serve_hooked(&run, 1, &stop, &|_count| ()).is_ok());
    Ok(())
}


#[test]
fn a_reload_that_symlinks_a_tenant_directory_to_the_heartbeat_directory_is_refused_and_audited() -> TestResult {
    logging::anchor();
    let run = run_site(SHORT_INTERVAL, "")?;
    let rig = &run.site.rig;
    let settings = load_service(&at(rig, "service.yaml"))?;
    let log = Arc::new(open_file_log(&settings.audit_file)?);
    let engine = open_live(&at(rig, "service.yaml"), settings, boxed_reload_audit(&log))?;
    let moved = at(rig, "secrets2");
    fs::create_dir(&moved)?;
    std::os::unix::fs::symlink(run.dir.path(), moved.join("acme"))?;
    put(
        rig,
        "sources.yaml",
        &sources_text(rig, &[source_text(ENDPOINT, SOURCE_ID, TENANT)], "secrets2"),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")));
    put(
        rig,
        "sources.yaml",
        &sources_text(rig, &[source_text(ENDPOINT, SOURCE_ID, TENANT)], "secrets"),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Unchanged));
    assert!(fs::read_to_string(at(rig, "audit.log"))?.contains("denied"));
    Ok(())
}
