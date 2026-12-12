use crate::site::{declarations_text, site, Site, PG_PASSWORD};
use crate::types::TestResult;
use backup_monitor::borg::BorgError;
use backup_monitor::check::{CheckError, RepositoryCheck, RoundOutcome};
use backup_monitor::heartbeat::{
    absolute_path, check_class, check_heartbeat_file, class_label, is_healthy, new_heartbeat, next_due_for, note_class, prepare_heartbeat,
    protected_paths, restore_class, touch_heartbeat, turn_label, validate_heartbeat, Class, Turn, MAX_JOB_TICKS, MAX_PAUSE_STEPS,
};
use backup_monitor::model::Listing;
use backup_monitor::report::ReportError;
use backup_monitor::restic::ResticError;
use backup_monitor::serve::{production_schedule, run_job, start, Schedule, StartOptions};
use backup_monitor::service::{
    load_settings, Programs, RoundError, ServiceSettings, Timing, COMMAND_DEADLINE_SECONDS, MAX_INTERVAL_SECONDS, MAX_ROUND_SECONDS,
};
use backup_monitor::types::{InterruptWait, SettingsReader};
use core_config::thread::spawn_job_named;
use core_config::types::JobSpawnFn;
use core_pg::settings::PgSettings;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::error::Error;
use std::fs;
use std::future::{pending, ready};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use time::macros::datetime;
use time::OffsetDateTime;
use tokio::sync::oneshot;
use tracing::Dispatch;


const PATIENT: Duration = Duration::from_secs(120);


const GUARD: Duration = Duration::from_secs(120);


const ONE_ROUND: usize = 1;


const TWO_ROUNDS: usize = 2;


const PERIOD: u64 = 60;


const RETRY: u64 = 300;


const PLANNED: u64 = 3600;


const THREE_TICKS: u64 = 3;


const SILENT_PERIODS: u64 = 2;


const LOG_LINES: usize = 3;


const BARE_FILES: usize = 3;


const BARE_DIRECTORIES: usize = 2;


const PG_FILES: usize = 5;


const PG_DIRECTORIES: usize = 4;


const MODE_MASK: u32 = 0o777;


const PRIVATE_FILE: u32 = 0o600;


const STEP: Duration = Duration::from_secs(PERIOD + 1);


const SPIN: Duration = Duration::from_millis(1);


const SPIN_ATTEMPTS: usize = 60_000;


const SHORT_INTERVAL: u64 = 1;


const NO_PORT: u16 = 1;


const NOW: OffsetDateTime = datetime!(2026-11-20 12:00 UTC);


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
struct Waits {
    log: Arc<Mutex<Vec<(u64, bool)>>>,
}


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}


fn clock() -> OffsetDateTime {
    NOW
}


fn reader() -> SettingsReader {
    Arc::new(|file: &Path| load_settings(file))
}


fn quick_reader() -> SettingsReader {
    Arc::new(|file: &Path| {
        let mut settings = load_settings(file)?;
        settings.interval_seconds = SHORT_INTERVAL;
        settings.restore_interval_seconds = SHORT_INTERVAL;
        Ok(settings)
    })
}


fn options(site: &Site, rounds: usize, schedule: Schedule) -> StartOptions {
    StartOptions {
        programs: Programs {
            restic: site.restic.clone(),
            borg: PathBuf::from("/nonexistent/borg"),
        },
        timing: Timing {
            command_deadline: PATIENT,
            max_round: Duration::from_secs(MAX_ROUND_SECONDS),
        },
        read: reader(),
        rounds,
        euid: euid(),
        clock,
        schedule,
        spawn: spawn_job_named,
    }
}


fn recording_schedule(waits: &Waits, heartbeat: &Path, remove: bool) -> Schedule {
    let now = Arc::new(AtomicU64::new(0));
    let read = Arc::clone(&now);
    let log = Arc::clone(&waits.log);
    let file = heartbeat.to_path_buf();
    Schedule {
        elapsed: Arc::new(move |_started| read.load(Ordering::SeqCst)),
        wait: Arc::new(move |_started, due| {
            let present = file.exists();
            if present && remove {
                if let Err(failure) = fs::remove_file(&file) {
                    tracing::warn!(kind = ?failure.kind(), "test heartbeat removal failed");
                }
            }
            log.lock().unwrap_or_else(PoisonError::into_inner).push((due, present));
            now.store(due, Ordering::SeqCst);
            Box::pin(ready(()))
        }),
    }
}


fn never() -> InterruptWait {
    Box::pin(pending())
}


fn recording() -> Handler {
    Arc::new(|sql| {
        if sql.contains("backup_restore_record") {
            Reply::Rows(vec![["ok", "1", "0", "0", "0", "1"].iter().map(|cell| (*cell).to_owned()).collect()])
        } else {
            Reply::Done
        }
    })
}


fn failing_first_store(calls: &Arc<AtomicUsize>) -> Handler {
    let counter = Arc::clone(calls);
    Arc::new(move |sql| {
        if sql.contains("SELECT outcome, written") {
            if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                Reply::Error("store is down")
            } else {
                Reply::Rows(vec![["ok", "1", "0", "0", "0", "1"].iter().map(|cell| (*cell).to_owned()).collect()])
            }
        } else if sql.contains("backup_restore_record") {
            Reply::Rows(vec![["ok", "1", "0", "0", "0", "1"].iter().map(|cell| (*cell).to_owned()).collect()])
        } else {
            Reply::Done
        }
    })
}


async fn running_site(handler: Handler, declarations: &str) -> Result<(Fake, Site), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    let built = site(fake.port, &pki.ca_pem, declarations)?;
    Ok((fake, built))
}


fn heartbeat_dir() -> Result<(tempfile::TempDir, PathBuf), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let file = dir.path().join("heartbeat");
    Ok((dir, file))
}


fn with_heartbeat(site: &Site, path: &Path) -> TestResult {
    let mut text = fs::read_to_string(&site.settings)?;
    text.push_str(&format!("heartbeat_file: {}\n", path.display()));
    fs::write(&site.settings, text)?;
    Ok(())
}


async fn run_start(site: &Site, rounds: usize, schedule: Schedule) -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(GUARD, start(&site.settings, options(site, rounds, schedule), never()))
        .await
        .map_err(|_elapsed| "the service hung")?
}


fn args_lines(site: &Site) -> usize {
    fs::read_to_string(site.bin.join("args")).map_or(0, |text| text.lines().count())
}


fn retry_dues() -> Vec<u64> {
    (1..=RETRY / PERIOD).map(|step| step * PERIOD).collect()
}


fn waits_of(waits: &Waits) -> Vec<(u64, bool)> {
    waits.log.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


fn healthy_pair(path: Option<PathBuf>) -> backup_monitor::heartbeat::Heartbeat {
    let mut heartbeat = new_heartbeat(path);
    heartbeat.check = Class::Healthy;
    heartbeat.restore = Class::Healthy;
    heartbeat
}


fn checked(error: Option<CheckError>) -> (String, Result<RepositoryCheck, CheckError>) {
    let result = match error {
        Some(failure) => Err(failure),
        None => Ok(RepositoryCheck {
            listing: Listing {
                repository: "alpha".to_owned(),
                snapshots: Vec::new(),
                skipped: Default::default(),
            },
            findings: Vec::new(),
            previous_unreadable: false,
        }),
    };
    ("alpha".to_owned(), result)
}


fn round_of(repositories: Vec<(String, Result<RepositoryCheck, CheckError>)>) -> Result<RoundOutcome, RoundError> {
    Ok(RoundOutcome {
        repositories,
        refused_restic: Vec::new(),
        refused_borg: Vec::new(),
        coverage: Vec::new(),
        not_run: Vec::new(),
        next_start: 0,
    })
}


fn pg_files() -> PgSettings {
    PgSettings {
        host: "db".to_owned(),
        port: 1,
        database: "d".to_owned(),
        user: "u".to_owned(),
        password_file: "/cfg/g/pg.pass".to_owned(),
        ca_file: "/cfg/h/sub/ca.pem".to_owned(),
        connect_timeout_secs: 1,
        statement_timeout_secs: 1,
    }
}


fn isolated_settings() -> ServiceSettings {
    ServiceSettings {
        tenant: "acme".to_owned(),
        declarations_file: PathBuf::from("/cfg/b/declarations.yaml"),
        state_dir: PathBuf::from("/cfg/e/state"),
        secrets_dir: PathBuf::from("/cfg/f/secrets"),
        pg_settings: PathBuf::from("/cfg/c/pg.yaml"),
        audit_file: PathBuf::from("/cfg/d/audit.log"),
        interval_seconds: PLANNED,
        restore_interval_seconds: PLANNED,
        heartbeat_file: None,
    }
}


const SETTINGS_FILE: &str = "/cfg/a/settings.yaml";


fn refused(path: &str) -> bool {
    let settings = isolated_settings();
    let protected = protected_paths(&settings, Some(&pg_files()));
    check_heartbeat_file(Path::new(path), Path::new(SETTINGS_FILE), &protected).is_err()
}


#[test]
fn the_labels_are_fixed_words() -> TestResult {
    let labels: Vec<&str> = [
        Class::NotReadYet,
        Class::Healthy,
        Class::RoundRefused,
        Class::Spawn,
        Class::Report,
        Class::AllRepositoriesFailed,
        Class::StoreFailed,
    ]
    .into_iter()
    .map(class_label)
    .collect();
    assert_eq!(
        labels,
        [
            "not_read_yet",
            "healthy",
            "round_refused",
            "spawn",
            "report",
            "all_repositories_failed",
            "store_failed"
        ]
    );
    assert_eq!((turn_label(Turn::Check), turn_label(Turn::Restore)), ("check", "restore"));
    Ok(())
}


#[test]
fn a_new_heartbeat_is_unhealthy_and_touches_nothing() -> TestResult {
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = new_heartbeat(Some(file.clone()));
    assert!(!is_healthy(&heartbeat));
    assert_eq!((heartbeat.check, heartbeat.restore), (Class::NotReadYet, Class::NotReadYet));
    touch_heartbeat(&mut heartbeat);
    assert!(!file.exists());
    assert_eq!(heartbeat.touches, 0);
    heartbeat.check = Class::Healthy;
    assert!(!is_healthy(&heartbeat));
    touch_heartbeat(&mut heartbeat);
    assert!(!file.exists());
    Ok(())
}


#[test]
fn a_healthy_heartbeat_touches_its_file_and_one_without_a_path_touches_nothing() -> TestResult {
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = healthy_pair(Some(file.clone()));
    assert!(is_healthy(&heartbeat));
    touch_heartbeat(&mut heartbeat);
    assert!(file.exists());
    assert_eq!(heartbeat.touches, 1);
    let mut silent = healthy_pair(None);
    touch_heartbeat(&mut silent);
    assert_eq!(silent.touches, 0);
    Ok(())
}


#[test]
fn a_restore_turn_that_is_not_healthy_keeps_the_file_untouched() -> TestResult {
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = healthy_pair(Some(file.clone()));
    heartbeat.restore = Class::StoreFailed;
    touch_heartbeat(&mut heartbeat);
    assert!(!file.exists());
    Ok(())
}


#[test]
fn the_check_class_follows_the_failures_of_the_round() -> TestResult {
    assert_eq!(check_class(&Err(RoundError::StateChanged)), Class::RoundRefused);
    assert_eq!(check_class(&round_of(Vec::new())), Class::Healthy);
    assert_eq!(check_class(&round_of(vec![checked(None)])), Class::Healthy);
    assert_eq!(
        check_class(&round_of(vec![checked(None), checked(Some(CheckError::Restic(ResticError::Timeout)))])),
        Class::Healthy
    );
    assert_eq!(
        check_class(&round_of(vec![checked(Some(CheckError::Restic(ResticError::Timeout)))])),
        Class::AllRepositoriesFailed
    );
    assert_eq!(
        check_class(&round_of(vec![checked(None), checked(Some(CheckError::Restic(ResticError::Spawn)))])),
        Class::Spawn
    );
    assert_eq!(
        check_class(&round_of(vec![checked(None), checked(Some(CheckError::Borg(BorgError::Spawn)))])),
        Class::Spawn
    );
    assert_eq!(
        check_class(&round_of(vec![checked(None), checked(Some(CheckError::Report(ReportError::Refused)))])),
        Class::Report
    );
    assert_eq!(
        check_class(&round_of(vec![checked(None), checked(Some(CheckError::NoStateDirectory))])),
        Class::Report
    );
    Ok(())
}


#[test]
fn the_restore_class_and_the_retry_due_follow_the_store() -> TestResult {
    assert_eq!(restore_class(true, false), Class::RoundRefused);
    assert_eq!(restore_class(true, true), Class::RoundRefused);
    assert_eq!(restore_class(false, true), Class::Healthy);
    assert_eq!(restore_class(false, false), Class::StoreFailed);
    assert_eq!(next_due_for(Class::Healthy, PLANNED, 0), PLANNED);
    assert_eq!(next_due_for(Class::StoreFailed, PLANNED, 0), RETRY);
    assert_eq!(next_due_for(Class::Spawn, PLANNED, PERIOD), PERIOD + RETRY);
    assert_eq!(next_due_for(Class::Spawn, PERIOD, 0), PERIOD);
    assert_eq!(next_due_for(Class::Spawn, PLANNED, u64::MAX), PLANNED);
    Ok(())
}


#[test]
fn the_step_bounds_cover_the_longest_wait_and_the_longest_job() -> TestResult {
    assert_eq!(MAX_PAUSE_STEPS, MAX_INTERVAL_SECONDS.div_ceil(PERIOD) + 1);
    assert_eq!(MAX_JOB_TICKS, (MAX_ROUND_SECONDS + COMMAND_DEADLINE_SECONDS).div_ceil(PERIOD));
    Ok(())
}


#[test]
fn a_class_change_logs_one_fixed_line_and_a_repeat_logs_none() -> TestResult {
    LazyLock::force(&ANCHOR);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let capture = Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer({
                let writer = Capture(Arc::clone(&sink));
                move || writer.clone()
            })
            .with_ansi(false)
            .finish(),
    );
    let mut heartbeat = new_heartbeat(None);
    tracing::dispatcher::with_default(&capture, || {
        note_class(&mut heartbeat, Turn::Check, Class::NotReadYet);
        note_class(&mut heartbeat, Turn::Check, Class::Spawn);
        note_class(&mut heartbeat, Turn::Check, Class::Spawn);
        note_class(&mut heartbeat, Turn::Check, Class::Healthy);
        note_class(&mut heartbeat, Turn::Restore, Class::StoreFailed);
        note_class(&mut heartbeat, Turn::Restore, Class::StoreFailed);
    });
    let text = String::from_utf8(sink.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), LOG_LINES);
    assert!(lines
        .iter()
        .any(|line| line.contains("turn_name=\"check\"") && line.contains("class_name=\"spawn\"") && line.contains("WARN")));
    assert!(lines.iter().any(|line| line.contains("class_name=\"healthy\"") && line.contains("INFO")));
    assert!(lines
        .iter()
        .any(|line| line.contains("turn_name=\"restore\"") && line.contains("class_name=\"store_failed\"")));
    assert_eq!((heartbeat.check, heartbeat.restore), (Class::Healthy, Class::StoreFailed));
    Ok(())
}


#[test]
fn every_protected_file_and_directory_alone_refuses_the_heartbeat() -> TestResult {
    assert!(refused(SETTINGS_FILE));
    assert!(refused("/cfg/b/declarations.yaml"));
    assert!(refused("/cfg/c/pg.yaml"));
    assert!(refused("/cfg/d/audit.log"));
    assert!(refused("/cfg/g/pg.pass"));
    assert!(refused("/cfg/h/sub/ca.pem"));
    Ok(())
}


#[test]
fn a_heartbeat_inside_a_protected_directory_is_refused() -> TestResult {
    assert!(refused("/cfg/e/state"));
    assert!(refused("/cfg/e/state/heartbeat"));
    assert!(refused("/cfg/f/secrets/heartbeat"));
    assert!(refused("/cfg/g/heartbeat"));
    assert!(refused("/cfg/h/sub/heartbeat"));
    assert!(refused("/cfg/h/sub/deeper/heartbeat"));
    Ok(())
}


#[test]
fn a_heartbeat_elsewhere_is_accepted_and_the_path_rules_still_apply() -> TestResult {
    assert!(!refused("/run/ostyr-backup-monitor/heartbeat"));
    assert!(!refused("/cfg/e/state-other/heartbeat"));
    assert!(!refused("/cfg/h/heartbeat"));
    assert!(refused("relative/heartbeat"));
    assert!(refused("/run/x/../heartbeat"));
    Ok(())
}


#[test]
fn the_database_files_are_protected_only_once_the_file_is_read() -> TestResult {
    let mut settings = isolated_settings();
    settings.heartbeat_file = Some(PathBuf::from("/cfg/g/heartbeat"));
    assert!(validate_heartbeat(&settings, Path::new(SETTINGS_FILE), None).is_ok());
    assert!(validate_heartbeat(&settings, Path::new(SETTINGS_FILE), Some(&pg_files())).is_err());
    settings.heartbeat_file = None;
    assert!(validate_heartbeat(&settings, Path::new(SETTINGS_FILE), Some(&pg_files())).is_ok());
    let without = protected_paths(&settings, None);
    let with = protected_paths(&settings, Some(&pg_files()));
    assert_eq!((without.files.len(), without.directories.len()), (BARE_FILES, BARE_DIRECTORIES));
    assert_eq!((with.files.len(), with.directories.len()), (PG_FILES, PG_DIRECTORIES));
    Ok(())
}


#[test]
fn a_settings_file_with_a_bad_heartbeat_path_is_refused_on_load() -> TestResult {
    let site = site(NO_PORT, "", &declarations_text("acme", &["alpha"], 0))?;
    let good = fs::read_to_string(&site.settings)?;
    let (_dir, file) = heartbeat_dir()?;
    fs::write(&site.settings, format!("{good}heartbeat_file: {}\n", file.display()))?;
    assert_eq!(load_settings(&site.settings)?.heartbeat_file, Some(file));
    fs::write(&site.settings, format!("{good}heartbeat_file: relative\n"))?;
    assert!(load_settings(&site.settings).is_err());
    fs::write(&site.settings, format!("{good}heartbeat_file: {}\n", site.settings.display()))?;
    assert!(load_settings(&site.settings).is_err());
    fs::write(&site.settings, format!("{good}heartbeat_file: {}/heartbeat\n", site.secrets.display()))?;
    assert!(load_settings(&site.settings).is_err());
    fs::write(&site.settings, format!("{good}heartbeat_file: {}/heartbeat\n", site.state.display()))?;
    assert!(load_settings(&site.settings).is_err());
    [&site.declarations, &site.audit, &site.pg].iter().try_for_each(|protected_file| {
        fs::write(&site.settings, format!("{good}heartbeat_file: {}\n", protected_file.display()))?;
        assert!(load_settings(&site.settings).is_err());
        Ok::<(), Box<dyn Error>>(())
    })?;
    Ok(())
}


const SETTLE_YIELDS: usize = 8;


const OVERSHOOT: u64 = 2;


async fn advance_periods(count: u64) {
    for _period in 0..count {
        tokio::time::advance(STEP).await;
        for _settle in 0..SETTLE_YIELDS {
            tokio::task::yield_now().await;
        }
    }
}


async fn real_pause() {
    if let Err(failure) = tokio::task::spawn_blocking(|| std::thread::sleep(SPIN)).await {
        tracing::warn!(reason = %failure, "test pause failed");
    }
}


async fn advance_and_see_a_touch(count: u64, file: PathBuf) -> Result<(), String> {
    for _period in 0..count {
        tokio::time::advance(STEP).await;
        let mut attempts = 0;
        while !file.exists() && attempts < SPIN_ATTEMPTS {
            real_pause().await;
            attempts += 1;
        }
        file.exists().then_some(()).ok_or_else(|| "no touch followed a period".to_owned())?;
        fs::remove_file(&file).map_err(|failure| failure.to_string())?;
    }
    Ok(())
}


async fn with_time_held<Done>(body: impl std::future::Future<Output = Done>) -> Result<Done, Box<dyn Error>> {
    let (release, held) = channel::<()>();
    let hold = tokio::task::spawn_blocking(move || held.recv_timeout(GUARD));
    let done = body.await;
    release.send(())?;
    hold.await??;
    Ok(done)
}


async fn held_job(
    touched: u64,
    silent: u64,
    file: PathBuf,
    heartbeat: &mut backup_monitor::heartbeat::Heartbeat,
) -> Result<(bool, bool), Box<dyn Error>> {
    let (sender, receiver) = channel::<()>();
    let stop = AtomicBool::new(false);
    let mut wait = never();
    let job = run_job(move || receiver.recv_timeout(GUARD).is_ok(), &stop, &mut wait, heartbeat);
    let driver = tokio::spawn(async move {
        advance_and_see_a_touch(touched, file).await?;
        advance_periods(silent).await;
        sender.send(()).map_err(|_failed| "the job ended early".to_owned())
    });
    let done = with_time_held(job).await?;
    driver.await??;
    done
}


#[tokio::test]
async fn a_job_beats_every_period_while_healthy() -> TestResult {
    tokio::time::pause();
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = healthy_pair(Some(file.clone()));
    let outcome = held_job(THREE_TICKS, 0, file.clone(), &mut heartbeat).await;
    assert_eq!(outcome?, (true, false));
    assert_eq!(heartbeat.touches, THREE_TICKS);
    Ok(())
}


#[tokio::test]
async fn a_job_never_touches_before_the_first_healthy_turn() -> TestResult {
    tokio::time::pause();
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = new_heartbeat(Some(file.clone()));
    assert!(held_job(0, THREE_TICKS, file.clone(), &mut heartbeat).await?.0);
    assert_eq!(heartbeat.touches, 0);
    assert!(!file.exists());
    Ok(())
}


#[tokio::test]
async fn a_job_beats_at_most_its_tick_cap_and_still_ends_with_its_value() -> TestResult {
    tokio::time::pause();
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = healthy_pair(Some(file.clone()));
    assert_eq!(
        held_job(MAX_JOB_TICKS, SILENT_PERIODS, file.clone(), &mut heartbeat).await?,
        (true, false)
    );
    assert_eq!(heartbeat.touches, MAX_JOB_TICKS);
    Ok(())
}


fn spin_until_stopped(flag: Arc<AtomicBool>) -> bool {
    let waited = (0..SPIN_ATTEMPTS).find(|_attempt| {
        std::thread::sleep(SPIN);
        flag.load(Ordering::SeqCst)
    });
    waited.is_some()
}


async fn job_with_interrupt_after(
    periods: u64,
    file: PathBuf,
    heartbeat: &mut backup_monitor::heartbeat::Heartbeat,
) -> Result<(bool, bool), Box<dyn Error>> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let (sender, receiver) = oneshot::channel::<()>();
    let mut interrupt: InterruptWait = Box::pin(async move { receiver.await.map_err(|_closed| io::Error::other("sender dropped")) });
    let job = run_job(move || spin_until_stopped(flag), &stop, &mut interrupt, heartbeat);
    let driver = tokio::spawn(async move {
        advance_and_see_a_touch(periods, file).await?;
        sender.send(()).map_err(|()| "the job ended before the interrupt".to_owned())
    });
    let done = with_time_held(job).await?;
    driver.await??;
    done
}


#[tokio::test]
async fn an_interrupt_during_the_ticks_stops_the_job_and_ends_the_beats() -> TestResult {
    tokio::time::pause();
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = healthy_pair(Some(file.clone()));
    assert_eq!(job_with_interrupt_after(1, file.clone(), &mut heartbeat).await?, (true, true));
    assert_eq!(heartbeat.touches, 1);
    Ok(())
}


#[tokio::test]
async fn an_interrupt_after_the_tick_cap_still_stops_the_job() -> TestResult {
    tokio::time::pause();
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = healthy_pair(Some(file.clone()));
    assert_eq!(job_with_interrupt_after(MAX_JOB_TICKS, file.clone(), &mut heartbeat).await?, (true, true));
    assert_eq!(heartbeat.touches, MAX_JOB_TICKS);
    Ok(())
}


#[tokio::test]
async fn the_production_entry_touches_the_accepted_heartbeat_file() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    run_start(&built, ONE_ROUND, recording_schedule(&waits, &file, false)).await?;
    assert!(file.exists());
    let mode = fs::metadata(&file)?.permissions().mode() & MODE_MASK;
    assert_eq!(mode, PRIVATE_FILE);
    Ok(())
}


#[tokio::test]
async fn a_service_without_a_heartbeat_file_creates_none() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    let waits = Waits::default();
    run_start(&built, ONE_ROUND, recording_schedule(&waits, &file, false)).await?;
    assert!(!file.exists());
    Ok(())
}


#[tokio::test]
async fn a_missing_restic_never_beats_and_the_retry_is_capped() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let mut missing = options(&built, TWO_ROUNDS, recording_schedule(&waits, &file, false));
    missing.programs.restic = PathBuf::from("/nonexistent/restic");
    tokio::time::timeout(GUARD, start(&built.settings, missing, never()))
        .await
        .map_err(|_elapsed| "the service hung")??;
    let seen = waits_of(&waits);
    assert_eq!(seen.iter().map(|(due, _)| *due).collect::<Vec<_>>(), retry_dues());
    assert!(seen.iter().all(|(_, present)| !present));
    assert!(!file.exists());
    Ok(())
}


#[tokio::test]
async fn every_repository_failing_never_beats() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha", "beta"], 0)).await?;
    fs::write(built.bin.join("fail_config"), "")?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    run_start(&built, ONE_ROUND, recording_schedule(&waits, &file, false)).await?;
    assert!(!file.exists());
    Ok(())
}


#[tokio::test]
async fn one_dead_repository_among_live_ones_still_beats() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha", "beta"], 0)).await?;
    fs::write(built.bin.join("dead"), "/srv/beta")?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    run_start(&built, ONE_ROUND, recording_schedule(&waits, &file, false)).await?;
    assert!(file.exists());
    Ok(())
}


#[tokio::test]
async fn a_clock_that_never_moves_ends_the_pause_at_its_step_cap() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let log = Arc::clone(&waits.log);
    let schedule = Schedule {
        elapsed: Arc::new(|_started| 0),
        wait: Arc::new(move |_started, due| {
            log.lock().unwrap_or_else(PoisonError::into_inner).push((due, false));
            Box::pin(ready(()))
        }),
    };
    run_start(&built, TWO_ROUNDS, schedule).await?;
    let steps = u64::try_from(waits_of(&waits).len())?;
    assert_eq!(steps, MAX_PAUSE_STEPS);
    Ok(())
}


#[tokio::test]
async fn a_check_turn_that_recovers_beats_at_once() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let failing = built.bin.join("fail_config");
    fs::write(&failing, "")?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let now = Arc::new(AtomicU64::new(0));
    let read = Arc::clone(&now);
    let repair = failing.clone();
    let schedule = Schedule {
        elapsed: Arc::new(move |_started| read.load(Ordering::SeqCst)),
        wait: Arc::new(move |_started, due| {
            if let Err(failure) = fs::remove_file(&repair) {
                tracing::debug!(kind = ?failure.kind(), "test repair already done");
            }
            now.store(due, Ordering::SeqCst);
            Box::pin(ready(()))
        }),
    };
    run_start(&built, TWO_ROUNDS, schedule).await?;
    assert!(file.exists());
    Ok(())
}


#[tokio::test]
async fn a_healthy_pause_beats_every_period_to_its_end() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    run_start(&built, TWO_ROUNDS, recording_schedule(&waits, &file, true)).await?;
    let seen = waits_of(&waits);
    let wanted: Vec<u64> = (1..=PLANNED / PERIOD).map(|step| step * PERIOD).collect();
    assert_eq!(seen.iter().map(|(due, _)| *due).collect::<Vec<_>>(), wanted);
    assert!(seen.iter().all(|(_, present)| *present));
    Ok(())
}


#[tokio::test]
async fn an_interrupt_during_the_pause_ends_the_service_without_more_beats() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let (sender, receiver) = oneshot::channel::<()>();
    let slot = Arc::new(Mutex::new(Some(sender)));
    let schedule = Schedule {
        elapsed: Arc::new(|_started| 0),
        wait: Arc::new(move |_started, _due| {
            let taken = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(interrupter) = taken {
                if interrupter.send(()).is_err() {
                    tracing::warn!("the interrupt receiver is gone");
                }
            }
            Box::pin(pending())
        }),
    };
    let interrupt: InterruptWait = Box::pin(async move { receiver.await.map_err(|_closed| io::Error::other("sender dropped")) });
    tokio::time::timeout(GUARD, start(&built.settings, options(&built, usize::MAX, schedule), interrupt))
        .await
        .map_err(|_elapsed| "the service hung")??;
    assert!(file.exists());
    Ok(())
}


#[tokio::test]
async fn a_failed_store_holds_the_run_and_retries_it_without_running_restic_again() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let (_fake, built) = running_site(failing_first_store(&calls), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    run_start(&built, TWO_ROUNDS, recording_schedule(&waits, &file, false)).await?;
    let seen = waits_of(&waits);
    assert_eq!(seen.iter().map(|(due, _)| *due).collect::<Vec<_>>(), retry_dues());
    assert!(seen.iter().all(|(_, present)| !present));
    assert_eq!(calls.load(Ordering::SeqCst), TWO_ROUNDS);
    assert!(file.exists());
    let (_other_fake, other) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let quiet = Waits::default();
    run_start(&other, ONE_ROUND, recording_schedule(&quiet, &file, false)).await?;
    assert_eq!(args_lines(&built), args_lines(&other));
    Ok(())
}


#[tokio::test]
async fn a_refused_restore_round_keeps_the_service_unhealthy() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    fs::write(built.bin.join("block"), "config")?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let mut built_options = options(&built, TWO_ROUNDS, recording_schedule(&waits, &file, false));
    built_options.read = quick_reader();
    let service = start(&built.settings, built_options, never());
    let driver = async {
        let mut attempts = 0;
        while !built.bin.join("blocked").exists() && attempts < SPIN_ATTEMPTS {
            tokio::time::sleep(SPIN).await;
            attempts += 1;
        }
        fs::rename(&built.state, built.dir.path().join("state.moved"))?;
        crate::site::private_dir(&built.state)?;
        fs::write(built.bin.join("release"), "")?;
        Ok::<(), Box<dyn Error>>(())
    };
    let guarded = tokio::time::timeout(GUARD, async { tokio::join!(service, driver) });
    let (ended, driven) = guarded.await.map_err(|_elapsed| "the service hung")?;
    ended?;
    driven?;
    assert!(!file.exists());
    Ok(())
}


#[tokio::test]
async fn a_stale_heartbeat_file_is_removed_before_serving() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    fs::write(&file, "")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(PRIVATE_FILE))?;
    let waits = Waits::default();
    let mut missing = options(&built, ONE_ROUND, recording_schedule(&waits, &file, false));
    missing.programs.restic = PathBuf::from("/nonexistent/restic");
    start(&built.settings, missing, never()).await?;
    assert!(!file.exists());
    Ok(())
}


#[tokio::test]
async fn a_heartbeat_below_the_secrets_directory_is_refused_and_a_symlink_there_survives() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let link = built.secrets.join("heartbeat");
    std::os::unix::fs::symlink(built.secrets.join("password"), &link)?;
    let good = fs::read_to_string(&built.settings)?;
    fs::write(&built.settings, format!("{good}heartbeat_file: {}\n", link.display()))?;
    let waits = Waits::default();
    let result = start(
        &built.settings,
        options(&built, ONE_ROUND, recording_schedule(&waits, &link, false)),
        never(),
    )
    .await;
    assert!(result.is_err());
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(built.secrets.join("password"))?, "hunter2\n");
    Ok(())
}


#[tokio::test]
async fn a_symlink_at_the_heartbeat_path_is_unlinked_and_its_secret_kept() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let (_dir, file) = heartbeat_dir()?;
    std::os::unix::fs::symlink(built.secrets.join("password"), &file)?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let mut missing = options(&built, ONE_ROUND, recording_schedule(&waits, &file, false));
    missing.programs.restic = PathBuf::from("/nonexistent/restic");
    start(&built.settings, missing, never()).await?;
    assert!(fs::symlink_metadata(&file).is_err());
    assert_eq!(fs::read_to_string(built.secrets.join("password"))?, "hunter2\n");
    Ok(())
}


#[tokio::test]
async fn a_fifo_at_the_heartbeat_path_is_unlinked_at_start() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let (_dir, file) = heartbeat_dir()?;
    let made = Command::new("mkfifo").arg(&file).status()?;
    assert!(made.success());
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let mut missing = options(&built, ONE_ROUND, recording_schedule(&waits, &file, false));
    missing.programs.restic = PathBuf::from("/nonexistent/restic");
    tokio::time::timeout(GUARD, start(&built.settings, missing, never()))
        .await
        .map_err(|_elapsed| "the service hung")??;
    assert!(fs::symlink_metadata(&file).is_err());
    Ok(())
}


#[tokio::test]
async fn a_hard_link_to_a_secret_at_the_heartbeat_path_refuses_the_start_and_keeps_both() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let (_dir, file) = heartbeat_dir()?;
    fs::hard_link(built.secrets.join("password"), &file)?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let result = start(
        &built.settings,
        options(&built, ONE_ROUND, recording_schedule(&waits, &file, false)),
        never(),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(fs::read_to_string(&file)?, "hunter2\n");
    assert_eq!(fs::read_to_string(built.secrets.join("password"))?, "hunter2\n");
    Ok(())
}


#[tokio::test]
async fn a_hard_link_to_the_database_password_is_refused_as_the_same_file() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let (_dir, file) = heartbeat_dir()?;
    let password = built.dir.path().join("pg.pass");
    fs::hard_link(&password, &file)?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let refusal = start(
        &built.settings,
        options(&built, ONE_ROUND, recording_schedule(&waits, &file, false)),
        never(),
    )
    .await
    .err()
    .ok_or("the start must refuse")?;
    assert!(refusal.to_string().contains("same file as another file"));
    assert_eq!(fs::read_to_string(&password)?, PG_PASSWORD);
    Ok(())
}


#[tokio::test]
async fn the_heartbeat_path_equal_to_a_secret_of_the_database_file_is_refused_at_start() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let good = fs::read_to_string(&built.settings)?;
    let password = built.dir.path().join("pg.pass");
    fs::write(&built.settings, format!("{good}heartbeat_file: {}\n", password.display()))?;
    let waits = Waits::default();
    let result = start(
        &built.settings,
        options(&built, ONE_ROUND, recording_schedule(&waits, &password, false)),
        never(),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(fs::read_to_string(&password)?, PG_PASSWORD);
    Ok(())
}


#[tokio::test]
async fn the_production_schedule_is_still_the_real_clock() -> TestResult {
    tokio::time::pause();
    let schedule = production_schedule();
    let started = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(PERIOD)).await;
    assert_eq!((schedule.elapsed)(started), PERIOD);
    Ok(())
}


#[test]
fn the_prepared_heartbeat_of_a_settings_file_without_a_path_is_silent() -> TestResult {
    let mut settings = isolated_settings();
    settings.heartbeat_file = None;
    let prepared = prepare_heartbeat(&settings, Path::new(SETTINGS_FILE), &pg_files());
    let heartbeat = prepared.map_err(|failure| failure.to_string())?;
    assert_eq!(heartbeat.path, None);
    assert!(!is_healthy(&heartbeat));
    Ok(())
}


fn steps_of(waits: &Waits) -> Vec<u64> {
    let dues: Vec<u64> = waits_of(waits).iter().map(|(due, _)| *due).collect();
    dues.iter()
        .scan(0, |previous, due| {
            let step = due - *previous;
            *previous = *due;
            Some(step)
        })
        .collect()
}


#[tokio::test]
async fn the_pause_steps_sum_to_the_healthy_interval_and_each_fits_one_period() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    run_start(&built, TWO_ROUNDS, recording_schedule(&waits, &file, false)).await?;
    let steps = steps_of(&waits);
    assert_eq!(steps.iter().sum::<u64>(), PLANNED);
    assert!(steps.iter().all(|step| (1..=PERIOD).contains(step)));
    Ok(())
}


#[tokio::test]
async fn the_retry_pause_steps_sum_to_the_capped_retry_and_each_fits_one_period() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let mut missing = options(&built, TWO_ROUNDS, recording_schedule(&waits, &file, false));
    missing.programs.restic = PathBuf::from("/nonexistent/restic");
    tokio::time::timeout(GUARD, start(&built.settings, missing, never()))
        .await
        .map_err(|_elapsed| "the service hung")??;
    let steps = steps_of(&waits);
    assert_eq!(steps.iter().sum::<u64>(), RETRY);
    assert!(steps.iter().all(|step| (1..=PERIOD).contains(step)));
    Ok(())
}


#[tokio::test]
async fn a_pause_countdown_that_never_moves_gives_steps_that_miss_the_planned_wait() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let log = Arc::clone(&waits.log);
    let schedule = Schedule {
        elapsed: Arc::new(|_started| 0),
        wait: Arc::new(move |_started, due| {
            log.lock().unwrap_or_else(PoisonError::into_inner).push((due, false));
            Box::pin(ready(()))
        }),
    };
    run_start(&built, TWO_ROUNDS, schedule).await?;
    let dues: Vec<u64> = waits_of(&waits).iter().map(|(due, _)| *due).collect();
    assert_eq!(dues.len(), usize::try_from(MAX_PAUSE_STEPS)?);
    assert!(dues.iter().all(|due| *due == PERIOD));
    Ok(())
}


async fn drive_one_tick(file: PathBuf, sender: std::sync::mpsc::Sender<()>) -> Result<(), String> {
    for _settle in 0..SETTLE_YIELDS {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(PERIOD - 1)).await;
    for _settle in 0..SETTLE_YIELDS {
        tokio::task::yield_now().await;
    }
    (!file.exists())
        .then_some(())
        .ok_or_else(|| "a touch came before one period".to_owned())?;
    tokio::time::advance(Duration::from_secs(OVERSHOOT)).await;
    let mut attempts = 0;
    while !file.exists() && attempts < SPIN_ATTEMPTS {
        real_pause().await;
        attempts += 1;
    }
    file.exists().then_some(()).ok_or_else(|| "no touch followed the period".to_owned())?;
    sender.send(()).map_err(|_failed| "the job ended early".to_owned())
}


#[tokio::test]
async fn a_job_tick_waits_exactly_one_heartbeat_period() -> TestResult {
    tokio::time::pause();
    let (_dir, file) = heartbeat_dir()?;
    let mut heartbeat = healthy_pair(Some(file.clone()));
    let (sender, receiver) = channel::<()>();
    let stop = AtomicBool::new(false);
    let mut wait = never();
    let job = run_job(move || receiver.recv_timeout(GUARD).is_ok(), &stop, &mut wait, &mut heartbeat);
    let driver = tokio::spawn(drive_one_tick(file, sender));
    let done = with_time_held(job).await??;
    driver.await??;
    assert_eq!(done, (true, false));
    Ok(())
}


#[tokio::test]
async fn a_hard_link_to_the_settings_file_at_the_heartbeat_path_is_refused_and_both_links_kept() -> TestResult {
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 0)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    fs::hard_link(&built.settings, &file)?;
    let before = fs::read_to_string(&built.settings)?;
    let waits = Waits::default();
    let refusal = start(
        &built.settings,
        options(&built, ONE_ROUND, recording_schedule(&waits, &file, false)),
        never(),
    )
    .await
    .err()
    .ok_or("the start must refuse")?;
    assert!(refusal.to_string().contains("same file as another file"));
    assert_eq!(fs::read_to_string(&file)?, before);
    assert_eq!(fs::read_to_string(&built.settings)?, before);
    Ok(())
}


#[test]
fn a_database_file_path_with_a_parent_component_refuses_the_heartbeat_whatever_its_directory() -> TestResult {
    let settings = isolated_settings();
    let mut pg = pg_files();
    pg.password_file = "../../cfg/g/pg.pass".to_owned();
    let protected = protected_paths(&settings, Some(&pg));
    let result = check_heartbeat_file(Path::new("/cfg/g/heartbeat"), Path::new(SETTINGS_FILE), &protected);
    assert!(result.is_err_and(|reason| reason.contains("..")));
    pg.password_file = "/cfg/g/pg.pass".to_owned();
    pg.ca_file = "/cfg/h/../h/ca.pem".to_owned();
    let protected_ca = protected_paths(&settings, Some(&pg));
    assert!(check_heartbeat_file(Path::new("/cfg/z/heartbeat"), Path::new(SETTINGS_FILE), &protected_ca).is_err());
    Ok(())
}


#[test]
fn a_relative_database_file_path_is_made_absolute_before_the_directory_rule() -> TestResult {
    let settings = isolated_settings();
    let mut pg = pg_files();
    pg.password_file = "pg.pass".to_owned();
    let protected = protected_paths(&settings, Some(&pg));
    let working = std::env::current_dir()?;
    assert!(protected.files.contains(&working.join("pg.pass")));
    assert!(protected.directories.contains(&working));
    Ok(())
}


#[test]
fn an_empty_database_file_path_stays_as_it_is_and_is_never_a_directory_match() -> TestResult {
    LazyLock::force(&ANCHOR);
    assert_eq!(absolute_path(""), PathBuf::new());
    Ok(())
}


const PARENT_REFUSAL: &str = "a protected path must not hold a .. component";


fn parent_refusal_of(settings: &ServiceSettings) -> Option<&'static str> {
    let protected = protected_paths(settings, Some(&pg_files()));
    check_heartbeat_file(Path::new("/run/x/heartbeat"), Path::new(SETTINGS_FILE), &protected).err()
}


#[test]
fn a_parent_component_in_one_protected_entry_alone_refuses_the_heartbeat() -> TestResult {
    assert_eq!(parent_refusal_of(&isolated_settings()), None);
    let mut state = isolated_settings();
    state.state_dir = PathBuf::from("/cfg/e/../e/state");
    assert_eq!(parent_refusal_of(&state), Some(PARENT_REFUSAL));
    let mut secrets = isolated_settings();
    secrets.secrets_dir = PathBuf::from("/cfg/f/../f/secrets");
    assert_eq!(parent_refusal_of(&secrets), Some(PARENT_REFUSAL));
    let mut audit = isolated_settings();
    audit.audit_file = PathBuf::from("/cfg/d/../d/audit.log");
    assert_eq!(parent_refusal_of(&audit), Some(PARENT_REFUSAL));
    let mut declarations = isolated_settings();
    declarations.declarations_file = PathBuf::from("/cfg/b/../b/declarations.yaml");
    assert_eq!(parent_refusal_of(&declarations), Some(PARENT_REFUSAL));
    let mut database = isolated_settings();
    database.pg_settings = PathBuf::from("/cfg/c/../c/pg.yaml");
    assert_eq!(parent_refusal_of(&database), Some(PARENT_REFUSAL));
    Ok(())
}


fn refusing_spawn(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>> {
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


fn dropping_spawn(_name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>> {
    drop(job);
    Ok(std::thread::spawn(|| ()))
}


async fn classes_logged_after_rounds_on(spawn: JobSpawnFn) -> Result<String, Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let (_fake, built) = running_site(recording(), &declarations_text("acme", &["alpha"], 1)).await?;
    let (_dir, file) = heartbeat_dir()?;
    with_heartbeat(&built, &file)?;
    let waits = Waits::default();
    let mut refused = options(&built, TWO_ROUNDS, recording_schedule(&waits, &file, false));
    refused.read = quick_reader();
    refused.spawn = spawn;
    let sink = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&sink));
    let capture = Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish());
    let guard = tracing::dispatcher::set_default(&capture);
    let ended = tokio::time::timeout(GUARD, start(&built.settings, refused, never())).await;
    drop(guard);
    ended.map_err(|_elapsed| "the service hung")??;
    assert!(!file.exists());
    assert!(waits
        .log
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .all(|(_due, present)| !present));
    let bytes = sink.lock().unwrap_or_else(PoisonError::into_inner).clone();
    Ok(String::from_utf8(bytes)?)
}


fn only_refused_classes(text: &str) -> bool {
    let unhealthy = |turn: &str| {
        text.lines()
            .any(|line| line.contains(turn) && line.contains("class_name=\"round_refused\"") && line.contains("WARN"))
    };
    unhealthy("turn_name=\"check\"") && unhealthy("turn_name=\"restore\"") && !text.contains("class_name=\"healthy\"")
}


#[tokio::test]
async fn a_refused_job_thread_is_recorded_unhealthy_on_both_turns_and_never_touches() -> TestResult {
    assert!(only_refused_classes(&classes_logged_after_rounds_on(refusing_spawn).await?));
    Ok(())
}


#[tokio::test]
async fn a_lost_job_thread_is_recorded_unhealthy_on_both_turns_and_never_touches() -> TestResult {
    assert!(only_refused_classes(&classes_logged_after_rounds_on(dropping_spawn).await?));
    Ok(())
}
