use crate::types::TestResult;
use alerts::types::RowFuture;
use core_audit::log::open_file_log;
use core_config::heartbeat::{round_start, unreached_only, StoreName, Verdict};
use core_config::reload::current_config;
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use core_pg::settings::{load_settings as load_pg_settings, PgSettings};
use dhcp_kea::error::{KeaError, ServeError};
use dhcp_kea::follow::Limits;
use dhcp_kea::heartbeat::{
    canonical_clash, check_heartbeat, checked_files, conclude_round, initial_beat, log_source, next_pause, next_source, note_connect, pause_beating,
    prepare_heartbeat, protected_files, recording, reset_round, source_class, touch_heartbeat, touching, SourceHealth, HEARTBEAT_PERIOD,
    MAX_SOURCE_FAILURES, MAX_WAIT_STEPS, NO_ABSOLUTE, SOURCE_ABSENT, SOURCE_NOT_READ, SOURCE_NOT_REGULAR, SOURCE_OK, SOURCE_UNREADABLE,
};
use dhcp_kea::history::DEFAULT_RETENTION_DAYS;
use dhcp_kea::serve::{
    collect, load_settings, one_round, open_known, open_service_settings_from, reload_audit, run_round, serve, settings_state, start_only_changed,
    start_with, Follower, KnownDevices, ServiceSettings, Stop,
};
use dhcp_kea::signals::{early_reloads, Reloaders};
use dhcp_kea::types::InterruptWait;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::fs;
use std::future::{pending, ready, Future};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use tracing::Dispatch;


const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const KNOWN_ROW: &str = "10.0.0.1,aa:bb:cc:dd:ee:01,01,3600,1700003600,1,0,0,host1.example.,0,";


const UNKNOWN_ROW: &str = "10.0.0.2,aa:bb:cc:dd:ee:02,01,3600,1700003600,1,0,0,host2.example.,0,";


const NOW: i64 = 1_700_000_000;


const OWNER_ONLY: u32 = 0o600;


const PG_PASSWORD: &str = "p";


const A_DAY: Duration = Duration::from_secs(86_400);


const FRESH_AFTER: Duration = Duration::from_secs(172_800);


const SIXTY: u64 = 60;


const THIRTY: u64 = 30;


const TEN: u64 = 10;


const A_STEP_AND_A_HALF: u64 = 90;


const LONGEST_SECONDS: u64 = 3_600;


const RETRY_CAP: u64 = 300;


const SHORT_INTERVAL: u64 = 100;


const LONG_LINE: usize = 70_000;


const TWO: u32 = 2;


const ROUNDS: usize = 2;


const FOUR_CHANGES: u64 = 4;


const FAILING_ROUNDS: usize = 2;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


static ROOT: OnceLock<PathBuf> = OnceLock::new();


fn lines(rows: &[&str]) -> String {
    rows.iter().map(|row| format!("{row}\n")).collect()
}


fn private_file(path: &Path, bytes: &[u8]) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn age(path: &Path) -> TestResult {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(OWNER_ONLY)
        .open(path)?
        .set_modified(SystemTime::UNIX_EPOCH + A_DAY)?;
    Ok(())
}


fn fresh(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|time| time > SystemTime::UNIX_EPOCH + FRESH_AFTER)
}


fn healthy_source() -> SourceHealth {
    SourceHealth {
        failures: 0,
        class: SOURCE_OK,
    }
}


fn healthy_beat(path: Option<&Path>) -> dhcp_kea::heartbeat::Beat {
    let mut heartbeat = initial_beat(path.map(Path::to_path_buf));
    heartbeat.source = healthy_source();
    heartbeat
}


fn capture_dispatch() -> Result<(Arc<fs::File>, Dispatch), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let capture = Arc::new(tempfile::tempfile()?);
    let writer = Arc::clone(&capture);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Arc::clone(&writer))
            .finish(),
    );
    Ok((capture, dispatch))
}


fn captured_text(capture: &Arc<fs::File>) -> Result<String, Box<dyn std::error::Error>> {
    let mut found = String::new();
    let mut file: &fs::File = capture;
    file.seek(SeekFrom::Start(0))?;
    file.read_to_string(&mut found)?;
    Ok(found)
}


#[test]
fn a_lease_read_is_classified_and_the_failures_are_counted_and_capped() -> TestResult {
    assert_eq!(source_class(&Ok(()), false), SOURCE_OK);
    assert_eq!(source_class(&Ok(()), true), SOURCE_ABSENT);
    assert_eq!(source_class(&Err(KeaError::NotRegular), false), SOURCE_NOT_REGULAR);
    assert_eq!(source_class(&Err(KeaError::Usage), false), SOURCE_UNREADABLE);
    let unread = SourceHealth::default();
    assert_eq!((unread.failures, unread.class), (MAX_SOURCE_FAILURES, SOURCE_NOT_READ));
    assert_eq!(MAX_SOURCE_FAILURES, TWO);
    let missing_first = next_source(unread, SOURCE_ABSENT);
    assert_eq!(missing_first.failures, MAX_SOURCE_FAILURES);
    let good = next_source(unread, SOURCE_OK);
    assert_eq!((good.failures, good.class), (0, SOURCE_OK));
    let once = next_source(good, SOURCE_ABSENT);
    let twice = next_source(once, SOURCE_UNREADABLE);
    let thrice = next_source(twice, SOURCE_NOT_REGULAR);
    assert_eq!((once.failures, twice.failures, thrice.failures), (1, TWO, TWO));
    assert_eq!(thrice.class, SOURCE_NOT_REGULAR);
    assert_eq!(next_source(thrice, SOURCE_OK).failures, 0);
    Ok(())
}


#[test]
fn a_change_of_source_class_is_logged_once_with_a_fixed_label() -> TestResult {
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let failing = SourceHealth {
        failures: 1,
        class: SOURCE_ABSENT,
    };
    let steps = [
        log_source(SOURCE_NOT_READ, &healthy_source(), false),
        log_source(SOURCE_OK, &healthy_source(), false),
        log_source(SOURCE_OK, &failing, false),
        log_source(SOURCE_ABSENT, &failing, false),
    ];
    drop(guard);
    assert_eq!(steps, [SOURCE_OK, SOURCE_OK, SOURCE_ABSENT, SOURCE_ABSENT]);
    let logged = captured_text(&capture)?;
    assert_eq!(logged.lines().count(), TWO as usize, "{logged}");
    assert!(logged.contains("dhcp lease file read, heartbeat can resume"), "{logged}");
    assert!(logged.contains("dhcp lease file not read") && logged.contains("lease_absent"), "{logged}");
    Ok(())
}


#[test]
fn the_bus_mode_logs_its_own_fixed_words() -> TestResult {
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let failing = SourceHealth {
        failures: 1,
        class: SOURCE_ABSENT,
    };
    log_source(SOURCE_NOT_READ, &healthy_source(), true);
    log_source(SOURCE_OK, &failing, true);
    drop(guard);
    let logged = captured_text(&capture)?;
    assert!(logged.contains("dhcp event bus read, heartbeat can resume"), "{logged}");
    assert!(logged.contains("dhcp event bus not read"), "{logged}");
    assert!(!logged.contains("lease file"), "{logged}");
    Ok(())
}


#[test]
fn a_touch_needs_a_path_a_reached_verdict_and_a_readable_lease_file() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    let mut unread = initial_beat(Some(path.clone()));
    assert!(!touching(&unread));
    touch_heartbeat(&mut unread);
    assert!(!path.exists());
    let mut unreached = healthy_beat(Some(&path));
    unreached.verdict.verdict = unreached_only(StoreName::Pg);
    assert!(!touching(&unreached));
    touch_heartbeat(&mut unreached);
    assert!(!path.exists());
    let mut failing = healthy_beat(Some(&path));
    failing.source = next_source(next_source(failing.source, SOURCE_ABSENT), SOURCE_ABSENT);
    assert!(!touching(&failing));
    touch_heartbeat(&mut failing);
    assert!(!path.exists());
    let mut no_path = healthy_beat(None);
    assert!(touching(&no_path));
    touch_heartbeat(&mut no_path);
    let mut once = healthy_beat(Some(&path));
    once.source = next_source(once.source, SOURCE_ABSENT);
    assert!(touching(&once));
    touch_heartbeat(&mut once);
    assert!(path.exists());
    Ok(())
}


fn good_store(_scope: core_pg::scope::TenantScope, _sql: &'static str, _params: Vec<String>) -> RowFuture<'static> {
    Box::pin(ready(Ok(Vec::new())))
}


#[tokio::test]
async fn the_verdict_follows_the_recorded_statements_and_a_refused_connection() -> TestResult {
    let record = Mutex::new(round_start());
    let mut heartbeat = healthy_beat(None);
    let scope = tenant_scope("acme")?;
    let good_exec: alerts::types::Executor<'_, '_> = &good_store;
    let bad_exec: alerts::types::Executor<'_, '_> = &failing_store;
    reset_round(&record);
    note_connect(&record, true);
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(heartbeat.verdict.verdict, unreached_only(StoreName::Pg));
    reset_round(&record);
    note_connect(&record, false);
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(
        heartbeat.verdict.verdict,
        unreached_only(StoreName::Pg),
        "an accepted connection proves nothing"
    );
    reset_round(&record);
    recording(good_exec, &record)(scope.clone(), "SELECT 1", Vec::new()).await?;
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(heartbeat.verdict.verdict, Verdict::Reached);
    reset_round(&record);
    assert!(recording(bad_exec, &record)(scope.clone(), "SELECT 1", Vec::new()).await.is_err());
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(heartbeat.verdict.verdict, unreached_only(StoreName::Pg));
    reset_round(&record);
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(
        heartbeat.verdict.verdict,
        unreached_only(StoreName::Pg),
        "a quiet round keeps the verdict"
    );
    reset_round(&record);
    recording(good_exec, &record)(scope.clone(), "SELECT 1", Vec::new()).await?;
    assert!(recording(bad_exec, &record)(scope.clone(), "SELECT 1", Vec::new()).await.is_err());
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(heartbeat.verdict.verdict, Verdict::Reached, "one answered statement reaches the store");
    reset_round(&record);
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(heartbeat.verdict.verdict, Verdict::Reached, "a quiet round keeps a reached verdict");
    assert_eq!(heartbeat.verdict.changes, FOUR_CHANGES);
    Ok(())
}


#[tokio::test]
async fn a_concluded_reached_round_touches_the_file_before_any_pause() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    let record = Mutex::new(round_start());
    let scope = tenant_scope("acme")?;
    let good_exec: alerts::types::Executor<'_, '_> = &good_store;
    let mut heartbeat = healthy_beat(Some(&path));
    reset_round(&record);
    recording(good_exec, &record)(scope, "SELECT 1", Vec::new()).await?;
    assert!(!path.exists());
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert!(path.exists(), "the round itself touches, not only the pause");
    Ok(())
}


#[test]
fn the_pause_after_an_unreached_round_or_a_failing_lease_file_is_capped() -> TestResult {
    let interval = Duration::from_secs(LONGEST_SECONDS);
    let short = Duration::from_secs(SHORT_INTERVAL);
    let healthy = healthy_beat(None);
    assert_eq!(next_pause(&healthy, interval), interval);
    let mut unreached = healthy_beat(None);
    unreached.verdict.verdict = unreached_only(StoreName::Pg);
    assert_eq!(next_pause(&unreached, interval), Duration::from_secs(RETRY_CAP));
    assert_eq!(next_pause(&unreached, short), short);
    let mut once = healthy_beat(None);
    once.source = next_source(once.source, SOURCE_ABSENT);
    assert_eq!(next_pause(&once, interval), Duration::from_secs(RETRY_CAP));
    assert_eq!(next_pause(&once, short), short);
    assert_eq!(next_pause(&initial_beat(None), interval), Duration::from_secs(RETRY_CAP));
    Ok(())
}


fn beat_of(root: &Path) -> PathBuf {
    root.join("beat")
}


fn marks_of(root: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut names = fs::read_dir(root.join("marks"))?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<String>, _>>()?;
    names.sort();
    Ok(names)
}


fn record(root: &Path, duration: Duration) -> TestResult {
    let seen = marks_of(root)?.len();
    let touched = if fresh(&beat_of(root)) { "touched" } else { "untouched" };
    age(&beat_of(root))?;
    fs::write(root.join("marks").join(format!("{seen:05}-{}-{touched}", duration.as_secs())), b"")?;
    Ok(())
}


fn recording_wait(duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    match ROOT.get().map_or(Ok(()), |root| record(root, duration)) {
        Ok(()) => Box::pin(ready(())),
        Err(_) => Box::pin(pending()),
    }
}


fn restart_marks(root: &Path) -> TestResult {
    fs::remove_dir_all(root.join("marks"))?;
    fs::create_dir(root.join("marks"))?;
    age(&beat_of(root))
}


fn never() -> InterruptWait {
    Box::pin(pending())
}


fn seconds_of(marks: &[String]) -> u64 {
    marks
        .iter()
        .filter_map(|name| name.split('-').nth(1).and_then(|part| part.parse::<u64>().ok()))
        .sum()
}


async fn pause_marks(root: &Path, interval: u64, heartbeat: &mut dhcp_kea::heartbeat::Beat) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    restart_marks(root)?;
    let mut quiet = never();
    pause_beating(recording_wait, Duration::from_secs(interval), &mut quiet, heartbeat).await;
    marks_of(root)
}


#[tokio::test(flavor = "multi_thread")]
async fn the_pause_is_cut_in_periods_touches_only_when_due_and_sums_to_the_plan() -> TestResult {
    let dir = tempdir()?;
    let root = ROOT.get_or_init(|| dir.path().to_path_buf());
    fs::create_dir(root.join("marks"))?;
    let path = beat_of(root);
    let mut healthy = healthy_beat(Some(&path));
    assert_eq!(
        pause_marks(root, SIXTY + A_STEP_AND_A_HALF, &mut healthy).await?,
        [
            format!("00000-{SIXTY}-untouched"),
            format!("00001-{SIXTY}-touched"),
            format!("00002-{THIRTY}-touched")
        ]
    );
    let mut remainder = healthy_beat(Some(&path));
    let found = pause_marks(root, SIXTY + SIXTY + 1, &mut remainder).await?;
    assert_eq!(
        found,
        [
            format!("00000-{SIXTY}-untouched"),
            format!("00001-{SIXTY}-touched"),
            "00002-1-touched".to_owned()
        ]
    );
    let mut unreached = healthy_beat(Some(&path));
    unreached.verdict.verdict = unreached_only(StoreName::Pg);
    let idle = pause_marks(root, SIXTY + A_STEP_AND_A_HALF, &mut unreached).await?;
    assert_eq!(idle.len(), TWO as usize + 1);
    assert!(idle.iter().all(|name| name.ends_with("-untouched")), "{idle:?}");
    let mut failing = healthy_beat(Some(&path));
    failing.source = next_source(next_source(failing.source, SOURCE_ABSENT), SOURCE_ABSENT);
    let stale = pause_marks(root, SIXTY + A_STEP_AND_A_HALF, &mut failing).await?;
    assert!(stale.iter().all(|name| name.ends_with("-untouched")), "{stale:?}");
    let planned = next_pause(&unreached, Duration::from_secs(LONGEST_SECONDS));
    let retry = pause_marks(root, planned.as_secs(), &mut unreached).await?;
    assert_eq!(seconds_of(&retry), RETRY_CAP);
    assert_eq!(retry.len() as u64, RETRY_CAP / SIXTY);
    let mut longest = healthy_beat(Some(&path));
    let all = pause_marks(root, LONGEST_SECONDS, &mut longest).await?;
    assert_eq!(all.len() as u64, MAX_WAIT_STEPS);
    assert_eq!(seconds_of(&all), LONGEST_SECONDS);
    assert_eq!(HEARTBEAT_PERIOD, Duration::from_secs(SIXTY));
    let mut without = healthy_beat(None);
    let whole = pause_marks(root, SIXTY + A_STEP_AND_A_HALF, &mut without).await?;
    assert_eq!(whole, [format!("00000-{}-untouched", SIXTY + A_STEP_AND_A_HALF)]);
    restart_marks(root)?;
    let mut signalled: InterruptWait = Box::pin(ready(Ok(())));
    let mut stopping = healthy_beat(Some(&path));
    let stopped = pause_beating(recording_wait, Duration::from_secs(SIXTY), &mut signalled, &mut stopping).await;
    assert!(matches!(stopped, Some(Ok(()))));
    let mut broken: InterruptWait = Box::pin(ready(Err(io::Error::other("no signal"))));
    let failed = pause_beating(recording_wait, Duration::from_secs(SIXTY), &mut broken, &mut stopping).await;
    assert!(matches!(failed, Some(Err(_))));
    Ok(())
}


fn pg_in(root: &Path) -> PgSettings {
    PgSettings {
        host: "127.0.0.1".to_owned(),
        port: 1,
        database: "ostyr".to_owned(),
        user: "ostyr".to_owned(),
        password_file: root.join("pw/pg.pass").display().to_string(),
        ca_file: root.join("ca/ca.pem").display().to_string(),
        connect_timeout_secs: TEN,
        statement_timeout_secs: TEN,
    }
}


fn settings_in(root: &Path) -> ServiceSettings {
    ServiceSettings {
        tenant: "acme".to_owned(),
        pg_settings: root.join("pg/pg.yaml"),
        lease_file: Some(root.join("lease/leases.csv")),
        nats: None,
        known_file: root.join("known/known.txt"),
        audit_file: root.join("audit/audit.log"),
        heartbeat_file: None,
        interval_seconds: TEN,
        statement_deadline_seconds: TEN,
        retention_days: DEFAULT_RETENTION_DAYS,
    }
}


fn verdict_of(root: &Path, heartbeat: &Path) -> Result<(), &'static str> {
    checked_files(heartbeat, &root.join("svc/dhcp.yaml"), &settings_in(root), &pg_in(root)).map(|_files| ())
}


#[test]
fn the_protected_list_holds_exactly_the_files_the_service_reads_or_appends_to() -> TestResult {
    let root = Path::new("/srv/dhcp");
    let files = protected_files(&root.join("svc/dhcp.yaml"), &settings_in(root), &pg_in(root))?;
    let expected: Vec<PathBuf> = [
        "svc/dhcp.yaml",
        "pg/pg.yaml",
        "known/known.txt",
        "audit/audit.log",
        "lease/leases.csv",
        "lease/leases.csv.2",
        "pw/pg.pass",
        "ca/ca.pem",
    ]
    .iter()
    .map(|name| root.join(name))
    .collect();
    assert_eq!(files, expected);
    Ok(())
}


#[test]
fn a_path_apart_from_every_protected_file_and_directory_is_accepted() -> TestResult {
    let root = Path::new("/srv/dhcp");
    assert_eq!(verdict_of(root, &root.join("hb/beat")), Ok(()));
    Ok(())
}


#[test]
fn each_protected_file_and_each_directory_alone_refuses_the_heartbeat() -> TestResult {
    let root = Path::new("/srv/dhcp");
    let files = [
        "svc/dhcp.yaml",
        "pg/pg.yaml",
        "known/known.txt",
        "audit/audit.log",
        "lease/leases.csv",
        "lease/leases.csv.2",
        "pw/pg.pass",
        "ca/ca.pem",
    ];
    files.iter().try_for_each(|name| {
        assert!(verdict_of(root, &root.join(name)).is_err(), "file {name}");
        let sibling = root.join(name).with_file_name("sibling");
        assert!(verdict_of(root, &sibling).is_err(), "directory of {name}");
        let deeper = root.join(name).with_file_name("deeper/beat");
        assert!(verdict_of(root, &deeper).is_err(), "below the directory of {name}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert!(verdict_of(root, &root.join("hb/lease")).is_ok());
    Ok(())
}


#[test]
fn the_core_rules_and_the_lexical_folding_of_the_protected_paths_hold() -> TestResult {
    let root = Path::new("/srv/dhcp");
    assert!(verdict_of(root, Path::new("hb/beat")).is_err());
    assert!(verdict_of(root, &root.join("hb/../hb/beat")).is_err());
    let folding = ServiceSettings {
        known_file: root.join("known/../known/known.txt"),
        ..settings_in(root)
    };
    let refused = checked_files(&root.join("known/beat"), &root.join("svc/dhcp.yaml"), &folding, &pg_in(root));
    assert!(refused.is_err());
    let empty = ServiceSettings {
        known_file: PathBuf::new(),
        ..settings_in(root)
    };
    assert_eq!(
        checked_files(&root.join("hb/beat"), &root.join("svc/dhcp.yaml"), &empty, &pg_in(root)),
        Err(NO_ABSOLUTE)
    );
    assert_eq!(
        checked_files(&root.join("hb/beat"), Path::new(""), &settings_in(root), &pg_in(root)),
        Err(NO_ABSOLUTE)
    );
    let long = root.join("x".repeat(LONG_LINE));
    assert!(verdict_of(root, &long).is_err());
    Ok(())
}


struct Site {
    root: PathBuf,
    settings: ServiceSettings,
    pg: PgSettings,
}


fn site_in(root: &Path) -> Result<Site, Box<dyn std::error::Error>> {
    ["svc", "pg", "known", "audit", "lease", "pw", "ca", "hb", "elsewhere"]
        .iter()
        .try_for_each(|name| fs::create_dir(root.join(name)))?;
    fs::write(root.join("svc/dhcp.yaml"), "")?;
    fs::write(root.join("pg/pg.yaml"), "")?;
    fs::write(root.join("known/known.txt"), "")?;
    fs::write(root.join("lease/leases.csv"), lines(&[HEADER, KNOWN_ROW]))?;
    private_file(&root.join("pw/pg.pass"), PG_PASSWORD.as_bytes())?;
    fs::write(root.join("ca/ca.pem"), "")?;
    Ok(Site {
        root: root.to_path_buf(),
        settings: settings_in(root),
        pg: pg_in(root),
    })
}


fn prepared(site: &Site, heartbeat: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let settings = ServiceSettings {
        heartbeat_file: Some(heartbeat.to_path_buf()),
        ..site.settings.clone()
    };
    prepare_heartbeat(&site.root.join("svc/dhcp.yaml"), &settings, &site.pg)
}


#[test]
fn without_a_heartbeat_file_the_start_checks_and_removes_nothing() -> TestResult {
    let dir = tempdir()?;
    let site = site_in(dir.path())?;
    prepare_heartbeat(&site.root.join("svc/dhcp.yaml"), &site.settings, &site.pg)?;
    Ok(())
}


#[test]
fn a_leaf_symlink_to_the_lease_file_is_removed_and_its_target_kept() -> TestResult {
    let dir = tempdir()?;
    let site = site_in(dir.path())?;
    let leaf = site.root.join("hb/beat");
    symlink(site.root.join("lease/leases.csv"), &leaf)?;
    prepared(&site, &leaf)?;
    assert!(fs::symlink_metadata(&leaf).is_err());
    assert!(fs::read_to_string(site.root.join("lease/leases.csv"))?.contains(HEADER));
    Ok(())
}


#[test]
fn a_stale_empty_heartbeat_is_removed_and_a_fifo_too() -> TestResult {
    let dir = tempdir()?;
    let site = site_in(dir.path())?;
    let leaf = site.root.join("hb/beat");
    age(&leaf)?;
    prepared(&site, &leaf)?;
    assert!(!leaf.exists());
    let status = Command::new("mkfifo").arg(&leaf).status()?;
    assert!(status.success());
    prepared(&site, &leaf)?;
    assert!(fs::symlink_metadata(&leaf).is_err());
    Ok(())
}


#[test]
fn a_hard_link_or_a_non_empty_file_at_the_heartbeat_path_is_refused_and_kept() -> TestResult {
    let dir = tempdir()?;
    let site = site_in(dir.path())?;
    let leaf = site.root.join("hb/beat");
    fs::hard_link(site.root.join("known/known.txt"), &leaf)?;
    assert!(prepared(&site, &leaf).is_err());
    assert!(leaf.exists() && site.root.join("known/known.txt").exists());
    fs::remove_file(&leaf)?;
    fs::hard_link(site.root.join("lease/leases.csv"), &leaf)?;
    assert!(prepared(&site, &leaf).is_err());
    assert!(fs::read_to_string(site.root.join("lease/leases.csv"))?.contains(HEADER));
    fs::remove_file(&leaf)?;
    fs::write(&leaf, "text")?;
    assert!(prepared(&site, &leaf).is_err());
    assert!(leaf.exists());
    Ok(())
}


#[test]
fn a_path_below_the_kea_lease_directory_is_refused_by_the_start_and_nothing_is_removed() -> TestResult {
    let dir = tempdir()?;
    let site = site_in(dir.path())?;
    let inside = site.root.join("lease/beat");
    symlink(site.root.join("known/known.txt"), &inside)?;
    let error = prepared(&site, &inside).err().ok_or("accepted")?;
    assert!(error.to_string().contains("heartbeat_file"), "{error}");
    assert!(fs::symlink_metadata(&inside).is_ok());
    assert!(prepared(&site, &site.root.join("lease/leases.csv.2")).is_err());
    Ok(())
}


#[test]
fn a_symlinked_lease_or_settings_directory_still_refuses_the_real_directory_and_keeps_the_link() -> TestResult {
    let dir = tempdir()?;
    let site = site_in(dir.path())?;
    fs::remove_dir_all(site.root.join("lease"))?;
    fs::create_dir(site.root.join("real_lease"))?;
    symlink(site.root.join("real_lease"), site.root.join("lease"))?;
    let leaf = site.root.join("real_lease/beat");
    symlink(site.root.join("known/known.txt"), &leaf)?;
    assert!(prepared(&site, &leaf).is_err());
    assert!(fs::symlink_metadata(&leaf).is_ok());
    let settings_dir = site.root.join("svc");
    fs::remove_dir_all(&settings_dir)?;
    fs::create_dir(site.root.join("real_svc"))?;
    symlink(site.root.join("real_svc"), &settings_dir)?;
    let second = site.root.join("real_svc/beat");
    symlink(site.root.join("known/known.txt"), &second)?;
    assert!(prepared(&site, &second).is_err());
    assert!(fs::symlink_metadata(&second).is_ok());
    Ok(())
}


#[test]
fn a_settings_file_that_is_a_symlink_refuses_its_real_file_and_a_missing_parent_leaves_the_text_rules() -> TestResult {
    let dir = tempdir()?;
    let site = site_in(dir.path())?;
    let real = site.root.join("elsewhere/real.yaml");
    fs::write(&real, "")?;
    fs::remove_file(site.root.join("svc/dhcp.yaml"))?;
    symlink(&real, site.root.join("svc/dhcp.yaml"))?;
    assert!(prepared(&site, &real).is_err());
    assert!(real.exists());
    let files = protected_files(&site.root.join("svc/dhcp.yaml"), &site.settings, &site.pg)?;
    assert!(canonical_clash(&real, &files));
    assert!(!canonical_clash(&site.root.join("hb/beat"), &files));
    assert!(!canonical_clash(&site.root.join("absent/beat"), &files));
    assert!(!canonical_clash(Path::new("/"), &files));
    assert!(check_heartbeat(&site.root.join("hb/beat"), &site.root.join("svc/dhcp.yaml"), &files).is_ok());
    Ok(())
}


fn follower_after(path: &Path, rounds: usize) -> Result<Follower, Box<dyn std::error::Error>> {
    let mut follower = Follower::default();
    (0..rounds)
        .try_for_each(|_round| collect(path, &mut follower, &Limits::default()).map_err(|error| Box::new(error) as Box<dyn std::error::Error>))?;
    Ok(follower)
}


fn read_once(path: &Path, follower: &mut Follower) -> Option<String> {
    collect(path, follower, &Limits::default()).err().map(|error| error.to_string())
}


fn two_failures(path: &Path, follower: &mut Follower) -> [Option<String>; FAILING_ROUNDS] {
    let first = read_once(path, follower);
    assert_eq!(follower.source.failures, 1, "one failing round stays fresh");
    assert!(touching(&source_beat(follower.source)));
    let second = read_once(path, follower);
    assert_eq!(follower.source.failures, MAX_SOURCE_FAILURES);
    assert!(!touching(&source_beat(follower.source)));
    [first, second]
}


fn source_beat(source: SourceHealth) -> dhcp_kea::heartbeat::Beat {
    let mut heartbeat = initial_beat(None);
    heartbeat.source = source;
    heartbeat
}


#[test]
fn a_good_read_is_healthy_and_each_kind_of_failure_goes_stale_after_exactly_two_rounds() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    fs::write(&path, lines(&[HEADER, KNOWN_ROW]))?;
    let mut follower = follower_after(&path, 1)?;
    assert_eq!((follower.source.failures, follower.source.class), (0, SOURCE_OK));
    assert!(touching(&source_beat(follower.source)));
    fs::remove_file(&path)?;
    collect(&path, &mut follower, &Limits::default())?;
    assert_eq!((follower.source.failures, follower.source.class), (1, SOURCE_ABSENT));
    assert!(touching(&source_beat(follower.source)));
    collect(&path, &mut follower, &Limits::default())?;
    assert_eq!(follower.source.failures, MAX_SOURCE_FAILURES);
    assert!(!touching(&source_beat(follower.source)));
    fs::write(&path, lines(&[HEADER, KNOWN_ROW]))?;
    collect(&path, &mut follower, &Limits::default())?;
    assert!(touching(&source_beat(follower.source)), "a restored file is healthy after one read");
    Ok(())
}


#[test]
fn a_symlink_a_directory_and_a_bad_header_are_failures_that_count() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("target.csv");
    fs::write(&target, lines(&[HEADER, KNOWN_ROW]))?;
    let linked = dir.path().join("linked.csv");
    symlink(&target, &linked)?;
    let mut through_link = follower_after(&target, 1)?;
    two_failures(&linked, &mut through_link);
    let folder = dir.path().join("folder.csv");
    fs::create_dir(&folder)?;
    let mut in_place = follower_after(&target, 1)?;
    two_failures(&folder, &mut in_place);
    assert_eq!(in_place.source.class, SOURCE_NOT_REGULAR);
    let broken = dir.path().join("broken.csv");
    fs::write(&broken, "not,a,kea,header\n1,2,3,4\n")?;
    let mut bad_header = follower_after(&target, 1)?;
    two_failures(&broken, &mut bad_header);
    assert_eq!(bad_header.source.class, SOURCE_UNREADABLE);
    let missing = dir.path().join("missing.csv");
    let first = follower_after(&missing, 1)?;
    assert_eq!((first.source.failures, first.source.class), (MAX_SOURCE_FAILURES, SOURCE_ABSENT));
    assert!(!touching(&source_beat(first.source)));
    Ok(())
}


#[test]
fn hostile_rows_never_make_the_lease_source_fail() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    let mut bytes = lines(&[HEADER, KNOWN_ROW]).into_bytes();
    bytes.extend_from_slice(format!("{}\n", "x".repeat(LONG_LINE)).as_bytes());
    bytes.extend_from_slice(b"10.0.0.9,\xff\xfe,01,3600,1700003600,1,0,0,\xc3\x28,0,\n");
    bytes.extend_from_slice(b"1,2,3\n");
    bytes.extend_from_slice(UNKNOWN_ROW.as_bytes());
    bytes.push(b'\n');
    fs::write(&path, bytes)?;
    let follower = follower_after(&path, TWO as usize)?;
    assert_eq!((follower.source.failures, follower.source.class), (0, SOURCE_OK));
    Ok(())
}


fn failing_store(_scope: core_pg::scope::TenantScope, _sql: &'static str, _params: Vec<String>) -> RowFuture<'static> {
    Box::pin(ready(Err(PgError::InvalidTenant)))
}


#[tokio::test]
async fn a_round_that_does_not_read_the_lease_file_leaves_its_state_unchanged() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    fs::write(&path, lines(&[HEADER, KNOWN_ROW]))?;
    let scope = tenant_scope("acme")?;
    let mut follower = Follower::default();
    let known = KnownDevices::default();
    let exec: alerts::types::Executor<'_, '_> = &failing_store;
    assert!(run_round(exec, &scope, &known, &mut follower, (&path, &Limits::default(), NOW))
        .await
        .is_err());
    assert_eq!(follower.source, healthy_source());
    assert!(!follower.pending.is_empty());
    fs::remove_file(&path)?;
    assert!(run_round(exec, &scope, &known, &mut follower, (&path, &Limits::default(), NOW))
        .await
        .is_err());
    assert_eq!(follower.source, healthy_source(), "the batch is pending, so the file is not read");
    Ok(())
}


#[test]
fn the_heartbeat_file_is_an_optional_start_only_setting() -> TestResult {
    let dir = tempdir()?;
    let base = settings_in(dir.path());
    let with = ServiceSettings {
        heartbeat_file: Some(dir.path().join("hb/beat")),
        ..base.clone()
    };
    assert!(start_only_changed(&base, &with));
    assert!(!start_only_changed(&with, &with));
    let states = (settings_state(&base), settings_state(&with));
    assert_eq!(states.0.get("heartbeat_file").map(String::as_str), Some(""));
    assert_eq!(
        states.1.get("heartbeat_file").map(String::as_str),
        Some(dir.path().join("hb/beat").to_str().ok_or("path")?)
    );
    let file = dir.path().join("dhcp.yaml");
    let text = |extra: &str| {
        format!(
            "tenant: acme\npg_settings: /p\nlease_file: /l\nknown_file: /k\naudit_file: /a\n{extra}interval_seconds: 10\nstatement_deadline_seconds: 30\n"
        )
    };
    fs::write(&file, text(""))?;
    assert_eq!(load_settings(&file)?.heartbeat_file, None);
    fs::write(&file, text("heartbeat_file: /run/dhcp/beat\n"))?;
    assert_eq!(load_settings(&file)?.heartbeat_file, Some(PathBuf::from("/run/dhcp/beat")));
    Ok(())
}


async fn fake_with(handler: Handler) -> Result<(Fake, String), Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    Ok((fake, pki.ca_pem))
}


fn answering() -> Handler {
    Arc::new(|sql| {
        if sql.contains("dhcp_history_store") {
            Reply::Rows(vec![["0", "2", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]
                .iter()
                .map(|cell| (*cell).to_owned())
                .collect()])
        } else if sql.contains("dhcp_lookup_cursor") {
            Reply::Rows(vec![vec!["0".to_owned()]])
        } else if sql.contains("rule_id = 'dhcp.unknown_device'") {
            Reply::Rows(Vec::new())
        } else if sql.contains("INSERT INTO alerts") {
            Reply::Rows(vec![vec!["1".to_owned()]])
        } else {
            Reply::Done
        }
    })
}


fn refusing_first(refused: usize) -> Handler {
    let inner = answering();
    let seen = AtomicUsize::new(0);
    Arc::new(move |sql| {
        if sql.contains("dhcp_history_store") && seen.fetch_add(1, Ordering::SeqCst) < refused {
            Reply::Error("permission denied")
        } else {
            inner(sql)
        }
    })
}


fn refusing_all() -> Handler {
    let inner = answering();
    Arc::new(move |sql| {
        if sql.contains("dhcp_history_store") {
            Reply::Error("permission denied")
        } else {
            inner(sql)
        }
    })
}


fn write_site(root: &Path, port: u16, ca_pem: &str, heartbeat: &Path, interval: u64) -> Result<PathBuf, Box<dyn std::error::Error>> {
    ["svc", "pg", "known", "audit", "lease", "pw", "ca", "hb"]
        .iter()
        .try_for_each(|name| fs::create_dir_all(root.join(name)))?;
    private_file(&root.join("pw/pg.pass"), PG_PASSWORD.as_bytes())?;
    fs::write(root.join("ca/ca.pem"), ca_pem)?;
    fs::write(
        root.join("pg/pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            root.join("pw/pg.pass").display(),
            root.join("ca/ca.pem").display()
        ),
    )?;
    fs::write(root.join("lease/leases.csv"), lines(&[HEADER, KNOWN_ROW, UNKNOWN_ROW]))?;
    fs::write(root.join("known/known.txt"), "aa:bb:cc:dd:ee:01\n\n")?;
    let settings_file = root.join("svc/dhcp.yaml");
    fs::write(
        &settings_file,
        format!(
            "tenant: acme\npg_settings: {}\nlease_file: {}\nknown_file: {}\naudit_file: {}\nheartbeat_file: {}\ninterval_seconds: {interval}\nstatement_deadline_seconds: 30\n",
            root.join("pg/pg.yaml").display(),
            root.join("lease/leases.csv").display(),
            root.join("known/known.txt").display(),
            root.join("audit/audit.log").display(),
            heartbeat.display(),
        ),
    )?;
    Ok(settings_file)
}


fn no_wait(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(ready(()))
}


async fn serve_rounds(
    settings_file: &Path,
    rounds: usize,
    wait: fn(Duration) -> Pin<Box<dyn Future<Output = ()>>>,
) -> Result<Stop, Box<dyn std::error::Error>> {
    let baseline = load_settings(settings_file)?;
    let log = Arc::new(open_file_log(&baseline.audit_file)?);
    let mut sources = Reloaders::default();
    let engine = Arc::new(open_service_settings_from(
        settings_file,
        baseline,
        reload_audit(&log, &sources.stopping),
    )?);
    let known_engine = Arc::new(open_known(&current_config(&engine).known_file, reload_audit(&log, &sources.stopping))?);
    let pg = load_pg_settings(&current_config(&engine).pg_settings)?;
    let scope = tenant_scope("acme")?;
    let limits = Limits::default();
    Ok(serve(
        rounds,
        (&engine, &known_engine),
        (&pg, &scope, &limits),
        (wait, never()),
        (&mut sources, None),
    )
    .await?)
}


#[tokio::test(flavor = "multi_thread")]
async fn the_production_start_creates_the_heartbeat_after_a_round_that_reached_postgresql() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let heartbeat = dir.path().join("hb/beat");
    let settings_file = write_site(dir.path(), fake.port, &ca_pem, &heartbeat, TEN)?;
    age(&heartbeat)?;
    let error = start_with(&settings_file, 1, never(), no_wait, early_reloads()?)
        .await
        .err()
        .ok_or("the cap was not reported")?;
    assert!(matches!(error, ServeError::RoundCap { rounds: 1 }), "{error}");
    assert!(fresh(&heartbeat));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_that_is_a_service_file_stops_the_start_and_the_file_is_kept() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let lease = dir.path().join("lease/leases.csv");
    let settings_file = write_site(dir.path(), fake.port, &ca_pem, &lease, TEN)?;
    let error = start_with(&settings_file, 1, never(), no_wait, early_reloads()?)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(error.to_string().contains("heartbeat_file"), "{error}");
    assert!(fs::read_to_string(&lease)?.contains(HEADER));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_database_that_refuses_statements_stops_the_heartbeat_and_recovery_resumes_it() -> TestResult {
    let dir = tempdir()?;
    let (refusing, ca_pem) = fake_with(refusing_all()).await?;
    let heartbeat = dir.path().join("hb/beat");
    let settings_file = write_site(dir.path(), refusing.port, &ca_pem, &heartbeat, TEN)?;
    age(&heartbeat)?;
    serve_rounds(&settings_file, ROUNDS, no_wait).await?;
    assert!(!fresh(&heartbeat));
    let other = tempdir()?;
    let (recovering, recovering_ca) = fake_with(refusing_first(1)).await?;
    let second_beat = other.path().join("hb/beat");
    let second_file = write_site(other.path(), recovering.port, &recovering_ca, &second_beat, TEN)?;
    age(&second_beat)?;
    serve_rounds(&second_file, ROUNDS, no_wait).await?;
    assert!(fresh(&second_beat));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_absent_lease_file_keeps_the_heartbeat_stale_whatever_postgresql_answers() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let heartbeat = dir.path().join("hb/beat");
    let settings_file = write_site(dir.path(), fake.port, &ca_pem, &heartbeat, TEN)?;
    fs::remove_file(dir.path().join("lease/leases.csv"))?;
    age(&heartbeat)?;
    serve_rounds(&settings_file, ROUNDS, no_wait).await?;
    assert!(!fresh(&heartbeat));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_database_keeps_the_file_stale_and_the_retry_wait_capped() -> TestResult {
    let dir = tempdir()?;
    let marks = tempdir()?;
    let root = ROOT_FOR_SERVE.get_or_init(|| marks.path().to_path_buf());
    fs::create_dir(root.join("marks"))?;
    let held = TcpListener::bind("127.0.0.1:0")?;
    let port = held.local_addr()?.port();
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let settings_file = write_site(dir.path(), port, &pki.ca_pem, &beat_of(root), LONGEST_SECONDS)?;
    restart_marks(root)?;
    serve_rounds(&settings_file, 1, serve_wait).await?;
    let found = marks_of(root)?;
    assert_eq!(seconds_of(&found), RETRY_CAP, "{found:?}");
    assert!(found.iter().all(|name| name.ends_with("-untouched")), "{found:?}");
    drop(held);
    Ok(())
}


static ROOT_FOR_SERVE: OnceLock<PathBuf> = OnceLock::new();


fn serve_wait(duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    match ROOT_FOR_SERVE.get().map_or(Ok(()), |root| record(root, duration)) {
        Ok(()) => Box::pin(ready(())),
        Err(_) => Box::pin(pending()),
    }
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_connection_flags_postgresql_in_the_round_record_whatever_the_lease_file_says() -> TestResult {
    let dir = tempdir()?;
    let held = TcpListener::bind("127.0.0.1:0")?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let settings_file = write_site(dir.path(), held.local_addr()?.port(), &pki.ca_pem, &dir.path().join("hb/beat"), TEN)?;
    let settings = load_settings(&settings_file)?;
    let pg = load_pg_settings(&settings.pg_settings)?;
    let scope = tenant_scope("acme")?;
    let record = Mutex::new(round_start());
    let mut follower = Follower::default();
    let mut heartbeat = healthy_beat(None);
    let outcome = one_round(
        &pg,
        &scope,
        (&settings, &KnownDevices::default()),
        (&mut follower, &record),
        &Limits::default(),
    )
    .await;
    assert!(outcome.is_err());
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(heartbeat.verdict.verdict, unreached_only(StoreName::Pg));
    drop(held);
    Ok(())
}


#[tokio::test]
async fn a_failed_history_flags_postgresql_whatever_the_other_statements_answered() -> TestResult {
    let record = Mutex::new(round_start());
    let mut heartbeat = healthy_beat(None);
    let scope = tenant_scope("acme")?;
    let good_exec: alerts::types::Executor<'_, '_> = &good_store;
    reset_round(&record);
    recording(good_exec, &record)(scope, "SELECT 1", Vec::new()).await?;
    conclude_round(&mut heartbeat, &record, healthy_source(), (true, false));
    assert_eq!(heartbeat.verdict.verdict, unreached_only(StoreName::Pg));
    reset_round(&record);
    recording(good_exec, &record)(tenant_scope("acme")?, "SELECT 1", Vec::new()).await?;
    conclude_round(&mut heartbeat, &record, healthy_source(), (false, false));
    assert_eq!(heartbeat.verdict.verdict, Verdict::Reached);
    Ok(())
}
