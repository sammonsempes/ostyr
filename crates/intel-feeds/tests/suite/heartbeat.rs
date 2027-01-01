#![cfg(unix)]


use crate::engine::{engine_for, feeds_text, replace_file};
use crate::nostored::no_stored;
use crate::types::TestResult;
use core_config::heartbeat::{HeartbeatError, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS};
use core_config::reload::{current_config, reload, ReloadOutcome};
use intel_feeds::budget::Stored;
use intel_feeds::config::{ClickhouseConfig, FeedConfig, FeedsFile};
use intel_feeds::error::TaxiiError;
use intel_feeds::heartbeat::{
    check_heartbeat, conclude_round, guarded_of, health_label, health_of, heartbeat_for, log_change, pause_beating, pause_of, touch_if_healthy,
    Health, Heartbeat, MAX_PAUSE_STEPS,
};
use intel_feeds::limits::MAX_INTERVAL_SECONDS;
use intel_feeds::load::{LoadError, LoadOutcome};
use intel_feeds::model::Ioc;
use intel_feeds::read::ReadError;
use intel_feeds::retro_thread::RetroHealth;
use intel_feeds::round::{RoundHooks, RoundReport, STORED_UNREADABLE};
use intel_feeds::serve::{clear_stale_heartbeat, open_service, serve_beating, LoopEnd, ServeHooks, ServiceError};
use intel_feeds::taxii::PollOutcome;
use intel_feeds::types::{LoadFn, StoredFn};
use std::cell::{Cell, RefCell};
use std::fs::{self, File};
use std::io::{self, BufRead, Cursor, ErrorKind};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::{tempdir, TempDir};
use time::macros::datetime;
use time::OffsetDateTime;
use tracing::dispatcher::{with_default, Dispatch};


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const OWNER_ONLY: u32 = 0o600;


const LONG_INTERVAL: Duration = Duration::from_secs(3600);


const PERIOD: Duration = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);


const RETRY: Duration = Duration::from_secs(UNREACHED_RETRY_SECONDS);


const THREE_PERIODS_AND_A_HALF: Duration = Duration::from_secs(210);


const HALF_PERIOD: Duration = Duration::from_secs(30);


const ROUNDS: usize = 3;


const FAILED_ROUNDS: u64 = 2;


const FAILED_ROUND_SLICES: usize = 10;


const HEALTH_LINES: usize = 2;


const BARE_FILES: usize = 2;


const HEALTHY_CASE: Case = Case {
    feeds: FEEDS_GOOD,
    load: &stored_ok,
    stored: &no_stored,
    health: Health::Healthy,
};


const FEEDS_GOOD: &str = "feeds:\n  - name: good\n    format: crowdsec\n    path: good.txt\n";


const FEEDS_BAD: &str =
    "feeds:\n  - name: good\n    format: crowdsec\n    path: good.txt\n  - name: gone\n    format: crowdsec\n    path: gone.txt\n";


const CLICKHOUSE: &str = "clickhouse:\n  url: http://127.0.0.1:9\n  user: u\n  password_file: /secrets/ch.password\n  ca_file: /secrets/ch.ca\n  database: d\n  table: t\n  dictionary: dd\n  tenant: tenant-a\n";


const EVERYTHING: &str = "feeds:\n  - name: good\n    format: crowdsec\n    path: /data/good.txt\n  - name: hub\n    format: taxii21\n    taxii:\n      \
     api_root: https://taxii.example/api\n      collection: 91a7b528-80eb-42ed-a74d-c6fbd5a26116\n      user: reader\n      password_file: /taxii/hub.password\n      \
     ca_file: /taxii/hub.ca\nretro:\n  reader:\n    url: http://127.0.0.1:8123\n    user: reader\n    password_file: /retro/reader.password\n    \
     ca_file: /retro/reader.ca\n    database: ostyr\n    table: iocs\n    dictionary: ioc_trie\n    tenant: tenant-a\n  events_database: ostyr\n  \
     events_table: events\n  interval_seconds: 60\n  window_seconds: 600\n  pg_settings: /pg/pg.yaml\n";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);


impl io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn captured_text(captured: &Captured) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = captured.0.lock().map_err(|_| io::Error::other("poisoned"))?.clone();
    Ok(String::from_utf8(bytes)?)
}


struct Rig {
    dir: TempDir,
    beat_dir: TempDir,
}


fn rig(feeds: &str) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    fs::write(dir.path().join("feeds.yaml"), format!("{feeds}{CLICKHOUSE}"))?;
    Ok(Rig { dir, beat_dir: tempdir()? })
}


fn beat_path(rig: &Rig) -> PathBuf {
    rig.beat_dir.path().join("beat")
}


fn write_settings(rig: &Rig, heartbeat: Option<&Path>) -> Result<String, Box<dyn std::error::Error>> {
    let extra = heartbeat.map_or_else(String::new, |path| format!("heartbeat_file: {}\n", path.display()));
    let text = format!(
        "feeds_file: {0}/feeds.yaml\naudit_file: {0}/audit.jsonl\ninterval_seconds: 3600\n{extra}",
        rig.dir.path().display()
    );
    let path = rig.dir.path().join("settings.yaml");
    fs::write(&path, text)?;
    Ok(path.display().to_string())
}


fn old_beat(path: &Path) -> io::Result<()> {
    let file = File::create(path)?;
    file.set_permissions(fs::Permissions::from_mode(OWNER_ONLY))?;
    file.set_modified(UNIX_EPOCH)
}


fn modified(path: &Path) -> io::Result<SystemTime> {
    fs::metadata(path)?.modified()
}


fn touched(path: &Path) -> io::Result<bool> {
    Ok(modified(path)? > UNIX_EPOCH)
}


fn report(feeds: &[&str], load_error: Option<&str>) -> RoundReport {
    RoundReport {
        feeds: feeds.len(),
        failed_feeds: feeds.iter().map(|name| (*name).to_owned()).collect(),
        iocs: 0,
        warned: 0,
        load: None,
        load_error: load_error.map(str::to_owned),
    }
}


fn beating(path: &Path) -> Heartbeat {
    heartbeat_for(Some(path.to_path_buf()))
}


fn open(path: &Path, _room: u64) -> io::Result<Box<dyn BufRead>> {
    if path == Path::new("good.txt") {
        Ok(Box::new(Cursor::new("192.0.2.1\n")))
    } else {
        Err(io::Error::from(ErrorKind::NotFound))
    }
}


fn stored_ok(_config: &ClickhouseConfig, iocs: &[Ioc], _feeds: &[FeedConfig], _now: OffsetDateTime) -> Result<LoadOutcome, LoadError> {
    Ok(LoadOutcome {
        rows_per_batch: vec![iocs.len()],
        batches_planned: 1,
        ..LoadOutcome::default()
    })
}


fn load_refused(_config: &ClickhouseConfig, _iocs: &[Ioc], _feeds: &[FeedConfig], _now: OffsetDateTime) -> Result<LoadOutcome, LoadError> {
    Err(LoadError::ExistsReply)
}


fn unreadable(_config: &ClickhouseConfig, _feeds: &[FeedConfig], _now: OffsetDateTime) -> Result<Stored, ReadError> {
    Err(ReadError::MalformedReply)
}


fn no_poll(_feed: &FeedConfig, _cursor: Option<OffsetDateTime>, _now: OffsetDateTime) -> Result<PollOutcome, TaxiiError> {
    Err(TaxiiError::Unavailable)
}


fn no_retro() -> RetroHealth {
    RetroHealth::Absent
}


struct Case {
    feeds: &'static str,
    load: &'static LoadFn<'static>,
    stored: &'static StoredFn<'static>,
    health: Health,
}


struct Run {
    waits: Vec<Duration>,
    ended: LoopEnd,
}


fn serve(rig: &Rig, heartbeat: &mut Heartbeat, case: &Case, rounds: u64, stop_after: usize) -> Result<Run, Box<dyn std::error::Error>> {
    let service = open_service(&[write_settings(rig, None)?])?;
    let waits = RefCell::new(Vec::new());
    let stopper = |left: Duration| {
        waits.borrow_mut().push(left);
        waits.borrow().len() >= stop_after
    };
    let hooks = ServeHooks {
        round: RoundHooks {
            clock: &|| NOW,
            open: &open,
            poll: &no_poll,
            load: case.load,
            stored: case.stored,
        },
        wait: &stopper,
        end: &|| {},
        retro: &no_retro,
    };
    let (ended, _gate) = serve_beating(&service.engine, LONG_INTERVAL, &hooks, rounds, heartbeat);
    let recorded = waits.borrow().clone();
    Ok(Run { waits: recorded, ended })
}


#[test]
fn a_round_is_classified_by_the_stored_read_the_load_and_the_feeds() -> TestResult {
    assert_eq!(health_of(&report(&[], None)), Health::Healthy);
    assert_eq!(health_of(&report(&["a"], None)), Health::FeedFailed);
    assert_eq!(health_of(&report(&[], Some("something else"))), Health::LoadFailed);
    assert_eq!(health_of(&report(&["a"], Some("something else"))), Health::LoadFailed);
    assert_eq!(health_of(&report(&[], Some(STORED_UNREADABLE))), Health::StoredUnreadable);
    let labels = [
        Health::NotReadYet,
        Health::Healthy,
        Health::StoredUnreadable,
        Health::LoadFailed,
        Health::FeedFailed,
    ]
    .map(health_label);
    assert_eq!(labels, ["not_read_yet", "healthy", "stored_unreadable", "load_failed", "feed_failed"]);
    Ok(())
}


#[test]
fn the_state_before_the_first_round_is_unhealthy_and_nothing_is_touched() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    old_beat(&path)?;
    let mut heartbeat = beating(&path);
    assert_eq!(heartbeat.health, Health::NotReadYet);
    touch_if_healthy(&mut heartbeat);
    assert!(!touched(&path)?);
    assert_eq!(heartbeat.touch, HeartbeatState::default());
    let mut none = heartbeat_for(None);
    none.health = Health::Healthy;
    touch_if_healthy(&mut none);
    assert_eq!(none.touch, HeartbeatState::default());
    Ok(())
}


#[test]
fn only_a_healthy_round_touches_the_file() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    old_beat(&path)?;
    let mut heartbeat = beating(&path);
    [report(&["a"], None), report(&[], Some("x")), report(&[], Some(STORED_UNREADABLE))]
        .iter()
        .for_each(|bad| conclude_round(&mut heartbeat, bad));
    assert!(!touched(&path)?);
    conclude_round(&mut heartbeat, &report(&[], None));
    assert_eq!(heartbeat.health, Health::Healthy);
    assert!(touched(&path)?);
    Ok(())
}


#[test]
fn a_change_of_health_is_one_line_and_a_repeat_is_none() -> TestResult {
    let anchor = ANCHOR.clone();
    let captured = Captured::default();
    let writer = captured.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish());
    with_default(&anchor, || {
        with_default(&dispatch, || {
            let dir = tempdir().map_err(|error| error.to_string())?;
            let mut heartbeat = beating(&dir.path().join("beat"));
            let rounds = [
                report(&["secret-feed-name"], None),
                report(&["secret-feed-name"], None),
                report(&[], None),
                report(&[], None),
            ];
            rounds.iter().for_each(|round| conclude_round(&mut heartbeat, round));
            log_change(Health::Healthy, Health::Healthy);
            Ok::<(), String>(())
        })
    })?;
    let text = captured_text(&captured)?;
    assert_eq!(text.matches("intel health changed").count(), HEALTH_LINES, "{text}");
    assert!(text.contains("to=\"feed_failed\"") && text.contains("to=\"healthy\""), "{text}");
    assert!(!text.contains("secret-feed-name"));
    Ok(())
}


#[test]
fn an_unhealthy_round_waits_at_most_the_retry_cap() -> TestResult {
    assert_eq!(pause_of(Health::Healthy, LONG_INTERVAL), LONG_INTERVAL);
    [Health::NotReadYet, Health::StoredUnreadable, Health::LoadFailed, Health::FeedFailed]
        .into_iter()
        .for_each(|health| {
            assert_eq!(pause_of(health, LONG_INTERVAL), RETRY);
            assert_eq!(pause_of(health, HALF_PERIOD), HALF_PERIOD);
        });
    Ok(())
}


#[test]
fn a_pause_is_cut_in_heartbeat_periods_and_touches_after_each_while_healthy() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    old_beat(&path)?;
    let mut heartbeat = beating(&path);
    heartbeat.health = Health::Healthy;
    let waits = RefCell::new(Vec::new());
    let touches = RefCell::new(Vec::new());
    let wait = |step: Duration| {
        touches.borrow_mut().push(touched(&path).unwrap_or(false));
        waits.borrow_mut().push(step);
        false
    };
    assert!(!pause_beating(&wait, &no_retro, THREE_PERIODS_AND_A_HALF, &mut heartbeat));
    assert_eq!(*waits.borrow(), vec![PERIOD, PERIOD, PERIOD, HALF_PERIOD]);
    assert_eq!(*touches.borrow(), vec![false, true, true, true]);
    assert!(touched(&path)?);
    Ok(())
}


#[test]
fn a_zero_pause_still_asks_for_a_stop_once_and_a_stop_ends_the_pause_untouched() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    old_beat(&path)?;
    let mut heartbeat = beating(&path);
    heartbeat.health = Health::Healthy;
    let asked = Cell::<usize>::default();
    let counting = |step: Duration| {
        asked.set(asked.get() + 1);
        assert_eq!(step, Duration::ZERO);
        false
    };
    assert!(!pause_beating(&counting, &no_retro, Duration::ZERO, &mut heartbeat));
    assert_eq!(asked.get(), 1);
    old_beat(&path)?;
    let stopping = |_step: Duration| true;
    assert!(pause_beating(&stopping, &no_retro, THREE_PERIODS_AND_A_HALF, &mut heartbeat));
    assert!(!touched(&path)?);
    assert_eq!(MAX_PAUSE_STEPS, MAX_INTERVAL_SECONDS / HEARTBEAT_PERIOD_SECONDS + 1);
    Ok(())
}


#[test]
fn an_unhealthy_pause_never_touches() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    old_beat(&path)?;
    let mut heartbeat = beating(&path);
    let wait = |_step: Duration| false;
    assert!(!pause_beating(&wait, &|| RetroHealth::Failed, THREE_PERIODS_AND_A_HALF, &mut heartbeat));
    assert!(!touched(&path)?);
    assert_eq!(heartbeat.retro, RetroHealth::Failed);
    Ok(())
}


#[test]
fn the_loop_touches_after_a_healthy_round_and_slices_its_wait() -> TestResult {
    let rig = rig(FEEDS_GOOD)?;
    let path = beat_path(&rig);
    old_beat(&path)?;
    let mut heartbeat = beating(&path);
    let run = serve(&rig, &mut heartbeat, &HEALTHY_CASE, 1, ROUNDS)?;
    assert_eq!(run.ended, LoopEnd::Stopped);
    assert_eq!(run.waits, vec![PERIOD; ROUNDS]);
    assert_eq!(heartbeat.health, Health::Healthy);
    assert!(touched(&path)?);
    Ok(())
}


#[test]
fn a_failed_load_a_failed_feed_or_an_unreadable_store_never_touches_and_retries_within_the_cap() -> TestResult {
    let cases = [
        Case {
            feeds: FEEDS_GOOD,
            load: &load_refused,
            stored: &no_stored,
            health: Health::LoadFailed,
        },
        Case {
            feeds: FEEDS_BAD,
            load: &stored_ok,
            stored: &no_stored,
            health: Health::FeedFailed,
        },
        Case {
            feeds: FEEDS_GOOD,
            load: &stored_ok,
            stored: &unreadable,
            health: Health::StoredUnreadable,
        },
    ];
    cases.iter().try_for_each(|case| {
        let rig = rig(case.feeds)?;
        let path = beat_path(&rig);
        old_beat(&path)?;
        let mut heartbeat = beating(&path);
        let run = serve(&rig, &mut heartbeat, case, FAILED_ROUNDS, FAILED_ROUND_SLICES)?;
        assert_eq!(run.ended, LoopEnd::Stopped);
        assert_eq!(heartbeat.health, case.health);
        assert_eq!(
            run.waits.iter().sum::<Duration>(),
            Duration::from_secs(UNREACHED_RETRY_SECONDS * FAILED_ROUNDS)
        );
        assert!(!touched(&path)?);
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn the_first_round_after_a_failure_that_heals_touches_at_once() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("beat");
    old_beat(&path)?;
    let mut heartbeat = beating(&path);
    conclude_round(&mut heartbeat, &report(&["a"], None));
    assert!(!touched(&path)?);
    conclude_round(&mut heartbeat, &report(&[], None));
    assert!(touched(&path)?);
    Ok(())
}


#[test]
fn the_path_rules_name_every_file_and_directory_the_service_uses() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    replace_file(&path, &format!("{EVERYTHING}{CLICKHOUSE}"))?;
    let config = current_config(&engine_for(&path)?);
    let guarded = guarded_of(
        Path::new("/etc/ostyr/settings.yaml"),
        Path::new("/var/lib/audit/audit.jsonl"),
        Path::new("/etc/ostyr/feeds.yaml"),
        &config,
    );
    let refused = [
        "relative/beat",
        "/run/../etc/beat",
        "/etc/ostyr/settings.yaml",
        "/var/lib/audit/audit.jsonl",
        "/etc/ostyr/feeds.yaml",
        "/data/good.txt",
        "/secrets/ch.password",
        "/secrets/ch.ca",
        "/taxii/hub.password",
        "/taxii/hub.ca",
        "/retro/reader.password",
        "/retro/reader.ca",
        "/pg/pg.yaml",
        "/etc/ostyr/beat",
        "/var/lib/audit/beat",
        "/var/lib/audit/deeper/beat",
        "/secrets/beat",
        "/taxii/sub/beat",
        "/retro/beat",
        "/pg/beat",
    ];
    refused
        .iter()
        .for_each(|text| assert!(check_heartbeat(Path::new(text), &guarded).is_err(), "{text}"));
    ["/run/ostyr-hb/beat", "/data/beat", "/var/lib/beat"]
        .iter()
        .for_each(|text| assert!(check_heartbeat(Path::new(text), &guarded).is_ok(), "{text}"));
    assert!(!guarded.directories.is_empty());
    assert!(
        guarded_of(Path::new("/s"), Path::new("/a/log"), Path::new("/f/feeds.yaml"), &FeedsFile::default())
            .files
            .len()
            == BARE_FILES
    );
    Ok(())
}


#[test]
fn a_heartbeat_below_a_secrets_directory_is_refused_and_a_planted_link_is_kept() -> TestResult {
    let rig = rig(FEEDS_GOOD)?;
    let secrets = tempdir()?;
    let password = secrets.path().join("ch.password");
    fs::write(&password, "pw")?;
    fs::write(
        rig.dir.path().join("feeds.yaml"),
        FEEDS_GOOD.to_owned() + &CLICKHOUSE.replace("/secrets/ch.password", &password.display().to_string()),
    )?;
    let link = secrets.path().join("beat");
    symlink(&password, &link)?;
    let refused = open_service(&[write_settings(&rig, Some(&link))?]);
    assert!(matches!(refused, Err(ServiceError::Config(_))), "{:?}", refused.err());
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&password)?, "pw");
    let relative = open_service(&[write_settings(&rig, Some(Path::new("beat")))?]);
    assert!(matches!(relative, Err(ServiceError::Config(_))));
    Ok(())
}


#[test]
fn a_planted_link_fifo_or_stale_file_is_removed_at_start_and_a_secret_survives() -> TestResult {
    let rig = rig(FEEDS_GOOD)?;
    let secret = rig.dir.path().join("secret");
    fs::write(&secret, "pw")?;
    let path = beat_path(&rig);
    symlink(&secret, &path)?;
    open_service(&[write_settings(&rig, Some(&path))?])?;
    assert!(!path.exists() && fs::symlink_metadata(&path).is_err());
    assert_eq!(fs::read_to_string(&secret)?, "pw");
    old_beat(&path)?;
    open_service(&[write_settings(&rig, Some(&path))?])?;
    assert!(fs::symlink_metadata(&path).is_err());
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(OWNER_ONLY),
        0,
    )?;
    open_service(&[write_settings(&rig, Some(&path))?])?;
    assert!(fs::symlink_metadata(&path).is_err());
    open_service(&[write_settings(&rig, Some(&path))?])?;
    Ok(())
}


#[test]
fn a_hard_link_to_a_secret_or_a_file_with_content_is_refused_and_kept() -> TestResult {
    let rig = rig(FEEDS_GOOD)?;
    let secret = rig.beat_dir.path().join("secret");
    fs::write(&secret, "pw")?;
    let path = beat_path(&rig);
    fs::hard_link(&secret, &path)?;
    let linked = open_service(&[write_settings(&rig, Some(&path))?]);
    assert!(matches!(linked, Err(ServiceError::Heartbeat(_))));
    assert_eq!(fs::read_to_string(&path)?, "pw");
    fs::remove_file(&path)?;
    fs::write(&path, "data")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(OWNER_ONLY))?;
    assert!(matches!(
        open_service(&[write_settings(&rig, Some(&path))?]),
        Err(ServiceError::Heartbeat(_))
    ));
    assert_eq!(fs::read_to_string(&path)?, "data");
    Ok(())
}


#[test]
fn a_reload_that_names_the_heartbeat_path_is_refused_and_the_old_file_kept() -> TestResult {
    let rig = rig(FEEDS_GOOD)?;
    let path = beat_path(&rig);
    let service = open_service(&[write_settings(&rig, Some(&path))?])?;
    let feeds = rig.dir.path().join("feeds.yaml");
    replace_file(
        &feeds,
        &format!(
            "{FEEDS_GOOD}  - name: evil\n    format: crowdsec\n    path: {}\n{CLICKHOUSE}",
            path.display()
        ),
    )?;
    assert!(matches!(reload(&service.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&service.engine).feeds.len(), 1);
    replace_file(&feeds, &format!("{FEEDS_BAD}{CLICKHOUSE}"))?;
    assert!(matches!(reload(&service.engine), ReloadOutcome::Applied { .. }));
    Ok(())
}


#[test]
fn no_heartbeat_setting_starts_as_before_and_the_setting_is_read() -> TestResult {
    let rig = rig(FEEDS_GOOD)?;
    replace_file(&rig.dir.path().join("feeds.yaml"), &feeds_text(CLICKHOUSE))?;
    assert!(open_service(&[write_settings(&rig, None)?])?.settings.heartbeat_file.is_none());
    let path = beat_path(&rig);
    assert_eq!(open_service(&[write_settings(&rig, Some(&path))?])?.settings.heartbeat_file, Some(path));
    Ok(())
}


#[test]
fn the_unreadable_round_names_a_fixed_class_and_no_cause() -> TestResult {
    let config = FeedsFile::default();
    let round = intel_feeds::round::unreadable_round(&config);
    assert_eq!(round.load_error.as_deref(), Some("stored_count_unreadable"));
    Ok(())
}


const SEPARATE_DIRECTORIES: [(&str, &str); 7] = [
    ("/secrets/ch.password", "/chpass"),
    ("/secrets/ch.ca", "/chca"),
    ("/taxii/hub.password", "/txpass"),
    ("/taxii/hub.ca", "/txca"),
    ("/retro/reader.password", "/rpass"),
    ("/retro/reader.ca", "/rca"),
    ("/pg/pg.yaml", "/pgdir"),
];


#[test]
fn every_password_and_ca_has_its_own_directory_that_a_heartbeat_may_not_enter() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("feeds.yaml");
    let text = SEPARATE_DIRECTORIES
        .iter()
        .try_fold(format!("{EVERYTHING}{CLICKHOUSE}"), |text, (file, own)| {
            let name = file.rsplit('/').next().ok_or("no name")?;
            Ok::<String, Box<dyn std::error::Error>>(text.replace(file, &format!("{own}/{name}")))
        })?;
    replace_file(&path, &text)?;
    let config = current_config(&engine_for(&path)?);
    let guarded = guarded_of(
        Path::new("/etc/ostyr/settings.yaml"),
        Path::new("/var/lib/audit/audit.jsonl"),
        Path::new("/etc/ostyr/feeds.yaml"),
        &config,
    );
    SEPARATE_DIRECTORIES.iter().for_each(|(file, own)| {
        let beat = format!("{own}/beat");
        assert!(check_heartbeat(Path::new(&beat), &guarded).is_err(), "{file} directory {own}");
    });
    Ok(())
}


struct Linked {
    rig: Rig,
    secrets: TempDir,
    settings: String,
}


fn linked_rig() -> Result<Linked, Box<dyn std::error::Error>> {
    let rig = rig(FEEDS_GOOD)?;
    let secrets = tempdir()?;
    fs::write(secrets.path().join("ch.password"), "pw")?;
    fs::write(secrets.path().join("ch.ca"), "ca")?;
    fs::write(secrets.path().join("feed.txt"), "192.0.2.1\n")?;
    let clickhouse = CLICKHOUSE
        .replace("/secrets/ch.password", &secrets.path().join("ch.password").display().to_string())
        .replace("/secrets/ch.ca", &secrets.path().join("ch.ca").display().to_string());
    let feed = format!(
        "feeds:\n  - name: good\n    format: crowdsec\n    path: good.txt\n  - name: abs\n    format: crowdsec\n    path: {}\n",
        secrets.path().join("feed.txt").display()
    );
    fs::write(rig.dir.path().join("feeds.yaml"), format!("{feed}{clickhouse}"))?;
    let settings = write_settings(&rig, Some(&beat_path(&rig)))?;
    Ok(Linked { rig, secrets, settings })
}


fn hard_linked_start_is_shared(target: &Path) -> TestResult {
    let linked = linked_rig()?;
    let beat = beat_path(&linked.rig);
    let service = open_service(std::slice::from_ref(&linked.settings))?;
    let resolved = linked.rig.dir.path().join(target);
    fs::hard_link(&resolved, &beat)?;
    let outcome = clear_stale_heartbeat(&service.settings, Path::new(&linked.settings), &service.engine);
    assert!(matches!(outcome, Err(HeartbeatError::Shared)), "{target:?}: {outcome:?}");
    assert!(fs::metadata(&beat)?.is_file() && fs::metadata(&resolved)?.is_file());
    Ok(())
}


#[test]
fn a_heartbeat_hard_linked_to_the_audit_log_is_refused_and_both_names_stay() -> TestResult {
    hard_linked_start_is_shared(Path::new("audit.jsonl"))
}


#[test]
fn a_heartbeat_hard_linked_to_the_feeds_file_is_refused_and_both_names_stay() -> TestResult {
    hard_linked_start_is_shared(Path::new("feeds.yaml"))
}


#[test]
fn a_heartbeat_hard_linked_to_the_settings_file_is_refused_and_both_names_stay() -> TestResult {
    hard_linked_start_is_shared(Path::new("settings.yaml"))
}


#[test]
fn a_heartbeat_hard_linked_to_an_absolute_feed_file_is_refused_and_both_names_stay() -> TestResult {
    let linked = linked_rig()?;
    let beat = beat_path(&linked.rig);
    let service = open_service(std::slice::from_ref(&linked.settings))?;
    let feed = linked.secrets.path().join("feed.txt");
    fs::hard_link(&feed, &beat)?;
    let outcome = clear_stale_heartbeat(&service.settings, Path::new(&linked.settings), &service.engine);
    assert!(matches!(outcome, Err(HeartbeatError::Shared)), "{outcome:?}");
    assert!(feed.is_file() && beat.is_file());
    Ok(())
}


#[test]
fn a_heartbeat_hard_linked_to_a_password_or_a_ca_is_refused_and_both_names_stay() -> TestResult {
    ["ch.password", "ch.ca"].iter().try_for_each(|name| {
        let linked = linked_rig()?;
        let beat = beat_path(&linked.rig);
        let service = open_service(std::slice::from_ref(&linked.settings))?;
        let secret = linked.secrets.path().join(name);
        fs::hard_link(&secret, &beat)?;
        let outcome = clear_stale_heartbeat(&service.settings, Path::new(&linked.settings), &service.engine);
        assert!(matches!(outcome, Err(HeartbeatError::Shared)), "{name}: {outcome:?}");
        assert!(secret.is_file() && beat.is_file());
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


struct Recorder {
    steps: RefCell<Vec<Duration>>,
}


fn recorded_pause(health: Health, left: Duration) -> Result<Vec<Duration>, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let mut heartbeat = beating(&dir.path().join("beat"));
    heartbeat.health = health;
    let recorder = Recorder {
        steps: RefCell::new(Vec::new()),
    };
    let wait = |step: Duration| {
        recorder.steps.borrow_mut().push(step);
        false
    };
    assert!(!pause_beating(&wait, &no_retro, pause_of(health, left), &mut heartbeat));
    Ok(recorder.steps.into_inner())
}


#[test]
fn the_slices_of_a_pause_sum_to_the_planned_pause_and_none_passes_a_period() -> TestResult {
    let healthy = recorded_pause(Health::Healthy, LONG_INTERVAL)?;
    assert_eq!(healthy.iter().sum::<Duration>(), LONG_INTERVAL);
    assert_eq!(healthy.len(), usize::try_from(LONG_INTERVAL.as_secs() / HEARTBEAT_PERIOD_SECONDS)?);
    assert!(healthy.iter().all(|step| *step <= PERIOD));
    let capped = recorded_pause(Health::FeedFailed, LONG_INTERVAL)?;
    assert_eq!(capped.iter().sum::<Duration>(), RETRY);
    assert!(capped.iter().all(|step| *step <= PERIOD));
    let short = recorded_pause(Health::FeedFailed, THREE_PERIODS_AND_A_HALF)?;
    assert_eq!(short.iter().sum::<Duration>(), THREE_PERIODS_AND_A_HALF);
    Ok(())
}
