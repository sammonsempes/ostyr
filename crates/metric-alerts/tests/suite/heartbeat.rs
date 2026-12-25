use crate::common::types::TestResult;
use core_audit::log::open_file_log;
use core_config::heartbeat::{unreached_only, HeartbeatState, StoreName, Verdict, VerdictState};
use core_config::reload::{reload, ReloadOutcome};
use core_pg::settings::load_settings as load_pg_settings;
use metric_alerts::rules::parse_rules;
use metric_alerts::serve::{boxed_reload_audit, one_pass, serving_with, Stop};
use metric_alerts::service::{
    load_settings, open_service_settings_from, pass_verdict, serve, settings_state, start_only_changed, wait_beating, Heartbeat, Live, PassReport,
    ServiceSettings, MAX_WAIT_STEPS,
};
use metric_alerts::signals::quiet_reload_streams;
use metric_alerts::types::{InterruptWait, PassFuture, Timestamp};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::fs;
use std::future::{pending, ready, Future};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;


const OWNER_ONLY: u32 = 0o600;


const PG_PASSWORD: &str = "p";


const A_DAY: Duration = Duration::from_secs(86_400);


const FRESH_AFTER: Duration = Duration::from_secs(172_800);


const PERIOD_SECONDS: u64 = 60;


const SOME_MINUTES: Duration = Duration::from_secs(1_800);


const HANG_GUARD: Duration = Duration::from_secs(60);


const MAX_POLLS: usize = 2_000;


const POLL_PAUSE: Duration = Duration::from_millis(10);


const ONE_ROUND: u64 = 1;


const TWO_ROUNDS: u64 = 2;


const TOO_LONG_BYTES: usize = 4_096;


const FIRST_READING: u64 = 1_700_000_000;


const RULES: &str = "rules:\n  - id: disk\n    metric: disk.used\n    condition: {kind: threshold, direction: above, threshold: 90}\n    close_after: 60\n    severity: high\n    runbook: https://r.example.org\n";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_poisoned| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


async fn captured_async<Work: Future>(future: Work) -> Result<(Work::Output, String), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Capture(Arc::clone(&writer)))
        .with_ansi(false)
        .finish();
    let output = future.with_subscriber(Dispatch::new(subscriber)).await;
    let bytes = buffer.lock().map_err(|_poisoned| "poisoned")?.clone();
    Ok((output, String::from_utf8(bytes)?))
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


fn beating(path: &Path) -> Heartbeat {
    Heartbeat {
        path: Some(path.to_path_buf()),
        state: HeartbeatState::default(),
        verdict: VerdictState::default(),
    }
}


fn never() -> InterruptWait {
    Box::pin(pending())
}


fn at_once() -> InterruptWait {
    Box::pin(ready(Ok(())))
}


fn failing_interrupt() -> InterruptWait {
    Box::pin(ready(Err(io::Error::other("no signal"))))
}


fn instant(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(ready(()))
}


fn wait_forever(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(pending())
}


fn short_waits_only(duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    if duration > Duration::from_secs(PERIOD_SECONDS) {
        Box::pin(pending())
    } else {
        Box::pin(ready(()))
    }
}


fn settings_text(dir: &Path, extra: &[(&str, String)]) -> String {
    let base = format!(
        "fetch_settings: {0}/fetch.yaml\nrules_file: {0}/rules.yaml\npg_settings: {0}/pg.yaml\ntenants: [a]\nround_seconds: 30\nmax_tenants: 5\naudit_file: {0}/audit.log\n",
        dir.display()
    );
    extra.iter().fold(base, |text, (key, value)| format!("{text}{key}: {value}\n"))
}


fn write_site(dir: &Path, pg_port: u16, ca_pem: &str, beat: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::write(dir.join("pg.pass"), PG_PASSWORD)?;
    fs::set_permissions(dir.join("pg.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(dir.join("ch.pass"), "pw\n")?;
    fs::set_permissions(dir.join("ch.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(dir.join("ca.pem"), ca_pem)?;
    fs::write(dir.join("rules.yaml"), RULES)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {pg_port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    fs::write(
        dir.join("fetch.yaml"),
        format!(
            "url: http://127.0.0.1:1\nuser: ostyr\npassword_file: {}\ntimeout_ms: 500\n",
            dir.join("ch.pass").display()
        ),
    )?;
    let settings_file = dir.join("service.yaml");
    fs::write(&settings_file, settings_text(dir, &[("heartbeat_file", beat.display().to_string())]))?;
    Ok(settings_file)
}


async fn fake_with(handler: Handler) -> Result<(Fake, String), Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    Ok((fake, pki.ca_pem))
}


fn accepting() -> Handler {
    Arc::new(|_| Reply::Done)
}


fn live_of(settings: ServiceSettings) -> Live {
    Live {
        settings: Arc::new(settings),
        rules: Arc::new(metric_alerts::model::RuleFile { rules: Vec::new() }),
        stop: Arc::new(AtomicBool::new(false)),
    }
}


fn settings_in(dir: &Path) -> Result<ServiceSettings, Box<dyn std::error::Error>> {
    fs::write(dir.join("service.yaml"), settings_text(dir, &[]))?;
    Ok(load_settings(&dir.join("service.yaml"))?)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_finished_pass_touches_and_a_pass_in_flight_never_does() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let settings = settings_in(dir.path())?;
    let live = || live_of(settings.clone());
    let inside = Arc::new(Mutex::new(Vec::new()));
    let (inside_beat, inside_seen) = (beat.clone(), Arc::clone(&inside));
    let mut pass = move |_live: Live, _at: Timestamp| -> PassFuture {
        let aged = age(&inside_beat).is_ok();
        if let Ok(mut seen) = inside_seen.lock() {
            seen.push((aged, fresh(&inside_beat)));
        }
        Box::pin(ready(PassReport::default()))
    };
    let now = || FIRST_READING;
    let mut interrupt = never();
    let mut heartbeat = beating(&beat);
    let service = serve(ONE_ROUND, &live, &now, &mut pass, &wait_forever, &mut interrupt, &mut heartbeat);
    let watcher = async {
        let mut attempts = 0;
        while !fresh(&beat) && attempts < MAX_POLLS {
            tokio::time::sleep(POLL_PAUSE).await;
            attempts += 1;
        }
        fresh(&beat)
    };
    let touched = tokio::time::timeout(HANG_GUARD, async {
        tokio::select! {
            ended = service => Err(format!("the service ended: {ended:?}")),
            seen = watcher => Ok(seen),
        }
    })
    .await??;
    assert!(touched, "the heartbeat was not touched after the pass");
    assert_eq!(*inside.lock().map_err(|_poisoned| "poisoned")?, vec![(true, false)]);
    assert_eq!(fs::metadata(&beat)?.len(), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_wait_touches_every_period_whatever_the_round_seconds() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let mut interrupt = never();
    let mut heartbeat = beating(&beat);
    let stopped = tokio::time::timeout(HANG_GUARD, wait_beating(&short_waits_only, SOME_MINUTES, &mut interrupt, &mut heartbeat)).await??;
    assert!(!stopped);
    assert!(fresh(&beat));
    let mut again = never();
    let short = tokio::time::timeout(
        HANG_GUARD,
        wait_beating(&short_waits_only, Duration::from_secs(PERIOD_SECONDS + 1), &mut again, &mut heartbeat),
    )
    .await??;
    assert!(!short);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_longest_pause_is_beaten_once_a_period_to_its_end() -> TestResult {
    let dir = tempdir()?;
    let mut interrupt = never();
    let mut heartbeat = beating(&dir.path().join("missing/beat"));
    let stopped = tokio::time::timeout(
        HANG_GUARD,
        wait_beating(
            &instant,
            Duration::from_secs(MAX_WAIT_STEPS * PERIOD_SECONDS),
            &mut interrupt,
            &mut heartbeat,
        ),
    )
    .await??;
    assert!(!stopped);
    assert_eq!(heartbeat.state.failures, MAX_WAIT_STEPS);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_interrupt_ends_the_wait_without_a_touch_and_an_interrupt_error_is_returned() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let mut heartbeat = beating(&beat);
    let mut interrupt = at_once();
    assert!(wait_beating(&instant, SOME_MINUTES, &mut interrupt, &mut heartbeat).await?);
    assert!(!fresh(&beat));
    let mut failing = failing_interrupt();
    assert!(wait_beating(&instant, SOME_MINUTES, &mut failing, &mut heartbeat).await.is_err());
    let mut unused = Heartbeat {
        path: None,
        state: HeartbeatState::default(),
        verdict: VerdictState::default(),
    };
    let mut quiet = never();
    assert!(!wait_beating(&instant, SOME_MINUTES, &mut quiet, &mut unused).await?);
    assert!(!fresh(&beat));
    Ok(())
}


#[test]
fn the_heartbeat_path_is_validated_and_start_only() -> TestResult {
    let dir = tempdir()?;
    let settings_file = dir.path().join("service.yaml");
    let refused = [
        ("beat".to_owned(), "absolute"),
        (settings_file.display().to_string(), "differ"),
        (dir.path().join("pg.yaml").display().to_string(), "differ"),
        (dir.path().join("audit.log").display().to_string(), "differ"),
        (format!("/{}", "a".repeat(TOO_LONG_BYTES)), "too long"),
        (format!("{}/../audit.log", dir.path().display()), ".."),
    ];
    refused.iter().try_for_each(|(path, marker)| -> TestResult {
        fs::write(&settings_file, settings_text(dir.path(), &[("heartbeat_file", path.clone())]))?;
        let failure = load_settings(&settings_file).err().ok_or("expected a refusal")?.to_string();
        assert!(failure.contains("heartbeat_file") && failure.contains(marker), "{failure}");
        Ok(())
    })?;
    fs::write(&settings_file, settings_text(dir.path(), &[]))?;
    let baseline = load_settings(&settings_file)?;
    assert_eq!(baseline.heartbeat_file, None);
    fs::write(&settings_file, settings_text(dir.path(), &[("heartbeat_file", "/run/beat".to_owned())]))?;
    let changed = load_settings(&settings_file)?;
    assert!(start_only_changed(&baseline, &changed));
    assert!(settings_state(&changed).contains_key("heartbeat_file"));
    Ok(())
}


#[test]
fn a_reload_changing_the_heartbeat_file_is_refused_and_audited() -> TestResult {
    let dir = tempdir()?;
    let settings_file = dir.path().join("service.yaml");
    fs::write(&settings_file, settings_text(dir.path(), &[]))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_service_settings_from(&settings_file, load_settings(&settings_file)?, boxed_reload_audit(&log))?;
    fs::write(&settings_file, settings_text(dir.path(), &[("heartbeat_file", "/run/beat".to_owned())]))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")),
        "{outcome:?}"
    );
    assert!(fs::read_to_string(dir.path().join("audit.log"))?.contains("denied"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failed_migration_removes_the_stale_file_and_never_touches() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let (fake, ca_pem) = fake_with(Arc::new(|_sql| Reply::Error("XX000"))).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem, &beat)?;
    age(&beat)?;
    let clock = || FIRST_READING;
    let ended = serving_with(
        load_settings,
        &settings_file,
        ONE_ROUND,
        &clock,
        &instant,
        never(),
        quiet_reload_streams()?,
    )
    .await;
    assert!(ended.is_err());
    assert!(
        fs::symlink_metadata(&beat).is_err(),
        "a stale heartbeat survived the start or a touch came before serving"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stale_heartbeat_that_cannot_be_removed_stops_the_start() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    fs::create_dir(&beat)?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem, &beat)?;
    let clock = || FIRST_READING;
    let failure = serving_with(
        load_settings,
        &settings_file,
        ONE_ROUND,
        &clock,
        &instant,
        never(),
        quiet_reload_streams()?,
    )
    .await
    .err()
    .ok_or("expected an error")?;
    assert!(failure.to_string().contains("heartbeat"), "{failure}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_served_round_touches_after_serving_and_a_failing_touch_is_logged_once() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let good = dir.path().join("beat");
    let settings_file = write_site(dir.path(), fake.port, &ca_pem, &good)?;
    let clock = || FIRST_READING;
    let ended = serving_with(
        load_settings,
        &settings_file,
        ONE_ROUND,
        &clock,
        &instant,
        at_once(),
        quiet_reload_streams()?,
    )
    .await?;
    assert!(matches!(ended, Stop::Interrupted), "{ended:?}");
    assert!(fresh(&good), "no touch once serving");
    let missing = dir.path().join("missing/beat");
    fs::write(
        &settings_file,
        settings_text(dir.path(), &[("heartbeat_file", missing.display().to_string())]),
    )?;
    let counter = AtomicU64::new(FIRST_READING);
    let advancing = || counter.fetch_add(1, Ordering::SeqCst);
    let (outcome, log) = captured_async(serving_with(
        load_settings,
        &settings_file,
        TWO_ROUNDS,
        &advancing,
        &instant,
        never(),
        quiet_reload_streams()?,
    ))
    .await?;
    assert!(matches!(outcome, Ok(Stop::Capped(_))), "{outcome:?}");
    assert_eq!(log.matches("heartbeat touch failing").count(), 1, "{log}");
    Ok(())
}


const SAME_FILE_TEXT: &str = "heartbeat file is the same file as another file of the service";


#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_reaching_the_audit_log_through_an_alias_is_refused_and_the_log_kept() -> TestResult {
    let dir = tempdir()?;
    let real = dir.path().join("real");
    fs::create_dir(&real)?;
    std::os::unix::fs::symlink(&real, dir.path().join("alias"))?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(OWNER_ONLY)
        .open(real.join("audit.log"))?;
    let beat = real.join("audit.log");
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem, &beat)?;
    fs::write(
        &settings_file,
        format!(
            "fetch_settings: {0}/fetch.yaml\nrules_file: {0}/rules.yaml\npg_settings: {0}/pg.yaml\ntenants: [a]\nround_seconds: 30\nmax_tenants: 5\n\
             audit_file: {0}/alias/audit.log\nheartbeat_file: {1}\n",
            dir.path().display(),
            beat.display()
        ),
    )?;
    let clock = || FIRST_READING;
    let failure = serving_with(
        load_settings,
        &settings_file,
        ONE_ROUND,
        &clock,
        &instant,
        never(),
        quiet_reload_streams()?,
    )
    .await
    .err()
    .ok_or("expected an error")?;
    assert_eq!(failure.to_string(), SAME_FILE_TEXT);
    assert!(fs::symlink_metadata(real.join("audit.log")).is_ok(), "the audit log was unlinked");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_hard_linked_to_the_postgresql_settings_is_refused_and_both_names_kept() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem, &beat)?;
    let before = fs::read(dir.path().join("pg.yaml"))?;
    fs::hard_link(dir.path().join("pg.yaml"), &beat)?;
    let clock = || FIRST_READING;
    let failure = serving_with(
        load_settings,
        &settings_file,
        ONE_ROUND,
        &clock,
        &instant,
        never(),
        quiet_reload_streams()?,
    )
    .await
    .err()
    .ok_or("expected an error")?;
    assert_eq!(failure.to_string(), SAME_FILE_TEXT);
    assert_eq!(fs::read(dir.path().join("pg.yaml"))?, before);
    assert_eq!(fs::read(&beat)?, before);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_record_of_a_pass_holds_the_failed_list_query_of_a_rule_with_for_each() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings = load_settings(&write_site(dir.path(), fake.port, &ca_pem, &dir.path().join("beat"))?)?;
    let pg = Arc::new(load_pg_settings(&settings.pg_settings)?);
    let text = format!("{RULES}    for_each: [host.id]\n");
    let rules = parse_rules(&mut text.as_bytes(), "rules.yaml")?;
    let live = Live {
        rules: Arc::new(rules),
        ..live_of(settings)
    };
    let report = one_pass(pg, Arc::default(), live, FIRST_READING).await;
    assert_eq!((report.unavailable, report.failed), (0, 0));
    assert_eq!(pass_verdict(&report, Verdict::Reached), unreached_only(StoreName::ClickHouse));
    Ok(())
}
