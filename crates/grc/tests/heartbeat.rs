#![cfg(unix)]


#[path = "common/site.rs"]
mod site;
#[path = "common/trail.rs"]
mod trail;
#[path = "common/types.rs"]
mod types;


use core_config::heartbeat::{
    round_start, HeartbeatState, RoundRecord, StoreName, Verdict, VerdictState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS,
};
use core_config::reload::ReloadEngine;
use core_config::reload::{reload, ReloadOutcome};
use grc::round::{note_statement, recording_executor, run_round_recorded};
use grc::serve::{serve_rounds, start, system_clock, touch_heartbeat, wait_beating, Heartbeat, Seams, MAX_WAIT_STEPS};
use grc::service::{declarations_state, load_declarations, open_declarations, start_only_changed, Declarations, Signals, MAX_INTERVAL_SECONDS};
use grc::types::{ClockFn, DeclarationsReader, PauseFuture};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use rcgen::SanType;
use site::{write_site, Site, INTERVAL};
use std::fs;
use std::future::pending;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tempfile::{tempdir, TempDir};
use tracing::dispatcher::Dispatch;
use tracing::instrument::WithSubscriber;
use trail::recording_audit;
use types::TestResult;


const FRESH_AFTER: Duration = Duration::from_secs(86_400);


const THREE_ROUNDS: u64 = 3;


const PRIVATE: u32 = 0o600;


const TOO_LONG_BYTES: usize = 5_000;


const ODD_INTERVAL_SECONDS: u64 = 150;


const WHOLE_INTERVAL_STEPS: u64 = 5;


const TWO_PERIODS: u64 = 2;


const TWO_ROUNDS: u64 = 2;


const TWO_ROUND_COUNT: usize = 2;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


async fn captured<Work: std::future::Future>(work: Work) -> Result<(Work::Output, String), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || Sink(Arc::clone(&writer)))
        .with_ansi(false)
        .finish();
    let output = work.with_subscriber(Dispatch::new(subscriber)).await;
    let bytes = buffer.lock().map_err(|_poisoned| "poisoned")?.clone();
    Ok((output, String::from_utf8(bytes)?))
}


fn closed_port() -> std::io::Result<(socket2::Socket, u16)> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.bind(&std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("not an inet address"))?
        .port();
    Ok((socket, port))
}


fn fresh_site() -> Result<(TempDir, Site, socket2::Socket), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let (held, port) = closed_port()?;
    let site = write_site(dir.path(), port, "", "[builtin:nis2]")?;
    Ok((dir, site, held))
}


fn with_beat(site: &Site, beat: &Path) -> TestResult {
    let text = fs::read_to_string(&site.settings_file)?;
    fs::write(&site.settings_file, format!("{text}heartbeat_file: {}\n", beat.display()))?;
    Ok(())
}


fn age(path: &Path) -> TestResult {
    let file = fs::OpenOptions::new().write(true).create(true).truncate(false).open(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE))?;
    file.set_modified(SystemTime::UNIX_EPOCH)?;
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


fn at_once(_duration: Duration) -> PauseFuture {
    Box::pin(std::future::ready(()))
}


fn forever(_duration: Duration) -> PauseFuture {
    Box::pin(pending())
}


fn real_reader() -> DeclarationsReader {
    Arc::new(|file: &Path| load_declarations(file))
}


async fn answering_fake() -> Result<(Fake, String), Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let handler = Arc::new(|sql: &str| {
        if sql.contains("grc_report_store") {
            Reply::Rows(vec![vec!["stored".to_owned(), "7".to_owned()]])
        } else if sql.contains("FROM grc_report") {
            Reply::Rows(Vec::new())
        } else {
            Reply::Done
        }
    });
    let started = fake::start(Mode::Tls(pki.server), "p", handler).await?;
    Ok((started, pki.ca_pem))
}


#[test]
fn the_heartbeat_path_is_validated_start_only_and_in_the_state() -> TestResult {
    let (_dir, site, _held) = fresh_site()?;
    let base = fs::read_to_string(&site.settings_file)?;
    let refused = [
        ("beat".to_owned(), "absolute"),
        (site.settings_file.display().to_string(), "differ"),
        (site.pg_file.display().to_string(), "differ"),
        (site.audit_file.display().to_string(), "differ"),
        (format!("/{}", "a".repeat(TOO_LONG_BYTES)), "too long"),
        (format!("{}/../audit.log", site.dir.display()), ".."),
        (format!("{}//service.yaml", site.dir.display()), "differ"),
    ];
    refused.iter().try_for_each(|(path, marker)| -> TestResult {
        fs::write(&site.settings_file, format!("{base}heartbeat_file: {path}\n"))?;
        let failure = load_declarations(&site.settings_file).err().ok_or("expected a refusal")?.to_string();
        assert!(failure.contains("heartbeat_file") && failure.contains(marker), "{failure}");
        Ok(())
    })?;
    fs::write(&site.settings_file, &base)?;
    let baseline = load_declarations(&site.settings_file)?;
    assert_eq!(baseline.settings.heartbeat_file, None);
    fs::write(&site.settings_file, format!("{base}heartbeat_file: /run/beat\n"))?;
    let changed = load_declarations(&site.settings_file)?;
    assert!(start_only_changed(&baseline, &changed));
    assert_eq!(
        declarations_state(&changed).get("heartbeat_file"),
        Some(&"Some(\"/run/beat\")".to_owned())
    );
    Ok(())
}


#[test]
fn a_reload_changing_the_heartbeat_file_is_refused_and_audited() -> TestResult {
    let (dir, site, _held) = fresh_site()?;
    let signals = Arc::new(Signals::default());
    let (trail, audit) = recording_audit();
    let baseline = load_declarations(&site.settings_file)?;
    let engine = open_declarations(&site.settings_file, real_reader(), baseline, audit, signals)?;
    with_beat(&site, &dir.path().join("beat"))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("start-only")),
        "{outcome:?}"
    );
    let lines = trail.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines.iter().all(|line| line.starts_with("all|") && line.contains("Denied")), "{lines:?}");
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_wait_is_cut_into_steps_of_at_most_a_period_and_each_step_touches() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let signals = Signals::default();
    let requested = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&requested);
    let recording = move |duration: Duration| -> PauseFuture {
        record.lock().unwrap_or_else(PoisonError::into_inner).push(duration);
        Box::pin(std::future::ready(()))
    };
    let mut heartbeat = beating(&beat);
    wait_beating(&signals, &recording, Duration::from_secs(ODD_INTERVAL_SECONDS), &mut heartbeat).await;
    let period = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);
    let steps = requested.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(
        steps,
        vec![
            period,
            period,
            Duration::from_secs(ODD_INTERVAL_SECONDS - TWO_PERIODS * HEARTBEAT_PERIOD_SECONDS)
        ]
    );
    assert!(fresh(&beat));
    let mut counted = beating(&dir.path().join("missing/beat"));
    wait_beating(&signals, &at_once, Duration::from_secs(INTERVAL), &mut counted).await;
    assert_eq!(counted.state.failures, WHOLE_INTERVAL_STEPS);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_longest_interval_is_beaten_once_a_period_to_its_end() -> TestResult {
    let dir = tempdir()?;
    let signals = Signals::default();
    let mut heartbeat = beating(&dir.path().join("missing/beat"));
    wait_beating(&signals, &at_once, Duration::from_secs(MAX_INTERVAL_SECONDS), &mut heartbeat).await;
    assert_eq!(heartbeat.state.failures, MAX_WAIT_STEPS);
    assert_eq!(MAX_WAIT_STEPS, MAX_INTERVAL_SECONDS / HEARTBEAT_PERIOD_SECONDS);
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn a_pending_flag_ends_the_wait_without_a_touch_and_no_path_touches_nothing() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let signals = Signals::default();
    signals.stop.store(true, Ordering::SeqCst);
    let mut heartbeat = beating(&beat);
    wait_beating(&signals, &forever, Duration::from_secs(INTERVAL), &mut heartbeat).await;
    assert!(!fresh(&beat));
    let mut unused = Heartbeat {
        path: None,
        state: HeartbeatState::default(),
        verdict: VerdictState::default(),
    };
    touch_heartbeat(&mut unused);
    assert_eq!(unused.state, HeartbeatState::default());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_first_touch_comes_before_the_round_and_a_touch_follows_every_finished_round() -> TestResult {
    let dir = tempdir()?;
    let (served, ca_pem) = answering_fake().await?;
    let site = write_site(dir.path(), served.port, &ca_pem, "[builtin:nis2]")?;
    let beat = dir.path().join("beat");
    with_beat(&site, &beat)?;
    let signals = Arc::new(Signals::default());
    let baseline = load_declarations(&site.settings_file)?;
    let (_trail, audit) = recording_audit();
    let engine = Arc::new(open_declarations(
        &site.settings_file,
        real_reader(),
        baseline,
        audit,
        Arc::clone(&signals),
    )?);
    let existed = Arc::new(AtomicBool::new(false));
    let (seen, flags, path) = (Arc::clone(&existed), Arc::clone(&signals), beat.clone());
    let clock: Box<ClockFn> = Box::new(move || {
        seen.store(fresh(&path), Ordering::SeqCst);
        if let Err(error) = age(&path) {
            tracing::error!(%error, "test aging failed");
        }
        flags.stop.store(true, Ordering::SeqCst);
        time::OffsetDateTime::UNIX_EPOCH
    });
    let end = serve_rounds(&engine, &site.settings_file, &signals, (&*clock, &forever), 1).await;
    assert_eq!((end.rounds, end.stopped), (1, true));
    assert!(existed.load(Ordering::SeqCst), "no touch before the first round");
    assert!(fresh(&beat), "no touch after the finished round");
    assert_eq!(fs::metadata(&beat)?.len(), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_touch_that_fails_never_stops_the_service_and_is_logged_once() -> TestResult {
    let dir = tempdir()?;
    let (served, ca_pem) = answering_fake().await?;
    let site = write_site(dir.path(), served.port, &ca_pem, "[builtin:nis2]")?;
    with_beat(&site, &dir.path().join("missing/beat"))?;
    let signals = Arc::new(Signals::default());
    let baseline = load_declarations(&site.settings_file)?;
    let (_trail, audit) = recording_audit();
    let engine = Arc::new(open_declarations(
        &site.settings_file,
        real_reader(),
        baseline,
        audit,
        Arc::clone(&signals),
    )?);
    let (end, log) = captured(serve_rounds(
        &engine,
        &site.settings_file,
        &signals,
        (&system_clock, &at_once),
        THREE_ROUNDS,
    ))
    .await?;
    assert_eq!(end.rounds, THREE_ROUNDS);
    assert_eq!(log.matches("heartbeat touch failing").count(), 1, "{log}");
    assert!(!log.contains("recovered"), "{log}");
    Ok(())
}


fn seams<'a>(max_rounds: u64) -> Seams<'a> {
    Seams {
        read: real_reader(),
        clock: &system_clock,
        pause: &at_once,
        max_rounds,
    }
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failed_connect_removes_the_stale_file_and_never_touches() -> TestResult {
    let (dir, site, _held) = fresh_site()?;
    let beat: PathBuf = dir.path().join("beat");
    with_beat(&site, &beat)?;
    age(&beat)?;
    let signals = Arc::new(Signals::default());
    assert!(start(&site.settings_file, &seams(1), &signals).await.is_err());
    assert!(
        fs::symlink_metadata(&beat).is_err(),
        "a stale heartbeat survived the start or a touch came before serving"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stale_heartbeat_that_cannot_be_removed_stops_the_start() -> TestResult {
    let (dir, site, _held) = fresh_site()?;
    let beat = dir.path().join("beat");
    fs::create_dir(&beat)?;
    with_beat(&site, &beat)?;
    let signals = Arc::new(Signals::default());
    let failure = start(&site.settings_file, &seams(1), &signals).await.err().ok_or("started")?;
    assert!(failure.to_string().contains("heartbeat"), "{failure}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_service_that_reaches_serving_touches_the_file() -> TestResult {
    let dir = tempdir()?;
    let (served, ca_pem) = answering_fake().await?;
    let site = write_site(dir.path(), served.port, &ca_pem, "[builtin:nis2]")?;
    let beat = dir.path().join("beat");
    with_beat(&site, &beat)?;
    age(&beat)?;
    let signals = Arc::new(Signals::default());
    let end = start(&site.settings_file, &seams(1), &signals).await?;
    assert_eq!(end.rounds, 1);
    assert!(fresh(&beat));
    Ok(())
}


async fn start_refused_for_link(target: fn(&Site) -> &Path) -> TestResult {
    let (dir, site, _held) = fresh_site()?;
    let linked = target(&site);
    if !linked.exists() {
        fs::write(linked, b"original content\n")?;
    }
    fs::set_permissions(linked, fs::Permissions::from_mode(PRIVATE))?;
    let before = fs::read(linked)?;
    let beat = dir.path().join("beat");
    fs::hard_link(linked, &beat)?;
    with_beat(&site, &beat)?;
    let signals = Arc::new(Signals::default());
    let failure = start(&site.settings_file, &seams(1), &signals).await.err().ok_or("started")?;
    assert!(
        failure
            .to_string()
            .contains("heartbeat file is the same file as another file of the service"),
        "{failure}"
    );
    assert_eq!(fs::read(linked)?, before);
    assert_eq!(fs::read(&beat)?, before);
    Ok(())
}


fn audit_of(site: &Site) -> &Path {
    &site.audit_file
}


fn pg_of(site: &Site) -> &Path {
    &site.pg_file
}


#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_hard_linked_to_the_audit_file_refuses_the_start_and_leaves_it_untouched() -> TestResult {
    start_refused_for_link(audit_of).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_hard_linked_to_the_pg_settings_refuses_the_start_and_leaves_it_untouched() -> TestResult {
    start_refused_for_link(pg_of).await
}


const LONG_INTERVAL: u64 = 3_600;


const UNREACHED_STEPS: usize = 5;


const REACHED_STEPS: usize = 60;


fn with_interval(site: &Site, seconds: u64) -> TestResult {
    let text = fs::read_to_string(&site.settings_file)?;
    fs::write(
        &site.settings_file,
        text.replace(&format!("interval_seconds: {INTERVAL}"), &format!("interval_seconds: {seconds}")),
    )?;
    Ok(())
}


fn engine_of(site: &Site, signals: &Arc<Signals>) -> Result<Arc<ReloadEngine<Declarations>>, Box<dyn std::error::Error>> {
    let baseline = load_declarations(&site.settings_file)?;
    let (_trail, audit) = recording_audit();
    Ok(Arc::new(open_declarations(
        &site.settings_file,
        real_reader(),
        baseline,
        audit,
        Arc::clone(signals),
    )?))
}


async fn switching_fake(broken: Arc<AtomicBool>) -> Result<(Fake, String), Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let handler = Arc::new(move |sql: &str| {
        if broken.load(Ordering::SeqCst) && (sql.contains("grc_report_store") || sql.contains("FROM grc_report")) {
            Reply::Error("refused")
        } else if sql.contains("grc_report_store") {
            Reply::Rows(vec![vec!["stored".to_owned(), "7".to_owned()]])
        } else if sql.contains("FROM grc_report") {
            Reply::Rows(Vec::new())
        } else {
            Reply::Done
        }
    });
    let started = fake::start(Mode::Tls(pki.server), "p", handler).await?;
    Ok((started, pki.ca_pem))
}


fn watching_pause(beat: PathBuf, seen: &Arc<Mutex<Vec<(Duration, bool)>>>) -> impl Fn(Duration) -> PauseFuture + Sync {
    let log = Arc::clone(seen);
    move |duration: Duration| -> PauseFuture {
        log.lock().unwrap_or_else(PoisonError::into_inner).push((duration, fresh(&beat)));
        Box::pin(std::future::ready(()))
    }
}


fn aging_clock(beat: PathBuf, plan: Option<(Arc<AtomicBool>, Vec<bool>)>) -> Box<ClockFn> {
    let calls = Arc::new(Mutex::new(0));
    Box::new(move || {
        if let Err(error) = age(&beat) {
            tracing::error!(%error, "test aging failed");
        }
        let index = {
            let mut guard = calls.lock().unwrap_or_else(PoisonError::into_inner);
            *guard += 1;
            *guard - 1
        };
        if let Some((flag, broken_rounds)) = &plan {
            flag.store(broken_rounds.get(index).copied().unwrap_or(false), Ordering::SeqCst);
        }
        time::OffsetDateTime::UNIX_EPOCH
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn an_unreached_database_pauses_the_touches_and_caps_the_retry() -> TestResult {
    let (dir, site, _held) = fresh_site()?;
    with_interval(&site, LONG_INTERVAL)?;
    let beat = dir.path().join("beat");
    with_beat(&site, &beat)?;
    let signals = Arc::new(Signals::default());
    let engine = engine_of(&site, &signals)?;
    let seen: Arc<Mutex<Vec<(Duration, bool)>>> = Arc::default();
    let pause = watching_pause(beat.clone(), &seen);
    let clock = aging_clock(beat.clone(), None);
    let (end, log) = captured(serve_rounds(&engine, &site.settings_file, &signals, (&*clock, &pause), TWO_ROUNDS)).await?;
    assert_eq!(end.rounds, TWO_ROUNDS);
    let steps = seen.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(steps.len(), UNREACHED_STEPS * TWO_ROUND_COUNT, "{steps:?}");
    assert!(
        steps.iter().all(|(_duration, touched)| !touched),
        "a touch followed an unreached round: {steps:?}"
    );
    assert!(!fresh(&beat));
    assert_eq!(
        steps.iter().map(|(duration, _touched)| duration.as_secs()).sum::<u64>(),
        UNREACHED_RETRY_SECONDS * TWO_ROUNDS
    );
    assert_eq!(log.matches("store unreached, heartbeat paused").count(), 1, "{log}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn refused_statements_pause_the_touches_and_one_reached_round_resumes_them() -> TestResult {
    let dir = tempdir()?;
    let broken = Arc::new(AtomicBool::new(true));
    let (served, ca_pem) = switching_fake(Arc::clone(&broken)).await?;
    let site = write_site(dir.path(), served.port, &ca_pem, "[builtin:nis2]")?;
    with_interval(&site, LONG_INTERVAL)?;
    let beat = dir.path().join("beat");
    with_beat(&site, &beat)?;
    let signals = Arc::new(Signals::default());
    let engine = engine_of(&site, &signals)?;
    let seen: Arc<Mutex<Vec<(Duration, bool)>>> = Arc::default();
    let pause = watching_pause(beat.clone(), &seen);
    let clock = aging_clock(beat.clone(), Some((Arc::clone(&broken), vec![true, false])));
    let (end, log) = captured(serve_rounds(&engine, &site.settings_file, &signals, (&*clock, &pause), TWO_ROUNDS)).await?;
    assert_eq!(end.rounds, TWO_ROUNDS);
    let steps = seen.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(steps.len(), UNREACHED_STEPS + REACHED_STEPS, "{steps:?}");
    let (first, second) = steps.split_at(UNREACHED_STEPS);
    assert!(first.iter().all(|(_duration, touched)| !touched), "{first:?}");
    assert!(second.iter().all(|(_duration, touched)| *touched), "{second:?}");
    assert!(fresh(&beat));
    assert_eq!(log.matches("store unreached, heartbeat paused").count(), 1, "{log}");
    assert_eq!(log.matches("stores reached, heartbeat resumed").count(), 1, "{log}");
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn an_unreached_verdict_stops_the_wait_steps_and_the_direct_touch() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let signals = Signals::default();
    let mut heartbeat = beating(&beat);
    heartbeat.verdict = VerdictState {
        verdict: Verdict::Unreached { store: StoreName::Pg },
        changes: 1,
    };
    wait_beating(&signals, &at_once, Duration::from_secs(INTERVAL), &mut heartbeat).await;
    touch_heartbeat(&mut heartbeat);
    assert!(!fresh(&beat));
    assert_eq!(heartbeat.state, HeartbeatState::default());
    Ok(())
}


const DEADLINE_SECONDS: u64 = 5;


fn deadline() -> core_pg::error::PgError {
    core_pg::error::PgError::ClientDeadline { seconds: DEADLINE_SECONDS }
}


fn pg_slot(record: &Mutex<RoundRecord>) -> Result<(bool, bool), Box<dyn std::error::Error>> {
    let found = *record.lock().map_err(|_poisoned| "poisoned")?;
    let slot = found.stores.iter().find(|slot| slot.store == StoreName::Pg).ok_or("no pg slot")?;
    Ok((slot.called, slot.ok))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_connect_is_recorded_as_not_ok() -> TestResult {
    let (_dir, site, _held) = fresh_site()?;
    let refused = load_declarations(&site.settings_file)?;
    let record = Mutex::new(round_start());
    run_round_recorded(&refused, &system_clock, &record).await;
    assert_eq!(pg_slot(&record)?, (true, false));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_answering_database_is_recorded_as_ok() -> TestResult {
    let dir = tempdir()?;
    let (served, ca_pem) = answering_fake().await?;
    let site = write_site(dir.path(), served.port, &ca_pem, "[builtin:nis2]")?;
    let declarations = load_declarations(&site.settings_file)?;
    let record = Mutex::new(round_start());
    run_round_recorded(&declarations, &system_clock, &record).await;
    assert_eq!(pg_slot(&record)?, (true, true));
    Ok(())
}


#[tokio::test(flavor = "current_thread")]
async fn the_recording_executor_notes_every_answer_and_returns_it_unchanged() -> TestResult {
    let record: Mutex<RoundRecord> = Mutex::new(round_start());
    let scope = core_pg::scope::tenant_scope("acme")?;
    let answers = Mutex::new(vec![Ok(vec![vec!["x".to_owned()]]), Err(deadline())]);
    let inner = |_scope: core_pg::scope::TenantScope, _sql: &'static str, _params: Vec<String>| -> grc::types::RowFuture<'_> {
        let next = answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
            .unwrap_or_else(|| Err(deadline()));
        Box::pin(std::future::ready(next))
    };
    let exec = recording_executor(inner, &record);
    assert!(exec(scope.clone(), "select 1", Vec::new()).await.is_err());
    assert_eq!(pg_slot(&record)?, (true, false));
    assert_eq!(exec(scope, "select 1", Vec::new()).await?, vec![vec!["x".to_owned()]]);
    assert_eq!(pg_slot(&record)?, (true, true));
    note_statement::<(), ()>(&record, &Err(()));
    Ok(())
}


fn empty_frameworks_reader(site: &Site) -> Result<(Declarations, DeclarationsReader), Box<dyn std::error::Error>> {
    let mut baseline = load_declarations(&site.settings_file)?;
    baseline.frameworks = Vec::new();
    let served = baseline.clone();
    let reader: DeclarationsReader = Arc::new(move |_file: &Path| Ok(served.clone()));
    Ok((baseline, reader))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_round_that_connects_and_makes_no_statement_keeps_the_unreached_verdict() -> TestResult {
    let dir = tempdir()?;
    let (served, ca_pem) = answering_fake().await?;
    let site = write_site(dir.path(), served.port, &ca_pem, "[builtin:nis2]")?;
    with_interval(&site, LONG_INTERVAL)?;
    let beat = dir.path().join("beat");
    with_beat(&site, &beat)?;
    let signals = Arc::new(Signals::default());
    let (baseline, reader) = empty_frameworks_reader(&site)?;
    let (_trail, audit) = recording_audit();
    let engine = Arc::new(open_declarations(&site.settings_file, reader, baseline, audit, Arc::clone(&signals))?);
    let password = dir.path().join("pg.pass");
    fs::write(&password, "wrong")?;
    let seen: Arc<Mutex<Vec<(Duration, bool)>>> = Arc::default();
    let log = Arc::clone(&seen);
    let beat_seen = beat.clone();
    let pause = move |duration: Duration| -> PauseFuture {
        log.lock().unwrap_or_else(PoisonError::into_inner).push((duration, fresh(&beat_seen)));
        if let Err(error) = fs::write(&password, "p") {
            tracing::error!(%error, "test password restore failed");
        }
        Box::pin(std::future::ready(()))
    };
    let clock = aging_clock(beat.clone(), None);
    let (end, text) = captured(serve_rounds(&engine, &site.settings_file, &signals, (&*clock, &pause), TWO_ROUNDS)).await?;
    assert_eq!(end.rounds, TWO_ROUNDS);
    let steps = seen.lock().map_err(|_poisoned| "poisoned")?.clone();
    assert_eq!(steps.len(), UNREACHED_STEPS * TWO_ROUND_COUNT, "{steps:?}");
    assert!(steps.iter().all(|(_duration, touched)| !touched), "{steps:?}");
    assert!(!fresh(&beat));
    assert_eq!(text.matches("store unreached, heartbeat paused").count(), 1, "{text}");
    assert_eq!(text.matches("stores reached, heartbeat resumed").count(), 0, "{text}");
    Ok(())
}
