#![cfg(unix)]


#[path = "common/site.rs"]
mod site;
#[path = "common/trail.rs"]
mod trail;
#[path = "common/types.rs"]
mod types;


use core_config::heartbeat::{HeartbeatState, HEARTBEAT_PERIOD_SECONDS};
use core_config::reload::{reload, ReloadOutcome};
use grc::serve::{serve_rounds, start, system_clock, touch_heartbeat, wait_beating, Heartbeat, Seams, MAX_WAIT_STEPS};
use grc::service::{declarations_state, load_declarations, open_declarations, start_only_changed, Signals, MAX_INTERVAL_SECONDS};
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
    };
    touch_heartbeat(&mut unused);
    assert_eq!(unused.state, HeartbeatState::default());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_first_touch_comes_before_the_round_and_a_touch_follows_every_finished_round() -> TestResult {
    let (dir, site, _held) = fresh_site()?;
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
    let (dir, site, _held) = fresh_site()?;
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
