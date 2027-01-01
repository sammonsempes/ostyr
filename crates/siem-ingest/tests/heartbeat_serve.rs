#![cfg(unix)]
#[path = "common/guard.rs"]
mod guard;
mod nats_stub;
#[path = "common/private.rs"]
mod private;


use guard::{exit_status, stderr_text, Spawned};
use nats_stub::{kill_connections, lock, start_stub, wait_until, Queued, Stub};
use private::write_private;
use siem_ingest::error::ServeError;
use siem_ingest::heartbeat::HEARTBEAT_PERIOD_MS;
use siem_ingest::model::Ended;
use siem_ingest::serve::{run_from, run_from_with};
use siem_ingest::settings::load_settings;
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{sleep, spawn, JoinHandle};
use std::time::Duration;
use tempfile::{tempdir, TempDir};


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-siem-ingest");


const EVENT: &str = r#"{"@timestamp":"2026-01-01T00:00:00Z","ecs":{"version":"8.11"},"event":{"kind":"event"}}"#;


const MALFORMED: &str = r#"{"@timestamp":"#;


const CHUNK: usize = 4096;


const POLLS: usize = 3000;


const POLL_MS: u64 = 10;


const MAX_READS: usize = 1000;


const PRIVATE_MODE: u32 = 0o600;


const MODE_MASK: u32 = 0o777;


const CAP: u64 = 3;


const READ_BEFORE_THE_STOP: u64 = 100;


const FIRST_AFTER_THE_STOP: u64 = 151;


const REFUSED_PULL: &str = "409 Exceeded MaxRequestBatch";


const TWO_ACKS: usize = 2;


const LONG_CAP: u64 = 1_000_000;


const EXTRA_PULLS: usize = 5;


const HEADER_END: &str = "\r\n\r\n";


struct Lab {
    dir: TempDir,
    beats: TempDir,
    stub: Stub,
    failing: Arc<AtomicBool>,
    inserts: Arc<Mutex<usize>>,
    settings: PathBuf,
    audit: PathBuf,
    beat: PathBuf,
}


fn read_request(stream: &mut TcpStream) -> std::io::Result<()> {
    let mut received = Vec::new();
    let mut chunk = [u8::MIN; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    while received.len() < expected && reads < MAX_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
        received.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        let text = String::from_utf8_lossy(&received).into_owned();
        expected = text.find(HEADER_END).map_or(usize::MAX, |end| {
            let length = text
                .lines()
                .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length: ").map(str::to_owned))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            end + HEADER_END.len() + length
        });
        if count == 0 {
            expected = 0;
        }
    }
    Ok(())
}


fn answer(mut stream: TcpStream, failing: &AtomicBool, inserts: &Mutex<usize>) -> std::io::Result<()> {
    read_request(&mut stream)?;
    if let Ok(mut count) = inserts.lock() {
        *count += 1;
    }
    let status = if failing.load(Ordering::SeqCst) {
        "500 Internal Server Error"
    } else {
        "200 OK"
    };
    stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
}


fn fake_clickhouse(failing: &Arc<AtomicBool>, inserts: &Arc<Mutex<usize>>) -> Result<u16, Box<dyn Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let (flag, count) = (Arc::clone(failing), Arc::clone(inserts));
    spawn(move || {
        listener.incoming().for_each(|accepted| {
            if let Err(error) = accepted.and_then(|stream| answer(stream, &flag, &count)) {
                tracing::debug!(%error, "fake ClickHouse connection ended");
            }
        });
    });
    Ok(port)
}


fn queued(payload: &str) -> Queued {
    Queued {
        subject: "events.tenant-a".to_owned(),
        payload: payload.as_bytes().to_vec(),
        extra_headers: 0,
        repeated_values: 0,
        message_ids: Vec::new(),
    }
}


fn lab(events: &[&str], fail_info: bool, clickhouse_fails: bool) -> Result<Lab, Box<dyn Error + Send + Sync>> {
    let failing = Arc::new(AtomicBool::new(clickhouse_fails));
    let inserts: Arc<Mutex<usize>> = Arc::default();
    let clickhouse_port = fake_clickhouse(&failing, &inserts)?;
    let payloads: Vec<String> = events.iter().map(|payload| (*payload).to_owned()).collect();
    let stub = start_stub(None, move |state| {
        state.fail_info = fail_info;
        payloads.iter().for_each(|payload| state.queue.push_back(queued(payload)));
    })?;
    let dir = tempdir()?;
    let beats = tempdir()?;
    write_private(dir.path().join("password"), "s3cret\n")?;
    let audit = dir.path().join("audit.log");
    let beat = beats.path().join("beat");
    let settings = dir.path().join("ingest.yaml");
    fs::write(
        &settings,
        format!(
            "nats_url: \"nats://127.0.0.1:{}\"\nnats_fetch_deadline_ms: 200\nnats_request_timeout_ms: 20000\nnats_ping_interval_ms: 1000\n\
             clickhouse_url: \"http://127.0.0.1:{clickhouse_port}\"\nclickhouse_password_file: \"{}\"\nmax_batch_messages: 1\nretry_attempts: 1\n\
             audit_file: \"{}\"\nheartbeat_file: \"{}\"\n",
            stub.port,
            dir.path().join("password").display(),
            audit.display(),
            beat.display()
        ),
    )?;
    Ok(Lab {
        dir,
        beats,
        stub,
        failing,
        inserts,
        settings,
        audit,
        beat,
    })
}


fn eventually(check: impl Fn() -> bool) -> Result<(), Box<dyn Error + Send + Sync>> {
    if (0..POLLS).any(|_| {
        check() || {
            sleep(Duration::from_millis(POLL_MS));
            false
        }
    }) {
        Ok(())
    } else {
        Err("the condition was not reached".into())
    }
}


struct Service {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<Result<Ended, ServeError>>,
}


fn serve(lab: &Lab) -> Result<Service, Box<dyn Error + Send + Sync>> {
    let first = load_settings(&lab.settings)?;
    let flag = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&flag);
    let settings = lab.settings.clone();
    let handle = spawn(move || run_from(&settings, first, &move || seen.load(Ordering::SeqCst), LONG_CAP));
    Ok(Service { stop: flag, handle })
}


fn finish(service: Service) -> Result<(), Box<dyn Error + Send + Sync>> {
    service.stop.store(true, Ordering::SeqCst);
    service.handle.join().map_err(|_| "the service thread panicked")??;
    Ok(())
}


#[test]
fn the_service_touches_a_private_empty_file_after_a_reached_round_and_a_malformed_event_changes_nothing() -> Result<(), Box<dyn Error + Send + Sync>>
{
    let lab = lab(&[MALFORMED, EVENT], false, false)?;
    let service = serve(&lab)?;
    eventually(|| lab.beat.exists())?;
    wait_until(&lab.stub, |state| state.acks.len() >= TWO_ACKS)?;
    {
        let state = lock(&lab.stub.hub);
        let letter = state.published.first().ok_or("no dead letter")?;
        assert_eq!(letter.payload, MALFORMED.as_bytes());
        assert!(letter.subject.starts_with("dead.events"), "{}", letter.subject);
        assert!(letter.headers.contains("Ostyr-Tenant: tenant-a"), "{}", letter.headers);
    }
    let metadata = fs::metadata(&lab.beat)?;
    assert!(metadata.is_file());
    assert_eq!((metadata.len(), metadata.mode() & MODE_MASK), (0, PRIVATE_MODE));
    finish(service)?;
    assert!(lab.dir.path().exists() && lab.beats.path().exists());
    Ok(())
}


#[test]
fn a_service_whose_bus_is_down_never_touches_the_file_and_every_wait_sees_it_absent() -> Result<(), Box<dyn Error + Send + Sync>> {
    let lab = lab(&[], true, false)?;
    let first = load_settings(&lab.settings)?;
    let waits: Arc<Mutex<Vec<(Duration, bool)>>> = Arc::default();
    let record = Arc::clone(&waits);
    let watched = lab.beat.clone();
    let ended = run_from_with(
        &lab.settings,
        first,
        &|| false,
        CAP,
        Box::new(move |delay| {
            if let Ok(mut seen) = record.lock() {
                seen.push((delay, watched.exists()));
            }
        }),
    )?;
    assert!(matches!(ended, Ended::CycleCap(summary) if summary.fetch_failures == CAP));
    let seen = waits.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(seen.len(), usize::try_from(CAP)?);
    assert!(
        seen.iter()
            .all(|(delay, exists)| !exists && *delay <= Duration::from_millis(HEARTBEAT_PERIOD_MS)),
        "{seen:?}"
    );
    assert!(!lab.beat.exists());
    Ok(())
}


#[test]
fn a_clickhouse_that_refuses_pauses_the_file_and_the_next_insert_that_answers_brings_it_back() -> Result<(), Box<dyn Error + Send + Sync>> {
    let lab = lab(&[EVENT], false, true)?;
    lock(&lab.stub.hub).consumer_floor = Some(0);
    let service = serve(&lab)?;
    wait_until(&lab.stub, |state| !state.acks.is_empty())?;
    assert!(*lab.inserts.lock().map_err(|_| "poisoned")? >= 1);
    let pulls = lock(&lab.stub.hub).pulls.len();
    wait_until(&lab.stub, |state| state.pulls.len() >= pulls + EXTRA_PULLS)?;
    assert!(!lab.beat.exists());
    lab.failing.store(false, Ordering::SeqCst);
    lock(&lab.stub.hub).queue.push_back(queued(EVENT));
    eventually(|| lab.beat.exists())?;
    finish(service)
}


#[test]
fn a_loss_on_the_bus_keeps_the_file_away_while_the_service_reads_and_stores() -> Result<(), Box<dyn Error + Send + Sync>> {
    let lab = lab(&[EVENT], false, false)?;
    let asked = AtomicUsize::new(0);
    let hub = Arc::clone(&lab.stub.hub);
    let stop = move || {
        let first = asked.fetch_add(1, Ordering::SeqCst) == 0;
        let mut state = lock(&hub);
        state.pull_status = first.then(|| REFUSED_PULL.to_owned());
        state.consumer_delivered = if first { READ_BEFORE_THE_STOP } else { FIRST_AFTER_THE_STOP - 1 };
        state.consumer_floor = Some(state.consumer_delivered);
        state.sequences = [FIRST_AFTER_THE_STOP.to_string()].into();
        false
    };
    let ended = run_from_with(&lab.settings, load_settings(&lab.settings)?, &stop, CAP, Box::new(|_delay| {}))?;
    let missing = FIRST_AFTER_THE_STOP - READ_BEFORE_THE_STOP - 1;
    assert!(
        matches!(ended, Ended::CycleCap(summary) if summary.lost == missing && summary.fetch_failures == 1),
        "{ended:?}"
    );
    wait_until(&lab.stub, |state| state.acks == ["+ACK"])?;
    assert_eq!(*lab.inserts.lock().map_err(|_| "poisoned")?, 1);
    assert!(!lab.beat.exists());
    Ok(())
}


#[test]
fn a_fifo_left_at_the_path_is_removed_at_start_and_the_file_becomes_a_regular_one() -> Result<(), Box<dyn Error + Send + Sync>> {
    let lab = lab(&[], false, false)?;
    assert!(Command::new("mkfifo").arg(&lab.beat).status()?.success());
    assert!(fs::symlink_metadata(&lab.beat)?.file_type().is_fifo());
    let service = serve(&lab)?;
    eventually(|| fs::symlink_metadata(&lab.beat).is_ok_and(|metadata| metadata.is_file()))?;
    finish(service)
}


fn refused_at_start(lab: &Lab) -> Result<ServeError, Box<dyn Error + Send + Sync>> {
    let first = load_settings(&lab.settings)?;
    run_from(&lab.settings, first, &|| true, 1)
        .err()
        .ok_or_else(|| "the start was accepted".into())
}


#[test]
fn a_heartbeat_hard_linked_to_a_secret_is_refused_at_start_and_the_secret_is_untouched() -> Result<(), Box<dyn Error + Send + Sync>> {
    let lab = lab(&[], false, false)?;
    let password = lab.dir.path().join("password");
    fs::hard_link(&password, &lab.beat)?;
    let refusal = refused_at_start(&lab)?;
    assert!(matches!(refusal, ServeError::HeartbeatStale(_)), "{refusal:?}");
    assert_eq!(fs::read_to_string(&password)?, "s3cret\n");
    assert!(lab.beat.exists());
    Ok(())
}


#[test]
fn a_heartbeat_inside_the_directory_of_the_service_files_is_refused_before_any_audit_is_opened() -> Result<(), Box<dyn Error + Send + Sync>> {
    let lab = lab(&[], false, false)?;
    let text = fs::read_to_string(&lab.settings)?;
    let inside = lab.dir.path().join("beat");
    fs::write(
        &lab.settings,
        text.replace(&lab.beat.display().to_string(), &inside.display().to_string()),
    )?;
    let refusal = refused_at_start(&lab)?;
    assert!(matches!(refusal, ServeError::HeartbeatSetting(_)), "{refusal:?}");
    assert!(!lab.audit.exists());
    Ok(())
}


fn spawn_service(settings: &Path) -> Result<Spawned, Box<dyn Error + Send + Sync>> {
    let child = Command::new(PROGRAM)
        .arg(settings)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    Ok(Spawned { child })
}


fn signal(child: &Child, name: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
    let status = Command::new("kill").arg(format!("-{name}")).arg(child.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


#[test]
fn the_binary_touches_the_file_refuses_a_reloaded_heartbeat_path_and_stops_on_sigterm() -> Result<(), Box<dyn Error + Send + Sync>> {
    let lab = lab(&[EVENT], false, false)?;
    let mut child = spawn_service(&lab.settings)?;
    eventually(|| lab.beat.exists())?;
    let text = fs::read_to_string(&lab.settings)?;
    let moved = lab.beats.path().join("other");
    fs::write(&lab.settings, text.replace(&lab.beat.display().to_string(), &moved.display().to_string()))?;
    signal(&child.child, "HUP")?;
    eventually(|| fs::read_to_string(&lab.audit).is_ok_and(|audit| audit.contains("denied")))?;
    kill_connections(&lab.stub);
    signal(&child.child, "TERM")?;
    let status = exit_status(&mut child)?;
    let errors = stderr_text(&mut child)?;
    assert_eq!(status.code(), Some(0), "{errors}");
    assert!(!moved.exists());
    assert!(lab.beat.exists());
    Ok(())
}
