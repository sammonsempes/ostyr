#![cfg(target_os = "linux")]


use metrics_ingest::serve::{run, Exit};
use metrics_ingest::spool::{SERIES, SPOOL_FILE, WINDOW_NANOS};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::thread::{sleep, spawn};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;


const HANG_GUARD: Duration = Duration::from_secs(60);


const RUN_GUARD: Duration = Duration::from_secs(120);


const READ_PAUSE: Duration = Duration::from_millis(300);


const READ_ATTEMPTS: usize = 20;


const GONE_POLLS: usize = 400;


const GONE_PAUSE: Duration = Duration::from_millis(50);


const SECRET_MODE: u32 = 0o600;


const RELAY: &str = "edge-1";


const CHUNK_BYTES: usize = 65_536;


fn thread_count() -> Result<usize, std::io::Error> {
    Ok(fs::read_dir("/proc/self/task")?.count())
}


fn window_start() -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())?;
    Ok(now / WINDOW_NANOS * WINDOW_NANOS - WINDOW_NANOS)
}


fn read_request(listener: &TcpListener) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let (mut connection, _peer) = listener.accept()?;
    connection.set_read_timeout(Some(READ_PAUSE))?;
    let mut request = Vec::new();
    let mut chunk = vec![u8::MIN; CHUNK_BYTES];
    (0..READ_ATTEMPTS).try_for_each(|_attempt| match connection.read(&mut chunk) {
        Ok(count) => chunk.get(..count).map_or(Err(ErrorKind::UnexpectedEof.into()), |bytes| {
            request.extend_from_slice(bytes);
            Ok(())
        }),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(()),
        Err(error) => Err(error),
    })?;
    connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    Ok(String::from_utf8_lossy(&request).into_owned())
}


#[test]
fn a_row_in_the_spool_is_stored_through_the_served_path_and_the_spool_thread_ends_with_the_loop(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let before = thread_count()?;
    let dir = tempdir()?;
    let audit = dir.path().join("audit.log");
    let password = dir.path().join("password");
    fs::write(&password, "secret\n")?;
    fs::set_permissions(&password, fs::Permissions::from_mode(SECRET_MODE))?;
    let spool_dir = dir.path().join("spool");
    fs::create_dir(&spool_dir)?;
    let (name, unit, _reason) = SERIES.last().copied().ok_or("no series")?;
    let line = format!(
        "{{\"@timestamp\":{},\"name\":\"{name}\",\"unit\":\"{unit}\",\"kind\":\"gauge\",\"value\":2,\"labels\":{{\"relay\":\"{RELAY}\"}}}}\n",
        window_start()?
    );
    fs::write(spool_dir.join(SPOOL_FILE), line)?;
    let nats = TcpListener::bind("127.0.0.1:0")?;
    let clickhouse = TcpListener::bind("127.0.0.1:0")?;
    let text = format!(
        "audit_file: {}\ningest:\n  nats_url: \"nats://127.0.0.1:{}\"\n  nats_fetch_deadline_ms: 100\n  nats_request_timeout_ms: 2000\n  nats_consumer: metrics-ingest\n  clickhouse_table: metric_samples\n  clickhouse_url: \"http://127.0.0.1:{}\"\n  clickhouse_password_file: {}\n  backoff_initial_ms: 1\nlimits:\n  max_batch_rows: 100\nrelay_spool:\n  dir: {}\n  relay_name: {RELAY}\n",
        audit.display(),
        nats.local_addr()?.port(),
        clickhouse.local_addr()?.port(),
        password.display(),
        spool_dir.display()
    );
    let settings = dir.path().join("metrics.yaml");
    fs::write(&settings, &text)?;
    let (sender, receiver) = channel::<String>();
    let server = spawn(move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        sender.send(read_request(&clickhouse)?)?;
        Ok(())
    });
    let stop = Arc::new(AtomicBool::new(false));
    let raise = Arc::clone(&stop);
    let watcher = spawn(move || {
        let outcome = receiver.recv_timeout(HANG_GUARD).map_err(|error| error.to_string());
        raise.store(true, Ordering::SeqCst);
        outcome
    });
    let (done, finished) = channel::<Result<Exit, String>>();
    let arguments = [settings.display().to_string()];
    let running = Arc::clone(&stop);
    spawn(move || {
        let outcome = run(&arguments, &running, u64::MAX).map_err(|error| error.to_string());
        done.send(outcome)
    });
    let exit = finished
        .recv_timeout(RUN_GUARD)
        .map_err(|_| "run never stopped after the stop flag was raised")??;
    let request = watcher.join().map_err(|_| "the watcher panicked")??;
    assert_eq!(exit, Exit::Stopped);
    assert!(request.starts_with("POST /?query=INSERT"), "{request}");
    assert!(request.contains(name), "{request}");
    assert!(request.contains("\"tenant\":\"default\""), "{request}");
    assert!(request.contains(&format!("\"relay\":\"{RELAY}\"")), "{request}");
    server.join().map_err(|_| "the server panicked")??;
    let gone = (0..GONE_POLLS).any(|_poll| {
        sleep(GONE_PAUSE);
        thread_count().is_ok_and(|now| now <= before)
    });
    assert!(gone, "{} threads left over {before}", thread_count()?);
    Ok(())
}
