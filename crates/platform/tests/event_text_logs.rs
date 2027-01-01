//! The text of an event never reaches the log of the service, in its own process: the subscriber is global, so it sees the blocking thread.
#![cfg(unix)]

use core_pg::scope::tenant_scope;
use hunt_packs::events::{load_events_settings, Cursor, EventsRequest, FetchSettings, Filter};
use platform::events::permitted_backend;
use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{current, sleep, spawn};
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;
use tracing_subscriber::util::SubscriberInitExt;


const MARKER: &str = "LINE-MARKER-7c1d";


const PROBE: &str = "probe of the blocking thread";


const PROBES: usize = 2;


const BEFORE_MS: i64 = 1_800_000_000_000;


const HOUR_MS: i64 = 3_600_000;


const OWNER_ONLY: u32 = 0o600;


const KEEP_THREAD: Duration = Duration::from_secs(3_600);


const PEER_WAIT: Duration = Duration::from_secs(60);


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: usize = 3_000;


const MAX_REQUEST_BYTES: usize = 65_536;


const CLEAN_NAMES: [&str; 19] = [
    "readonly",
    "max_result_rows",
    "timeout_overflow_mode",
    "timeout_overflow_mode_leaf",
    "read_overflow_mode",
    "read_overflow_mode_leaf",
    "group_by_overflow_mode",
    "result_overflow_mode",
    "sort_overflow_mode",
    "set_overflow_mode",
    "distinct_overflow_mode",
    "join_overflow_mode",
    "transfer_overflow_mode",
    "limit",
    "offset",
    "additional_result_filter",
    "filter",
    "additional_table_filters",
    "date_time_output_format",
];


struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn accept_guarded(listener: &TcpListener) -> io::Result<TcpStream> {
    let stream = (0..MAX_POLLS)
        .find_map(|_| match listener.accept() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                sleep(POLL);
                None
            }
            answer => Some(answer.map(|(stream, _)| stream)),
        })
        .unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::TimedOut, "the client never connected")))?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(PEER_WAIT))?;
    Ok(stream)
}


fn whole(request: &[u8]) -> bool {
    let text = String::from_utf8_lossy(request).to_lowercase();
    text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .and_then(|value| value.trim().parse().ok());
        body.len() >= length.unwrap_or(0)
    })
}


fn answer(listener: &TcpListener, body: &str) -> io::Result<()> {
    let mut stream = accept_guarded(listener)?;
    let mut request = Vec::new();
    let mut byte = [0];
    while !whole(&request) && request.len() < MAX_REQUEST_BYTES {
        stream.read_exact(&mut byte)?;
        request.extend_from_slice(&byte);
    }
    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
}


fn row() -> String {
    serde_json::json!({
        "out_time": (BEFORE_MS - 1).to_string(), "out_host": "web-01", "out_host_omitted": "0", "out_kind": "event", "out_kind_omitted": "0",
        "out_category": ["process"], "out_category_omitted": "0", "out_category_cut": "0", "out_action": "start", "out_action_omitted": "0",
        "out_outcome": "success", "out_outcome_omitted": "0", "out_dataset": "linux.exec", "out_dataset_omitted": "0",
        "out_user": "root", "out_user_omitted": "0", "out_source_ip": "10.0.0.1", "out_source_ip_omitted": "0",
        "out_destination_ip": "10.0.0.2", "out_destination_ip_omitted": "0", "out_destination_port": "0",
        "out_process": "curl", "out_process_omitted": "0", "out_ingested": "0", "out_message": MARKER, "out_message_omitted": "0"
    })
    .to_string()
}


fn settings_of(dir: &Path, port: u16) -> Result<FetchSettings, Box<dyn Error>> {
    let password = dir.join("events.pass");
    fs::write(&password, "events-password")?;
    fs::set_permissions(&password, fs::Permissions::from_mode(OWNER_ONLY))?;
    let file = dir.join("events-fetch.yaml");
    let text = format!(
        "url: http://127.0.0.1:{port}\nuser: events\npassword_file: {}\ndatabase: ostyr\ntimeout_ms: 120000\n",
        password.display()
    );
    fs::write(&file, text)?;
    Ok(load_events_settings(&file)?)
}


fn probe() -> String {
    let thread = format!("{:?}", current().id());
    tracing::info!("{PROBE} {thread}");
    thread
}


/// One blocking thread, kept for the whole test: the probes and the read run on the same one.
#[test]
fn the_text_of_an_event_is_not_logged_by_the_thread_that_reads_it() -> Result<(), Box<dyn Error>> {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || Sink(Arc::clone(&writer)))
        .finish()
        .try_init()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let dir = tempdir()?;
    let settings = settings_of(dir.path(), listener.local_addr()?.port())?;
    let store = spawn(move || answer(&listener, &format!("{}\n", CLEAN_NAMES.join("\n"))).and_then(|()| answer(&listener, &format!("{}\n", row()))));
    let started = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&started);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .thread_keep_alive(KEEP_THREAD)
        .on_thread_start(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        })
        .build()?;
    let read = permitted_backend(Arc::new(Semaphore::new(1)), Arc::new(move || FetchSettings::clone(&settings)));
    let request = EventsRequest {
        cursor: Cursor {
            from_ms: BEFORE_MS - HOUR_MS,
            before_ms: BEFORE_MS,
            skip: 0,
        },
        filter: Filter::default(),
    };
    let scope = tenant_scope("acme")?;
    let (first, events, last) = runtime.block_on(async {
        let first = spawn_blocking(probe).await;
        let events = read(scope, request).await;
        (first, events, spawn_blocking(probe).await)
    });
    store.join().map_err(|_| "the store panicked")??;
    let thread = first?;
    assert_eq!(last?, thread);
    assert_eq!(started.load(Ordering::SeqCst), 1);
    assert_eq!(events?.iter().map(|event| event.message.as_str()).collect::<Vec<_>>(), [MARKER]);
    let logged = String::from_utf8(buffer.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    let probes = logged.lines().filter(|line| line.ends_with(&format!("{PROBE} {thread}"))).count();
    assert_eq!(probes, PROBES, "{logged}");
    assert!(!logged.contains(MARKER), "{logged}");
    Ok(())
}
