use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::spawn;


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const ZERO: u8 = 0;


const MAX_READS: usize = 10_000;


const MAX_CONNECTIONS: usize = 10_000;


const OWNER_ONLY: u32 = 0o600;


const FETCH_TIMEOUT_MS: u64 = 2000;


pub const SETTINGS_CHECK_MARKER: &str = "`system`.`settings`";


pub const CLEAN_NAMES: [&str; 19] = [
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


pub struct Stub {
    pub port: u16,
    pub requests: Arc<Mutex<Vec<String>>>,
}


pub fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    let mut received = Vec::new();
    let mut chunk = [ZERO; CHUNK];
    let mut expected = usize::MAX;
    let mut reads = 0;
    while received.len() < expected && reads < MAX_READS {
        reads += 1;
        let count = stream.read(&mut chunk)?;
        received.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        let text = String::from_utf8_lossy(&received).to_lowercase();
        expected = text.find(HEADER_END).map_or(usize::MAX, |end| {
            let length = text
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            end + HEADER_END.len() + length
        });
        if count == 0 {
            expected = 0;
        }
    }
    Ok(String::from_utf8_lossy(&received).into_owned())
}


fn answer(stream: &mut TcpStream, body: &str) -> io::Result<()> {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())
}


fn serve_one(listener: &TcpListener, requests: &Mutex<Vec<String>>, rows: &dyn Fn(&str) -> String) -> io::Result<()> {
    let (mut stream, _) = listener.accept()?;
    let seen = read_request(&mut stream)?;
    let body = if seen.contains(SETTINGS_CHECK_MARKER) {
        format!("{}\n", CLEAN_NAMES.join("\n"))
    } else {
        rows(&seen)
    };
    requests.lock().map_err(|_| io::Error::other("poisoned"))?.push(seen);
    answer(&mut stream, &body)
}


/// A detached thread that answers every connection: the settings check with a clean profile, any other request with `rows(request)`.
pub fn start_clickhouse(rows: impl Fn(&str) -> String + Send + 'static) -> io::Result<Stub> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&requests);
    spawn(move || (0..MAX_CONNECTIONS).try_for_each(|_| serve_one(&listener, &shared, &rows)));
    Ok(Stub { port, requests })
}


fn private_file(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


/// The metric-alerts fetch settings file for a ClickHouse on loopback `port`, with its private password file.
pub fn write_fetch_file(dir: &Path, port: u16) -> Result<PathBuf, Box<dyn std::error::Error>> {
    private_file(&dir.join("ch.pass"), b"pw\n")?;
    let fetch_file = dir.join("fetch.yaml");
    fs::write(
        &fetch_file,
        format!(
            "url: http://127.0.0.1:{port}\nuser: ostyr\npassword_file: {}\ntimeout_ms: {FETCH_TIMEOUT_MS}\n",
            dir.join("ch.pass").display()
        ),
    )?;
    Ok(fetch_file)
}
