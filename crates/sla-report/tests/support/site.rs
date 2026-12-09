use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::spawn;
use tokio::runtime::Runtime;


const HEADER_END: &str = "\r\n\r\n";


const CHUNK: usize = 4096;


const ZERO: u8 = 0;


const MAX_READS: usize = 10_000;


const MAX_CONNECTIONS: usize = 10_000;


const OWNER_ONLY: u32 = 0o600;


const FETCH_TIMEOUT_MS: u64 = 120_000;


const ROUND_SECONDS: u64 = 60;


const MAX_GAP_SECONDS: u64 = 120;


const PG_STATEMENT_SECONDS: u64 = 60;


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


pub struct PgStub {
    pub _runtime: Runtime,
    pub _fake: Fake,
}


pub struct Site {
    pub _pg: PgStub,
    pub pg_file: PathBuf,
    pub settings_file: PathBuf,
    pub fetch_file: PathBuf,
    pub reports_file: PathBuf,
    pub out_dir: PathBuf,
    pub state_file: PathBuf,
    pub audit_file: PathBuf,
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


pub const STORE_MARKER: &str = "SELECT outcome, evicted FROM sla_report_store";


/// Answers the store function with `stored`, every other statement (the migration) with done.
pub fn store_handler() -> Handler {
    Arc::new(|sql| {
        if sql.contains(STORE_MARKER) {
            Reply::Rows(vec![vec!["stored".to_owned(), "0".to_owned()]])
        } else {
            Reply::Done
        }
    })
}


pub fn start_pg(dir: &Path, handler: Handler) -> Result<(PgStub, PathBuf), Box<dyn std::error::Error>> {
    let runtime = Runtime::new()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = runtime.block_on(fake::start(Mode::Tls(pki.server), "p", handler))?;
    private_file(&dir.join("pg.pass"), b"p")?;
    fs::write(dir.join("ca.pem"), &pki.ca_pem)?;
    let pg_file = dir.join("pg.yaml");
    fs::write(
        &pg_file,
        format!(
            "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\nstatement_timeout_secs: {PG_STATEMENT_SECONDS}\n",
            fake.port,
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    Ok((
        PgStub {
            _runtime: runtime,
            _fake: fake,
        },
        pg_file,
    ))
}


pub fn write_site(dir: &Path, port: u16, reports: &str) -> Result<Site, Box<dyn std::error::Error>> {
    write_site_with(dir, port, reports, store_handler())
}


pub fn write_site_with(dir: &Path, port: u16, reports: &str, handler: Handler) -> Result<Site, Box<dyn std::error::Error>> {
    let (pg, pg_file) = start_pg(dir, handler)?;
    let out_dir = dir.join("out");
    fs::create_dir_all(&out_dir)?;
    private_file(&dir.join("ch.pass"), b"pw\n")?;
    let fetch_file = dir.join("fetch.yaml");
    fs::write(
        &fetch_file,
        format!(
            "url: http://127.0.0.1:{port}\nuser: ostyr\npassword_file: {}\ntimeout_ms: {FETCH_TIMEOUT_MS}\n",
            dir.join("ch.pass").display()
        ),
    )?;
    let reports_file = dir.join("reports.yaml");
    fs::write(&reports_file, reports)?;
    let site = Site {
        _pg: pg,
        pg_file,
        settings_file: dir.join("service.yaml"),
        fetch_file,
        reports_file,
        out_dir,
        state_file: dir.join("state.yaml"),
        audit_file: dir.join("audit.log"),
    };
    fs::write(
        &site.settings_file,
        format!(
            "fetch_settings: {}\nreports_file: {}\noutput_dir: {}\nstate_file: {}\naudit_file: {}\npg_settings: {}\ntenant: acme\nround_seconds: {ROUND_SECONDS}\nmax_gap_seconds: {MAX_GAP_SECONDS}\n",
            site.fetch_file.display(),
            site.reports_file.display(),
            site.out_dir.display(),
            site.state_file.display(),
            site.audit_file.display(),
            site.pg_file.display(),
        ),
    )?;
    Ok(site)
}
