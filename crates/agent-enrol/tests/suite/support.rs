use agent_enrol::store::{CLAIM_SQL, COUNT_SQL, INSERT_SQL, PURGE_SQL, SPEND_SQL};
use core_pg::connect::connect;
use core_pg::settings::{parse_settings, PgSettings};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT4_OID, INT8_OID, TEXT_OID};
use rcgen::SanType;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio_postgres::Client;
use tracing::Dispatch;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const TENANT: &str = "acme";


pub const DEADLINE: Duration = Duration::from_secs(30);


pub const TTL: Duration = Duration::from_secs(3_600);


pub const HOLD: Duration = Duration::from_secs(60);


pub const BYTEA_OID: i32 = 17;


pub const DRAIN_LIMIT: usize = 1_000;


pub const FILL_BYTE: u8 = 7;


pub const GENERATION: i32 = 2;


pub const CODE: &str = "07070707070707070707070707070707";


pub const AGENT_ID: &str = "android-0123456789abcdef0123456789abcdef";


pub const SERIAL: [u8; 16] = [0x41; 16];


pub struct Script {
    pub count: Mutex<Option<i64>>,
    pub claim_row: Mutex<Option<i32>>,
    pub claim_columns: Mutex<Vec<i32>>,
    pub spend_row: AtomicBool,
    pub failing: Mutex<Vec<(&'static str, &'static str)>>,
}


pub fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn new_script() -> Arc<Script> {
    Arc::new(Script {
        count: Mutex::new(Some(0)),
        claim_row: Mutex::new(None),
        claim_columns: Mutex::new(vec![INT4_OID]),
        spend_row: AtomicBool::new(false),
        failing: Mutex::new(Vec::new()),
    })
}


pub fn typed(parameters: Vec<i32>, columns: Vec<i32>, rows: Vec<Vec<Option<Vec<u8>>>>) -> Reply {
    Reply::Typed { parameters, columns, rows }
}


pub fn claim_reply(script: &Script) -> Reply {
    let rows = locked(&script.claim_row).map_or_else(Vec::new, |generation| vec![vec![Some(generation.to_be_bytes().to_vec())]]);
    typed(vec![TEXT_OID, BYTEA_OID, INT4_OID, INT4_OID], locked(&script.claim_columns).clone(), rows)
}


pub fn answer(script: &Script, sql: &str) -> Reply {
    let failure = locked(&script.failing)
        .iter()
        .find(|(needle, _)| sql.contains(needle))
        .map(|(_, code)| *code);
    if let Some(code) = failure {
        Reply::Error(code)
    } else if sql == COUNT_SQL {
        let rows = locked(&script.count).map_or_else(Vec::new, |count| vec![vec![int8_cell(count)]]);
        typed(vec![TEXT_OID], vec![INT8_OID], rows)
    } else if sql == PURGE_SQL {
        typed(vec![TEXT_OID, INT4_OID, INT4_OID], vec![], vec![])
    } else if sql == INSERT_SQL {
        typed(vec![TEXT_OID, BYTEA_OID, INT4_OID], vec![], vec![])
    } else if sql == CLAIM_SQL {
        claim_reply(script)
    } else if sql == SPEND_SQL {
        let rows = if script.spend_row.load(std::sync::atomic::Ordering::SeqCst) {
            vec![vec![Some(1i32.to_be_bytes().to_vec())]]
        } else {
            vec![]
        };
        typed(vec![TEXT_OID, BYTEA_OID, INT4_OID, BYTEA_OID, TEXT_OID], vec![INT4_OID], rows)
    } else {
        Reply::Done
    }
}


#[cfg(unix)]
pub fn restrict(path: &Path) -> Result<(), Box<dyn Error>> {
    const SECRET_MODE: u32 = 0o600;
    Ok(fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))?)
}


#[cfg(not(unix))]
pub fn restrict(_path: &Path) -> Result<(), Box<dyn Error>> {
    Ok(())
}


pub fn pg_text(dir: &Path, port: u16, ca_pem: &str) -> Result<String, Box<dyn Error>> {
    let password_file = dir.join("pg.pass");
    let ca_file = dir.join("pg-ca.pem");
    fs::write(&password_file, b"p")?;
    restrict(&password_file)?;
    fs::write(&ca_file, ca_pem)?;
    Ok(format!(
        "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
        password_file.display(),
        ca_file.display()
    ))
}


pub fn settings_for(dir: &Path, port: u16, ca_pem: &str) -> Result<PgSettings, Box<dyn Error>> {
    Ok(parse_settings(&pg_text(dir, port, ca_pem)?, "pg.yaml")?)
}


pub struct Rig {
    pub fake: Fake,
    pub script: Arc<Script>,
    pub client: Client,
    pub refusals: AtomicU64,
    pub ca_pem: String,
    pub dir: TempDir,
}


pub async fn rig() -> Result<Rig, Box<dyn Error>> {
    rig_with(answer).await
}


pub async fn rig_with<Wrapped>(wrapped: Wrapped) -> Result<Rig, Box<dyn Error>>
where
    Wrapped: Fn(&Script, &str) -> Reply + Send + Sync + 'static,
{
    let script = new_script();
    let handler_script = Arc::clone(&script);
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), "p", Arc::new(move |sql| wrapped(&handler_script, sql))).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem)?;
    let client = connect(&settings).await?;
    Ok(Rig {
        fake,
        script,
        client,
        refusals: AtomicU64::new(0),
        ca_pem: pki.ca_pem,
        dir,
    })
}


pub fn drain(receiver: &mut UnboundedReceiver<String>) -> Vec<String> {
    std::iter::repeat_with(|| receiver.try_recv())
        .take(DRAIN_LIMIT)
        .take_while(Result::is_ok)
        .flatten()
        .filter(|statement| !statement.starts_with("SET statement_timeout"))
        .collect()
}


pub fn count_of(statements: &[String], needle: &str) -> usize {
    statements.iter().filter(|statement| statement.contains(needle)).count()
}


pub fn fill_pattern(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    bytes.fill(FILL_BYTE);
    Ok(())
}


pub fn fill_ones(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    bytes.fill(1);
    Ok(())
}


pub fn fill_high(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    bytes.fill(u8::MAX);
    Ok(())
}


pub fn fill_zero(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    bytes.fill(0);
    Ok(())
}


pub fn fill_failing(_bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


pub struct Sink(pub Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        locked(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub fn capture() -> (Dispatch, Arc<Mutex<Vec<u8>>>) {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(BoxMakeWriter::new(move || Sink(Arc::clone(&writer))))
            .finish(),
    );
    (dispatch, buffer)
}


pub fn logged(buffer: &Mutex<Vec<u8>>) -> String {
    String::from_utf8_lossy(&locked(buffer)).into_owned()
}


pub fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}


pub const PEM_LINE: usize = 64;


pub const BEGIN_REQUEST: &str = "-----BEGIN CERTIFICATE REQUEST-----";


pub const END_REQUEST: &str = "-----END CERTIFICATE REQUEST-----";


pub const HOSTILE_CSR: &str = include_str!("vectors/p256_hostile.pem");


pub const PLAIN_CSR: &str = include_str!("vectors/p256_sha256.pem");


pub fn der_of(pem: &str) -> Result<Vec<u8>, data_encoding::DecodeError> {
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    data_encoding::BASE64.decode(body.as_bytes())
}


pub fn request_pem(der: &[u8]) -> Result<String, std::str::Utf8Error> {
    let encoded = data_encoding::BASE64.encode(der);
    let lines = encoded
        .as_bytes()
        .chunks(PEM_LINE)
        .map(std::str::from_utf8)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!("{BEGIN_REQUEST}\n{}\n{END_REQUEST}\n", lines.join("\n")))
}
