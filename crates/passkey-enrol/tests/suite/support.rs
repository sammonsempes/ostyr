use core_pg::connect::connect;
use core_pg::settings::{parse_settings, PgSettings};
use passkey_enrol::code::digest_of;
use passkey_enrol::seal::{code_key, sign_code, ClaimedRow};
#[cfg(unix)]
use passkey_enrol::selfcheck::{identity_of, micros_of, new_selfcheck, Checked, SelfCheck, Verdict};
#[cfg(unix)]
use passkey_enrol::settings::{zitadel_origin, EnrolSettings};
use passkey_enrol::store::{CLAIM_SQL, CLOCK_SQL, COUNT_SQL, INSERT_SQL, PURGE_SQL, SPEND_SQL};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT4_OID, INT8_OID, TEXT_OID};
use rcgen::SanType;
use secrecy::SecretSlice;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio_postgres::Client;
use tracing::Dispatch;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const TENANT: &str = "acme";


pub const USER: &str = "280000000000000001";


pub const DEADLINE: Duration = Duration::from_secs(30);


pub const TTL: Duration = Duration::from_secs(300);


pub const CEREMONY: Duration = Duration::from_secs(60);


pub const BYTEA_OID: i32 = 17;


pub const DRAIN_LIMIT: usize = 1_000;


pub const FILL_BYTE: u8 = 7;


pub const GENERATION: i32 = 2;


pub const CLAIM_COLUMNS: [i32; 4] = [TEXT_OID, INT4_OID, INT8_OID, BYTEA_OID];


/// The fill of the key file the served tests use.
pub const KEY_FILL: u8 = 5;


pub const OTHER_KEY_FILL: u8 = 6;


pub const KEY_BYTES: usize = 32;


/// An expiry far after both the fixed clock and the real one.
pub const FAR_EXPIRES: i64 = 4_000_000_000;


pub fn store_key(fill: u8) -> SecretSlice<u8> {
    SecretSlice::from(vec![fill; KEY_BYTES])
}


/// A row as `issue` writes it under the key file of that fill.
pub fn row_under(fill: u8, (tenant, user, code): (&str, &str, &str), expires: i64) -> Result<ClaimedRow, Box<dyn Error>> {
    let mac = sign_code(&code_key(&store_key(fill))?, (tenant, user), &digest_of(code), expires);
    Ok(ClaimedRow {
        user_id: user.to_owned(),
        generation: GENERATION,
        expires: Some(expires),
        mac: Some(mac.as_ref().to_vec()),
    })
}


pub fn signed_row(tenant: &str, user: &str, code: &str) -> Result<Option<ClaimedRow>, Box<dyn Error>> {
    row_under(KEY_FILL, (tenant, user, code), FAR_EXPIRES).map(Some)
}


pub struct Script {
    pub count: Mutex<Option<i64>>,
    pub clock: Mutex<i64>,
    pub claim_row: Mutex<Option<ClaimedRow>>,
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
        clock: Mutex::new(CLOCK_SECONDS),
        claim_row: Mutex::new(None),
        claim_columns: Mutex::new(CLAIM_COLUMNS.to_vec()),
        spend_row: AtomicBool::new(false),
        failing: Mutex::new(Vec::new()),
    })
}


pub fn typed(parameters: Vec<i32>, columns: Vec<i32>, rows: Vec<Vec<Option<Vec<u8>>>>) -> Reply {
    Reply::Typed { parameters, columns, rows }
}


pub fn claim_reply(script: &Script) -> Reply {
    let rows = locked(&script.claim_row).as_ref().map_or_else(Vec::new, |row| {
        vec![vec![
            Some(row.user_id.clone().into_bytes()),
            Some(row.generation.to_be_bytes().to_vec()),
            row.expires.map(|expires| expires.to_be_bytes().to_vec()),
            row.mac.clone(),
        ]]
    });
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
        typed(vec![TEXT_OID, INT4_OID], vec![], vec![])
    } else if sql == INSERT_SQL {
        typed(vec![TEXT_OID, TEXT_OID, BYTEA_OID, INT8_OID, BYTEA_OID], vec![], vec![])
    } else if sql == CLOCK_SQL {
        typed(vec![], vec![INT8_OID], vec![vec![int8_cell(*locked(&script.clock))]])
    } else if sql == CLAIM_SQL {
        claim_reply(script)
    } else if sql == SPEND_SQL {
        let rows = if script.spend_row.load(Ordering::SeqCst) {
            vec![vec![Some(1i32.to_be_bytes().to_vec())]]
        } else {
            vec![]
        };
        typed(vec![TEXT_OID, BYTEA_OID, INT4_OID], vec![INT4_OID], rows)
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


pub fn write_secret(path: &Path, text: &[u8]) -> Result<(), Box<dyn Error>> {
    fs::write(path, text)?;
    restrict(path)
}


pub fn pg_text(dir: &Path, port: u16, ca_pem: &str) -> Result<String, Box<dyn Error>> {
    let password_file = dir.join("pg.pass");
    let ca_file = dir.join("ca.pem");
    write_secret(&password_file, b"p")?;
    fs::write(&ca_file, ca_pem)?;
    Ok(format!(
        "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
        password_file.display(),
        ca_file.display()
    ))
}


#[cfg(unix)]
pub fn pg_file(dir: &Path, port: u16, ca_pem: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let path = dir.join("pg.yaml");
    fs::write(&path, pg_text(dir, port, ca_pem)?)?;
    Ok(path)
}


pub fn settings_for(dir: &Path, port: u16, ca_pem: &str) -> Result<PgSettings, Box<dyn Error>> {
    Ok(parse_settings(&pg_text(dir, port, ca_pem)?, "pg.yaml")?)
}


pub struct Rig {
    pub fake: Fake,
    pub script: Arc<Script>,
    pub client: Client,
    pub refusals: AtomicU64,
    pub _dir: TempDir,
}


pub async fn rig() -> Result<Rig, Box<dyn Error>> {
    let script = new_script();
    let handler_script = Arc::clone(&script);
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), "p", Arc::new(move |sql| answer(&handler_script, sql))).await?;
    let dir = tempdir()?;
    let settings = settings_for(dir.path(), fake.port, &pki.ca_pem)?;
    let client = connect(&settings).await?;
    Ok(Rig {
        fake,
        script,
        client,
        refusals: AtomicU64::new(0),
        _dir: dir,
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


pub const CLOCK_SECONDS: i64 = 1_800_000_000;


pub const ENROL_USER: &str = "400000000000000001";


pub const ENROL_PAT: &str = "400000000000000002";


pub fn fixed_clock() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(CLOCK_SECONDS)
}


/// A self-check holding a `Healthy` verdict of the identity these settings give, taken at the fixed clock; settings with no origin give none.
#[cfg(unix)]
pub fn healthy_for(settings: &EnrolSettings) -> SelfCheck {
    let selfcheck = new_selfcheck(fixed_clock);
    zitadel_origin(settings).iter().for_each(|origin| {
        locked(&selfcheck.state).last = Some(Checked {
            verdict: Verdict::Healthy,
            identity: identity_of(settings, origin),
            at_micros: micros_of(fixed_clock()),
        });
    });
    selfcheck
}
