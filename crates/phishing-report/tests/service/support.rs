use crate::types::{Row, TestError, TestResult};
use alerts::store::INSERT_SQL as ALERT_INSERT_SQL;
use alerts::types::RowFuture;
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, Response};
use axum::Router;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::model::{ApiConfig, Limits as ApiLimits};
use core_api::routes::build_router;
use core_api::routes::route_key;
use core_api::state::{
    build_state_from_files, replace_mail_senders, replace_senders, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_WINDOW_SECONDS,
};
use core_api::types::SenderTable;
use core_audit::log::{append, genesis_log};
use core_auth::random::os_random;
use core_auth::store::update_store_file;
use core_config::reload::{ReloadContext, ReloadEngine};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use data_encoding::HEXLOWER;
use phishing_report::api::{phishing_access_with, phishing_document, phishing_parts, phishing_router, REPORTS_PATH};
use phishing_report::backend::PhishingBackend;
use phishing_report::isolate::{Isolation, PRLIMIT_PROGRAM};
use phishing_report::limits::Limits;
use phishing_report::raise::store_and_raise;
use phishing_report::settings::{open_phishing, PhishingSettings};
use phishing_report::store::{INSERT_SQL, SQLSTATE_REPORTER_FULL, SQLSTATE_TENANT_FULL, SQLSTATE_UNSTORABLE};
use phishing_report::types::{MicrosFn, StoreFn};
use sha2::{Digest, Sha256};
use std::future::ready;
use std::io::sink;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;
use tower::ServiceExt;


pub const CHILD_BINARY: &str = env!("CARGO_BIN_EXE_phish_triage");


pub const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


pub const OTHER_TOKEN: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";


pub const COLLECTOR: &str = "mailbox";


pub const OTHER_SENDER: &str = "stranger";


pub const TENANT: &str = "acme";


pub const OTHER_TENANT: &str = "zeta";


pub const TENANT_CAP: usize = 3;


pub const REPORTER_CAP: usize = 2;


pub const CEILING: usize = 1_048_576;


pub const HANG_GUARD: Duration = Duration::from_secs(120);


pub const READ_LIMIT: usize = 1_048_576;


pub const SETTINGS_TEXT: &str = "collectors:\n  - mailbox\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n";


pub const OPEN_RATE: u32 = 100_000;


pub const OPEN_CONNECTIONS: usize = 100_000;


pub const KEY_BYTES: usize = 32;


pub const KEY_FILL: u8 = 7;


pub const PRIVATE_MODE: u32 = 0o600;


pub const EXEC_MODE: &str = "755";


pub const OK_STATUS: u16 = 200;


pub const CREATED: u16 = 201;


pub const UNAUTHORIZED: u16 = 401;


pub const FORBIDDEN: u16 = 403;


pub const PAYLOAD_TOO_LARGE: u16 = 413;


pub const UNSUPPORTED: u16 = 415;


pub const UNPROCESSABLE: u16 = 422;


pub const TOO_MANY: u16 = 429;


pub const SERVER_ERROR: u16 = 500;


pub const ID_CHARS: usize = 64;


pub const SECOND: usize = 2;


pub const THIRD: usize = 3;


pub const FIFTH: usize = 5;


pub const NINTH: usize = 9;


pub const FAR: usize = 90;


pub const LATE: usize = 77;


pub const TWO_ROWS: usize = 2;


pub const SMALL_CEILING: usize = 64;


pub const SMALL_MESSAGE: usize = 100;


pub const SHORT_DEADLINE_MILLIS: u64 = 300;


pub const SHORT_OUTPUT_BYTES: usize = 1000;


pub const STATE_KEYS: usize = 3;


pub const CHILD_CODES: usize = 7;


pub const MAX_STATEMENTS_READ: usize = 100;


pub const MAX_CHILDREN: usize = 4;


#[derive(Default)]
pub struct Db {
    pub rows: Mutex<Vec<Row>>,
    pub alerts: Mutex<Vec<(String, serde_json::Value)>>,
    pub fail_alerts: AtomicBool,
    pub zero_new_alerts: AtomicBool,
    pub alert_statements: AtomicUsize,
}


pub fn alerts_of(db: &Db) -> Vec<(String, serde_json::Value)> {
    db.alerts.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


pub fn insert_alert_docs(db: &Db, tenant: &str, document: &str) -> Result<Vec<Vec<String>>, PgError> {
    db.alert_statements.fetch_add(1, Ordering::SeqCst);
    let docs: Vec<serde_json::Value> = serde_json::from_str(document).map_err(|_| server("XX000"))?;
    let mut stored = db.alerts.lock().unwrap_or_else(PoisonError::into_inner);
    let fresh: Vec<serde_json::Value> = docs
        .into_iter()
        .filter(|doc| !stored.iter().any(|(who, held)| who == tenant && held.get("id") == doc.get("id")))
        .collect();
    let counted = if db.fail_alerts.load(Ordering::SeqCst) {
        Err(server("XX000"))
    } else if db.zero_new_alerts.load(Ordering::SeqCst) {
        Ok(0)
    } else {
        let count = fresh.len();
        stored.extend(fresh.into_iter().map(|doc| (tenant.to_owned(), doc)));
        Ok(count)
    };
    counted.map(|count| vec![vec![count.to_string()]])
}


pub fn rows_of(db: &Db) -> Vec<Row> {
    db.rows.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


pub fn digest_of(token: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(token.as_bytes()))
}


/// The statement text of the store, run against memory with the caps of the migration trigger at test size.
pub fn memory_insert(db: &Db, scope: &TenantScope, sql: &'static str, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    match params {
        [id, _micros, key, record] if sql == INSERT_SQL => insert_row(db, format!("{scope:?}"), (id, key, record)),
        [document] if sql == ALERT_INSERT_SQL => insert_alert_docs(db, &format!("{scope:?}"), document),
        _ => Err(server("XX000")),
    }
}


pub fn insert_row(db: &Db, tenant: String, (id, key, record): (&String, &String, &String)) -> Result<Vec<Vec<String>>, PgError> {
    let mut rows = db.rows.lock().unwrap_or_else(PoisonError::into_inner);
    if record.contains("\\u0000") {
        Err(server(SQLSTATE_UNSTORABLE))
    } else if rows.iter().any(|row| row.0 == tenant && row.1 == *id) {
        Ok(Vec::new())
    } else if rows.iter().filter(|row| row.0 == tenant).count() >= TENANT_CAP {
        Err(server(SQLSTATE_TENANT_FULL))
    } else if rows.iter().filter(|row| row.0 == tenant && row.2 == *key).count() >= REPORTER_CAP {
        Err(server(SQLSTATE_REPORTER_FULL))
    } else {
        rows.push((tenant, id.clone(), key.clone(), record.clone()));
        Ok(vec![vec![id.clone()]])
    }
}


pub const FIXED_MICROS: i64 = 1_700_000_000_000_000;


pub fn fixed_clock() -> i64 {
    FIXED_MICROS
}


pub fn server(code: &str) -> PgError {
    PgError::Server {
        code: code.to_owned(),
        class: "other",
    }
}


pub fn memory_store(db: &Arc<Db>) -> StoreFn {
    let held = Arc::clone(db);
    Arc::new(move |scope, report, alert| {
        let shared = Arc::clone(&held);
        Box::pin(async move {
            let executor = |who: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
                Box::pin(ready(memory_insert(&shared, &who, sql, &params)))
            };
            store_and_raise(&executor, &scope, &report, alert).await
        })
    })
}


/// A private directory under the build tree: the program check refuses a sticky ancestor such as `/tmp`.
pub fn script_dir() -> Result<TempDir, TestError> {
    Ok(tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(DIR_MODE))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))?)
}


pub const DIR_MODE: u32 = 0o700;


pub fn install_script(directory: &Path, name: &str, text: &str) -> Result<PathBuf, TestError> {
    let staged = directory.join(format!("{name}.staged"));
    let target = directory.join(name);
    std::fs::write(&staged, text)?;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(PRIVATE_MODE))?;
    let status = Command::new("install").args(["-m", EXEC_MODE]).arg(&staged).arg(&target).status()?;
    status.success().then_some(()).ok_or("install failed")?;
    Ok(target)
}


pub struct Site {
    pub _dir: TempDir,
    pub router: Router,
    pub db: Arc<Db>,
    pub settings_file: PathBuf,
    pub engine: Arc<ReloadEngine<PhishingSettings>>,
    pub children: Arc<Semaphore>,
}


pub struct Options {
    pub tenant: &'static str,
    pub ceiling: usize,
    pub children: usize,
    pub limits: Limits,
    pub program: Option<PathBuf>,
    pub db: Arc<Db>,
    pub settings: &'static str,
    pub production: bool,
    pub mail_admitted: &'static [&'static str],
    pub clock: MicrosFn,
}


pub fn options() -> Options {
    Options {
        tenant: TENANT,
        ceiling: CEILING,
        children: MAX_CHILDREN,
        limits: Limits::default(),
        program: None,
        db: Arc::new(Db::default()),
        settings: SETTINGS_TEXT,
        production: false,
        mail_admitted: &[COLLECTOR],
        clock: fixed_clock,
    }
}


pub fn config_in(dir: &TempDir, tenant: &str) -> Result<ApiConfig, TestError> {
    let key_file = dir.path().join("store.key");
    std::fs::write(&key_file, [KEY_FILL; KEY_BYTES])?;
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(PRIVATE_MODE))?;
    let compromised_list = dir.path().join("compromised.txt");
    std::fs::write(&compromised_list, "passwordpassword\n")?;
    Ok(ApiConfig {
        module: "phishing".to_owned(),
        tenant: tenant.to_owned(),
        address: "127.0.0.1:0".parse()?,
        tls: None,
        accounts_store: dir.path().join("accounts.json"),
        audit_log: dir.path().join("audit.log"),
        key_file: key_file.display().to_string(),
        compromised_list,
        header_read_timeout: HANG_GUARD,
        limits: ApiLimits {
            rate_max_requests: OPEN_RATE,
            rate_window_seconds: RATE_WINDOW_SECONDS,
            max_sources: MAX_TRACKED_SOURCES,
            max_attempts: MAX_TRACKED_ATTEMPTS,
            body_read_timeout: HANG_GUARD,
            max_connections_per_source: OPEN_CONNECTIONS,
        },
        log_level: DEFAULT_LOG_LEVEL,
        oidc: None,
    })
}


pub fn site(options: Options) -> Result<Site, TestError> {
    let dir = tempdir()?;
    let settings_file = dir.path().join("phishing.yaml");
    std::fs::write(&settings_file, options.settings)?;
    let log = genesis_log(sink());
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: options.tenant.to_owned(),
        module: "phishing".to_owned(),
        target: settings_file.display().to_string(),
        origin: "test".to_owned(),
    };
    let engine = Arc::new(open_phishing(&settings_file, context, Box::new(move |entry| append(&log, entry)))?);
    let program = options.program.unwrap_or_else(|| PathBuf::from(CHILD_BINARY));
    let children = Arc::new(Semaphore::new(options.children));
    let backend = PhishingBackend {
        store: memory_store(&options.db),
        settings: Arc::clone(&engine),
        isolation: Isolation {
            prlimit: PathBuf::from(PRLIMIT_PROGRAM),
            program,
        },
        limits: options.limits,
        children: Arc::clone(&children),
        clock: options.clock,
    };
    let config = config_in(&dir, options.tenant)?;
    update_store_file(&config.accounts_store, os_random, |_, _| Ok(()))?.saved?;
    let (routes, access, documents) = if options.production {
        phishing_parts(backend)
    } else {
        (phishing_router(backend), phishing_access_with(options.ceiling), vec![phishing_document()])
    };
    let built = build_state_from_files(&config, access, documents)?;
    let table: SenderTable = [
        (digest_of(TOKEN), COLLECTOR.to_owned()),
        (digest_of(OTHER_TOKEN), OTHER_SENDER.to_owned()),
    ]
    .into_iter()
    .collect();
    replace_senders(&built, table);
    replace_mail_senders(
        &built,
        &route_key("POST", REPORTS_PATH),
        options.mail_admitted.iter().map(|name| (*name).to_owned()).collect(),
    );
    let router = build_router(Arc::new(built), routes);
    Ok(Site {
        _dir: dir,
        router,
        db: options.db,
        settings_file,
        engine,
        children,
    })
}


pub fn post(token: &str, body: Vec<u8>) -> Result<Request<Body>, TestError> {
    Ok(Request::builder()
        .method("POST")
        .uri("/phishing/reports")
        .header("content-type", "message/rfc822")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body))?)
}


pub async fn send(router: &Router, mut request: Request<Body>) -> Result<Response<Body>, TestError> {
    let source: SocketAddr = "127.0.0.1:40000".parse()?;
    request.extensions_mut().insert(ConnectInfo(source));
    let work = router.clone().oneshot(request);
    Ok(tokio::time::timeout(HANG_GUARD, work).await.map_err(|_| "hang guard")??)
}


pub async fn report(router: &Router, token: &str, body: &[u8]) -> Result<(u16, serde_json::Value), TestError> {
    let response = send(router, post(token, body.to_vec())?).await?;
    let status = response.status().as_u16();
    let bytes = to_bytes(response.into_body(), READ_LIMIT).await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}


pub fn code_of(body: &serde_json::Value) -> String {
    body.pointer("/error/code")
        .and_then(|code| code.as_str())
        .map_or_else(|| "none".to_owned(), str::to_owned)
}


pub fn plain_mail(number: usize, sender: &str) -> Vec<u8> {
    format!("From: {sender}\nTo: soc@corp.test\nSubject: report {number}\n\nsee http://evil.test/{number}\n").into_bytes()
}


pub fn forward_mail(number: usize, reporter: &str) -> Vec<u8> {
    format!(
        "From: {reporter}\nTo: soc@corp.test\nSubject: fwd {number}\nAuthentication-Results: mx.corp.test; dmarc=pass header.from=corp.test\n\
MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"b1\"\n\n--b1\nContent-Type: text/plain\n\nsee attached\n--b1\n\
Content-Type: message/rfc822\n\nFrom: phisher@evil.test\nSubject: hi {number}\n\nclick http://evil.test/{number}\n--b1--\n"
    )
    .into_bytes()
}


pub fn ok(condition: bool, text: &str) -> TestResult {
    condition.then_some(()).ok_or_else(|| text.to_owned().into())
}


pub fn tenant_key(name: &str) -> Result<String, TestError> {
    Ok(format!("{:?}", tenant_scope(name)?))
}
