use crate::types::{Hook, StoredRow};
use agent_command::model::{KeyClass, TrustedKey, TrustedKeys};
use agent_command::types::BoxError;
use arc_swap::ArcSwap;
use command_issue::confirm::{RAISE_SQL, ROWS_SQL};
use command_issue::issue::{IssueAction, IssueRequest, Issued};
use command_issue::key::Pair;
use command_issue::limits::Limits;
use command_issue::order::{OrderIssuer, MAX_ORDER_BYTES};
use command_issue::sequence::{ALLOCATE_SQL, COUNT_SQL, ROW_SQL, SESSION_LOCK_SQL, SESSION_UNLOCK_SQL};
use command_issue::types::{ClockFn, HookFn, PublishFn};
use core_pg::connect::connect;
use core_pg::settings::{parse_settings, PgSettings};
use ed25519_dalek::SigningKey;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT8_OID, TEXT_OID};
use rcgen::SanType;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Notify;
use tokio_postgres::Client;
use tracing::Dispatch;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const TENANT: &str = "acme";


pub const AGENT: &str = "agent1";


pub const KEY_ID: &str = "routine-1";


pub const RELEASE_KEY_ID: &str = "release-1";


pub const POLICY_KEY_ID: &str = "policy-1";


pub const RELEASE_SEED_BYTE: u8 = 11;


pub const POLICY_SEED_BYTE: u8 = 13;


pub const DESKTOP_KEY_ID: &str = "desktop-1";


pub const DESKTOP_SEED_BYTE: u8 = 17;


pub const SHELL_KEY_ID: &str = "shell-1";


pub const SHELL_SEED_BYTE: u8 = 19;


pub const DEPLOY_KEY_ID: &str = "deploy-1";


pub const DEPLOY_SEED_BYTE: u8 = 23;


pub const SCAN_KEY_ID: &str = "scan-1";


pub const SCAN_SEED_BYTE: u8 = 29;


pub const START: u64 = 1_000_000;


pub const DEADLINE: Duration = Duration::from_secs(30);


pub const HANG_GUARD: Duration = Duration::from_secs(20);


pub const SEED_BYTE: u8 = 7;


pub const DRAIN_LIMIT: usize = 1_000;


pub const SECRET_MODE: u32 = 0o600;


pub const SECOND: u64 = 2;


pub const THIRD: u64 = 3;


pub const SEED_LENGTH: usize = 32;


pub const ROW_COLUMNS: usize = 2;


pub const VALID_UNTIL_FACTOR: u64 = 10;


/// The fake server's memory: the agent row, every row of the tenant, the replies to the raises, the allocation counter, scripted failures, and one emulated advisory lock.
pub struct Script {
    pub row: Mutex<Option<(i64, i64)>>,
    pub rows: Mutex<Vec<StoredRow>>,
    pub raise_replies: Mutex<VecDeque<Reply>>,
    pub count: AtomicI64,
    pub counter: AtomicI64,
    pub failing: Mutex<Vec<(&'static str, &'static str)>>,
    pub silent: Mutex<Vec<&'static str>>,
    pub on_commit: Mutex<Option<Arc<Hook>>>,
    pub session_held: Mutex<bool>,
    pub session_free: Condvar,
    pub waiting: Notify,
}


pub fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn new_script() -> Arc<Script> {
    Arc::new(Script {
        row: Mutex::new(None),
        rows: Mutex::new(Vec::new()),
        raise_replies: Mutex::new(VecDeque::new()),
        count: AtomicI64::new(0),
        counter: AtomicI64::new(0),
        failing: Mutex::new(Vec::new()),
        silent: Mutex::new(Vec::new()),
        on_commit: Mutex::new(None),
        session_held: Mutex::new(false),
        session_free: Condvar::new(),
        waiting: Notify::new(),
    })
}


pub fn release_session(script: &Script) {
    *locked(&script.session_held) = false;
    script.session_free.notify_all();
}


pub fn acquire_session(script: &Script) {
    let held = locked(&script.session_held);
    if *held {
        script.waiting.notify_one();
    }
    let (mut guard, _timeout) = script
        .session_free
        .wait_timeout_while(held, HANG_GUARD, |taken| *taken)
        .unwrap_or_else(PoisonError::into_inner);
    *guard = true;
}


pub fn rows_of(columns: usize, cells: Vec<i64>, parameters: Vec<i32>) -> Reply {
    Reply::Typed {
        parameters,
        columns: vec![INT8_OID; columns],
        rows: if cells.is_empty() {
            vec![]
        } else {
            vec![cells.into_iter().map(int8_cell).collect()]
        },
    }
}


pub fn allocate_reply(script: &Script) -> Reply {
    let last = script.counter.fetch_add(1, Ordering::SeqCst) + 1;
    let confirmed = locked(&script.row).map_or(0, |(_, confirmed)| confirmed);
    *locked(&script.row) = Some((last, confirmed));
    rows_of(1, vec![last], vec![TEXT_OID, TEXT_OID, INT8_OID])
}


pub fn text_cell(text: &str) -> Option<Vec<u8>> {
    Some(text.as_bytes().to_vec())
}


pub fn all_rows_reply(script: &Script) -> Reply {
    Reply::Typed {
        parameters: vec![TEXT_OID],
        columns: vec![TEXT_OID, TEXT_OID, INT8_OID, INT8_OID],
        rows: locked(&script.rows)
            .iter()
            .map(|(agent, class, last, confirmed)| vec![text_cell(agent), text_cell(class), int8_cell(*last), int8_cell(*confirmed)])
            .collect(),
    }
}


/// The reply of the real server to `RAISE_SQL`: one `bigint` when the row was written, no row otherwise.
pub fn raise_reply(written: Option<i64>) -> Reply {
    rows_of(1, written.into_iter().collect(), vec![TEXT_OID, TEXT_OID, TEXT_OID, INT8_OID])
}


pub fn answer(script: &Script, sql: &str) -> Reply {
    let on_commit = locked(&script.on_commit).clone();
    if let (true, Some(action)) = (sql == "COMMIT", on_commit) {
        action();
    }
    let failure = locked(&script.failing)
        .iter()
        .find(|(needle, _)| sql.contains(needle))
        .map(|(_, code)| *code);
    let silenced = locked(&script.silent).iter().any(|needle| sql.contains(needle));
    if let Some(code) = failure {
        Reply::Error(code)
    } else if silenced {
        rows_of(1, vec![], vec![TEXT_OID, TEXT_OID, INT8_OID])
    } else if sql.contains(SESSION_LOCK_SQL) {
        acquire_session(script);
        Reply::Done
    } else if sql.contains(SESSION_UNLOCK_SQL) {
        release_session(script);
        Reply::Done
    } else if sql.contains(ROWS_SQL) {
        all_rows_reply(script)
    } else if sql.contains(RAISE_SQL) {
        locked(&script.raise_replies).pop_front().unwrap_or_else(|| raise_reply(Some(1)))
    } else if sql.contains(ROW_SQL) {
        let row = *locked(&script.row);
        rows_of(
            ROW_COLUMNS,
            row.map_or(vec![], |(last, confirmed)| vec![last, confirmed]),
            vec![TEXT_OID, TEXT_OID],
        )
    } else if sql.contains(COUNT_SQL) {
        rows_of(1, vec![script.count.load(Ordering::SeqCst)], vec![TEXT_OID])
    } else if sql.contains(ALLOCATE_SQL) {
        allocate_reply(script)
    } else {
        Reply::Done
    }
}


pub fn write_secret(path: &Path, text: &[u8]) -> Result<(), Box<dyn Error>> {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(SECRET_MODE))?;
    Ok(())
}


pub fn settings_for(dir: &Path, port: u16, ca_pem: &str) -> Result<PgSettings, Box<dyn Error>> {
    let password_file = dir.join("pg.pass");
    let ca_file = dir.join("ca.pem");
    write_secret(&password_file, b"p")?;
    fs::write(&ca_file, ca_pem)?;
    let text = format!(
        "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
        password_file.display(),
        ca_file.display()
    );
    Ok(parse_settings(&text, "pg.yaml")?)
}


pub fn routine_key(public_key: ed25519_dalek::VerifyingKey) -> TrustedKey {
    TrustedKey {
        class: KeyClass::Routine,
        public_key,
        not_before: 0,
        not_after: START * VALID_UNTIL_FACTOR,
        revoked: false,
        actions: Some(BTreeSet::from(["ping".to_owned(), "collect_status".to_owned()])),
    }
}


pub fn sensitive_key(public_key: ed25519_dalek::VerifyingKey, action: &str) -> TrustedKey {
    TrustedKey {
        class: KeyClass::Sensitive,
        public_key,
        not_before: 0,
        not_after: START * VALID_UNTIL_FACTOR,
        revoked: false,
        actions: Some(BTreeSet::from([action.to_owned()])),
    }
}


pub fn pair_of(byte: u8, key_id: &str) -> Pair {
    let signing_key = SigningKey::from_bytes(&[byte; SEED_LENGTH]);
    Pair {
        key_id: key_id.to_owned(),
        public_key: signing_key.verifying_key(),
        signing_key,
    }
}


pub fn keys_for(pair: &Pair) -> TrustedKeys {
    TrustedKeys {
        keys: BTreeMap::from([(pair.key_id.clone(), routine_key(pair.public_key))]),
    }
}


pub fn keys_of_all(routine: &Pair, release: &Pair, policy: &Pair) -> TrustedKeys {
    TrustedKeys {
        keys: BTreeMap::from([
            (routine.key_id.clone(), routine_key(routine.public_key)),
            (release.key_id.clone(), sensitive_key(release.public_key, "update")),
            (policy.key_id.clone(), sensitive_key(policy.public_key, "change_policy")),
            (
                DESKTOP_KEY_ID.to_owned(),
                sensitive_key(pair_of(DESKTOP_SEED_BYTE, DESKTOP_KEY_ID).public_key, "open_desktop"),
            ),
            (
                SHELL_KEY_ID.to_owned(),
                sensitive_key(pair_of(SHELL_SEED_BYTE, SHELL_KEY_ID).public_key, "open_shell"),
            ),
            (
                DEPLOY_KEY_ID.to_owned(),
                sensitive_key(pair_of(DEPLOY_SEED_BYTE, DEPLOY_KEY_ID).public_key, "deploy_package"),
            ),
            (
                SCAN_KEY_ID.to_owned(),
                sensitive_key(pair_of(SCAN_SEED_BYTE, SCAN_KEY_ID).public_key, "av_scan"),
            ),
        ]),
    }
}


pub struct Rig {
    pub fake: Fake,
    pub script: Arc<Script>,
    pub settings: PgSettings,
    pub client: Client,
    pub keys: TrustedKeys,
    pub pairs: ArcSwap<Pair>,
    pub release: Option<ArcSwap<Pair>>,
    pub policy: Option<ArcSwap<Pair>>,
    pub desktop: Option<ArcSwap<Pair>>,
    pub shell: Option<ArcSwap<Pair>>,
    pub deploy: Option<ArcSwap<Pair>>,
    pub av_scan: Option<ArcSwap<Pair>>,
    pub now: Arc<AtomicU64>,
    pub clock: Box<ClockFn>,
    pub refusals: AtomicU64,
    pub limits: Limits,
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
    let pair = pair_of(SEED_BYTE, KEY_ID);
    let release = pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID);
    let policy = pair_of(POLICY_SEED_BYTE, POLICY_KEY_ID);
    let now = Arc::new(AtomicU64::new(START));
    let clock_source = Arc::clone(&now);
    Ok(Rig {
        fake,
        script,
        settings,
        client,
        keys: keys_of_all(&pair, &release, &policy),
        pairs: ArcSwap::from_pointee(pair),
        release: Some(ArcSwap::from_pointee(release)),
        policy: Some(ArcSwap::from_pointee(policy)),
        desktop: Some(ArcSwap::from_pointee(pair_of(DESKTOP_SEED_BYTE, DESKTOP_KEY_ID))),
        shell: Some(ArcSwap::from_pointee(pair_of(SHELL_SEED_BYTE, SHELL_KEY_ID))),
        deploy: Some(ArcSwap::from_pointee(pair_of(DEPLOY_SEED_BYTE, DEPLOY_KEY_ID))),
        av_scan: Some(ArcSwap::from_pointee(pair_of(SCAN_SEED_BYTE, SCAN_KEY_ID))),
        now,
        clock: Box::new(move || clock_source.load(Ordering::SeqCst)),
        refusals: AtomicU64::new(0),
        limits: Limits::default(),
        _dir: dir,
    })
}


pub fn order_issuer_with<'a>(rig: &'a Rig, client: &'a Client, hook: &'a HookFn, publish: &'a PublishFn) -> OrderIssuer<'a> {
    OrderIssuer {
        client,
        keys: &rig.keys,
        pairs: &rig.pairs,
        release: rig.release.as_ref(),
        policy: rig.policy.as_ref(),
        desktop: rig.desktop.as_ref(),
        shell: rig.shell.as_ref(),
        deploy: rig.deploy.as_ref(),
        av_scan: rig.av_scan.as_ref(),
        limits: rig.limits,
        max_order_bytes: MAX_ORDER_BYTES,
        deadline: DEADLINE,
        clock: rig.clock.as_ref(),
        before_publish: hook,
        publish,
        agent_limit_refusals: &rig.refusals,
    }
}


pub fn request<'a>(agent: &'a str, action: IssueAction) -> IssueRequest<'a> {
    IssueRequest {
        tenant: TENANT,
        agent_id: agent,
        action,
    }
}


pub fn ping(agent: &str) -> IssueRequest<'_> {
    request(agent, IssueAction::Ping)
}


pub fn failing_hook(_issued: &Issued) -> Result<(), BoxError> {
    Err("hook refused".into())
}


pub fn drain(receiver: &mut UnboundedReceiver<String>) -> Vec<String> {
    std::iter::repeat_with(|| receiver.try_recv())
        .take(DRAIN_LIMIT)
        .take_while(Result::is_ok)
        .flatten()
        .collect()
}


pub fn count_of(statements: &[String], needle: &str) -> usize {
    statements.iter().filter(|statement| statement.contains(needle)).count()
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
