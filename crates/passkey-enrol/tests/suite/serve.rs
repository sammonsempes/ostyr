use crate::settings::{with_sign_in, SHIPPED};
use crate::support::{pg_file, write_secret, ENROL_PAT, ENROL_USER};
use core_api::middleware::{PAGE_CSP, SECURITY_HEADERS};
use core_api::model::Requirement;
use core_api::server::{listening_address, new_listener, stop_listener};
use core_api::types::SharedListener;
use core_config::load::load_module;
use passkey_enrol::error::ServeError;
use passkey_enrol::serve::{
    enrol_access, finish_code, interrupt_wait, page_html, real_http, serve_enrol, serve_with, stop_on, wait_for_signals, FINISH_PATH, PAGE_HTML,
    PAGE_PATH, PAGE_SCRIPT, SCRIPT_PATH, START_PATH,
};
use passkey_enrol::settings::parse_enrol_settings;
use passkey_enrol::start::NOT_USABLE_BODY;
use passkey_enrol::types::{HttpBuilder, InterruptWait};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply as PgReply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::task::JoinHandle;


pub const SHIPPED_MODULE: &str = include_str!("../../examples/module.yaml");


pub const HANG_GUARD: Duration = Duration::from_secs(60);


const REFUSED_STATUSES: [u16; 3] = [STATUS_UNAUTHORIZED, STATUS_UNAVAILABLE, STATUS_UNAUTHORIZED];


const RELOAD_POLLS: u32 = 6000;


const RELOAD_POLL: Duration = Duration::from_millis(10);


pub const APPLIED: &str = "applied";


const KEY_FILL: u8 = 5;


const STATUS_OK: u16 = 200;


const STATUS_UNAVAILABLE: u16 = 503;


const STATUS_UNAUTHORIZED: u16 = 401;


const STATUS_BAD_REQUEST: u16 = 400;


const KEY_BYTES: usize = 32;


const OWNER_ONLY: u32 = 0o600;


pub struct Reply {
    pub status: u16,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: String,
}


pub fn module_for(dir: &Path) -> Result<String, Box<dyn Error>> {
    let key = dir.join("store.key");
    fs::write(&key, [KEY_FILL; KEY_BYTES])?;
    fs::set_permissions(&key, fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(dir.join("compromised.txt"), "passwordpassword\n")?;
    let kept: Vec<&str> = SHIPPED_MODULE.lines().filter(|line| !line.contains("tls_")).collect();
    let text = kept
        .join("\n")
        .replace("0.0.0.0:8443", "127.0.0.1:0")
        .replace("/var/lib/ostyr-passkey-enrol", &dir.display().to_string())
        .replace("/run/secrets/enrol_store_key", &key.display().to_string())
        .replace("/etc/ostyr-passkey-enrol", &dir.display().to_string());
    let path = dir.join("module.yaml");
    fs::write(&path, format!("{text}\n"))?;
    Ok(path.display().to_string())
}


pub struct Env {
    pub arguments: Vec<String>,
    pub fake: Fake,
}


pub const RECORDED_DECOY: &str = "280000000000000010";


pub const TOKEN_TEXT: &str = "enrol-service-token";


pub fn quiet() -> Handler {
    Arc::new(|_sql| PgReply::Done)
}


pub fn files_for(dir: &Path, port: u16, ca_pem: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let token = dir.join("token");
    write_secret(&token, TOKEN_TEXT.as_bytes())?;
    fs::write(dir.join("zitadel-ca.pem"), ca_pem)?;
    let recorded = dir.join("recorded.yaml");
    fs::write(
        &recorded,
        format!("enrol_user_id: {ENROL_USER}\nenrol_pat_id: {ENROL_PAT}\ndecoy_user_id: {RECORDED_DECOY}\n"),
    )?;
    let pg = pg_file(dir, port, ca_pem)?;
    let enrol = dir.join("enrol.yaml");
    let text = SHIPPED
        .replace("/etc/ostyr-passkey-enrol/pg.yaml", &pg.display().to_string())
        .replace("/run/secrets/enrol_zitadel_token", &token.display().to_string())
        .replace("/etc/ostyr-passkey-enrol/zitadel-login.yaml", &recorded.display().to_string())
        .replace(
            "/etc/ostyr-passkey-enrol/zitadel-ca.pem",
            &dir.join("zitadel-ca.pem").display().to_string(),
        );
    fs::write(&enrol, text)?;
    Ok(vec![module_for(dir)?, enrol.display().to_string()])
}


pub async fn env_with(dir: &Path, handler: Handler) -> Result<Env, Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), "p", handler).await?;
    let arguments = files_for(dir, fake.port, &pki.ca_pem)?;
    Ok(Env { arguments, fake })
}


pub async fn env(dir: &Path) -> Result<Env, Box<dyn Error>> {
    env_with(dir, quiet()).await
}


pub struct StopOnDrop(pub SharedListener);


impl Drop for StopOnDrop {
    fn drop(&mut self) {
        stop_listener(&self.0, None);
    }
}


pub struct Running {
    pub _stopper: StopOnDrop,
    pub listener: SharedListener,
    pub task: JoinHandle<Result<(), ServeError>>,
    pub address: SocketAddr,
}


pub async fn start(arguments: Vec<String>) -> Result<Running, Box<dyn Error>> {
    start_with(arguments, real_http).await
}


pub async fn start_with(arguments: Vec<String>, build_http: HttpBuilder) -> Result<Running, Box<dyn Error>> {
    let listener = new_listener();
    let running = listener.clone();
    let ready = Arc::new(Notify::new());
    let signal = Arc::clone(&ready);
    let task = tokio::spawn(async move { serve_with(&arguments, running, None, build_http, Some(signal)).await });
    let address = tokio::time::timeout(HANG_GUARD, listening_address(&listener))
        .await?
        .ok_or("the server did not start")?;
    tokio::time::timeout(HANG_GUARD, ready.notified()).await?;
    Ok(Running {
        _stopper: StopOnDrop(listener.clone()),
        listener,
        task,
        address,
    })
}


pub async fn start_refused(arguments: &[String]) -> Result<Result<(), ServeError>, Box<dyn Error>> {
    let listener = new_listener();
    let _stopper = StopOnDrop(listener.clone());
    Ok(tokio::time::timeout(HANG_GUARD, serve_enrol(arguments, listener, None)).await?)
}


pub async fn stop(running: Running) -> Result<(), Box<dyn Error>> {
    stop_listener(&running.listener, None);
    tokio::time::timeout(HANG_GUARD, running.task).await???;
    Ok(())
}


pub async fn send(address: SocketAddr, method: &str, path: &str, body: &str) -> Result<Reply, Box<dyn Error>> {
    send_with(address, (method, path), "", body).await
}


pub async fn send_with(address: SocketAddr, (method, path): (&str, &str), extra_headers: &str, body: &str) -> Result<Reply, Box<dyn Error>> {
    let mut stream = TcpStream::connect(address).await?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut bytes = Vec::new();
    tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut bytes)).await??;
    let text = String::from_utf8(bytes)?;
    let (head, rest) = text.split_once("\r\n\r\n").ok_or("no header end")?;
    let mut lines = head.lines();
    let status = lines.next().ok_or("no status line")?.split(' ').nth(1).ok_or("no status")?.parse()?;
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
        let (name, value) = line.split_once(": ").ok_or("bad header")?;
        headers.entry(name.to_ascii_lowercase()).or_default().push(value.to_owned());
    }
    Ok(Reply {
        status,
        headers,
        body: rest.to_owned(),
    })
}


fn header<'a>(reply: &'a Reply, name: &str) -> Vec<&'a str> {
    reply
        .headers
        .get(name)
        .map_or_else(Vec::new, |values| values.iter().map(String::as_str).collect())
}


fn assert_r8(reply: &Reply, page: bool) {
    let policy = if page { PAGE_CSP } else { "default-src 'none'; frame-ancestors 'none'" };
    assert_eq!(header(reply, "content-security-policy"), vec![policy]);
    assert_eq!(header(reply, "cache-control"), vec!["no-store"]);
    assert_eq!(header(reply, "referrer-policy"), vec!["no-referrer"]);
    SECURITY_HEADERS
        .iter()
        .filter(|(name, _)| name != "content-security-policy")
        .for_each(|(name, value)| {
            let expected = String::from_utf8_lossy(value.as_bytes()).into_owned();
            assert_eq!(header(reply, name.as_str()), vec![expected.as_str()], "{name}");
        });
}


#[test]
fn the_access_table_holds_exactly_the_four_public_routes() -> Result<(), Box<dyn Error>> {
    let table = enrol_access();
    let expected: BTreeSet<String> = [
        format!("GET {PAGE_PATH}"),
        format!("GET {SCRIPT_PATH}"),
        format!("POST {FINISH_PATH}"),
        format!("POST {START_PATH}"),
    ]
    .into_iter()
    .collect();
    assert_eq!(table.keys().cloned().collect::<BTreeSet<String>>(), expected);
    assert!(table.values().all(|rule| rule.requirement == Requirement::Public && !rule.sensitive));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_four_routes_answer_with_the_page_policy_and_the_forced_headers() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let running = start(environment.arguments.clone()).await?;
    let page = send(running.address, "GET", PAGE_PATH, "").await?;
    assert_eq!(page.status, STATUS_OK);
    assert_eq!(page.body, PAGE_HTML);
    assert_eq!(header(&page, "content-type"), vec!["text/html; charset=utf-8"]);
    assert_r8(&page, true);
    let script = send(running.address, "GET", SCRIPT_PATH, "").await?;
    assert_eq!(script.status, STATUS_OK);
    assert_eq!(script.body, PAGE_SCRIPT);
    assert_eq!(header(&script, "content-type"), vec!["text/javascript; charset=utf-8"]);
    assert_r8(&script, true);
    let finish = send(running.address, "POST", FINISH_PATH, "{}").await?;
    assert_eq!(finish.status, STATUS_BAD_REQUEST);
    assert_eq!(finish.body, NOT_USABLE_BODY);
    assert_eq!(header(&finish, "content-type"), vec!["application/json"]);
    assert_r8(&finish, false);
    let start_refused = send(running.address, "POST", START_PATH, "{}").await?;
    assert_eq!(start_refused.status, STATUS_BAD_REQUEST);
    assert_eq!(start_refused.body, NOT_USABLE_BODY);
    assert_eq!(header(&start_refused, "content-type"), vec!["application/json"]);
    assert_r8(&start_refused, false);
    let other = send(running.address, "GET", "/enrol/other", "").await?;
    assert_eq!(other.status, STATUS_UNAUTHORIZED);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_enrol_listener_refuses_the_route_list_without_a_session_and_keeps_health_public() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let running = start(environment.arguments.clone()).await?;
    let document = send(running.address, "GET", "/openapi.json", "").await?;
    let me = send(running.address, "GET", "/auth/me", "").await?;
    assert_eq!(document.status, STATUS_UNAUTHORIZED);
    assert_eq!(document.body, me.body);
    assert!(!document.body.contains("paths"), "{}", document.body);
    let health = send(running.address, "GET", "/health", "").await?;
    assert_eq!(health.status, STATUS_OK);
    let page = send(running.address, "GET", PAGE_PATH, "").await?;
    assert_eq!(page.status, STATUS_OK);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_shipped_module_settings_refuse_every_login_route_without_a_session() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let arguments = environment.arguments.clone();
    let loaded = load_module(Path::new(arguments.first().ok_or("no module file")?))?;
    for key in loaded.settings.keys() {
        assert!(!key.starts_with("oidc") && key != "webauthn" && key != "zitadel_login", "{key}");
    }
    assert!(fs::metadata(dir.path().join("accounts.json")).is_err());
    let running = start(arguments).await?;
    let login = send(
        running.address,
        "POST",
        "/auth/login",
        "{\"username\":\"admin\",\"password\":\"password-password\"}",
    )
    .await?;
    let passkey = send(running.address, "POST", "/auth/passkey/start", "{\"username\":\"admin\"}").await?;
    let oidc = send(running.address, "GET", "/auth/oidc/start", "").await?;
    assert_eq!(
        [login.status, passkey.status, oidc.status],
        REFUSED_STATUSES,
        "{} {} {}",
        login.body,
        passkey.body,
        oidc.body
    );
    for reply in [&login, &passkey, &oidc] {
        assert!(!reply.body.contains("\"token\""), "{}", reply.body);
    }
    let me = send(running.address, "GET", "/auth/me", "").await?;
    assert_eq!(me.status, STATUS_UNAUTHORIZED);
    stop(running).await
}


#[tokio::test]
async fn a_start_with_the_wrong_arguments_or_files_fails_before_serving() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let arguments = environment.arguments.clone();
    let module = arguments.first().ok_or("no module")?.clone();
    let enrol = arguments.get(1).ok_or("no enrol file")?.clone();
    assert!(matches!(start_refused(&[]).await?, Err(ServeError::Usage)));
    assert!(matches!(start_refused(std::slice::from_ref(&module)).await?, Err(ServeError::Usage)));
    let missing = dir.path().join("none.yaml").display().to_string();
    assert!(matches!(
        start_refused(&[missing.clone(), enrol.clone()]).await?,
        Err(ServeError::Settings(_))
    ));
    assert!(matches!(start_refused(&[module.clone(), missing]).await?, Err(ServeError::Settings(_))));
    fs::write(&enrol, SHIPPED.replace("280000000000000002", "280000000000000001"))?;
    let refused = start_refused(&[module, enrol]).await?;
    assert!(matches!(refused, Err(ServeError::Settings(_))));
    assert!(refused
        .err()
        .map(|error| error.to_string())
        .is_some_and(|text| text.contains("share one organisation")));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_module_file_that_core_api_refuses_is_a_server_error() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let arguments = environment.arguments.clone();
    let module = arguments.first().ok_or("no module")?;
    fs::remove_file(dir.path().join("compromised.txt"))?;
    let result = start_refused(&arguments).await?;
    assert!(matches!(result, Err(ServeError::Server(_))), "{module}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_resolved_stop_wait_stops_the_server_and_a_failed_one_does_not() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let running = start(environment.arguments.clone()).await?;
    let failed: InterruptWait = Box::pin(async { Err(std::io::Error::other("no signals")) });
    stop_on(running.listener.clone(), failed).await;
    assert_eq!(send(running.address, "GET", PAGE_PATH, "").await?.status, STATUS_OK);
    let resolved: InterruptWait = Box::pin(async { Ok(()) });
    stop_on(running.listener.clone(), resolved).await;
    tokio::time::timeout(HANG_GUARD, running.task).await???;
    Ok(())
}


#[tokio::test]
async fn the_signal_wait_resolves_on_sigterm_or_sigint_and_fails_when_a_registration_failed() -> Result<(), Box<dyn Error>> {
    let failed = wait_for_signals(Err(std::io::Error::other("no registration")));
    assert!(failed.await.is_err());
    for name in ["-TERM", "-INT"] {
        let waiting = interrupt_wait();
        let status = Command::new("kill").arg(name).arg(std::process::id().to_string()).status()?;
        assert!(status.success());
        tokio::time::timeout(HANG_GUARD, waiting).await??;
    }
    Ok(())
}


#[test]
fn the_exit_code_is_zero_after_a_clean_stop_and_one_with_a_line_for_an_error() -> Result<(), Box<dyn Error>> {
    let mut clean = Vec::new();
    assert_eq!(finish_code(Ok(()), &mut clean)?, 0);
    assert!(clean.is_empty());
    let mut failed = Vec::new();
    assert_eq!(finish_code(Err(ServeError::Usage), &mut failed)?, 1);
    assert!(String::from_utf8(failed)?.starts_with("usage: ostyr-passkey-enrol"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_migrates_its_namespace_before_it_serves() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let mut environment = env(dir.path()).await?;
    let running = start(environment.arguments.clone()).await?;
    let statements = crate::support::drain(&mut environment.fake.statements);
    assert!(crate::support::count_of(&statements, "'passkey_enrol'") > 0, "{statements:?}");
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_migration_or_a_bad_ca_file_or_a_failing_builder_fails_the_start() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let failing: Handler = Arc::new(|sql| {
        if sql.contains("passkey_enrolment_codes") {
            PgReply::Error("XX000")
        } else {
            PgReply::Done
        }
    });
    let environment = env_with(dir.path(), failing).await?;
    assert!(matches!(start_refused(&environment.arguments).await?, Err(ServeError::Pg(_))));
    let other = tempdir()?;
    let healthy = env(other.path()).await?;
    fs::remove_file(other.path().join("zitadel-ca.pem"))?;
    assert!(matches!(start_refused(&healthy.arguments).await?, Err(ServeError::Server(_))));
    let refused = serve_with(&healthy.arguments, new_listener(), None, |_settings| Err(ServeError::Usage), None).await;
    assert!(matches!(refused, Err(ServeError::Usage)));
    Ok(())
}


pub fn reload_lines(audit: &Path, file_name: &str) -> Vec<String> {
    fs::read_to_string(audit)
        .unwrap_or_else(|error| error.to_string())
        .lines()
        .filter(|line| line.contains(file_name) && line.contains("config.reload"))
        .map(str::to_owned)
        .collect()
}


pub async fn applied_records(audit: &Path, file_name: &str, wanted: usize) -> Result<Vec<String>, Box<dyn Error>> {
    let mut lines = reload_lines(audit, file_name);
    let mut attempts = 0;
    while lines.len() < wanted && attempts < RELOAD_POLLS {
        tokio::time::sleep(RELOAD_POLL).await;
        lines = reload_lines(audit, file_name);
        attempts += 1;
    }
    Ok(lines)
}


pub fn applied_with(audit: &Path, file_name: &str, marker: &str) -> Vec<String> {
    reload_lines(audit, file_name)
        .into_iter()
        .filter(|line| line.contains(APPLIED) && line.contains(marker))
        .collect()
}


pub async fn applied_marked(audit: &Path, file_name: &str, marker: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let mut lines = applied_with(audit, file_name, marker);
    let mut attempts = 0;
    while lines.is_empty() && attempts < RELOAD_POLLS {
        tokio::time::sleep(RELOAD_POLL).await;
        lines = applied_with(audit, file_name, marker);
        attempts += 1;
    }
    Ok(lines)
}


#[tokio::test(flavor = "multi_thread")]
async fn both_settings_files_reload_while_the_service_runs() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let running = start(environment.arguments.clone()).await?;
    let audit = dir.path().join("audit.log");
    let enrol = dir.path().join("enrol.yaml");
    let pg = dir.path().join("pg.yaml");
    fs::write(&enrol, fs::read_to_string(&enrol)?.replace("rp_name: Ostyr", "rp_name: Live"))?;
    fs::write(&pg, fs::read_to_string(&pg)?.replace("database: ostyr", "database: other"))?;
    let enrol_records = applied_records(&audit, "enrol.yaml", 1).await?;
    let pg_records = applied_records(&audit, "pg.yaml", 1).await?;
    assert!(
        enrol_records.iter().chain(pg_records.iter()).all(|line| line.contains(APPLIED)),
        "{enrol_records:?} {pg_records:?}"
    );
    assert!(enrol_records.iter().any(|line| line.contains("Live")), "{enrol_records:?}");
    assert!(pg_records.iter().any(|line| line.contains("other")), "{pg_records:?}");
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_the_loader_refuses_is_not_recorded_as_applied() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let running = start(environment.arguments.clone()).await?;
    let audit = dir.path().join("audit.log");
    let enrol = dir.path().join("enrol.yaml");
    fs::write(&enrol, fs::read_to_string(&enrol)?.replace("rp_name: Ostyr", "rp_nme: Ostyr"))?;
    let records = applied_records(&audit, "enrol.yaml", 1).await?;
    assert!(records.iter().all(|line| !line.contains(APPLIED)), "{records:?}");
    stop(running).await
}


pub fn edit_both_once(dir: &Path, fired: Arc<AtomicBool>) -> Handler {
    let enrol = dir.join("enrol.yaml");
    let pg = dir.join("pg.yaml");
    Arc::new(move |sql| {
        if sql.contains("passkey_enrolment_codes") && !fired.swap(true, Ordering::SeqCst) {
            let edited = fs::read_to_string(&enrol)
                .and_then(|text| fs::write(&enrol, text.replace("rp_name: Ostyr", "rp_name: Early")))
                .and_then(|()| fs::read_to_string(&pg))
                .and_then(|text| fs::write(&pg, text.replace("database: ostyr", "database: early")));
            assert!(edited.is_ok(), "{edited:?}");
        }
        PgReply::Done
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn an_edit_made_between_the_engines_opening_and_the_audit_log_opening_is_applied() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let fired = Arc::new(AtomicBool::new(false));
    let environment = env_with(dir.path(), edit_both_once(dir.path(), Arc::clone(&fired))).await?;
    let running = start(environment.arguments.clone()).await?;
    assert!(fired.load(Ordering::SeqCst));
    let audit = dir.path().join("audit.log");
    let enrol_records = applied_records(&audit, "enrol.yaml", 1).await?;
    let pg_records = applied_records(&audit, "pg.yaml", 1).await?;
    assert!(
        enrol_records.iter().any(|line| line.contains(APPLIED) && line.contains("Early")),
        "{enrol_records:?}"
    );
    assert!(
        pg_records.iter().any(|line| line.contains(APPLIED) && line.contains("early")),
        "{pg_records:?}"
    );
    stop(running).await
}


const FIRST_SIGN_IN: &str = "https://ostyr.example.test:9443/login";


const SECOND_SIGN_IN: &str = "https://ostyr.example.test:10443/login";


fn page_with(url: &str) -> String {
    PAGE_HTML.replace("<main>", &format!("<main data-sign-in=\"{url}\">"))
}


#[test]
fn the_page_holds_the_sign_in_address_in_one_attribute_and_nothing_else_changes() -> Result<(), Box<dyn Error>> {
    assert_eq!(PAGE_HTML.matches("<main>").count(), 1);
    assert!(!PAGE_HTML.contains("data-sign-in"));
    let without = parse_enrol_settings(SHIPPED, "enrol.yaml")?;
    assert_eq!(page_html(&without), PAGE_HTML);
    let settings = parse_enrol_settings(&with_sign_in(FIRST_SIGN_IN), "enrol.yaml")?;
    let page = page_html(&settings);
    assert_eq!(page, page_with(FIRST_SIGN_IN));
    assert_eq!(page.matches("data-sign-in").count(), 1);
    assert_eq!(page.replace(&format!(" data-sign-in=\"{FIRST_SIGN_IN}\""), ""), PAGE_HTML);
    Ok(())
}


/// Two edits, as `reload_enrol` of the finish tests: the record of the second proves that the swap of the first is complete.
async fn edit_sign_in(dir: &Path, url: &str) -> Result<(), Box<dyn Error>> {
    let enrol = dir.join("enrol.yaml");
    let next = dir.join("enrol.next");
    let audit = dir.join("audit.log");
    for name in ["Marked", "Settled"] {
        let text = fs::read_to_string(&enrol)?;
        let kept: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with("sign_in_url:") && !line.starts_with("rp_name:"))
            .collect();
        let before = reload_lines(&audit, "enrol.yaml").len();
        fs::write(&next, format!("rp_name: {name}\nsign_in_url: {url}\n{}\n", kept.join("\n")))?;
        fs::rename(&next, &enrol)?;
        let records = applied_records(&audit, "enrol.yaml", before + 1).await?;
        assert!(records.len() > before && records.iter().all(|line| line.contains(APPLIED)), "{records:?}");
    }
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_changes_the_sign_in_address_of_the_served_page_and_no_header() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let running = start(environment.arguments.clone()).await?;
    let before = send(running.address, "GET", PAGE_PATH, "").await?;
    assert_eq!(before.body, PAGE_HTML);
    for url in [FIRST_SIGN_IN, SECOND_SIGN_IN] {
        edit_sign_in(dir.path(), url).await?;
        let page = send(running.address, "GET", PAGE_PATH, "").await?;
        assert_eq!(page.status, STATUS_OK);
        assert_eq!(page.body, page_with(url));
        assert_eq!(header(&page, "content-type"), vec!["text/html; charset=utf-8"]);
        assert_r8(&page, true);
        assert_eq!(page.headers.keys().collect::<Vec<_>>(), before.headers.keys().collect::<Vec<_>>());
    }
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn nothing_a_request_carries_reaches_the_page() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let environment = env(dir.path()).await?;
    let running = start(environment.arguments.clone()).await?;
    let extra = "Accept-Language: fr<marker>\r\nX-Forwarded-Host: marker.test\r\nReferer: https://marker.test/\r\nCookie: lang=marker\r\n";
    let page = send_with(running.address, ("GET", "/enrol?lang=marker&next=https://marker.test"), extra, "").await?;
    assert_eq!(page.status, STATUS_OK);
    assert_eq!(page.body, PAGE_HTML);
    assert!(!format!("{:?}", page.headers).contains("marker"), "{:?}", page.headers);
    stop(running).await
}
