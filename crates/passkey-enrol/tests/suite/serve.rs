use crate::settings::SHIPPED;
use core_api::middleware::{PAGE_CSP, SECURITY_HEADERS};
use core_api::model::Requirement;
use core_api::server::{listening_address, new_listener, stop_listener};
use core_api::types::SharedListener;
use core_config::load::load_module;
use passkey_enrol::error::ServeError;
use passkey_enrol::serve::{
    enrol_access, finish_code, interrupt_wait, serve_enrol, stop_on, wait_for_signals, FINISH_PATH, PAGE_HTML, PAGE_PATH, PAGE_SCRIPT, SCRIPT_PATH,
    START_PATH, UNAVAILABLE_BODY,
};
use passkey_enrol::types::InterruptWait;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;


pub const SHIPPED_MODULE: &str = include_str!("../../examples/module.yaml");


pub const HANG_GUARD: Duration = Duration::from_secs(60);


const REFUSED_STATUSES: [u16; 3] = [STATUS_UNAUTHORIZED, STATUS_UNAVAILABLE, STATUS_UNAUTHORIZED];


const KEY_FILL: u8 = 5;


const STATUS_OK: u16 = 200;


const STATUS_UNAVAILABLE: u16 = 503;


const STATUS_UNAUTHORIZED: u16 = 401;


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


pub fn files_for(dir: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let enrol = dir.join("enrol.yaml");
    fs::write(&enrol, SHIPPED)?;
    Ok(vec![module_for(dir)?, enrol.display().to_string()])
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
    let listener = new_listener();
    let running = listener.clone();
    let task = tokio::spawn(async move { serve_enrol(&arguments, running, None).await });
    let address = tokio::time::timeout(HANG_GUARD, listening_address(&listener))
        .await?
        .ok_or("the server did not start")?;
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
    let mut stream = TcpStream::connect(address).await?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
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
    let running = start(files_for(dir.path())?).await?;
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
    for path in [START_PATH, FINISH_PATH] {
        let reply = send(running.address, "POST", path, "{}").await?;
        assert_eq!(reply.status, STATUS_UNAVAILABLE, "{path}");
        assert_eq!(reply.body, UNAVAILABLE_BODY);
        assert_eq!(header(&reply, "content-type"), vec!["application/json"]);
        assert_r8(&reply, false);
    }
    let other = send(running.address, "GET", "/enrol/other", "").await?;
    assert_eq!(other.status, STATUS_UNAUTHORIZED);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_shipped_module_settings_refuse_every_login_route_without_a_session() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let arguments = files_for(dir.path())?;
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
    let arguments = files_for(dir.path())?;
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
    let arguments = files_for(dir.path())?;
    let module = arguments.first().ok_or("no module")?;
    fs::remove_file(dir.path().join("compromised.txt"))?;
    let result = start_refused(&arguments).await?;
    assert!(matches!(result, Err(ServeError::Server(_))), "{module}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_resolved_stop_wait_stops_the_server_and_a_failed_one_does_not() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let running = start(files_for(dir.path())?).await?;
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
