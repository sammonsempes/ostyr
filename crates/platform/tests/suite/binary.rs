use crate::commands_sensitive::{keys_file_text, sensitive_lines, FULL};
use crate::commands_site::commands_lines;
use crate::events::write_settings;
use crate::fixture::{PAGE_TEXT, WEIGHTS_TEXT};
use crate::types::{TestError, TestResult};
use axum::Router;
use core_api::server::{listening_address, new_listener, run_loaded};
use core_api::types::AccessTable;
use core_config::load::load_module;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use platform::events::SETTING_EVENTS_SETTINGS;
use platform::serve::{announce, stop_on};
use rcgen::SanType;
use serde_json::Value;
use std::fs;
use std::future::ready;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{spawn, JoinHandle};
use std::time::Duration;
use tempfile::tempdir;


pub const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-platform");


const OWNER_ONLY: u32 = 0o600;


const KEY_BYTES: usize = 32;


const KEY_FILL: u8 = 5;


pub const CLOSED_PORT: u16 = 1;


const PG_PASSWORD: &str = "p";


pub const SERVING_MARKER: &str = "\"serving\"";


const READ_REQUEST: &str = "GET /alerts HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";


const START_ONLY: [&str; 1] = ["modules"];


const MIGRATION_TABLE: &str = "CREATE TABLE IF NOT EXISTS public.schema_migrations";


fn private_file(path: &Path, bytes: &[u8]) -> Result<(), TestError> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


pub fn write_site(dir: &Path, port: u16, ca_pem: &str, modules: &str, extra: &str) -> Result<PathBuf, TestError> {
    private_file(&dir.join("store.key"), &[KEY_FILL; KEY_BYTES])?;
    private_file(&dir.join("pg.pass"), PG_PASSWORD.as_bytes())?;
    fs::write(dir.join("compromised.txt"), "passwordpassword\n")?;
    fs::write(dir.join("ca.pem"), ca_pem)?;
    fs::write(dir.join("weights.yaml"), WEIGHTS_TEXT)?;
    fs::write(dir.join("page.yaml"), PAGE_TEXT)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    let module_file = dir.join("platform.yaml");
    fs::write(
        &module_file,
        format!(
            "name: platform\nversion: \"1\"\ntenant: acme\nlisten: \"127.0.0.1:0\"\nsettings:\n  modules: \"{modules}\"\n  pg_settings: {}\n  accounts_store: {}\n  \
             audit_log: {}\n  key_file: {}\n  compromised_list: {}\n{extra}",
            dir.join("pg.yaml").display(),
            dir.join("accounts.json").display(),
            dir.join("audit.log").display(),
            dir.join("store.key").display(),
            dir.join("compromised.txt").display(),
        ),
    )?;
    Ok(module_file)
}


fn weights_line(dir: &Path) -> String {
    format!("  risk.weights_file: {}\n", dir.join("weights.yaml").display())
}


fn page_line(dir: &Path) -> String {
    format!("  status.page_file: {}\n", dir.join("page.yaml").display())
}


const CURL_SECONDS: &str = "20";


const SECOND_LINE: usize = 1;


const THIRD_LINE: usize = 2;


const DIGEST: &str = "abababababababababababababababababababababababababababababababab";


pub fn traces_lines(dir: &Path, with_tls: bool) -> Result<String, TestError> {
    fs::write(
        dir.join("traces.yaml"),
        format!(
            "url: http://127.0.0.1:1\nuser: ostyr\npassword_file: {}\ndatabase: ostyr\ntable: trace_spans\n",
            dir.join("pg.pass").display()
        ),
    )?;
    fs::write(dir.join("sampling.yaml"), "default_ratio: 1.0\n")?;
    fs::write(
        dir.join("senders.yaml"),
        format!("senders:\n  - name: collector\n    token_sha256: {DIGEST}\n"),
    )?;
    let tls = if with_tls {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        fs::write(dir.join("server.pem"), pair.cert.pem())?;
        private_file(&dir.join("server.key"), pair.signing_key.serialize_pem().as_bytes())?;
        format!(
            "  tls_certificate: {}\n  tls_key: {}\n",
            dir.join("server.pem").display(),
            dir.join("server.key").display()
        )
    } else {
        String::new()
    };
    Ok(format!(
        "  traces.settings_file: {}\n  traces.sampling_file: {}\n  otlp.senders_file: {}\n{tls}",
        dir.join("traces.yaml").display(),
        dir.join("sampling.yaml").display(),
        dir.join("senders.yaml").display()
    ))
}


fn handshake(address: SocketAddr, certificate: &Path) -> Result<String, TestError> {
    let host = format!("localhost:{}:{}", address.port(), address.ip());
    let url = format!("https://localhost:{}/health", address.port());
    let output = Command::new("curl")
        .args(["--silent", "--max-time", CURL_SECONDS, "--cacert"])
        .arg(certificate)
        .args([
            "--resolve",
            &host,
            "--output",
            "/dev/null",
            "--write-out",
            "%{ssl_verify_result} %{http_code}",
            &url,
        ])
        .output()?;
    Ok(String::from_utf8(output.stdout)?)
}


pub fn serve_tls_then_interrupt(module_file: &Path) -> TestResult {
    let mut child = Command::new(PROGRAM)
        .arg(module_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut reader = BufReader::new(child.stdout.take().ok_or("no stdout")?);
    let address = address_of(&mut reader)?;
    assert!(TcpStream::connect(address).is_ok());
    let certificate = module_file.parent().ok_or("no directory")?.join("server.pem");
    let handshaken = handshake(address, &certificate);
    interrupt(&child)?;
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    assert!(child.wait()?.success(), "{rest}");
    assert_eq!(handshaken?, "0 200");
    Ok(())
}


pub fn serve_then(module_file: &Path, act: &dyn Fn(SocketAddr) -> TestResult) -> TestResult {
    let mut running = guarded_start(module_file)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    let address = address_of(&mut reader)?;
    act(address)
}


pub fn post_status(address: SocketAddr, certificate: &Path, path: &str, token: &str, body: &Path) -> Result<String, TestError> {
    let host = format!("localhost:{}:{}", address.port(), address.ip());
    let url = format!("https://localhost:{}{path}", address.port());
    let output = Command::new("curl")
        .args(["--silent", "--max-time", CURL_SECONDS, "--cacert"])
        .arg(certificate)
        .args(["--resolve", &host, "--output", "/dev/null", "--write-out", "%{http_code}"])
        .args(["--header", "content-type: message/rfc822", "--header"])
        .arg(format!("authorization: Bearer {token}"))
        .arg("--data-binary")
        .arg(format!("@{}", body.display()))
        .arg(&url)
        .output()?;
    Ok(String::from_utf8(output.stdout)?)
}


pub fn run_to_end(arguments: &[&Path]) -> Result<Output, TestError> {
    Ok(Command::new(PROGRAM).args(arguments).stdin(Stdio::null()).output()?)
}


pub fn refused_with(output: &Output, marker: &str) -> Result<(), TestError> {
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!output.status.success(), "{text}");
    assert!(text.contains(marker), "{text}");
    Ok(())
}


pub fn serving_address(line: &str) -> Result<Option<SocketAddr>, TestError> {
    if line.contains(SERVING_MARKER) {
        let json: Value = serde_json::from_str(line)?;
        Ok(Some(json.get("address").and_then(Value::as_str).ok_or("no address")?.parse()?))
    } else {
        Ok(None)
    }
}


pub fn address_of(reader: &mut BufReader<ChildStdout>) -> Result<SocketAddr, TestError> {
    reader
        .by_ref()
        .lines()
        .map(|line| serving_address(&line?))
        .find_map(Result::transpose)
        .ok_or("the child ended before it served")?
}


pub fn status_line(address: SocketAddr) -> Result<String, TestError> {
    let mut stream = TcpStream::connect(address)?;
    stream.write_all(READ_REQUEST.as_bytes())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    Ok(reply.lines().next().ok_or("empty reply")?.to_owned())
}


fn catches_interrupt(pid: u32) -> Result<bool, TestError> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let caught = status.lines().find_map(|line| line.strip_prefix("SigCgt:")).ok_or("no SigCgt line")?;
    Ok(u64::from_str_radix(caught.trim(), HEXADECIMAL)? & SIGINT_BIT != 0)
}


/// A served request does not prove that the task that listens for the signal has run: its handler in the kernel does.
fn wait_for_handler(child: &Child) -> TestResult {
    (0..HANDLER_ATTEMPTS)
        .find_map(|_attempt| match catches_interrupt(child.id()) {
            Ok(true) => Some(Ok(())),
            Ok(false) => {
                std::thread::sleep(HANDLER_PAUSE);
                None
            }
            Err(error) => Some(Err(error)),
        })
        .ok_or("the child never caught the interrupt")?
}


fn signal(child: &Child, name: &str) -> TestResult {
    let status = Command::new("kill").arg(name).arg(child.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


pub fn interrupt(child: &Child) -> TestResult {
    wait_for_handler(child)?;
    signal(child, "-INT")
}


pub fn serve_then_interrupt(module_file: &Path) -> TestResult {
    act_then_interrupt(module_file, &|address| {
        let status = status_line(address)?;
        assert!(status.contains("401"), "{status}");
        Ok(())
    })
}


/// Runs `act` against the served address, then ends the child with SIGINT so its coverage profile is written.
pub fn act_then_interrupt(module_file: &Path, act: &dyn Fn(SocketAddr) -> TestResult) -> TestResult {
    act_then_end(module_file, act, interrupt).map(|_log| ())
}


/// One served request, then SIGTERM at once: what the child logged from there to its exit.
pub fn serve_then_terminate(module_file: &Path) -> Result<String, TestError> {
    act_then_end(
        module_file,
        &|address| {
            assert!(status_line(address)?.contains("401"));
            Ok(())
        },
        |child| signal(child, "-TERM"),
    )
}


fn act_then_end(module_file: &Path, act: &dyn Fn(SocketAddr) -> TestResult, end: fn(&Child) -> TestResult) -> Result<String, TestError> {
    let mut reaped = Reaped(
        Command::new(PROGRAM)
            .arg(module_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let mut reader = BufReader::new(reaped.0.stdout.take().ok_or("no stdout")?);
    let address = address_of(&mut reader)?;
    act(address)?;
    end(&reaped.0)?;
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    let exit = reaped.0.wait()?;
    assert!(exit.success(), "{rest}");
    Ok(rest)
}


/// Kills and reaps its child when the test ends early, so a failed assertion leaves no process behind.
struct Reaped(Child);


impl Drop for Reaped {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::debug!(%error, "the child had already ended");
        }
        if let Err(error) = self.0.wait() {
            tracing::debug!(%error, "the child could not be reaped");
        }
    }
}


pub async fn fake_with(handler: Handler) -> Result<(Fake, String), TestError> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    Ok((fake, pki.ca_pem))
}


pub fn accepting() -> Handler {
    Arc::new(|_| Reply::Done)
}


#[test]
fn a_missing_argument_prints_the_usage_and_fails() -> TestResult {
    let output = run_to_end(&[])?;
    refused_with(&output, "usage: ostyr-platform <module.yaml>")
}


#[test]
fn an_unreadable_module_file_is_a_named_error() -> TestResult {
    let dir = tempdir()?;
    let missing = dir.path().join("absent.yaml");
    let output = run_to_end(&[&missing])?;
    refused_with(&output, "absent.yaml")
}


#[test]
fn an_invalid_module_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let module_file = dir.path().join("platform.yaml");
    fs::write(&module_file, "name: [\n")?;
    refused_with(&run_to_end(&[&module_file])?, "platform.yaml")
}


#[test]
fn an_unknown_module_is_refused_before_any_connection() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts,bogus", "")?;
    refused_with(&run_to_end(&[&module_file])?, "module")
}


#[test]
fn risk_without_a_weights_file_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts,risk", "")?;
    refused_with(&run_to_end(&[&module_file])?, "risk.weights_file")
}


#[test]
fn status_without_a_page_file_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts,status", "")?;
    refused_with(&run_to_end(&[&module_file])?, "page_file")
}


#[test]
fn a_page_of_another_tenant_is_refused() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts,status", &page_line(dir.path()))?;
    fs::write(dir.path().join("page.yaml"), PAGE_TEXT.replace("tenant: acme", "tenant: other"))?;
    refused_with(&run_to_end(&[&module_file])?, "tenant")
}


#[test]
fn a_missing_pg_settings_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts", "")?;
    fs::remove_file(dir.path().join("pg.yaml"))?;
    refused_with(&run_to_end(&[&module_file])?, "pg.yaml")
}


#[test]
fn an_invalid_weights_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts,risk", &weights_line(dir.path()))?;
    fs::write(dir.path().join("weights.yaml"), "severity_points: nope\n")?;
    refused_with(&run_to_end(&[&module_file])?, "weights.yaml")
}


#[test]
fn a_database_that_refuses_the_connection_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts", "")?;
    let output = run_to_end(&[&module_file])?;
    assert!(!output.status.success());
    assert!(!output.stderr.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_migration_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(Arc::new(|sql| {
        if sql.contains(MIGRATION_TABLE) {
            Reply::Error("XX000")
        } else {
            Reply::Done
        }
    }))
    .await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts", "")?;
    let status = tokio::task::block_in_place(|| -> Result<_, TestError> { Ok(guarded_start(&module_file)?.child.wait()?) })?;
    assert_eq!(status.code(), Some(1));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_key_file_that_is_missing_fails_after_the_migrations() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts", "")?;
    fs::remove_file(dir.path().join("store.key"))?;
    let output = tokio::task::block_in_place(|| run_to_end(&[&module_file]))?;
    refused_with(&output, "key file rejected")
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_a_request_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,cases", "")?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_risk_and_status_with_their_files() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = format!("{}{}", weights_line(dir.path()), page_line(dir.path()));
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,risk,status", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


#[tokio::test]
async fn announce_waits_for_the_server_and_stop_on_stops_it_only_on_a_signal() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts", "")?;
    let loaded = load_module(&module_file)?;
    let listener = new_listener();
    let running = listener.clone();
    let file = module_file.clone();
    let parts = (Router::new(), AccessTable::new(), vec![]);
    let task = tokio::spawn(async move { run_loaded(&file, loaded, parts, &START_ONLY, running, None, Vec::new()).await });
    announce(listener.clone()).await;
    stop_on(listener.clone(), Box::pin(ready(Err(io::Error::other("no signal")))), None).await;
    assert!(listening_address(&listener).await.is_some());
    stop_on(listener.clone(), Box::pin(ready(Ok(()))), None).await;
    assert!(task.await?.is_ok());
    Ok(())
}


#[test]
fn an_unreadable_page_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "alerts,status", &page_line(dir.path()))?;
    fs::remove_file(dir.path().join("page.yaml"))?;
    refused_with(&run_to_end(&[&module_file])?, "cannot be read")
}


#[tokio::test(flavor = "multi_thread")]
async fn a_module_file_without_a_tenant_serves_the_default_tenant() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,risk", &weights_line(dir.path()))?;
    let text = fs::read_to_string(&module_file)?;
    fs::write(&module_file, text.replace("tenant: acme\n", ""))?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


#[test]
fn traces_without_each_of_its_keys_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "traces", "")?;
    refused_with(&run_to_end(&[&module_file])?, "traces.settings_file")?;
    let full = traces_lines(dir.path(), true)?;
    let lines: Vec<&str> = full.lines().collect();
    for (kept, missing) in [(SECOND_LINE, "traces.sampling_file"), (THIRD_LINE, "otlp.senders_file")] {
        let extra: String = lines.iter().take(kept).map(|line| format!("{line}\n")).collect();
        let partial = write_site(dir.path(), CLOSED_PORT, "", "traces", &extra)?;
        refused_with(&run_to_end(&[&partial])?, missing)?;
    }
    Ok(())
}


#[test]
fn traces_without_tls_is_refused_even_on_loopback() -> TestResult {
    let dir = tempdir()?;
    let extra = traces_lines(dir.path(), false)?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "traces", &extra)?;
    refused_with(&run_to_end(&[&module_file])?, "tls_certificate")
}


#[test]
fn an_invalid_senders_file_fails_the_start_without_naming_a_digest() -> TestResult {
    let dir = tempdir()?;
    let extra = traces_lines(dir.path(), true)?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "traces", &extra)?;
    fs::write(
        dir.path().join("senders.yaml"),
        format!("senders:\n  - name: collector\n    token_sha256: {}\n", DIGEST.to_uppercase()),
    )?;
    let output = run_to_end(&[&module_file])?;
    refused_with(&output, "senders[0].token_sha256")?;
    assert!(!String::from_utf8(output.stderr)?.contains(&DIGEST.to_uppercase()));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_traces_over_tls_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = traces_lines(dir.path(), true)?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "traces", &extra)?;
    tokio::task::block_in_place(|| serve_tls_then_interrupt(&module_file))
}


pub fn metrics_otlp_lines(dir: &Path, with_tls: bool, with_settings: bool) -> Result<String, TestError> {
    fs::write(
        dir.join("metrics.yaml"),
        format!(
            "url: http://127.0.0.1:1\nuser: ostyr\npassword_file: {}\ndatabase: ostyr\ntable: metric_samples\n",
            dir.join("pg.pass").display()
        ),
    )?;
    fs::write(
        dir.join("senders.yaml"),
        format!("senders:\n  - name: collector\n    token_sha256: {DIGEST}\n"),
    )?;
    let tls = if with_tls {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        fs::write(dir.join("server.pem"), pair.cert.pem())?;
        private_file(&dir.join("server.key"), pair.signing_key.serialize_pem().as_bytes())?;
        format!(
            "  tls_certificate: {}\n  tls_key: {}\n",
            dir.join("server.pem").display(),
            dir.join("server.key").display()
        )
    } else {
        String::new()
    };
    let settings = if with_settings {
        format!("  metrics_otlp.settings_file: {}\n", dir.join("metrics.yaml").display())
    } else {
        String::new()
    };
    Ok(format!("{settings}  otlp.senders_file: {}\n{tls}", dir.join("senders.yaml").display()))
}


#[test]
fn metrics_otlp_without_its_settings_file_or_tls_is_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    let bare = write_site(dir.path(), CLOSED_PORT, "", "metrics_otlp", "")?;
    refused_with(&run_to_end(&[&bare])?, "metrics_otlp.settings_file")?;
    let no_settings = metrics_otlp_lines(dir.path(), true, false)?;
    let missing = write_site(dir.path(), CLOSED_PORT, "", "metrics_otlp", &no_settings)?;
    refused_with(&run_to_end(&[&missing])?, "metrics_otlp.settings_file")?;
    let no_tls = metrics_otlp_lines(dir.path(), false, true)?;
    let plain = write_site(dir.path(), CLOSED_PORT, "", "metrics_otlp", &no_tls)?;
    refused_with(&run_to_end(&[&plain])?, "tls_certificate")?;
    let no_senders = write_site(dir.path(), CLOSED_PORT, "", "metrics_otlp", "  metrics_otlp.settings_file: /etc/x\n")?;
    refused_with(&run_to_end(&[&no_senders])?, "otlp.senders_file")
}


#[test]
fn an_invalid_metrics_otlp_settings_file_fails_the_start_naming_the_file() -> TestResult {
    let dir = tempdir()?;
    let extra = metrics_otlp_lines(dir.path(), true, true)?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "metrics_otlp", &extra)?;
    fs::write(dir.path().join("metrics.yaml"), "url: x\n")?;
    refused_with(&run_to_end(&[&module_file])?, "metrics.yaml")
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_metrics_otlp_over_tls_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = metrics_otlp_lines(dir.path(), true, true)?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "metrics_otlp", &extra)?;
    tokio::task::block_in_place(|| serve_tls_then_interrupt(&module_file))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_commands_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = commands_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "commands", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_commands_with_the_release_and_policy_pairs_and_refuses_a_key_it_does_not_hold() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let reader = write_settings(dir.path(), CLOSED_PORT)?;
    let extra = format!(
        "{}{}  {SETTING_EVENTS_SETTINGS}: {}\n",
        commands_lines(dir.path())?,
        sensitive_lines(dir.path(), FULL)?,
        reader.display()
    );
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "commands, events", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))?;
    let all_keys = keys_file_text();
    let routine_only = all_keys.split("  - id: release-1").next().ok_or("no routine key")?.to_owned();
    fs::write(dir.path().join("routine-keys.yaml"), routine_only)?;
    refused_with(&run_to_end(&[&module_file])?, "commands.release_seed_file")
}


const SILENCE_TEXT: &str =
    "silences:\n  - name: work\n    matchers: [{ label: rule, kind: equal, value: web01 }]\n    author: alice\n    reason: planned\n    \
     starts_at: 2026-06-01T00:00:00Z\n    expires_at: 2026-06-02T00:00:00Z\n";


fn silences_line(dir: &Path, text: &str) -> Result<String, TestError> {
    fs::write(dir.join("acme-silences.yaml"), text)?;
    fs::write(
        dir.join("silences.yaml"),
        format!("tenants:\n  acme: {}\n", dir.join("acme-silences.yaml").display()),
    )?;
    Ok(format!("  oncall.silences_file: {}\n", dir.join("silences.yaml").display()))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_oncall_with_its_silence_files() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = silences_line(dir.path(), SILENCE_TEXT)?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,oncall", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


#[test]
fn commands_without_its_settings_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "commands", "")?;
    refused_with(&run_to_end(&[&module_file])?, "commands.nats_file")
}


#[test]
fn commands_with_an_unusable_key_refuses_the_start() -> TestResult {
    let dir = tempdir()?;
    let extra = commands_lines(dir.path())?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "commands", &extra)?;
    fs::write(dir.path().join("routine-keys.yaml"), "keys: []\n")?;
    refused_with(&run_to_end(&[&module_file])?, "commands.routine_seed_file")
}


#[test]
fn an_invalid_silence_file_fails_the_start_naming_the_file() -> TestResult {
    let dir = tempdir()?;
    let extra = silences_line(dir.path(), "silences: nope\n")?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "oncall", &extra)?;
    refused_with(&run_to_end(&[&module_file])?, "oncall-silences")
}


const LEGACY_MARKER: &str = "cmdb.mac_legacy count=3 tenant=acme";


const LEGACY_COUNT_SQL: &str = "count(*)::text FROM cmdb_identity_keys";


const HEXADECIMAL: u32 = 16;


/// Signal 2 in the mask of `/proc/<pid>/status`.
const SIGINT_BIT: u64 = 2;


const HANDLER_ATTEMPTS: usize = 6_000;


const HANDLER_PAUSE: Duration = Duration::from_millis(10);


const START_HANG_GUARD: Duration = Duration::from_secs(120);


pub struct Guarded {
    pub child: Child,
    disarm: Sender<()>,
    _guard: JoinHandle<()>,
}


impl Drop for Guarded {
    fn drop(&mut self) {
        if let Err(error) = self.disarm.send(()) {
            tracing::debug!(%error, "the hang guard had already ended");
        }
        if let Err(error) = self.child.kill() {
            tracing::debug!(%error, "the child had already ended");
        }
        if let Err(error) = self.child.wait() {
            tracing::debug!(%error, "the child could not be reaped");
        }
    }
}


pub fn guarded_start(module_file: &Path) -> Result<Guarded, TestError> {
    let child = Command::new(PROGRAM)
        .arg(module_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let (disarm, armed) = channel();
    let pid = child.id();
    let guard = spawn(move || {
        if armed.recv_timeout(START_HANG_GUARD) == Err(RecvTimeoutError::Timeout) {
            match Command::new("kill").arg("-KILL").arg(pid.to_string()).status() {
                Ok(status) => tracing::debug!(%status, "the hang guard killed a stuck platform"),
                Err(error) => tracing::debug!(%error, "the hang guard could not kill the platform"),
            }
        }
    });
    Ok(Guarded {
        child,
        disarm,
        _guard: guard,
    })
}


pub fn start_lines(module_file: &Path) -> Result<Vec<String>, TestError> {
    let mut running = guarded_start(module_file)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    let lines: Vec<String> = reader
        .by_ref()
        .lines()
        .take_while(|line| line.as_ref().map(|text| !text.contains(SERVING_MARKER)).unwrap_or(false))
        .collect::<Result<_, _>>()?;
    interrupt(&running.child)?;
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    running.child.wait()?;
    Ok(lines)
}


fn counting(rows: Reply) -> Handler {
    Arc::new(move |sql| if sql.contains(LEGACY_COUNT_SQL) { rows.clone() } else { Reply::Done })
}


fn events_line(dir: &Path) -> Result<String, TestError> {
    private_file(&dir.join("events.pass"), PG_PASSWORD.as_bytes())?;
    fs::write(
        dir.join("events-fetch.yaml"),
        format!(
            "url: http://127.0.0.1:1\nuser: events\npassword_file: {}\ndatabase: ostyr\ntimeout_ms: 15000\n",
            dir.join("events.pass").display()
        ),
    )?;
    Ok(format!("  events.settings_file: {}\n", dir.join("events-fetch.yaml").display()))
}


#[test]
fn events_without_its_settings_file_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "events", "")?;
    refused_with(&run_to_end(&[&module_file])?, "events.settings_file")
}


#[test]
fn an_invalid_events_settings_file_fails_the_start_naming_the_file() -> TestResult {
    let dir = tempdir()?;
    let extra = events_line(dir.path())?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "events", &extra)?;
    fs::write(dir.path().join("events-fetch.yaml"), "url: [\n")?;
    refused_with(&run_to_end(&[&module_file])?, "events-fetch.yaml")
}


#[tokio::test(flavor = "multi_thread")]
async fn the_start_logs_the_legacy_mac_count_when_cmdb_is_served() -> Result<(), TestError> {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(counting(Reply::Rows(vec![vec!["3".to_owned()]]))).await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,cmdb", "")?;
    let lines = tokio::task::block_in_place(|| start_lines(&module_file))?;
    assert!(lines.iter().any(|line| line.contains(LEGACY_MARKER)), "{lines:?}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_start_is_silent_on_a_zero_count_and_a_failed_count_does_not_stop_it() -> Result<(), TestError> {
    let dir = tempdir()?;
    let (zero, zero_ca) = fake_with(counting(Reply::Rows(vec![vec!["0".to_owned()]]))).await?;
    let zero_site = write_site(dir.path(), zero.port, &zero_ca, "cmdb", "")?;
    let zero_lines = tokio::task::block_in_place(|| start_lines(&zero_site))?;
    assert!(zero_lines.iter().all(|line| !line.contains("cmdb.mac_legacy")), "{zero_lines:?}");
    let (failing, failing_ca) = fake_with(counting(Reply::Error("42601"))).await?;
    let failing_site = write_site(dir.path(), failing.port, &failing_ca, "cmdb", "")?;
    let failing_lines = tokio::task::block_in_place(|| start_lines(&failing_site))?;
    assert!(
        failing_lines.iter().any(|line| line.contains("cmdb.mac_legacy count failed")),
        "{failing_lines:?}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_start_without_cmdb_never_counts() -> Result<(), TestError> {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(counting(Reply::Rows(vec![vec!["3".to_owned()]]))).await?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts", "")?;
    let lines = tokio::task::block_in_place(|| start_lines(&module_file))?;
    assert!(lines.iter().all(|line| !line.contains("cmdb.mac_legacy")), "{lines:?}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_events_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = events_line(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,events", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


const AUDIT_HANG_GUARD: Duration = Duration::from_secs(120);


pub const MAX_AUDIT_EVENTS: usize = 100_000;


fn audit_has(audit_log: &Path, marker: &str) -> Option<String> {
    fs::read_to_string(audit_log).ok().filter(|text| text.contains(marker))
}


pub fn audit_after(audit_log: &Path, marker: &str, guard: Duration, max_events: usize, act: &dyn Fn() -> TestResult) -> Result<String, TestError> {
    audit_after_hooked(audit_log, marker, guard, max_events, act, &|| (), &audit_has)
}


fn audit_after_hooked(
    audit_log: &Path,
    marker: &str,
    guard: Duration,
    max_events: usize,
    act: &dyn Fn() -> TestResult,
    after_first_read: &dyn Fn(),
    read: &dyn Fn(&Path, &str) -> Option<String>,
) -> Result<String, TestError> {
    let (sender, events) = channel();
    let mut watcher = notify::recommended_watcher(move |event| {
        if let Err(error) = sender.send(event) {
            tracing::debug!(%error, "the audit watch receiver had already ended");
        }
    })?;
    notify::Watcher::watch(&mut watcher, audit_log.parent().ok_or("no parent")?, notify::RecursiveMode::NonRecursive)?;
    act()?;
    let found = read(audit_log, marker).map(Ok).or_else(|| {
        after_first_read();
        (0..max_events).find_map(|_| match events.recv_timeout(guard) {
            Ok(Ok(event)) if event.kind.is_access() => None,
            Ok(_) => read(audit_log, marker).map(Ok),
            Err(error) => Some(Err(error.to_string())),
        })
    });
    match found {
        Some(Ok(text)) => Ok(text),
        Some(Err(error)) => Err(format!("the audit log never held {marker} ({error})").into()),
        None => Err(format!("more than {max_events} events and the audit log never held {marker}").into()),
    }
}


pub fn edit_then_reload(module_file: &Path, edit: &dyn Fn() -> TestResult, marker: &str) -> Result<String, TestError> {
    let mut running = guarded_start(module_file)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    address_of(&mut reader)?;
    let audit_log = module_file.parent().ok_or("no parent")?.join("audit.log");
    let pid = running.child.id().to_string();
    let act = || {
        edit()?;
        let status = Command::new("kill").arg("-HUP").arg(&pid).status()?;
        assert!(status.success());
        Ok(())
    };
    audit_after(&audit_log, marker, AUDIT_HANG_GUARD, MAX_AUDIT_EVENTS, &act)
}


fn metrics_line(dir: &Path) -> Result<String, TestError> {
    private_file(&dir.join("metrics.pass"), PG_PASSWORD.as_bytes())?;
    fs::write(
        dir.join("metrics-fetch.yaml"),
        format!(
            "url: http://127.0.0.1:1\nuser: metrics\npassword_file: {}\ntimeout_ms: 15000\n",
            dir.join("metrics.pass").display()
        ),
    )?;
    Ok(format!("  metrics.fetch_settings: {}\n", dir.join("metrics-fetch.yaml").display()))
}


pub fn edit_then_watch(module_file: &Path, edit: &dyn Fn() -> TestResult, marker: &str) -> Result<String, TestError> {
    let mut running = guarded_start(module_file)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    address_of(&mut reader)?;
    let audit_log = module_file.parent().ok_or("no parent")?.join("audit.log");
    audit_after(&audit_log, marker, AUDIT_HANG_GUARD, MAX_AUDIT_EVENTS, edit)
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_metrics_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = metrics_line(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,metrics", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


#[test]
fn metrics_without_its_settings_file_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "metrics", "")?;
    refused_with(&run_to_end(&[&module_file])?, "metrics.fetch_settings")
}


#[test]
fn an_invalid_metrics_settings_file_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let extra = metrics_line(dir.path())?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "metrics", &extra)?;
    fs::write(dir.path().join("metrics-fetch.yaml"), "url: [\n")?;
    refused_with(&run_to_end(&[&module_file])?, "metrics.fetch_settings")
}


#[tokio::test(flavor = "multi_thread")]
async fn a_live_tenant_change_is_refused_when_only_metrics_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = metrics_line(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "metrics", &extra)?;
    let edit = || {
        Ok(fs::write(
            &module_file,
            fs::read_to_string(&module_file)?.replace("tenant: acme", "tenant: other"),
        )?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "read at start only"))?;
    assert!(audit.contains("denied") && audit.contains("tenant"), "{audit}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_edit_of_the_metrics_settings_file_is_applied_by_the_watch_and_by_sighup() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = metrics_line(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "metrics", &extra)?;
    let settings = dir.path().join("metrics-fetch.yaml");
    let watch_edit = || {
        Ok(fs::write(
            &settings,
            fs::read_to_string(&settings)?.replace("timeout_ms: 15000", "timeout_ms: 16000"),
        )?)
    };
    let watched = tokio::task::block_in_place(|| edit_then_watch(&module_file, &watch_edit, "16000"))?;
    assert!(
        watched.contains("config.reload") && watched.contains("success") && watched.contains("timeout_ms"),
        "{watched}"
    );
    let signal_edit = || {
        Ok(fs::write(
            &settings,
            fs::read_to_string(&settings)?.replace("timeout_ms: 16000", "timeout_ms: 17000"),
        )?)
    };
    let signalled = tokio::task::block_in_place(|| edit_then_reload(&module_file, &signal_edit, "17000"))?;
    assert!(signalled.contains("success"), "{signalled}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_live_tenant_change_is_refused_when_only_events_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = events_line(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "events", &extra)?;
    let edit = || {
        Ok(fs::write(
            &module_file,
            fs::read_to_string(&module_file)?.replace("tenant: acme", "tenant: other"),
        )?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "read at start only"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("denied") && audit.contains("tenant"),
        "{audit}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_edit_of_the_events_settings_file_is_reloaded_and_audited_live() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = events_line(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "events", &extra)?;
    let settings = dir.path().join("events-fetch.yaml");
    let edit = || {
        Ok(fs::write(
            &settings,
            fs::read_to_string(&settings)?.replace("timeout_ms: 15000", "timeout_ms: 16000"),
        )?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "16000"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("success") && audit.contains("timeout_ms"),
        "{audit}"
    );
    Ok(())
}


fn run_guarded(module_file: &Path) -> Result<Output, TestError> {
    let child = Command::new(PROGRAM)
        .arg(module_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (disarm, armed) = channel();
    let pid = child.id();
    let guard = spawn(move || {
        if armed.recv_timeout(START_HANG_GUARD) == Err(RecvTimeoutError::Timeout) {
            match Command::new("kill").arg("-KILL").arg(pid.to_string()).status() {
                Ok(status) => tracing::debug!(%status, "the hang guard killed a stuck platform"),
                Err(error) => tracing::debug!(%error, "the hang guard could not kill the platform"),
            }
        }
    });
    let output = child.wait_with_output()?;
    disarm.send(())?;
    guard.join().map_err(|_panic| "the hang guard panicked")?;
    Ok(output)
}


fn fetch_settings_line(dir: &Path, key: &str, name: &str) -> Result<String, TestError> {
    let password = dir.join(format!("{name}.pass"));
    let file = dir.join(format!("{name}.yaml"));
    fs::write(
        &file,
        format!(
            "url: http://127.0.0.1:1\nuser: reader\npassword_file: {}\ndatabase: ostyr\ntimeout_ms: 15000\n",
            password.display()
        ),
    )?;
    Ok(format!("  {key}: {}\n", file.display()))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_metrics_settings_file_with_a_missing_password_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = fetch_settings_line(dir.path(), "metrics.fetch_settings", "metrics")?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "metrics", &extra)?;
    let output = tokio::task::block_in_place(|| run_guarded(&module_file))?;
    refused_with(&output, "settings.metrics.fetch_settings is refused")
}


#[tokio::test(flavor = "multi_thread")]
async fn an_events_settings_file_with_a_missing_password_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = fetch_settings_line(dir.path(), "events.settings_file", "events")?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "events", &extra)?;
    let output = tokio::task::block_in_place(|| run_guarded(&module_file))?;
    refused_with(&output, "password file")
}


fn software_lines(dir: &Path) -> Result<String, TestError> {
    fs::write(dir.join("software-catalogue.yaml"), "entries: []\n")?;
    fs::write(dir.join("software-assignment.yaml"), "install: []\n")?;
    fs::create_dir_all(dir.join("software-inventory"))?;
    Ok(format!(
        "  software.catalogue_file: {}\n  software.assignment_file: {}\n  software.inventory_dir: {}\n",
        dir.join("software-catalogue.yaml").display(),
        dir.join("software-assignment.yaml").display(),
        dir.join("software-inventory").display()
    ))
}


#[test]
fn software_without_its_paths_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "software", "")?;
    refused_with(&run_to_end(&[&module_file])?, "software.catalogue_file")
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_software_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = software_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,software", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_live_tenant_change_is_refused_when_software_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = software_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "software", &extra)?;
    let edit = || {
        Ok(fs::write(
            &module_file,
            fs::read_to_string(&module_file)?.replace("tenant: acme", "tenant: other"),
        )?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "read at start only"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("denied") && audit.contains("tenant"),
        "{audit}"
    );
    Ok(())
}


fn intel_lines(dir: &Path) -> Result<String, TestError> {
    private_file(&dir.join("intel.pass"), b"secret\n")?;
    fs::write(
        dir.join("intel-reader.yaml"),
        format!(
            "url: http://127.0.0.1:1\nuser: reader_acme\npassword_file: {}\ndatabase: ostyr\ntable: iocs\n",
            dir.join("intel.pass").display()
        ),
    )?;
    fs::write(
        dir.join("intel-feeds.yaml"),
        format!(
            "feeds: []\nclickhouse:\n  url: http://127.0.0.1:1\n  user: loader_acme\n  password_file: {}\n  database: ostyr\n  table: iocs\n  dictionary: d\n  tenant: acme\n",
            dir.join("intel.pass").display()
        ),
    )?;
    Ok(format!(
        "  intel.reader_file: {}\n  intel.loader_feeds_file: {}\n",
        dir.join("intel-reader.yaml").display(),
        dir.join("intel-feeds.yaml").display()
    ))
}


#[test]
fn an_invalid_intel_reader_file_refuses_the_start_by_key() -> TestResult {
    let dir = tempdir()?;
    let extra = intel_lines(dir.path())?;
    fs::write(dir.path().join("intel-reader.yaml"), "unknown_key: 1\n")?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "intel", &extra)?;
    refused_with(&run_to_end(&[&module_file])?, "settings.intel.reader_file is invalid")
}


#[test]
fn intel_without_its_files_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "intel", "")?;
    refused_with(&run_to_end(&[&module_file])?, "intel.reader_file")
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_intel_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = intel_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,intel", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


fn cost_lines(dir: &Path) -> Result<String, TestError> {
    private_file(&dir.join("cost.pass"), b"secret\n")?;
    let text = |user: &str| {
        format!(
            "url: http://127.0.0.1:1\nuser: {user}\npassword_file: {}\ndatabase: ostyr\ntable: cloud_cost_daily\ntenant: acme\n",
            dir.join("cost.pass").display()
        )
    };
    fs::write(dir.join("cost-reader.yaml"), text("reader_acme"))?;
    fs::write(dir.join("cost-loader.yaml"), text("loader_acme"))?;
    Ok(format!(
        "  cost.reader_file: {}\n  cost.loader_file: {}\n",
        dir.join("cost-reader.yaml").display(),
        dir.join("cost-loader.yaml").display()
    ))
}


#[test]
fn an_invalid_cost_reader_file_refuses_the_start_by_key() -> TestResult {
    let dir = tempdir()?;
    let extra = cost_lines(dir.path())?;
    fs::write(dir.path().join("cost-reader.yaml"), "unknown_key: 1\n")?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "cost", &extra)?;
    refused_with(&run_to_end(&[&module_file])?, "settings.cost.reader_file is invalid")
}


#[test]
fn cost_without_its_files_names_the_key() -> TestResult {
    let dir = tempdir()?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "cost", "")?;
    refused_with(&run_to_end(&[&module_file])?, "cost.reader_file")
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_cost_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = cost_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,cost", &extra)?;
    tokio::task::block_in_place(|| serve_then_interrupt(&module_file))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_live_tenant_change_is_refused_when_cost_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = cost_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "cost", &extra)?;
    let edit = || {
        Ok(fs::write(
            &module_file,
            fs::read_to_string(&module_file)?.replace("tenant: acme", "tenant: other"),
        )?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "read at start only"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("denied") && audit.contains("tenant"),
        "{audit}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_live_change_of_a_cost_file_path_is_refused_and_audited() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = cost_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "cost", &extra)?;
    let edit = || {
        Ok(fs::write(
            &module_file,
            fs::read_to_string(&module_file)?.replace("cost-reader.yaml", "cost-loader.yaml"),
        )?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "read at start only"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("denied") && audit.contains("cost.reader_file"),
        "{audit}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_live_tenant_change_is_refused_when_intel_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = intel_lines(dir.path())?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "intel", &extra)?;
    let edit = || {
        Ok(fs::write(
            &module_file,
            fs::read_to_string(&module_file)?.replace("tenant: acme", "tenant: other"),
        )?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "read at start only"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("denied") && audit.contains("tenant"),
        "{audit}"
    );
    Ok(())
}


const SHORT_GUARD: Duration = Duration::from_millis(300);


const TEST_GUARD: Duration = Duration::from_secs(30);


#[test]
fn the_audit_wait_returns_when_the_act_appends_the_record() -> TestResult {
    let dir = tempdir()?;
    let audit_log = dir.path().join("audit.log");
    let act = || Ok(fs::write(&audit_log, "x 16000 y\n")?);
    assert!(audit_after(&audit_log, "16000", SHORT_GUARD, MAX_AUDIT_EVENTS, &act)?.contains("16000"));
    Ok(())
}


#[test]
fn the_audit_wait_returns_on_an_event_after_the_act_ended() -> TestResult {
    let dir = tempdir()?;
    let audit_log = dir.path().join("audit.log");
    let (release, released) = channel::<()>();
    let writer_log = audit_log.clone();
    let writer = spawn(move || released.recv_timeout(START_HANG_GUARD).map(|()| fs::write(writer_log, "late 17000\n")));
    let act = || Ok(());
    let hook_calls = AtomicUsize::new(0);
    let reads = AtomicUsize::new(0);
    let counted_read = |path: &Path, text: &str| {
        reads.fetch_add(1, Ordering::SeqCst);
        audit_has(path, text)
    };
    let after_first_read = || {
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        hook_calls.fetch_add(1, Ordering::SeqCst);
        if let Err(error) = release.send(()) {
            tracing::debug!(%error, "the writer had already ended");
        }
    };
    let held = audit_after_hooked(&audit_log, "17000", TEST_GUARD, MAX_AUDIT_EVENTS, &act, &after_first_read, &counted_read)?;
    writer.join().map_err(|_| "writer panicked")???;
    assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
    assert!(held.contains("17000"));
    Ok(())
}


#[test]
fn the_audit_wait_fails_with_the_named_error_when_the_marker_never_comes() -> TestResult {
    let dir = tempdir()?;
    let audit_log = dir.path().join("audit.log");
    let act = || Ok(fs::write(&audit_log, "other 15000\n")?);
    let error = audit_after(&audit_log, "16000", SHORT_GUARD, MAX_AUDIT_EVENTS, &act)
        .err()
        .ok_or("expected a failure")?;
    assert!(error.to_string().starts_with("the audit log never held 16000"), "{error}");
    Ok(())
}


#[test]
fn the_audit_wait_ignores_a_lookalike_marker() -> TestResult {
    let dir = tempdir()?;
    let audit_log = dir.path().join("audit.log");
    let act = || Ok(fs::write(&audit_log, "160\n")?);
    assert!(audit_after(&audit_log, "16000", SHORT_GUARD, MAX_AUDIT_EVENTS, &act).is_err());
    Ok(())
}


#[test]
fn the_audit_wait_propagates_a_failing_act() -> TestResult {
    let dir = tempdir()?;
    let audit_log = dir.path().join("audit.log");
    let act = || Err("act failed".into());
    assert_eq!(
        audit_after(&audit_log, "x", SHORT_GUARD, MAX_AUDIT_EVENTS, &act)
            .err()
            .ok_or("failure")?
            .to_string(),
        "act failed"
    );
    Ok(())
}


#[test]
fn the_audit_wait_names_an_exhausted_event_budget() -> TestResult {
    let dir = tempdir()?;
    let audit_log = dir.path().join("audit.log");
    let act = || Ok(());
    let error = audit_after(&audit_log, "16000", SHORT_GUARD, 0, &act).err().ok_or("expected a failure")?;
    assert_eq!(error.to_string(), "more than 0 events and the audit log never held 16000");
    Ok(())
}
