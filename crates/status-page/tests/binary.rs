#![cfg(unix)]


#[path = "checks/stub.rs"]
mod stub;
#[path = "common/types.rs"]
mod types;


use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT8_OID, TEXT_OID};
use pg_fake::types::Handler;
use rcgen::SanType;
use status_page::error::StatusPageError;
use status_page::service::{pg_reader, run, run_service, runtime_with, start, stop_on, stop_signals, USAGE};
use status_page::store::{COUNTS_SQL, PUBLISHED_SQL, UPDATES_SQL};
use status_page::types::InterruptWait;
use std::fs;
use std::future::ready;
use std::io::{self, BufRead, BufReader, Read};
use std::net::TcpListener as StdListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use types::TestResult;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-status-page");


const OWNER_ONLY: u32 = 0o600;


const PG_PASSWORD: &str = "p";


const TEXT_ARRAY_OID: i32 = 1009;


const EXIT_POLLS: usize = 600;


const EXIT_POLL_PAUSE: Duration = Duration::from_millis(100);


const LISTENING_MARKER: &str = "address=";


const SECRET_ERROR_CODE: &str = "XX000";


const PAGE: &str = "id: main
tenant: acme
title: Acme status
components:
  - name: Website
    service: svc-web
";


const INCIDENT_TITLE: &str = "Checkout is down";


const STARTED: i64 = 1_700_000_000;


fn private_file(path: &Path, bytes: &[u8]) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn write_server_file(dir: &Path, port: Option<u16>, extra: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    fs::write(dir.join("page.yaml"), PAGE)?;
    fs::write(dir.join("settings.yaml"), "burst: 30\n")?;
    let pg_line = port.map_or_else(String::new, |_| format!("pg_file: {}\n", dir.join("pg.yaml").display()));
    let server_file = dir.join("server.yaml");
    fs::write(
        &server_file,
        format!(
            "page_file: {}\nsettings_file: {}\naudit_file: {}\nlisten_address: 127.0.0.1:0\n{pg_line}{extra}",
            dir.join("page.yaml").display(),
            dir.join("settings.yaml").display(),
            dir.join("audit.log").display(),
        ),
    )?;
    Ok(server_file)
}


fn write_pg(dir: &Path, port: u16, ca_pem: &str) -> TestResult {
    private_file(&dir.join("pg.pass"), PG_PASSWORD.as_bytes())?;
    fs::write(dir.join("ca.pem"), ca_pem)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    Ok(())
}


async fn fake_with(handler: Handler) -> Result<(Fake, String), Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    Ok((fake, pki.ca_pem))
}


fn text(value: &str) -> Option<Vec<u8>> {
    Some(value.as_bytes().to_vec())
}


fn serving_one_incident() -> Handler {
    Arc::new(|sql| {
        if sql == PUBLISHED_SQL {
            Reply::Typed {
                parameters: vec![TEXT_OID, INT8_OID, TEXT_ARRAY_OID],
                columns: vec![INT8_OID, TEXT_OID, TEXT_OID, INT8_OID, INT8_OID, INT8_OID],
                rows: vec![vec![
                    int8_cell(1),
                    text("svc-web"),
                    text(INCIDENT_TITLE),
                    int8_cell(STARTED),
                    None,
                    int8_cell(0),
                ]],
            }
        } else if sql == UPDATES_SQL {
            Reply::Typed {
                parameters: vec![TEXT_OID, INT8_OID, INT8_OID, INT8_OID, TEXT_ARRAY_OID],
                columns: vec![INT8_OID, INT8_OID, TEXT_OID],
                rows: Vec::new(),
            }
        } else if sql == COUNTS_SQL {
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_ARRAY_OID],
                columns: vec![INT8_OID, INT8_OID],
                rows: vec![vec![int8_cell(1), int8_cell(1)]],
            }
        } else {
            Reply::Done
        }
    })
}


fn failing_store() -> Handler {
    Arc::new(|_| Reply::Error(SECRET_ERROR_CODE))
}


fn run_to_end(arguments: &[&Path]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(PROGRAM).args(arguments).stdin(Stdio::null()).output()?)
}


fn refused_with(output: &Output, marker: &str) -> TestResult {
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!output.status.success(), "{text}");
    assert!(text.contains(marker), "{text}");
    Ok(())
}


fn spawn_service(server_file: &Path) -> Result<(Child, BufReader<ChildStderr>), Box<dyn std::error::Error>> {
    let mut child = Command::new(PROGRAM)
        .arg(server_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let reader = BufReader::new(child.stderr.take().ok_or("no stderr")?);
    Ok((child, reader))
}


fn listening_address(reader: &mut BufReader<ChildStderr>) -> Result<String, Box<dyn std::error::Error>> {
    let found = reader
        .by_ref()
        .lines()
        .find_map(|line| {
            line.map(|text| text.split(LISTENING_MARKER).nth(1).map(|rest| rest.trim().trim_matches('"').to_owned()))
                .transpose()
        })
        .ok_or("the child ended before it listened")??;
    Ok(found)
}


fn logged_line(reader: &mut BufReader<ChildStderr>, marker: &str) -> Result<String, Box<dyn std::error::Error>> {
    let found = reader
        .by_ref()
        .lines()
        .find_map(|line| line.map(|text| text.contains(marker).then_some(text)).transpose())
        .ok_or("the child ended before it logged the line")??;
    Ok(found)
}


fn signal(child: &Child, name: &str) -> TestResult {
    let status = Command::new("kill").arg(format!("-{name}")).arg(child.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


fn finish(mut child: Child, mut reader: BufReader<ChildStderr>) -> Result<String, Box<dyn std::error::Error>> {
    let waited = (0..EXIT_POLLS).find_map(|_| {
        let polled = child.try_wait().transpose();
        if polled.is_none() {
            thread::sleep(EXIT_POLL_PAUSE);
        }
        polled
    });
    let exit = match waited {
        Some(polled) => polled?,
        None => {
            child.kill()?;
            Err("the child did not exit after the signal")?
        }
    };
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    assert!(exit.success(), "{rest}");
    Ok(rest)
}


async fn get(address: &str, path: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .await?;
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await?;
    Ok(String::from_utf8(bytes)?)
}


fn stopped() -> InterruptWait {
    Box::pin(ready(Ok(())))
}


#[test]
fn a_missing_or_extra_argument_prints_the_usage_and_fails() -> TestResult {
    refused_with(&run_to_end(&[])?, USAGE)?;
    refused_with(&run_to_end(&[Path::new("a"), Path::new("b")])?, USAGE)
}


#[test]
fn an_unreadable_server_file_is_a_named_error() -> TestResult {
    let dir = tempdir()?;
    let missing = dir.path().join("absent.yaml");
    refused_with(&run_to_end(&[&missing])?, "absent.yaml")
}


#[test]
fn an_invalid_server_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let server_file = dir.path().join("server.yaml");
    fs::write(&server_file, "page_file: [\n")?;
    refused_with(&run_to_end(&[&server_file])?, "server.yaml")
}


#[test]
fn a_server_file_without_a_listen_address_is_refused() -> TestResult {
    let dir = tempdir()?;
    let server_file = write_server_file(dir.path(), None, "")?;
    let text = fs::read_to_string(&server_file)?.replace("listen_address: 127.0.0.1:0\n", "");
    fs::write(&server_file, text)?;
    refused_with(&run_to_end(&[&server_file])?, "server file: listen_address is required")
}


#[test]
fn a_server_file_without_an_audit_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let server_file = write_server_file(dir.path(), None, "")?;
    let text = fs::read_to_string(&server_file)?.replace(&format!("audit_file: {}\n", dir.path().join("audit.log").display()), "");
    fs::write(&server_file, text)?;
    refused_with(&run_to_end(&[&server_file])?, "audit_file")
}


#[test]
fn a_relative_audit_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let server_file = write_server_file(dir.path(), None, "")?;
    let text = fs::read_to_string(&server_file)?.replace(&format!("{}", dir.path().join("audit.log").display()), "audit.log");
    fs::write(&server_file, text)?;
    refused_with(&run_to_end(&[&server_file])?, "server file: audit_file must be an absolute path")
}


#[test]
fn an_address_already_in_use_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let holder = StdListener::bind("127.0.0.1:0")?;
    let server_file = write_server_file(dir.path(), None, "")?;
    let held = holder.local_addr()?.to_string();
    let text = fs::read_to_string(&server_file)?.replace("127.0.0.1:0", &held);
    fs::write(&server_file, text)?;
    refused_with(&run_to_end(&[&server_file])?, &format!("cannot listen on {held}"))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_the_sample_page_and_exits_zero_on_sigint() -> TestResult {
    let dir = tempdir()?;
    let server_file = write_server_file(dir.path(), None, "")?;
    let (child, mut reader) = spawn_service(&server_file)?;
    let address = tokio::task::block_in_place(|| listening_address(&mut reader))?;
    let answer = get(&address, "/status.json").await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    signal(&child, "INT")?;
    tokio::task::block_in_place(|| finish(child, reader))?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_a_stored_incident_and_exits_zero_on_sigterm() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(serving_one_incident()).await?;
    write_pg(dir.path(), fake.port, &ca_pem)?;
    let server_file = write_server_file(dir.path(), Some(fake.port), "")?;
    let (child, mut reader) = spawn_service(&server_file)?;
    let address = tokio::task::block_in_place(|| listening_address(&mut reader))?;
    let answer = page_with_incident(&address).await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    signal(&child, "TERM")?;
    tokio::task::block_in_place(|| finish(child, reader))?;
    Ok(())
}


async fn page_with_incident(address: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut answer = get(address, "/status.json").await?;
    let mut polls = 0;
    while !answer.contains(INCIDENT_TITLE) && polls < EXIT_POLLS {
        tokio::time::sleep(EXIT_POLL_PAUSE).await;
        answer = get(address, "/status.json").await?;
        polls += 1;
    }
    assert!(answer.contains(INCIDENT_TITLE), "{answer}");
    Ok(answer)
}


fn reload_lines(dir: &Path) -> usize {
    fs::read_to_string(dir.join("audit.log")).map_or(0, |text| text.lines().filter(|line| line.contains("config.reload")).count())
}


#[tokio::test(flavor = "multi_thread")]
async fn sighup_alone_reloads_the_settings_the_file_watch_cannot_see() -> TestResult {
    let dir = tempdir()?;
    let server_file = write_server_file(dir.path(), None, "")?;
    let real = dir.path().join("real");
    fs::create_dir(&real)?;
    fs::write(real.join("settings.yaml"), "burst: 30\n")?;
    fs::remove_file(dir.path().join("settings.yaml"))?;
    std::os::unix::fs::symlink(real.join("settings.yaml"), dir.path().join("settings.yaml"))?;
    let (child, mut reader) = spawn_service(&server_file)?;
    let address = tokio::task::block_in_place(|| listening_address(&mut reader))?;
    assert!(get(&address, "/status.json").await?.starts_with("HTTP/1.1 200"));
    assert_eq!(reload_lines(dir.path()), 0);
    fs::write(real.join("settings.yaml"), "burst: 31\n")?;
    signal(&child, "HUP")?;
    let mut polls = 0;
    while reload_lines(dir.path()) == 0 && polls < EXIT_POLLS {
        tokio::time::sleep(EXIT_POLL_PAUSE).await;
        polls += 1;
    }
    assert_eq!(reload_lines(dir.path()), 1);
    assert!(get(&address, "/status.json").await?.starts_with("HTTP/1.1 200"));
    signal(&child, "TERM")?;
    tokio::task::block_in_place(|| finish(child, reader))?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_store_still_serves_the_fixed_page_without_the_error_text() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(failing_store()).await?;
    write_pg(dir.path(), fake.port, &ca_pem)?;
    let server_file = write_server_file(dir.path(), Some(fake.port), "")?;
    let (child, mut reader) = spawn_service(&server_file)?;
    let address = tokio::task::block_in_place(|| listening_address(&mut reader))?;
    let answer = get(&address, "/status.json").await?;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(!answer.contains(SECRET_ERROR_CODE), "{answer}");
    assert!(!answer.contains(INCIDENT_TITLE), "{answer}");
    let failure = tokio::task::block_in_place(|| logged_line(&mut reader, "class="))?;
    assert!(!failure.contains(SECRET_ERROR_CODE), "{failure}");
    signal(&child, "TERM")?;
    tokio::task::block_in_place(|| finish(child, reader))?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_missing_pg_settings_file_serves_the_page_without_incidents() -> TestResult {
    let dir = tempdir()?;
    let server_file = write_server_file(dir.path(), Some(1), "")?;
    start(&server_file, stopped()).await?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn start_serves_until_the_wait_resolves() -> TestResult {
    let dir = tempdir()?;
    let server_file = write_server_file(dir.path(), None, "")?;
    start(&server_file, stopped()).await?;
    assert!(dir.path().join("audit.log").exists());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_wait_stops_the_server_after_a_warning() -> TestResult {
    stop_on(Box::pin(ready(Err(io::Error::other("no signal"))))).await;
    stop_on(stopped()).await;
    Ok(())
}


fn failing_signals() -> io::Result<InterruptWait> {
    Err(io::Error::other("no signals"))
}


#[tokio::test(flavor = "multi_thread")]
async fn run_refuses_a_bad_argument_list_and_a_failing_signal_registration() -> TestResult {
    let usage = run(&[], failing_signals).await.err().ok_or("expected an error")?;
    assert_eq!(usage.to_string(), USAGE);
    let failing = run(&["x".to_owned()], failing_signals).await.err().ok_or("expected an error")?;
    assert!(failing.to_string().contains("no signals"));
    Ok(())
}


fn refusing_runtime(workers: usize) -> io::Result<tokio::runtime::Runtime> {
    Err(io::Error::new(io::ErrorKind::WouldBlock, format!("worker refused {workers}")))
}


#[test]
fn a_refused_worker_is_a_named_error_with_its_cause() -> TestResult {
    let refused = runtime_with(refusing_runtime).err().ok_or("a refusing build gave a runtime")?;
    assert!(matches!(&refused, StatusPageError::Runtime(cause) if cause.kind() == io::ErrorKind::WouldBlock));
    assert!(refused.to_string().contains("could not start its workers"));
    let source = std::error::Error::source(&refused).ok_or("no source")?;
    assert!(source.to_string().contains("worker refused"));
    Ok(())
}


#[test]
fn the_service_stops_on_a_refused_worker_before_any_other_work() -> TestResult {
    let failure = run_service(&[], refusing_runtime).err().ok_or("the service ran on a refused runtime")?;
    assert!(failure.to_string().contains("could not start its workers"));
    Ok(())
}


#[test]
fn a_built_runtime_runs_the_service() -> TestResult {
    let failure = run_service(&[], core_config::main_helpers::checked_multi_thread_runtime)
        .err()
        .ok_or("the service ran without a settings file")?;
    assert_eq!(failure.to_string(), USAGE);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_signal_wait_registers_and_stays_pending() -> TestResult {
    let mut wait = stop_signals()?;
    assert!(futures_util::poll!(&mut wait).is_pending());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_reader_of_a_missing_settings_file_is_a_store_error() -> TestResult {
    let scope = core_pg::scope::tenant_scope("acme")?;
    let read = pg_reader(PathBuf::from("/nonexistent/pg.yaml"));
    assert!(read(scope, vec!["svc-web".to_owned()]).await.is_err());
    Ok(())
}


const RULE_PAGE: &str = "id: main
tenant: acme
title: Acme status
checks: [web]
locations: [eu, us]
components:
  - name: Website
    service: svc-web
    rule:
      checks: [web]
      degraded_after: 1
      down_after: 2
      recover_after: 1
      window_seconds: 300
";


const HANG_GUARD: Duration = Duration::from_secs(60);


const HELD_CONNECTIONS: usize = 16;


fn clock_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


fn checks_site(dir: &Path, port: u16) -> TestResult {
    fs::write(dir.join("page.yaml"), RULE_PAGE)?;
    let fetch = stub::write_fetch_file(dir, port)?;
    let server = dir.join("server.yaml");
    let text = fs::read_to_string(&server)?;
    fs::write(&server, format!("{text}checks_fetch: {}\n", fetch.display()))?;
    Ok(())
}


async fn page_containing(address: &str, needle: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut answer = get(address, "/status.json").await?;
    let mut polls = 0;
    while !answer.contains(needle) && polls < EXIT_POLLS {
        tokio::time::sleep(EXIT_POLL_PAUSE).await;
        answer = get(address, "/status.json").await?;
        polls += 1;
    }
    assert!(answer.contains(needle), "{answer}");
    Ok(answer)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_check_feed_without_the_incident_store_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let server_file = write_server_file(dir.path(), None, "")?;
    let text = fs::read_to_string(&server_file)?;
    fs::write(&server_file, format!("{text}checks_fetch: {}\n", dir.path().join("fetch.yaml").display()))?;
    refused_with(&run_to_end(&[&server_file])?, "`checks_fetch` needs `pg_file`")?;
    let refusal = start(&server_file, stopped()).await.err().ok_or("expected a refusal")?;
    assert!(refusal.to_string().contains("checks_fetch"), "{refusal}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_shows_the_states_the_check_store_gives_and_never_a_check_or_a_location() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(serving_one_incident()).await?;
    write_pg(dir.path(), fake.port, &ca_pem)?;
    let server_file = write_server_file(dir.path(), Some(fake.port), "")?;
    let site = stub::start_clickhouse(|request| {
        let value = if request.contains("param_label_value_1=eu") { 0 } else { 1 };
        format!("{}\t{value}\n", clock_seconds().saturating_sub(1))
    })?;
    checks_site(dir.path(), site.port)?;
    let (child, mut reader) = spawn_service(&server_file)?;
    let address = tokio::task::block_in_place(|| listening_address(&mut reader))?;
    let answer = page_containing(&address, "degraded").await?;
    assert!(
        !answer.contains("\"eu\"") && !answer.contains("\"us\"") && !answer.contains("\"web\""),
        "{answer}"
    );
    assert!(!site.requests.lock().map_err(|_poisoned| "lock")?.is_empty());
    signal(&child, "TERM")?;
    tokio::task::block_in_place(|| finish(child, reader))?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn sigterm_ends_the_process_while_a_check_query_hangs() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(serving_one_incident()).await?;
    write_pg(dir.path(), fake.port, &ca_pem)?;
    let server_file = write_server_file(dir.path(), Some(fake.port), "")?;
    let hung = StdListener::bind("127.0.0.1:0")?;
    let port = hung.local_addr()?.port();
    let (accepted, wait_accepted) = channel();
    thread::spawn(move || {
        let held: Vec<_> = hung
            .incoming()
            .take(HELD_CONNECTIONS)
            .filter_map(Result::ok)
            .inspect(|_| accepted.send(()).unwrap_or(()))
            .collect();
        held.len()
    });
    checks_site(dir.path(), port)?;
    let (child, mut reader) = spawn_service(&server_file)?;
    let address = tokio::task::block_in_place(|| listening_address(&mut reader))?;
    wait_accepted.recv_timeout(HANG_GUARD)?;
    assert!(get(&address, "/status.json").await?.starts_with("HTTP/1.1 200"));
    signal(&child, "TERM")?;
    tokio::task::block_in_place(|| finish(child, reader))?;
    Ok(())
}
