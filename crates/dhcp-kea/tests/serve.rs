#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::store::INSERT_SQL;
use alerts::types::RowFuture;
use core_audit::log::{append_declared, open_file_log};
use core_config::reload::{current_config, reload, ReloadEngine, ReloadOutcome, RELOAD_DECLARED_KEYS};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::load_settings as load_pg_settings;
use dhcp_kea::alerting::{path_digest, RoundKey, ALERTED_SQL, DROPPED_RULE_ID, UNKNOWN_RULE_ID};
use dhcp_kea::cursor::{READ_SQL as CURSOR_READ_SQL, WRITE_SQL as CURSOR_WRITE_SQL};
use dhcp_kea::error::{KeaError, RoundError, ServeError};
use dhcp_kea::follow::Limits;
use dhcp_kea::history::{DEFAULT_RETENTION_DAYS, MAX_RETENTION_DAYS, STORE_SQL};
use dhcp_kea::ingest::production_link;
use dhcp_kea::serve::{
    announce, announce_counted, collect, exit_code, known_state, load_known, load_settings, log_round, micros_since_epoch, open_known,
    open_service_settings_from, open_sources, parse_known, pause, pause_or_stop, reload_audit, round_key, run, run_round, serve, start,
    start_only_changed, start_with, stop_asked, termination, validate_settings, Follower, KnownDevices, RoundReport, ServiceSettings, Stop,
    MAX_KNOWN_BYTES, MAX_KNOWN_MACS, MAX_ROUNDS,
};
use dhcp_kea::signals::{early_reloads, production_spawn, stop_all, stop_sources, watch_stopper, Reloaders};
use dhcp_kea::types::{InterruptWait, Stopper};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::collections::BTreeSet;
use std::fs;
use std::future::{pending, ready, Future};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, ExitCode, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tempfile::tempdir;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::oneshot;
use tracing::Dispatch;
use types::TestResult;


#[derive(Debug, Clone)]
struct Statement {
    sql: String,
    params: Vec<String>,
}


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-dhcp");


const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context";


const KNOWN_ROW: &str = "10.0.0.1,aa:bb:cc:dd:ee:01,01,3600,1700003600,1,0,0,host1.example.,0,";


const UNKNOWN_ROW: &str = "10.0.0.2,aa:bb:cc:dd:ee:02,01,3600,1700003600,1,0,0,host2.example.,0,";


const THIRD_ROW: &str = "10.0.0.3,aa:bb:cc:dd:ee:03,01,3600,1700003600,1,0,0,host3.example.,0,";


const HOSTILE_ROW: &str = "10.0.0.4,aa:bb:cc:dd:ee:04,01,3600,1700003600,1,0,0,host\u{1b}[31m,0,";


const KNOWN_MAC: &str = "AA-BB-CC-DD-EE-01";


const UNKNOWN_MAC: &str = "AA-BB-CC-DD-EE-02";


const NOW: i64 = 1_700_000_000;


const OWNER_ONLY: u32 = 0o600;


const PG_PASSWORD: &str = "p";


const CLOSED_PORT: u16 = 1;


const HANG_GUARD: Duration = Duration::from_secs(60);


const SERVING_MARKER: &str = "serving";


const MAX_STATEMENTS: usize = 1_000;


const MAX_POLLS: usize = 400;


const POLL_STEP: Duration = Duration::from_millis(50);


const HUGE_LINE: usize = 65_536 * 2;


const BYTE_RANGE: usize = 256;


const BYTE_SQUARE: usize = 65_536;


const MIN_INTERVAL: u64 = 10;


const LIVE_INTERVAL: u64 = 20;


const CHANGED_INTERVAL: u64 = 30;


const MAX_INTERVAL: u64 = 3_600;


const DEADLINE: u64 = 30;


const MAX_DEADLINE: u64 = 600;


const TWO: usize = 2;


const THREE: usize = 3;


const OLD_DAYS: u32 = 90;


const NEW_DAYS: u32 = 30;


fn replace_whole(path: &Path, text: &str) -> TestResult {
    let staged = path.with_extension("staged");
    fs::write(&staged, text)?;
    fs::rename(&staged, path)?;
    Ok(())
}


fn private_file(path: &Path, bytes: &[u8]) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn lines(rows: &[&str]) -> String {
    rows.iter().map(|row| format!("{row}\n")).collect()
}


fn settings_text(dir: &Path, interval: u64) -> String {
    format!(
        "tenant: acme\npg_settings: {}\nlease_file: {}\nknown_file: {}\naudit_file: {}\ninterval_seconds: {interval}\nstatement_deadline_seconds: 30\n",
        dir.join("pg.yaml").display(),
        dir.join("leases.csv").display(),
        dir.join("known.txt").display(),
        dir.join("audit.log").display(),
    )
}


fn write_site(dir: &Path, port: u16, ca_pem: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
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
    fs::write(dir.join("leases.csv"), lines(&[HEADER, KNOWN_ROW, UNKNOWN_ROW]))?;
    fs::write(dir.join("known.txt"), "aa:bb:cc:dd:ee:01\n\n")?;
    let settings_file = dir.join("dhcp.yaml");
    fs::write(&settings_file, settings_text(dir, MIN_INTERVAL))?;
    Ok(settings_file)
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


async fn fake_with(handler: Handler) -> Result<(Fake, String), Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    Ok((fake, pki.ca_pem))
}


fn answering() -> Handler {
    Arc::new(|sql| {
        if sql.contains("dhcp_history_store") {
            Reply::Rows(vec![["0", "2", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]
                .iter()
                .map(|cell| (*cell).to_owned())
                .collect()])
        } else if sql.contains("dhcp_lookup_cursor") {
            Reply::Rows(vec![vec!["0".to_owned()]])
        } else if sql.contains("rule_id = 'dhcp.unknown_device'") {
            Reply::Rows(Vec::new())
        } else if sql.contains("INSERT INTO alerts") {
            Reply::Rows(vec![vec!["1".to_owned()]])
        } else {
            Reply::Done
        }
    })
}


struct Service {
    child: Child,
    lines: Receiver<String>,
}


impl Drop for Service {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            tracing::warn!(%error, "cannot kill the service child");
        }
        if let Err(error) = self.child.wait() {
            tracing::warn!(%error, "cannot reap the service child");
        }
    }
}


fn signal_child(service: &Service, name: &str) -> TestResult {
    let status = Command::new("kill").arg(name).arg(service.child.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


fn spawn_service(settings_file: &Path) -> Result<Service, Box<dyn std::error::Error>> {
    let mut child = Command::new(PROGRAM)
        .arg(settings_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let (sender, lines) = channel();
    std::thread::spawn(move || {
        let sent = BufReader::new(stderr)
            .lines()
            .filter_map(|line| line.map_err(|error| tracing::warn!(%error, "cannot read the service stderr")).ok())
            .try_for_each(|line| sender.send(line));
        if sent.is_err() {
            tracing::warn!("the test stopped reading the service stderr");
        }
    });
    Ok(Service { child, lines })
}


fn lines_until(service: &Service, deadline: Instant) -> impl Iterator<Item = String> + '_ {
    std::iter::from_fn(move || {
        let left = deadline.saturating_duration_since(Instant::now());
        (!left.is_zero()).then(|| service.lines.recv_timeout(left).ok()).flatten()
    })
}


fn wait_for_line(service: &Service, marker: &str) -> Result<String, Box<dyn std::error::Error>> {
    let found = lines_until(service, Instant::now() + HANG_GUARD).find(|line| line.contains(marker));
    Ok(found.ok_or_else(|| format!("hang guard: no line with {marker:?} before the child ended or the guard expired"))?)
}


fn finish(service: Service) -> TestResult {
    let rest: Vec<String> = lines_until(&service, Instant::now() + HANG_GUARD).collect();
    let mut owned = service;
    let exit = (0..MAX_POLLS)
        .find_map(|_attempt| {
            let status = owned.child.try_wait().ok().flatten();
            if status.is_none() {
                std::thread::sleep(POLL_STEP);
            }
            status
        })
        .ok_or("hang guard: the child did not exit after its signal")?;
    assert!(exit.success(), "{rest:?}");
    Ok(())
}


async fn wait_for_statement(fake: &mut Fake, needle: &str) -> TestResult {
    let mut seen = false;
    let mut attempts = 0;
    while !seen && attempts < MAX_STATEMENTS {
        seen = fake.statements.recv().await.ok_or("the fake closed")?.contains(needle);
        attempts += 1;
    }
    assert!(seen, "no statement with {needle}");
    Ok(())
}


fn wait_for_audit(path: &Path, needle: &str) -> TestResult {
    let found = (0..MAX_POLLS).any(|_attempt| {
        let hit = fs::read_to_string(path).is_ok_and(|text| text.contains(needle));
        if !hit {
            std::thread::sleep(POLL_STEP);
        }
        hit
    });
    assert!(found, "no audit record with {needle}");
    Ok(())
}


fn never() -> InterruptWait {
    Box::pin(pending())
}


fn no_wait(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(ready(()))
}


#[test]
fn a_missing_or_extra_argument_prints_the_usage_and_fails() -> TestResult {
    refused_with(&run_to_end(&[])?, "usage: ostyr-dhcp <settings.yaml>")?;
    refused_with(&run_to_end(&[Path::new("a"), Path::new("b")])?, "usage: ostyr-dhcp")
}


#[test]
fn an_unreadable_or_invalid_settings_file_is_a_named_error() -> TestResult {
    let dir = tempdir()?;
    refused_with(&run_to_end(&[&dir.path().join("absent.yaml")])?, "absent.yaml")?;
    let broken = dir.path().join("dhcp.yaml");
    fs::write(&broken, "tenant: [\n")?;
    refused_with(&run_to_end(&[&broken])?, "dhcp.yaml")
}


#[test]
fn a_settings_file_without_an_audit_path_is_refused() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("dhcp.yaml");
    fs::write(
        &file,
        "tenant: acme\npg_settings: a\nlease_file: b\nknown_file: c\ninterval_seconds: 10\nstatement_deadline_seconds: 30\n",
    )?;
    refused_with(&run_to_end(&[&file])?, "audit_file")
}


#[test]
fn a_missing_known_file_or_pg_settings_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    fs::remove_file(dir.path().join("known.txt"))?;
    refused_with(&run_to_end(&[&settings_file])?, "known.txt")?;
    fs::write(dir.path().join("known.txt"), "")?;
    fs::remove_file(dir.path().join("pg.yaml"))?;
    refused_with(&run_to_end(&[&settings_file])?, "pg.yaml")
}


#[test]
fn a_database_that_refuses_the_connection_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let output = run_to_end(&[&settings_file])?;
    assert!(!output.status.success());
    assert!(!output.stderr.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_migration_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(Arc::new(|sql| {
        if sql.contains("CREATE TABLE IF NOT EXISTS public.schema_migrations") {
            Reply::Error("XX000")
        } else {
            Reply::Done
        }
    }))
    .await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let output = tokio::task::block_in_place(|| run_to_end(&[&settings_file]))?;
    assert!(!output.status.success());
    Ok(())
}


async fn serve_one_round_then(signal: &str) -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let service = spawn_service(&settings_file)?;
    tokio::task::block_in_place(|| wait_for_line(&service, SERVING_MARKER))?;
    wait_for_statement(&mut fake, "dhcp_history_store").await?;
    wait_for_statement(&mut fake, "INSERT INTO alerts").await?;
    signal_child(&service, signal)?;
    tokio::task::block_in_place(|| finish(service))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_a_round_and_exits_zero_on_sigint() -> TestResult {
    serve_one_round_then("-INT").await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_warns_when_the_lease_file_is_absent_and_logs_without_colour() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    fs::remove_file(dir.path().join("leases.csv"))?;
    let service = spawn_service(&settings_file)?;
    let warning = tokio::task::block_in_place(|| wait_for_line(&service, "the lease file is absent"))?;
    assert!(warning.contains("WARN") && !warning.contains('\u{1b}'), "{warning:?}");
    signal_child(&service, "-INT")?;
    tokio::task::block_in_place(|| finish(service))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_exits_zero_on_sigterm() -> TestResult {
    serve_one_round_then("-TERM").await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_known_file_edit_and_a_settings_edit_are_applied_and_audited_under_all() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let service = spawn_service(&settings_file)?;
    tokio::task::block_in_place(|| wait_for_line(&service, SERVING_MARKER))?;
    let audit = dir.path().join("audit.log");
    fs::write(dir.path().join("known.txt"), "aa:bb:cc:dd:ee:01\naa:bb:cc:dd:ee:02\n")?;
    tokio::task::block_in_place(|| wait_for_audit(&audit, "known.txt"))?;
    fs::write(&settings_file, settings_text(dir.path(), LIVE_INTERVAL))?;
    signal_child(&service, "-HUP")?;
    tokio::task::block_in_place(|| wait_for_audit(&audit, "interval_seconds"))?;
    let text = fs::read_to_string(&audit)?;
    assert!(text.lines().all(|line| line.contains("\"tenant\":\"all\"")), "{text}");
    assert!(!text.contains("\"tenant\":\"acme\""));
    signal_child(&service, "-TERM")?;
    tokio::task::block_in_place(|| finish(service))
}


#[tokio::test(flavor = "multi_thread")]
async fn start_returns_after_its_rounds_and_when_the_interrupt_arrives_or_fails() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    start(&settings_file, usize::MAX, Box::pin(ready(Ok(()))), (early_reloads()?, production_link)).await?;
    let failing: InterruptWait = Box::pin(ready(Err(io::Error::other("no signal"))));
    let error = start(&settings_file, usize::MAX, failing, (early_reloads()?, production_link))
        .await
        .err()
        .ok_or("expected an error")?;
    assert!(error.to_string().contains("no signal"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn run_refuses_a_bad_argument_list_and_a_second_global_subscriber() -> TestResult {
    let error = run(&[], never(), early_reloads()?).await.err().ok_or("expected an error")?;
    assert!(error.to_string().contains("usage"));
    assert!(matches!(error, ServeError::Usage));
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let arguments = [settings_file.display().to_string()];
    run(&arguments, Box::pin(ready(Ok(()))), early_reloads()?).await?;
    let second = run(&arguments, Box::pin(ready(Ok(()))), early_reloads()?)
        .await
        .err()
        .ok_or("expected an error")?;
    assert!(!second.to_string().is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn termination_resolves_on_the_terminate_signal() -> TestResult {
    let wait = termination()?;
    let pid = std::process::id().to_string();
    let status = Command::new("kill").arg("-TERM").arg(&pid).status()?;
    assert!(status.success());
    wait.await?;
    Ok(())
}


fn valid_settings(dir: &Path) -> ServiceSettings {
    ServiceSettings {
        tenant: "acme".to_owned(),
        pg_settings: dir.join("pg.yaml"),
        lease_file: Some(dir.join("leases.csv")),
        nats: None,
        known_file: dir.join("known.txt"),
        audit_file: dir.join("audit.log"),
        heartbeat_file: None,
        interval_seconds: MIN_INTERVAL,
        statement_deadline_seconds: DEADLINE,
        retention_days: DEFAULT_RETENTION_DAYS,
    }
}


#[test]
fn settings_are_bounded() -> TestResult {
    let dir = tempdir()?;
    let good = valid_settings(dir.path());
    validate_settings(&good)?;
    let cases = [
        ServiceSettings {
            tenant: "-x".to_owned(),
            ..good.clone()
        },
        ServiceSettings {
            interval_seconds: MIN_INTERVAL - 1,
            ..good.clone()
        },
        ServiceSettings {
            interval_seconds: MAX_INTERVAL + 1,
            ..good.clone()
        },
        ServiceSettings {
            statement_deadline_seconds: 0,
            ..good.clone()
        },
        ServiceSettings {
            statement_deadline_seconds: MAX_DEADLINE + 1,
            ..good.clone()
        },
    ];
    cases.iter().try_for_each(|case| {
        assert!(validate_settings(case).is_err(), "{case:?}");
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert!(!start_only_changed(
        &good,
        &ServiceSettings {
            interval_seconds: MAX_INTERVAL,
            ..good.clone()
        }
    ));
    assert!(start_only_changed(
        &good,
        &ServiceSettings {
            lease_file: Some(dir.path().join("other")),
            ..good.clone()
        }
    ));
    Ok(())
}


#[test]
fn the_settings_engine_applies_live_values_and_refuses_start_only_changes() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("dhcp.yaml");
    fs::write(&file, settings_text(dir.path(), MIN_INTERVAL))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_service_settings_from(&file, load_settings(&file)?, reload_audit(&log, &running()))?;
    fs::write(&file, settings_text(dir.path(), CHANGED_INTERVAL))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    fs::write(&file, settings_text(dir.path(), CHANGED_INTERVAL).replace("acme", "other"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    let text = fs::read_to_string(dir.path().join("audit.log"))?;
    assert_eq!(text.lines().count(), TWO);
    assert!(
        text.contains("denied") && text.lines().all(|line| line.contains("\"tenant\":\"all\"")),
        "{text}"
    );
    Ok(())
}


#[test]
fn the_known_file_is_an_ascii_allowlist_with_bounded_size_and_count() -> TestResult {
    let parsed = parse_known(b"aa:bb:cc:dd:ee:01\n\nAA-BB-CC-DD-EE-01\n".to_vec(), "known.txt")?;
    assert_eq!(parsed.macs.len(), 1);
    assert!(parsed.macs.contains(KNOWN_MAC));
    let refused = [
        b"aa:bb:cc:dd:ee:01\r\n".to_vec(),
        b"aa:bb:cc:dd:ee:01\t\n".to_vec(),
        "caf\u{e9}\n".as_bytes().to_vec(),
        b"\x1b[31m\n".to_vec(),
        b"not a mac\n".to_vec(),
        b"# comment\n".to_vec(),
    ];
    refused.into_iter().try_for_each(|bytes| {
        assert!(parse_known(bytes, "known.txt").is_err());
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}


#[test]
fn more_known_devices_than_the_cap_refuse_the_file() -> TestResult {
    let many: String = (0..=MAX_KNOWN_MACS)
        .map(|index| {
            format!(
                "02:00:00:{:02x}:{:02x}:{:02x}\n",
                index / BYTE_SQUARE,
                index / BYTE_RANGE % BYTE_RANGE,
                index % BYTE_RANGE
            )
        })
        .collect();
    let error = parse_known(many.into_bytes(), "known.txt").err().ok_or("expected a refusal")?;
    assert!(error.to_string().contains("more than"));
    Ok(())
}


#[test]
fn a_known_file_over_the_byte_cap_or_not_regular_is_refused_before_parsing() -> TestResult {
    let dir = tempdir()?;
    let big = dir.path().join("big.txt");
    fs::write(&big, vec![b'\n'; usize::try_from(MAX_KNOWN_BYTES)? + 1])?;
    assert!(load_known(&big).is_err());
    let fifo = dir.path().join("fifo.txt");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    assert!(load_known(&fifo).is_err());
    assert!(load_known(&dir.path().join("absent.txt")).is_err());
    Ok(())
}


#[test]
fn the_known_engine_reloads_audits_and_keeps_the_old_list_on_a_bad_file() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("known.txt");
    fs::write(&file, "aa:bb:cc:dd:ee:01\n")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_known(&file, reload_audit(&log, &running()))?;
    assert_eq!(known_state(&load_known(&file)?).len(), 1);
    fs::write(&file, "aa:bb:cc:dd:ee:01\naa:bb:cc:dd:ee:02\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    fs::write(&file, "garbage\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(core_config::reload::current_config(&engine).macs.len(), TWO);
    let text = fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(text.lines().all(|line| line.contains("\"tenant\":\"all\"")), "{text}");
    assert!(open_known(&dir.path().join("a:b.txt"), reload_audit(&log, &running())).is_err());
    Ok(())
}


struct Recorder {
    statements: Mutex<Vec<Statement>>,
    failing: bool,
}


fn recorder(failing: bool) -> Recorder {
    Recorder {
        statements: Mutex::new(Vec::new()),
        failing,
    }
}


fn rows_for(sql: &str) -> Vec<Vec<String>> {
    if sql == STORE_SQL {
        vec![["0", "2", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]
            .iter()
            .map(|cell| (*cell).to_owned())
            .collect()]
    } else if sql == CURSOR_READ_SQL || sql == CURSOR_WRITE_SQL || sql == INSERT_SQL {
        vec![vec!["1".to_owned()]]
    } else {
        Vec::new()
    }
}


fn executor(store: &Recorder) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'_> + '_ {
    move |_scope, sql, params| -> RowFuture<'_> {
        if let Ok(mut held) = store.statements.lock() {
            held.push(Statement { sql: sql.to_owned(), params });
        }
        if store.failing {
            Box::pin(ready(Err(PgError::InvalidTenant)))
        } else {
            Box::pin(ready(Ok(rows_for(sql))))
        }
    }
}


fn seen_sql(store: &Recorder) -> Result<Vec<Statement>, Box<dyn std::error::Error>> {
    Ok(store.statements.lock().map_err(|_poisoned| "poisoned")?.clone())
}


fn known_of(macs: &[&str]) -> KnownDevices {
    KnownDevices {
        macs: macs.iter().map(|mac| (*mac).to_owned()).collect(),
    }
}


#[tokio::test]
async fn rounds_over_a_growing_file_and_an_lfc_rewrite_store_each_lease_once() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    fs::write(&path, lines(&[HEADER, KNOWN_ROW, UNKNOWN_ROW]))?;
    let scope = tenant_scope("acme")?;
    let known = known_of(&[KNOWN_MAC]);
    let limits = Limits::default();
    let mut follower = Follower::default();
    let store = recorder(false);
    let exec = executor(&store);
    let first = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((first.leases, first.alerts, first.inserted), (TWO, 1, 1));
    let before = seen_sql(&store)?.len();
    let idle = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!(idle, RoundReport::default());
    assert_eq!(seen_sql(&store)?.len(), before);
    fs::write(&path, lines(&[HEADER, KNOWN_ROW, UNKNOWN_ROW, THIRD_ROW]))?;
    let grown = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!(grown.leases, 1);
    fs::rename(&path, dir.path().join("leases.csv.1"))?;
    fs::write(&path, lines(&[HEADER, KNOWN_ROW, THIRD_ROW]))?;
    let rewritten = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!(rewritten.leases, 0);
    assert!(follower.counts.duplicate >= 1);
    let statements = seen_sql(&store)?;
    let inserts: Vec<_> = statements.iter().filter(|found| found.sql == INSERT_SQL).collect();
    assert!(inserts.iter().all(|found| found.params.iter().all(|text| !text.contains(KNOWN_MAC))));
    assert!(inserts.iter().any(|found| found.params.iter().any(|text| text.contains(UNKNOWN_MAC))));
    Ok(())
}


#[tokio::test]
async fn a_failed_store_keeps_the_leases_pending_and_the_next_round_retries_them() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    fs::write(&path, lines(&[HEADER, KNOWN_ROW, UNKNOWN_ROW]))?;
    let scope = tenant_scope("acme")?;
    let known = known_of(&[]);
    let limits = Limits::default();
    let mut follower = Follower::default();
    let failing = recorder(true);
    let failed = run_round(&executor(&failing), &scope, &known, &mut follower, (&path, &limits, NOW)).await;
    assert!(matches!(failed, Err(RoundError::History(_))));
    log_round(&failed);
    assert_eq!(follower.pending.len(), TWO);
    let working = recorder(false);
    let retried = run_round(&executor(&working), &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    log_round(&Ok(retried));
    assert_eq!((retried.leases, retried.alerts), (TWO, TWO));
    assert!(follower.pending.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_round_that_only_extends_a_row_says_one_lease_stored() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    fs::write(&path, lines(&[HEADER, KNOWN_ROW]))?;
    let mut follower = Follower::default();
    let exec = |_scope: TenantScope, sql: &'static str, _params: Vec<String>| -> RowFuture<'_> {
        let answer = if sql == STORE_SQL { "0 0 0 0 0 0 0 0 0 0 0 1" } else { "1" };
        Box::pin(ready(Ok(vec![answer.split(' ').map(str::to_owned).collect()])))
    };
    let report = run_round(
        &exec,
        &tenant_scope("acme")?,
        &known_of(&[KNOWN_MAC]),
        &mut follower,
        (&path, &Limits::default(), NOW),
    )
    .await?;
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    log_round(&Ok(report));
    drop(guard);
    let text = captured_text(&capture)?;
    assert_eq!((report.history.inserted, report.history.extended), (0, 1));
    assert!(text.contains("leases=1 stored=1 "), "{text}");
    Ok(())
}


#[tokio::test]
async fn a_failing_alert_insert_is_an_alerts_error_and_keeps_the_leases_pending() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    fs::write(&path, lines(&[HEADER, UNKNOWN_ROW]))?;
    let scope = tenant_scope("acme")?;
    let limits = Limits::default();
    let mut follower = Follower::default();
    let store = recorder(false);
    let inner = executor(&store);
    let exec = move |scope_arg: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        if sql == INSERT_SQL {
            Box::pin(ready(Err(PgError::InvalidTenant)))
        } else {
            inner(scope_arg, sql, params)
        }
    };
    let failed = run_round(&exec, &scope, &known_of(&[]), &mut follower, (&path, &limits, NOW)).await;
    assert!(matches!(failed, Err(RoundError::Alerts(StoreError::Pg(_)))), "{failed:?}");
    assert_eq!(follower.pending.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_bad_header_is_a_round_error_and_a_non_regular_lease_path_is_refused_and_counted() -> TestResult {
    let dir = tempdir()?;
    let scope = tenant_scope("acme")?;
    let limits = Limits::default();
    let store = recorder(false);
    let exec = executor(&store);
    let bad = dir.path().join("bad.csv");
    fs::write(&bad, "nothing,useful\n1,2\n")?;
    let mut follower = Follower::default();
    let failed = run_round(&exec, &scope, &known_of(&[]), &mut follower, (&bad, &limits, NOW)).await;
    assert!(matches!(failed, Err(RoundError::Follow(KeaError::Header(_)))));
    let fifo = dir.path().join("fifo.csv");
    assert!(Command::new("mkfifo").arg(&fifo).status()?.success());
    let link = dir.path().join("link.csv");
    fs::write(dir.path().join("real.csv"), lines(&[HEADER, UNKNOWN_ROW]))?;
    symlink(dir.path().join("real.csv"), &link)?;
    let missing = dir.path().join("missing.csv");
    [fifo, link, missing].iter().try_for_each(|path| {
        let mut other = Follower::default();
        collect(path, &mut other, &limits)?;
        assert!(other.pending.is_empty());
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let mut counted = Follower::default();
    collect(&dir.path().join("fifo.csv"), &mut counted, &limits)?;
    assert_eq!(counted.counts.refused, 1);
    assert!(seen_sql(&store)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_hostile_hostname_and_an_oversized_line_never_reach_the_store_as_text() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    let huge = format!("10.0.0.5,aa:bb:cc:dd:ee:05,01,3600,1700003600,1,0,0,{},0,", "a".repeat(HUGE_LINE));
    fs::write(&path, lines(&[HEADER, HOSTILE_ROW, &huge, UNKNOWN_ROW]))?;
    let scope = tenant_scope("acme")?;
    let limits = Limits::default();
    let mut follower = Follower::default();
    let store = recorder(false);
    let exec = executor(&store);
    let report = run_round(&exec, &scope, &known_of(&[]), &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!(report.leases, TWO);
    assert_eq!(follower.counts.malformed.get("line-too-long"), Some(&1));
    let statements = seen_sql(&store)?;
    assert!(statements
        .iter()
        .all(|found| found.params.iter().all(|text| !text.contains('\u{1b}') && text.len() < HUGE_LINE)));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_production_pause_waits_the_given_duration_on_the_paused_clock() -> TestResult {
    let before = tokio::time::Instant::now();
    pause(Duration::from_secs(MIN_INTERVAL)).await;
    assert_eq!(before.elapsed(), Duration::from_secs(MIN_INTERVAL));
    Ok(())
}


fn failing_lookup_executor<'store>(
    store: &'store Recorder,
    failing: &'store AtomicBool,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'store> + 'store {
    let inner = executor(store);
    move |scope, sql, params| -> RowFuture<'store> {
        if sql == ALERTED_SQL && failing.load(Ordering::SeqCst) {
            Box::pin(ready(Err(PgError::InvalidTenant)))
        } else {
            inner(scope, sql, params)
        }
    }
}


#[tokio::test]
async fn a_failed_already_alerted_lookup_keeps_the_batch_pending_and_the_next_round_alerts() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    fs::write(&path, lines(&[HEADER, KNOWN_ROW, UNKNOWN_ROW]))?;
    let scope = tenant_scope("acme")?;
    let known = known_of(&[]);
    let limits = Limits::default();
    let mut follower = Follower::default();
    let store = recorder(false);
    let failing = AtomicBool::new(true);
    let exec = failing_lookup_executor(&store, &failing);
    let failed = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await;
    assert!(matches!(failed, Err(RoundError::LookupFailed)), "{failed:?}");
    assert!(failed
        .as_ref()
        .err()
        .is_some_and(|error| error.to_string().contains("already-alerted lookup failed")));
    assert_eq!(follower.pending.len(), TWO);
    assert!(seen_sql(&store)?.iter().all(|found| found.sql != INSERT_SQL));
    failing.store(false, Ordering::SeqCst);
    let retried = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((retried.leases, retried.alerts, retried.inserted), (TWO, TWO, 1));
    assert!(follower.pending.is_empty());
    assert!(seen_sql(&store)?.iter().any(|found| found.sql == INSERT_SQL));
    Ok(())
}


fn gated(entered: Sender<()>, release: Receiver<()>) -> Handler {
    let held = Mutex::new(release);
    let first = AtomicBool::new(true);
    let inner = answering();
    Arc::new(move |sql| {
        if sql.contains("FROM dhcp_history_store(") && first.swap(false, Ordering::SeqCst) {
            if entered.send(()).is_err() {
                tracing::warn!("nobody waits for the round to start");
            }
            if let Ok(receiver) = held.lock() {
                if let Err(error) = receiver.recv_timeout(HANG_GUARD) {
                    tracing::warn!(%error, "the round was not released");
                }
            }
        }
        inner(sql)
    })
}


fn forever(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(pending())
}


fn interrupt_when_entered(entered: Receiver<()>, seen: Arc<AtomicBool>) -> InterruptWait {
    Box::pin(async move {
        let started = tokio::task::spawn_blocking(move || entered.recv_timeout(HANG_GUARD)).await?;
        started.map_err(io::Error::other)?;
        seen.store(true, Ordering::SeqCst);
        Ok(())
    })
}


fn statements_so_far(fake: &mut Fake) -> Vec<String> {
    std::iter::from_fn(|| fake.statements.try_recv().ok()).collect()
}


#[tokio::test(flavor = "multi_thread")]
async fn an_interrupt_during_a_round_lets_it_finish_before_serve_returns() -> TestResult {
    let dir = tempdir()?;
    let (entered_sender, entered_receiver) = channel();
    let (release_sender, release_receiver) = channel();
    let (mut fake, ca_pem) = fake_with(gated(entered_sender, release_receiver)).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let seen = Arc::new(AtomicBool::new(false));
    let interrupt = interrupt_when_entered(entered_receiver, Arc::clone(&seen));
    let driver = async {
        let polled = futures_poll_until(&seen).await;
        release_sender.send(())?;
        Ok::<bool, Box<dyn std::error::Error>>(polled)
    };
    let (served, released) = tokio::join!(start_with(&settings_file, usize::MAX, interrupt, forever, early_reloads()?), driver);
    served?;
    assert!(released?, "the interrupt was never consumed");
    let statements = statements_so_far(&mut fake);
    assert!(
        statements.iter().any(|sql| sql.contains("INSERT INTO alerts")),
        "the round in flight was dropped: {statements:?}"
    );
    Ok(())
}


async fn futures_poll_until(flag: &AtomicBool) -> bool {
    let mut attempts = 0;
    while !flag.load(Ordering::SeqCst) && attempts < MAX_POLLS {
        tokio::time::sleep(POLL_STEP).await;
        attempts += 1;
    }
    flag.load(Ordering::SeqCst)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_round_is_never_cut_whatever_the_pause_function_resolves_to() -> TestResult {
    let dir = tempdir()?;
    let (entered_sender, entered_receiver) = channel();
    let (release_sender, release_receiver) = channel();
    let (mut fake, ca_pem) = fake_with(gated(entered_sender, release_receiver)).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let seen = Arc::new(AtomicBool::new(false));
    let interrupt = interrupt_when_entered(entered_receiver, Arc::clone(&seen));
    let driver = async {
        let polled = futures_poll_until(&seen).await;
        tokio::time::sleep(POLL_STEP).await;
        release_sender.send(())?;
        Ok::<bool, Box<dyn std::error::Error>>(polled)
    };
    let (served, released) = tokio::join!(start_with(&settings_file, usize::MAX, interrupt, no_wait, early_reloads()?), driver);
    served?;
    assert!(released?);
    let statements = statements_so_far(&mut fake);
    assert!(
        statements.iter().any(|sql| sql.contains("INSERT INTO alerts")),
        "the round was cut: {statements:?}"
    );
    Ok(())
}


#[tokio::test]
async fn between_two_rounds_the_interrupt_wins_over_the_interval_and_the_interval_over_no_interrupt() -> TestResult {
    let mut signalled: InterruptWait = Box::pin(ready(Ok(())));
    let stopped = pause_or_stop(&mut signalled, forever, Duration::from_secs(MIN_INTERVAL)).await;
    assert!(matches!(stopped, Some(Ok(()))));
    let mut silent = never();
    assert!(pause_or_stop(&mut silent, no_wait, Duration::from_secs(MIN_INTERVAL)).await.is_none());
    Ok(())
}


const ALERTED_FIRST: usize = 4_800;


const FRESH_IN_CHUNK: usize = 200;


const OCTET_RANGE: usize = 256;


fn mac_at(index: usize) -> String {
    format!("02:00:00:00:{:02x}:{:02x}", index / OCTET_RANGE, index % OCTET_RANGE)
}


fn ecs_mac_at(index: usize) -> String {
    mac_at(index).to_ascii_uppercase().replace(':', "-")
}


fn row_at(index: usize) -> String {
    format!("10.0.0.1,{},01,3600,1700003600,1,0,0,,0,", mac_at(index))
}


fn alerted_executor<'a>(store: &'a Recorder, alerted: &'a BTreeSet<String>) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> {
        if sql == ALERTED_SQL {
            let parsed: Result<Vec<String>, serde_json::Error> = serde_json::from_str(params.first().map_or("[]", String::as_str));
            match parsed {
                Ok(ids) => Box::pin(ready(Ok(ids.into_iter().filter(|id| alerted.contains(id)).map(|id| vec![id]).collect()))),
                Err(_refused) => Box::pin(ready(Err(PgError::InvalidTenant))),
            }
        } else if sql == CURSOR_READ_SQL {
            Box::pin(ready(Ok(vec![vec!["0".to_owned()]])))
        } else {
            executor(store)(scope, sql, params)
        }
    }
}


#[tokio::test]
async fn macs_of_an_unscanned_chunk_wait_and_are_alerted_on_the_next_round() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    let total = ALERTED_FIRST + FRESH_IN_CHUNK + 1;
    let mut text = lines(&[HEADER]);
    text.push_str(&(0..total).map(|index| format!("{}\n", row_at(index))).collect::<String>());
    fs::write(&path, text)?;
    let scope = tenant_scope("acme")?;
    let alerted: BTreeSet<String> = (0..ALERTED_FIRST)
        .map(|index| alert_id("acme", UNKNOWN_RULE_ID, &[format!("mac:{}", ecs_mac_at(index))]))
        .collect();
    let store = recorder(false);
    let exec = alerted_executor(&store, &alerted);
    let known = known_of(&[]);
    let limits = Limits::default();
    let mut follower = Follower::default();
    let first = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((first.leases, first.alerts, first.loss_alerts), (total, FRESH_IN_CHUNK, 0));
    assert_eq!(follower.waiting.len(), 1);
    assert!(follower.pending.is_empty());
    let second = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((second.leases, second.alerts), (0, 1));
    assert!(follower.waiting.is_empty());
    let victim = ecs_mac_at(total - 1);
    let inserts: Vec<Statement> = seen_sql(&store)?.into_iter().filter(|found| found.sql == INSERT_SQL).collect();
    assert!(inserts
        .last()
        .is_some_and(|found| found.params.iter().any(|param| param.contains(&victim))));
    Ok(())
}


const BURST: usize = 10_000;


const BURST_TWICE: usize = 2 * BURST;


const LOSS_ROUNDS: usize = 3;


const EXPECTED_LOSSES: [usize; LOSS_ROUNDS] = [4_801, 9_600, 9_800];


fn append_rows(path: &Path, from: usize, count: usize) -> TestResult {
    let mut file = fs::OpenOptions::new().append(true).open(path)?;
    let text: String = (from..from + count).map(|index| format!("{}\n", row_at(index))).collect();
    io::Write::write_all(&mut file, text.as_bytes())?;
    Ok(())
}


fn loss_inserts(store: &Recorder) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(seen_sql(store)?
        .into_iter()
        .filter(|found| found.sql == INSERT_SQL)
        .flat_map(|found| found.params)
        .filter(|param| param.contains(DROPPED_RULE_ID))
        .collect())
}


#[tokio::test]
async fn a_round_that_drops_macs_raises_its_own_loss_alert_and_a_delay_raises_none() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    let first_rows = FRESH_IN_CHUNK + 1;
    let mut text = lines(&[HEADER]);
    text.push_str(&(0..first_rows).map(|index| format!("{}\n", row_at(index))).collect::<String>());
    fs::write(&path, text)?;
    let scope = tenant_scope("acme")?;
    let store = recorder(false);
    let alerted = BTreeSet::new();
    let exec = alerted_executor(&store, &alerted);
    let known = known_of(&[]);
    let limits = Limits::default();
    let mut follower = Follower::default();
    let loss_id = |key: &RoundKey| {
        alert_id(
            "acme",
            DROPPED_RULE_ID,
            &[
                "dropped".to_owned(),
                key.path_digest.clone(),
                key.started_micros.to_string(),
                format!("round:{}", key.round),
            ],
        )
    };
    follower.key = round_key(&path);
    let day_open = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((day_open.alerts, day_open.loss_alerts, follower.waiting.len()), (FRESH_IN_CHUNK, 0, 1));
    assert!(loss_inserts(&store)?.is_empty());
    append_rows(&path, first_rows, BURST)?;
    let second_id = loss_id(&follower.key);
    let second = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((second.alerts, second.loss_alerts), (FRESH_IN_CHUNK, 1));
    let delay_only = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((delay_only.alerts, delay_only.loss_alerts), (FRESH_IN_CHUNK, 0));
    append_rows(&path, first_rows + BURST, BURST)?;
    let fourth_id = loss_id(&follower.key);
    let fourth = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    append_rows(&path, first_rows + BURST_TWICE, BURST)?;
    let fifth_id = loss_id(&follower.key);
    let fifth = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((fourth.loss_alerts, fifth.loss_alerts), (1, 1));
    let losses = loss_inserts(&store)?;
    assert_eq!(losses.len(), LOSS_ROUNDS, "{losses:?}");
    let ids = [second_id, fourth_id, fifth_id];
    let distinct: BTreeSet<&String> = ids.iter().collect();
    assert_eq!(distinct.len(), LOSS_ROUNDS);
    let by_id: Vec<bool> = ids.iter().zip(&losses).map(|(id, param)| param.contains(id.as_str())).collect();
    assert_eq!(by_id, [true, true, true], "{losses:?}");
    let leases_file = path.display().to_string();
    assert!(losses.iter().all(|param| param.contains(&leases_file)), "{losses:?}");
    let counts: Vec<bool> = EXPECTED_LOSSES
        .iter()
        .zip(&losses)
        .map(|(dropped, param)| param.contains(&format!("\"dropped\":{dropped}")) || param.contains(&format!("dropped\\\":{dropped}")))
        .collect();
    assert_eq!(counts, [true, true, true], "{losses:?}");
    Ok(())
}


fn loss_ids_of(store: &Recorder) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(loss_inserts(store)?
        .iter()
        .map(|param| {
            param
                .split("\"id\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or("")
                .to_owned()
        })
        .collect())
}


async fn dropping_round_ids(path: &Path, key: RoundKey) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let scope = tenant_scope("acme")?;
    let store = recorder(false);
    let alerted = BTreeSet::new();
    let exec = alerted_executor(&store, &alerted);
    let known = known_of(&[]);
    let limits = Limits::default();
    let mut follower = Follower { key, ..Follower::default() };
    let mut text = lines(&[HEADER]);
    text.push_str(&(0..BURST).map(|index| format!("{}\n", row_at(index))).collect::<String>());
    fs::write(path, text)?;
    let first = run_round(&exec, &scope, &known, &mut follower, (path, &limits, NOW)).await?;
    append_rows(path, BURST, BURST)?;
    let second = run_round(&exec, &scope, &known, &mut follower, (path, &limits, NOW)).await?;
    assert_eq!((first.loss_alerts, second.loss_alerts), (1, 1));
    loss_ids_of(&store)
}


const PROCESS_START: u64 = 1_700_000_000_000_000;


const PROCESSES: usize = 4;


const LOSS_ROUNDS_EACH: usize = 2;


const ID_LENGTH: usize = 64;


#[tokio::test]
async fn two_processes_of_one_tenant_and_a_clock_step_never_share_a_loss_alert_id() -> TestResult {
    let dir = tempdir()?;
    let other = tempdir()?;
    let started = PROCESS_START;
    let first_path = dir.path().join("kea-leases4.csv");
    let dual_path = dir.path().join("kea-leases6.csv");
    let moved_path = other.path().join("kea-leases4.csv");
    let make = |path: &Path, begin: u64| RoundKey {
        path_digest: path_digest(path),
        lease_file: path.display().to_string(),
        started_micros: begin,
        round: 0,
    };
    let four = dropping_round_ids(&first_path, make(&first_path, started)).await?;
    let six = dropping_round_ids(&dual_path, make(&dual_path, started)).await?;
    let moved = dropping_round_ids(&moved_path, make(&moved_path, started)).await?;
    let restarted = dropping_round_ids(&first_path, make(&first_path, started + 1)).await?;
    let all: Vec<&String> = four.iter().chain(&six).chain(&moved).chain(&restarted).collect();
    assert_eq!(all.len(), LOSS_ROUNDS_EACH * PROCESSES);
    let distinct: BTreeSet<&&String> = all.iter().collect();
    assert_eq!(distinct.len(), all.len(), "{all:?}");
    assert!(all.iter().all(|id| id.len() == ID_LENGTH), "{all:?}");
    Ok(())
}


#[test]
fn the_round_key_of_a_process_holds_its_path_digest_a_real_start_and_round_zero() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("kea-leases4.csv");
    fs::write(&path, "x")?;
    let key = round_key(&path);
    assert_eq!((key.path_digest.clone(), key.round), (path_digest(&path), 0));
    assert!(key.started_micros > PROCESS_START, "{}", key.started_micros);
    assert!(round_key(&path).started_micros >= key.started_micros);
    Ok(())
}


fn conflicting_executor<'a>(
    store: &'a Recorder,
    alerted: &'a BTreeSet<String>,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> {
        if sql == INSERT_SQL && params.iter().any(|param| param.contains(DROPPED_RULE_ID)) {
            if let Ok(mut held) = store.statements.lock() {
                held.push(Statement { sql: sql.to_owned(), params });
            }
            Box::pin(ready(Ok(vec![vec!["0".to_owned()]])))
        } else {
            alerted_executor(store, alerted)(scope, sql, params)
        }
    }
}


#[tokio::test]
async fn a_loss_alert_the_insert_did_not_store_is_not_counted() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    let mut text = lines(&[HEADER]);
    text.push_str(&(0..BURST).map(|index| format!("{}\n", row_at(index))).collect::<String>());
    fs::write(&path, text)?;
    let scope = tenant_scope("acme")?;
    let store = recorder(false);
    let alerted = BTreeSet::new();
    let exec = conflicting_executor(&store, &alerted);
    let mut follower = Follower::default();
    let report = run_round(&exec, &scope, &known_of(&[]), &mut follower, (&path, &Limits::default(), NOW)).await?;
    assert_eq!((report.alerts, report.loss_alerts), (FRESH_IN_CHUNK, 0));
    assert_eq!(loss_inserts(&store)?.len(), 1);
    Ok(())
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


const NOT_DONE_YET: Duration = Duration::from_millis(200);


const ROUND_CAP_LINE: &str = "round cap of 3 rounds";


const LONG_PATH_CHARS: usize = 1_000;


const MAX_KEY_PATH_CHARS: usize = 400;


const ESCAPE: char = '\u{1b}';


const EXIT_THREE: u8 = 3;


const ROUND_CAP: usize = 10_000_000;


fn capture_dispatch() -> Result<(Arc<std::fs::File>, Dispatch), Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let capture = Arc::new(tempfile::tempfile()?);
    let writer = Arc::clone(&capture);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Arc::clone(&writer))
            .finish(),
    );
    Ok((capture, dispatch))
}


fn captured_text(capture: &Arc<std::fs::File>) -> Result<String, Box<dyn std::error::Error>> {
    let mut found = String::new();
    let mut file: &std::fs::File = capture;
    file.seek(SeekFrom::Start(0))?;
    file.read_to_string(&mut found)?;
    Ok(found)
}


fn gated_on(needle: &'static str, entered: Sender<()>, release: Receiver<()>, resumed: Arc<AtomicBool>) -> Handler {
    let held = Mutex::new(release);
    let first = AtomicBool::new(true);
    let inner = answering();
    Arc::new(move |sql| {
        if sql.contains(needle) && first.swap(false, Ordering::SeqCst) {
            if entered.send(()).is_err() {
                tracing::warn!("nobody waits for the statement");
            }
            if let Ok(receiver) = held.lock() {
                if let Err(error) = receiver.recv_timeout(HANG_GUARD) {
                    tracing::warn!(%error, "the statement was not released");
                }
            }
            resumed.store(true, Ordering::SeqCst);
        }
        inner(sql)
    })
}


fn running() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}


struct Engines {
    settings: Arc<ReloadEngine<ServiceSettings>>,
    known: Arc<ReloadEngine<KnownDevices>>,
}


fn engines_for(settings_file: &Path, stopping: &Arc<AtomicBool>) -> Result<Engines, Box<dyn std::error::Error>> {
    let baseline = load_settings(settings_file)?;
    let log = Arc::new(open_file_log(&baseline.audit_file)?);
    let settings_engine = open_service_settings_from(settings_file, baseline, reload_audit(&log, stopping))?;
    let start = current_config(&settings_engine);
    let known_engine = open_known(&start.known_file, reload_audit(&log, stopping))?;
    Ok(Engines {
        settings: Arc::new(settings_engine),
        known: Arc::new(known_engine),
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn reaching_the_round_cap_is_a_named_error_and_a_non_zero_exit() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let error = start_with(&settings_file, THREE, never(), no_wait, early_reloads()?)
        .await
        .err()
        .ok_or("the cap was not reported")?;
    assert!(matches!(error, ServeError::RoundCap { rounds: THREE }), "{error}");
    assert!(error.to_string().contains(ROUND_CAP_LINE), "{error}");
    let code = |result: &Result<(), ServeError>| format!("{:?}", exit_code(result));
    assert_eq!(code(&Err(error)), format!("{:?}", ExitCode::from(EXIT_THREE)));
    assert_eq!(code(&Ok(())), format!("{:?}", ExitCode::SUCCESS));
    assert_eq!(code(&Err(ServeError::Usage)), format!("{:?}", ExitCode::FAILURE));
    assert_eq!(MAX_ROUNDS, ROUND_CAP);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stop_during_the_migrations_ends_the_start_with_no_alert_written() -> TestResult {
    let dir = tempdir()?;
    let (entered_sender, entered_receiver) = channel();
    let (release_sender, release_receiver) = channel();
    let resumed = Arc::new(AtomicBool::new(false));
    let handler = gated_on("schema_migrations", entered_sender, release_receiver, Arc::clone(&resumed));
    let (mut fake, ca_pem) = fake_with(handler).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let interrupt = interrupt_when_entered(entered_receiver, Arc::new(AtomicBool::new(false)));
    let result = start_with(&settings_file, usize::MAX, interrupt, forever, early_reloads()?).await;
    assert!(!resumed.load(Ordering::SeqCst), "the start waited for the migration lock");
    release_sender.send(())?;
    result?;
    let statements = statements_so_far(&mut fake);
    assert!(
        statements
            .iter()
            .all(|sql| !sql.contains("dhcp_history_store") && !sql.contains("INSERT INTO alerts")),
        "{statements:?}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stop_asked_before_the_first_round_skips_it_and_writes_nothing() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut sources = Reloaders::default();
    let Engines {
        settings: settings_engine,
        known: known_engine,
    } = engines_for(&settings_file, &sources.stopping)?;
    let pg = load_pg_settings(&dir.path().join("pg.yaml"))?;
    let scope = tenant_scope("acme")?;
    let limits = Limits::default();
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let stop = serve(
        usize::MAX,
        (&settings_engine, &known_engine),
        (&pg, &scope, &limits),
        (forever, Box::pin(ready(Ok(())))),
        (&mut sources, None),
    )
    .await?;
    drop(guard);
    assert_eq!(stop, Stop::Interrupted);
    let logged = captured_text(&capture)?;
    assert!(logged.contains("stop asked before the first round, no round runs"), "{logged}");
    let statements = statements_so_far(&mut fake);
    assert!(statements.is_empty(), "{statements:?}");
    Ok(())
}


#[tokio::test]
async fn stop_asked_answers_at_once_and_passes_a_signal_error_on() -> TestResult {
    let mut stop: InterruptWait = Box::pin(ready(Ok(())));
    assert!(matches!(stop_asked(&mut stop).await, Some(Ok(()))));
    let mut quiet = never();
    assert!(stop_asked(&mut quiet).await.is_none());
    let mut broken: InterruptWait = Box::pin(ready(Err(io::Error::other("no signal"))));
    assert!(matches!(stop_asked(&mut broken).await, Some(Err(_))));
    Ok(())
}


fn serve_once_stopped(engines: Engines, pg_path: &Path) -> TestResult {
    let Engines {
        settings: settings_engine,
        known: known_engine,
    } = engines;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let pg = load_pg_settings(pg_path)?;
    let scope = tenant_scope("acme")?;
    let limits = Limits::default();
    let mut sources = Reloaders::default();
    let stop = runtime.block_on(serve(
        usize::MAX,
        (&settings_engine, &known_engine),
        (&pg, &scope, &limits),
        (forever, Box::pin(ready(Ok(())))),
        (&mut sources, None),
    ))?;
    assert_eq!(stop, Stop::Interrupted);
    Ok(())
}


fn serve_with_gate_held(settings_file: &Path, pg_file: &Path, hold_known: bool) -> TestResult {
    let Engines {
        settings: settings_engine,
        known: known_engine,
    } = engines_for(settings_file, &running())?;
    let settings_held = Arc::clone(&settings_engine);
    let known_held = Arc::clone(&known_engine);
    let known_guard = hold_known.then(|| known_held.gate.lock()).transpose().map_err(|_poisoned| "poisoned")?;
    let settings_guard = (!hold_known)
        .then(|| settings_held.gate.lock())
        .transpose()
        .map_err(|_poisoned| "poisoned")?;
    let pg_path = pg_file.to_path_buf();
    let (done_sender, done_receiver) = channel();
    let serving = std::thread::spawn(move || {
        let outcome = serve_once_stopped(
            Engines {
                settings: settings_engine,
                known: known_engine,
            },
            &pg_path,
        )
        .map_err(|error| error.to_string());
        done_sender.send(outcome)
    });
    assert!(
        done_receiver.recv_timeout(NOT_DONE_YET).is_err(),
        "serve returned while a reload held a gate"
    );
    drop((known_guard, settings_guard));
    done_receiver.recv_timeout(HANG_GUARD)??;
    serving.join().map_err(|_panic| "the serve thread panicked")??;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn serve_waits_for_a_reload_in_flight_on_either_engine_before_it_returns() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let pg_file = dir.path().join("pg.yaml");
    tokio::task::block_in_place(|| serve_with_gate_held(&settings_file, &pg_file, false))?;
    tokio::task::block_in_place(|| serve_with_gate_held(&settings_file, &pg_file, true))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_interrupt_stops_the_reload_sources_while_the_round_is_still_in_flight() -> TestResult {
    let dir = tempdir()?;
    let (entered_sender, entered_receiver) = channel();
    let (release_sender, release_receiver) = channel();
    let resumed = Arc::new(AtomicBool::new(false));
    let handler = gated_on("FROM dhcp_history_store(", entered_sender, release_receiver, Arc::clone(&resumed));
    let (mut fake, ca_pem) = fake_with(handler).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut sources = Reloaders::default();
    let Engines {
        settings: settings_engine,
        known: known_engine,
    } = engines_for(&settings_file, &sources.stopping)?;
    let start = current_config(&settings_engine);
    open_sources(
        &mut sources,
        early_reloads()?,
        (&settings_engine, &known_engine),
        (&settings_file, &start.known_file),
        production_spawn(),
    )?;
    let (stopped_sender, stopped_receiver) = channel();
    let marker: Stopper = Box::new(move || stopped_sender.send(()).is_ok());
    sources.stoppers.push(marker);
    let pg = load_pg_settings(&dir.path().join("pg.yaml"))?;
    let scope = tenant_scope("acme")?;
    let limits = Limits::default();
    let interrupt = interrupt_when_entered(entered_receiver, Arc::new(AtomicBool::new(false)));
    let driver = async {
        let reached = tokio::task::spawn_blocking(move || stopped_receiver.recv_timeout(HANG_GUARD)).await?;
        reached?;
        let still_held = !resumed.load(Ordering::SeqCst);
        release_sender.send(())?;
        Ok::<bool, Box<dyn std::error::Error>>(still_held)
    };
    let (stop, still_held) = tokio::join!(
        serve(
            usize::MAX,
            (&settings_engine, &known_engine),
            (&pg, &scope, &limits),
            (forever, interrupt),
            (&mut sources, None)
        ),
        driver
    );
    assert_eq!(stop?, Stop::Interrupted);
    assert!(still_held?, "the sources were stopped only after the round ended");
    let statements = statements_so_far(&mut fake);
    assert!(statements.iter().any(|sql| sql.contains("INSERT INTO alerts")), "{statements:?}");
    Ok(())
}


#[tokio::test]
async fn stop_sources_runs_every_stopper_once_and_reports_an_unclean_one() -> TestResult {
    let ran = Arc::new(AtomicUsize::new(0));
    let make = |clean: bool| -> Stopper {
        let counter = Arc::clone(&ran);
        Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            clean
        })
    };
    let mut sources = Reloaders::default();
    sources.stoppers.extend([make(true), make(false), make(true)]);
    assert!(!stop_sources(&mut sources).await?);
    assert_eq!(ran.load(Ordering::SeqCst), THREE);
    assert!(sources.stoppers.is_empty());
    assert!(stop_sources(&mut sources).await?);
    assert!(stop_all(vec![make(true)]));
    assert_eq!(ran.load(Ordering::SeqCst), THREE + 1);
    let mut dropped = Reloaders::default();
    dropped.stoppers.push(make(true));
    let switch = Arc::clone(&dropped.stopping);
    drop(dropped);
    assert!(switch.load(Ordering::SeqCst));
    assert_eq!(ran.load(Ordering::SeqCst), THREE + TWO);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_second_watch_that_cannot_start_stops_the_first_one() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut sources = Reloaders::default();
    let Engines {
        settings: settings_engine,
        known: known_engine,
    } = engines_for(&settings_file, &sources.stopping)?;
    let missing = dir.path().join("no-such-directory").join("known.txt");
    let refused = open_sources(
        &mut sources,
        early_reloads()?,
        (&settings_engine, &known_engine),
        (&settings_file, &missing),
        production_spawn(),
    )
    .err()
    .ok_or("the missing directory was watched")?;
    assert!(!refused.to_string().is_empty());
    Ok(())
}


#[test]
fn main_registers_every_signal_before_it_reads_anything() -> TestResult {
    let main = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bin/ostyr-dhcp.rs"))?;
    let hangup = main.find("early_reloads()").ok_or("no early SIGHUP registration")?;
    let stops = main.find("termination()").ok_or("no stop signal registration")?;
    let running = main.find("run(&arguments").ok_or("no run")?;
    assert!(hangup < stops && stops < running);
    let serve_source = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/serve.rs"))?;
    assert!(!serve_source.contains("early_reloads()"), "the signals are registered in main only");
    assert!(!serve_source.contains("keep_signals"));
    Ok(())
}


#[tokio::test]
async fn the_first_interrupt_is_announced_and_a_later_one_is_logged_by_name_and_ignored() -> TestResult {
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let (sender, receiver) = oneshot::channel();
    announce("SIGTERM", Some(sender));
    announce("SIGINT", None);
    drop(guard);
    receiver.await?;
    let logged = captured_text(&capture)?;
    assert!(logged.contains("interrupt received") && logged.contains("SIGTERM"), "{logged}");
    assert!(logged.contains("second interrupt ignored") && logged.contains("SIGINT"), "{logged}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_second_signal_reaches_the_announcer_and_the_task_ends_at_its_limit() -> TestResult {
    let terminate = signal(SignalKind::terminate())?;
    let interrupt = signal(SignalKind::interrupt())?;
    let (sender, receiver) = oneshot::channel();
    let task = tokio::spawn(dhcp_kea::serve::announce_interrupts(terminate, interrupt, sender, TWO as u64));
    let pid = std::process::id().to_string();
    assert!(Command::new("kill").arg("-TERM").arg(&pid).status()?.success());
    tokio::time::timeout(HANG_GUARD, receiver).await??;
    assert!(Command::new("kill").arg("-INT").arg(&pid).status()?.success());
    tokio::time::timeout(HANG_GUARD, task).await??;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_logs_a_second_interrupt_by_name_and_finishes_the_round_before_it_exits_zero() -> TestResult {
    let dir = tempdir()?;
    let (entered_sender, entered_receiver) = channel();
    let (release_sender, release_receiver) = channel();
    let (mut fake, ca_pem) = fake_with(gated(entered_sender, release_receiver)).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let service = spawn_service(&settings_file)?;
    tokio::task::block_in_place(|| entered_receiver.recv_timeout(HANG_GUARD))?;
    signal_child(&service, "-TERM")?;
    signal_child(&service, "-INT")?;
    let line = tokio::task::block_in_place(|| wait_for_line(&service, "second interrupt ignored"))?;
    assert!(line.contains("SIGTERM") || line.contains("SIGINT"), "{line}");
    release_sender.send(())?;
    tokio::task::block_in_place(|| finish(service))?;
    wait_for_statement(&mut fake, "INSERT INTO alerts").await
}


#[test]
fn a_clock_before_1970_gives_zero_and_is_logged_and_a_real_one_is_kept() -> TestResult {
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let before = micros_since_epoch(-1);
    let after = micros_since_epoch(i128::from(NOW));
    drop(guard);
    assert_eq!((before, after), (0, u64::try_from(NOW)?));
    let logged = captured_text(&capture)?;
    assert_eq!(logged.matches("the clock is before 1970").count(), 1, "{logged}");
    Ok(())
}


#[test]
fn the_round_key_names_the_lease_file_cleaned_and_bounded() -> TestResult {
    let long = format!("/var/lib/kea/{ESCAPE}{}", "a".repeat(LONG_PATH_CHARS));
    let key = round_key(Path::new(&long));
    assert!(!key.lease_file.contains(ESCAPE), "{}", key.lease_file);
    assert!(key.lease_file.starts_with("/var/lib/kea/"));
    assert!(key.lease_file.chars().count() < MAX_KEY_PATH_CHARS, "{}", key.lease_file.chars().count());
    Ok(())
}


#[test]
fn a_reload_after_the_stop_switch_is_refused_unapplied_and_writes_no_audit_record() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("dhcp.yaml");
    fs::write(&file, settings_text(dir.path(), MIN_INTERVAL))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let switch = running();
    let engine = open_service_settings_from(&file, load_settings(&file)?, reload_audit(&log, &switch))?;
    fs::write(&file, settings_text(dir.path(), LIVE_INTERVAL))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let audited = fs::read_to_string(dir.path().join("audit.log"))?;
    switch.store(true, Ordering::SeqCst);
    fs::write(&file, settings_text(dir.path(), CHANGED_INTERVAL))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("the service is stopping")),
        "{outcome:?}"
    );
    assert_eq!(current_config(&engine).interval_seconds, LIVE_INTERVAL);
    assert_eq!(fs::read_to_string(dir.path().join("audit.log"))?, audited);
    Ok(())
}


#[test]
fn stopping_a_file_watch_waits_for_the_reload_it_is_running() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("dhcp.yaml");
    fs::write(&file, settings_text(dir.path(), MIN_INTERVAL))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let (entered_sender, entered_receiver) = channel();
    let (release_sender, release_receiver) = channel();
    let held = Mutex::new(release_receiver);
    let audit_log = Arc::clone(&log);
    let audit = Box::new(move |entry| {
        if entered_sender.send(()).is_err() {
            tracing::warn!("nobody waits for the audit");
        }
        if let Ok(receiver) = held.lock() {
            if let Err(error) = receiver.recv_timeout(HANG_GUARD) {
                tracing::warn!(%error, "the audit was not released");
            }
        }
        append_declared(&audit_log, entry, &RELOAD_DECLARED_KEYS)
    });
    let engine = Arc::new(open_service_settings_from(&file, load_settings(&file)?, audit)?);
    let stopper = watch_stopper(Arc::clone(&engine), &file)?;
    replace_whole(&file, &settings_text(dir.path(), CHANGED_INTERVAL))?;
    entered_receiver.recv_timeout(HANG_GUARD)?;
    let (done_sender, done_receiver) = channel();
    let stopping = std::thread::spawn(move || done_sender.send(stop_all(vec![stopper])));
    assert!(
        done_receiver.recv_timeout(NOT_DONE_YET).is_err(),
        "the stop returned while a reload held the audit"
    );
    release_sender.send(())?;
    assert!(done_receiver.recv_timeout(HANG_GUARD)?);
    stopping.join().map_err(|_panic| "the stop thread panicked")??;
    assert_eq!(current_config(&engine).interval_seconds, CHANGED_INTERVAL);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_reaching_its_audit_after_the_interrupt_is_refused_while_the_round_is_in_flight() -> TestResult {
    let dir = tempdir()?;
    let (entered_sender, entered_receiver) = channel();
    let (release_sender, release_receiver) = channel();
    let resumed = Arc::new(AtomicBool::new(false));
    let handler = gated_on("FROM dhcp_history_store(", entered_sender, release_receiver, Arc::clone(&resumed));
    let (fake, ca_pem) = fake_with(handler).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut sources = Reloaders::default();
    let Engines {
        settings: settings_engine,
        known: known_engine,
    } = engines_for(&settings_file, &sources.stopping)?;
    let (reached_sender, reached_receiver) = channel();
    let (go_sender, go_receiver) = channel();
    let marker: Stopper = Box::new(move || reached_sender.send(()).is_ok() && go_receiver.recv_timeout(HANG_GUARD).is_ok());
    sources.stoppers.push(marker);
    let pg = load_pg_settings(&dir.path().join("pg.yaml"))?;
    let scope = tenant_scope("acme")?;
    let limits = Limits::default();
    let interrupt = interrupt_when_entered(entered_receiver, Arc::new(AtomicBool::new(false)));
    let audit_path = dir.path().join("audit.log");
    let probe = Arc::clone(&settings_engine);
    let driver = async {
        tokio::task::spawn_blocking(move || reached_receiver.recv_timeout(HANG_GUARD)).await??;
        let audited = fs::read_to_string(&audit_path)?;
        fs::write(&settings_file, settings_text(dir.path(), CHANGED_INTERVAL))?;
        let outcome = reload(&probe);
        let refused = matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("the service is stopping"));
        let unchanged = current_config(&probe).interval_seconds == MIN_INTERVAL;
        let silent = fs::read_to_string(&audit_path)? == audited;
        let still_in_flight = !resumed.load(Ordering::SeqCst);
        go_sender.send(())?;
        release_sender.send(())?;
        Ok::<_, Box<dyn std::error::Error>>((refused, unchanged, silent, still_in_flight, format!("{outcome:?}")))
    };
    let (stop, observed) = tokio::join!(
        serve(
            usize::MAX,
            (&settings_engine, &known_engine),
            (&pg, &scope, &limits),
            (forever, interrupt),
            (&mut sources, None)
        ),
        driver
    );
    assert_eq!(stop?, Stop::Interrupted);
    let (refused, unchanged, silent, still_in_flight, outcome) = observed?;
    assert!(still_in_flight, "the round had ended");
    assert!(refused, "{outcome}");
    assert!(unchanged && silent, "the refused reload was applied or audited: {outcome}");
    Ok(())
}


#[test]
fn a_later_interrupt_is_logged_at_powers_of_two_only_and_every_one_is_counted() -> TestResult {
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let (sender, mut receiver) = oneshot::channel();
    let mut pending = Some(sender);
    announce_counted("SIGTERM", 1, &mut pending);
    assert!(pending.is_none());
    assert!(receiver.try_recv().is_ok());
    let before = captured_text(&capture)?.matches("second interrupt ignored").count();
    announce_counted("SIGINT", THREE as u64, &mut pending);
    let after_third = captured_text(&capture)?.matches("second interrupt ignored").count();
    announce_counted("SIGINT", TWO as u64 * TWO as u64, &mut pending);
    drop(guard);
    let after_fourth = captured_text(&capture)?.matches("second interrupt ignored").count();
    assert_eq!((before, after_third, after_fourth), (0, 0, 1));
    Ok(())
}


#[test]
fn the_round_key_shows_the_absolute_lease_path_and_a_path_without_one_as_written() -> TestResult {
    let relative = round_key(Path::new("leases.csv"));
    assert!(
        relative.lease_file.starts_with('/') && relative.lease_file.ends_with("/leases.csv"),
        "{}",
        relative.lease_file
    );
    let (capture, dispatch) = capture_dispatch()?;
    let guard = tracing::dispatcher::set_default(&dispatch);
    let empty = round_key(Path::new(""));
    drop(guard);
    assert_eq!(empty.lease_file, "");
    assert!(captured_text(&capture)?.contains("no absolute form"));
    Ok(())
}


const HISTORY_DOWN_ROUNDS: usize = 3;


const READABLE: usize = 9_000;


fn flaky<'a>(
    store: &'a Recorder,
    alerted: &'a BTreeSet<String>,
    history_down: &'a AtomicUsize,
    insert_fails_at: Option<(&'a AtomicUsize, usize)>,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    let inner = alerted_executor(store, alerted);
    move |scope, sql, params| -> RowFuture<'a> {
        let history_refused = sql == STORE_SQL
            && history_down
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1))
                .is_ok();
        let insert_refused = sql == INSERT_SQL && insert_fails_at.is_some_and(|(seen, nth)| seen.fetch_add(1, Ordering::SeqCst) == nth);
        if history_refused || insert_refused {
            Box::pin(ready(Err(PgError::InvalidTenant)))
        } else {
            inner(scope, sql, params)
        }
    }
}


struct Drive {
    errors: Vec<bool>,
    waiting: Vec<usize>,
    unstored: Vec<usize>,
    statements: Vec<Statement>,
}


async fn drive(path: &Path, history_down: usize, rounds: usize) -> Result<Drive, Box<dyn std::error::Error>> {
    let scope = tenant_scope("acme")?;
    let store = recorder(false);
    let alerted = BTreeSet::new();
    let down = AtomicUsize::new(history_down);
    let exec = flaky(&store, &alerted, &down, None);
    let known = known_of(&[]);
    let limits = Limits::default();
    let mut follower = Follower::default();
    let mut errors = Vec::new();
    let mut waiting = Vec::new();
    let mut unstored = Vec::new();
    for _round in 0..rounds {
        let outcome = run_round(&exec, &scope, &known, &mut follower, (path, &limits, NOW)).await;
        errors.push(matches!(outcome, Err(RoundError::History(_))));
        waiting.push(follower.waiting.len());
        unstored.push(follower.unstored.len());
    }
    let statements = seen_sql(&store)?.into_iter().filter(|found| found.sql != STORE_SQL).collect();
    Ok(Drive {
        errors,
        waiting,
        unstored,
        statements,
    })
}


#[tokio::test]
async fn a_history_that_fails_three_times_alerts_and_drops_exactly_as_a_healthy_one_does() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    let mut text = lines(&[HEADER]);
    text.push_str(&(0..READABLE).map(|index| format!("{}\n", row_at(index))).collect::<String>());
    fs::write(&path, text)?;
    let rounds = HISTORY_DOWN_ROUNDS + 1;
    let healthy = drive(&path, 0, rounds).await?;
    let failing = drive(&path, HISTORY_DOWN_ROUNDS, rounds).await?;
    assert_eq!(failing.errors, vec![true, true, true, false]);
    assert_eq!(failing.unstored, vec![READABLE, READABLE, READABLE, 0]);
    assert_eq!(failing.waiting, healthy.waiting);
    assert_eq!(failing.waiting.first(), Some(&(BURST / TWO)));
    let comparable =
        |run: &Drive| -> Vec<(String, Vec<String>)> { run.statements.iter().map(|found| (found.sql.clone(), found.params.clone())).collect() };
    assert_eq!(comparable(&failing), comparable(&healthy));
    let losses = failing
        .statements
        .iter()
        .filter(|found| found.sql == INSERT_SQL)
        .flat_map(|found| found.params.iter())
        .filter(|param| param.contains(DROPPED_RULE_ID))
        .count();
    assert_eq!(losses, 1);
    Ok(())
}


#[tokio::test]
async fn while_leases_are_unstored_the_file_is_not_read_and_nothing_is_alerted_twice() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    fs::write(&path, lines(&[HEADER, KNOWN_ROW, UNKNOWN_ROW]))?;
    let scope = tenant_scope("acme")?;
    let store = recorder(false);
    let down = AtomicUsize::new(TWO);
    let alerted = BTreeSet::new();
    let exec = flaky(&store, &alerted, &down, None);
    let known = known_of(&[KNOWN_MAC]);
    let limits = Limits::default();
    let mut follower = Follower::default();
    let first = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await;
    assert!(matches!(first, Err(RoundError::History(_))));
    assert_eq!((follower.pending.len(), follower.unstored.len()), (0, TWO));
    let mut file = fs::OpenOptions::new().append(true).open(&path)?;
    io::Write::write_all(&mut file, lines(&[THIRD_ROW]).as_bytes())?;
    let second = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await;
    assert!(matches!(second, Err(RoundError::History(_))));
    assert_eq!((follower.pending.len(), follower.unstored.len()), (0, TWO));
    let third = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!((third.leases, follower.unstored.len()), (0, 0));
    let fourth = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!(fourth.leases, 1);
    let mac_alerts = seen_sql(&store)?
        .into_iter()
        .filter(|found| found.sql == INSERT_SQL)
        .flat_map(|found| found.params)
        .filter(|param| param.contains(UNKNOWN_MAC))
        .count();
    assert_eq!(mac_alerts, 1);
    Ok(())
}


#[tokio::test]
async fn an_alert_step_that_fails_midway_moves_nothing_even_when_the_history_failed_too() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    let mut text = lines(&[HEADER]);
    text.push_str(&(0..READABLE).map(|index| format!("{}\n", row_at(index))).collect::<String>());
    fs::write(&path, text)?;
    let scope = tenant_scope("acme")?;
    let store = recorder(false);
    let alerted = BTreeSet::new();
    let down = AtomicUsize::new(1);
    let inserts = AtomicUsize::new(0);
    let exec = flaky(&store, &alerted, &down, Some((&inserts, 1)));
    let mut follower = Follower::default();
    let failed = run_round(&exec, &scope, &known_of(&[]), &mut follower, (&path, &Limits::default(), NOW)).await;
    assert!(matches!(failed, Err(RoundError::History(_))), "{failed:?}");
    assert_eq!(
        (follower.pending.len(), follower.unstored.len(), follower.waiting.len()),
        (READABLE, 0, 0)
    );
    assert_eq!(follower.key.round, 0);
    Ok(())
}


#[tokio::test]
async fn unstored_leases_stored_on_the_retry_are_dropped_even_when_that_rounds_alert_step_fails() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("leases.csv");
    let mut text = lines(&[HEADER]);
    text.push_str(&(0..READABLE).map(|index| format!("{}\n", row_at(index))).collect::<String>());
    fs::write(&path, text)?;
    let scope = tenant_scope("acme")?;
    let store = recorder(false);
    let alerted = BTreeSet::new();
    let down = AtomicUsize::new(1);
    let lookup_down = AtomicBool::new(false);
    let inner = flaky(&store, &alerted, &down, None);
    let exec = |call_scope: TenantScope, sql: &'static str, call_params: Vec<String>| -> RowFuture<'_> {
        if sql == ALERTED_SQL && lookup_down.load(Ordering::SeqCst) {
            Box::pin(ready(Err(PgError::InvalidTenant)))
        } else {
            inner(call_scope, sql, call_params)
        }
    };
    let known = known_of(&[]);
    let limits = Limits::default();
    let mut follower = Follower::default();
    let first = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await;
    assert!(matches!(first, Err(RoundError::History(_))));
    assert_eq!(follower.unstored.len(), READABLE);
    assert!(!follower.waiting.is_empty());
    lookup_down.store(true, Ordering::SeqCst);
    let second = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await;
    assert!(matches!(second, Err(RoundError::LookupFailed)), "{second:?}");
    assert!(follower.unstored.is_empty());
    lookup_down.store(false, Ordering::SeqCst);
    append_rows(&path, READABLE, 1)?;
    let third = run_round(&exec, &scope, &known, &mut follower, (&path, &limits, NOW)).await?;
    assert_eq!(third.leases, 1);
    Ok(())
}


const BUS_MESSAGES: usize = 11;


const BUS_ADDRESS_BASE: u64 = 10;


const BUS_STORED_NANOS: u64 = 1_796_983_230_000_000_000;


fn bus_event(address: &str, mac: &str) -> String {
    format!(
        "{{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{{\"version\":\"8.11\"}},\"event\":{{\"kind\":\"event\",\"category\":[\"network\"],\"type\":[\"info\"],\
         \"action\":\"lease-assigned\",\"dataset\":\"kea.lease\",\"module\":\"kea\",\"start\":\"2026-12-11T09:00:00Z\",\"end\":\"2026-12-11T10:00:00Z\"}},\
         \"host\":{{\"hostname\":\"pc01\"}},\"source\":{{\"ip\":\"{address}\",\"mac\":\"{mac}\"}},\
         \"labels\":{{\"subnet_id\":\"1\",\"ostyr_producer\":\"site-collector/kea\"}},\"tenant\":\"acme\"}}"
    )
}


fn bus_batch(count: u64) -> String {
    let events: Vec<serde_json::Value> = (0..count)
        .map(|number| {
            serde_json::json!({
                "token": number + 1,
                "subject": "events.acme",
                "payload": bus_event(&format!("10.0.0.{}", BUS_ADDRESS_BASE + number), &format!("aa:bb:cc:dd:ee:{:02x}", BUS_ADDRESS_BASE + number)),
                "id": format!("acme:site1:{}:0", number + 1),
            })
        })
        .collect();
    serde_json::Value::Array(events).to_string()
}


fn delivery_of_json(item: &serde_json::Value) -> siem_ingest::model::Delivery {
    let text = |key: &str| item.get(key).and_then(serde_json::Value::as_str).map(str::to_owned);
    siem_ingest::model::Delivery {
        subject: text("subject").unwrap_or_else(String::new),
        payload: text("payload").unwrap_or_else(String::new).into_bytes(),
        token: item.get("token").and_then(serde_json::Value::as_u64).unwrap_or(0),
        message_ids: text("id").into_iter().collect(),
        stored_nanos: Some(BUS_STORED_NANOS),
        stream_sequence: None,
    }
}


fn take_batch(dir: &Path, max: usize) -> Result<Vec<siem_ingest::model::Delivery>, core_config::types::BoxError> {
    if dir.join("down").exists() {
        Err("the bus is down".into())
    } else {
        let file = dir.join("batch.json");
        let held: Vec<serde_json::Value> = if file.exists() {
            serde_json::from_str(&fs::read_to_string(&file)?)?
        } else {
            Vec::new()
        };
        let (now, later) = held.split_at(held.len().min(max));
        fs::write(&file, serde_json::Value::Array(later.to_vec()).to_string())?;
        Ok(now.iter().map(delivery_of_json).collect())
    }
}


fn record_ack(dir: &Path, token: u64) -> Result<(), core_config::types::BoxError> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new().append(true).create(true).open(dir.join("acked"))?;
    writeln!(file, "{token}")?;
    Ok(())
}


fn standin(
    settings: Arc<ReloadEngine<siem_ingest::settings::IngestSettings>>,
    _target: siem_ingest::model::SessionTarget,
) -> Result<siem_ingest::model::Wiring, siem_ingest::error::NatsError> {
    let held = current_config(&settings);
    let dir = held.nats_ca_file.clone().ok_or(siem_ingest::error::NatsError::NotConnected)?;
    let max = held.max_batch_messages;
    let ack_dir = dir.clone();
    Ok(siem_ingest::model::Wiring {
        fetch: Box::new(move |_max| take_batch(&dir, max)),
        ack: Box::new(move |token, _action| record_ack(&ack_dir, token)),
        dead_letter: Box::new(|_tenant, _payload, _reason| Err("no dead letters".into())),
        progress: Arc::new(|| Ok(())),
        pulls: Arc::new(siem_ingest::model::PullCounts::default()),
    })
}


fn write_bus_site(dir: &Path, port: u16, ca_pem: &str, max_messages: usize) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let site = write_site(dir, port, ca_pem)?;
    fs::create_dir_all(dir.join("bus"))?;
    fs::write(dir.join("sources"), "site1 10.0.0.0/8\n")?;
    fs::write(dir.join("bus/batch.json"), bus_batch(BUS_MESSAGES as u64))?;
    fs::write(
        &site,
        format!(
            "tenant: acme\npg_settings: {}\nnats:\n  url: nats://127.0.0.1:4222\n  sources_file: {}\n  ca_file: {}\n  max_messages: {max_messages}\n\
             known_file: {}\naudit_file: {}\ninterval_seconds: {MIN_INTERVAL}\nstatement_deadline_seconds: 30\n",
            dir.join("pg.yaml").display(),
            dir.join("sources").display(),
            dir.join("bus").display(),
            dir.join("known.txt").display(),
            dir.join("audit.log").display(),
        ),
    )?;
    Ok(site)
}


async fn guarded<Output>(work: impl Future<Output = Output>) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(tokio::time::timeout(HANG_GUARD, work)
        .await
        .map_err(|_elapsed| "hang guard: the service did not end")?)
}


fn acks_reach(dir: &Path, count: usize) -> InterruptWait {
    let file = dir.join("bus/acked");
    Box::pin(async move {
        let mut done = false;
        let mut attempts = 0;
        while !done && attempts < MAX_POLLS {
            done = fs::read_to_string(&file).is_ok_and(|text| text.lines().count() >= count);
            if !done {
                tokio::time::sleep(POLL_STEP).await;
            }
            attempts += 1;
        }
        Ok(())
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_entry_serves_the_event_bus_mode_through_the_link_it_is_given_and_a_backlog_skips_the_pause() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_bus_site(dir.path(), fake.port, &ca_pem, 1)?;
    start(
        &settings_file,
        usize::MAX,
        acks_reach(dir.path(), BUS_MESSAGES),
        (early_reloads()?, standin),
    )
    .await?;
    let acked = fs::read_to_string(dir.path().join("bus/acked"))?;
    assert_eq!(acked.lines().count(), BUS_MESSAGES, "{acked}");
    wait_for_statement(&mut fake, "dhcp_history_store").await?;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_bus_that_is_down_at_the_first_fetch_ends_the_start_with_a_named_error() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_bus_site(dir.path(), fake.port, &ca_pem, BUS_MESSAGES)?;
    fs::write(dir.path().join("bus/down"), "")?;
    let error = guarded(start(&settings_file, usize::MAX, never(), (early_reloads()?, standin)))
        .await?
        .err()
        .ok_or("expected an error")?;
    assert!(error.to_string().contains("dhcp-acme"), "{error}");
    assert!(!dir.path().join("bus/acked").exists());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn both_sources_neither_and_a_bad_allowlist_end_the_start() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_bus_site(dir.path(), fake.port, &ca_pem, BUS_MESSAGES)?;
    let good = fs::read_to_string(&settings_file)?;
    fs::write(&settings_file, format!("lease_file: {}\n{good}", dir.path().join("leases.csv").display()))?;
    let both = guarded(start(&settings_file, usize::MAX, never(), (early_reloads()?, standin)))
        .await?
        .err()
        .ok_or("both")?;
    assert!(both.to_string().contains("exactly one"), "{both}");
    fs::write(&settings_file, good.replace("nats:\n", "nats_unused:\n"))?;
    assert!(guarded(start(&settings_file, usize::MAX, never(), (early_reloads()?, standin)))
        .await?
        .is_err());
    fs::write(&settings_file, &good)?;
    fs::write(dir.path().join("sources"), "site1 !tag\n")?;
    let bad = guarded(start(&settings_file, usize::MAX, never(), (early_reloads()?, standin)))
        .await?
        .err()
        .ok_or("bad list")?;
    assert!(bad.to_string().contains("sources"), "{bad}");
    Ok(())
}


fn retention_text(dir: &Path, value: &str) -> String {
    format!("{}retention_days: {value}\n", settings_text(dir, MIN_INTERVAL))
}


#[test]
fn the_retention_is_optional_bounded_and_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("dhcp.yaml");
    fs::write(&file, settings_text(dir.path(), MIN_INTERVAL))?;
    assert_eq!(load_settings(&file)?.retention_days, DEFAULT_RETENTION_DAYS);
    for accepted in [1, MAX_RETENTION_DAYS] {
        fs::write(&file, retention_text(dir.path(), &accepted.to_string()))?;
        assert_eq!(load_settings(&file)?.retention_days, accepted);
    }
    for refused in ["0", "3651", "-1", "\"30\"", "thirty", "30.5", "~", ""] {
        fs::write(&file, retention_text(dir.path(), refused))?;
        let error = load_settings(&file).err().ok_or_else(|| format!("accepted {refused:?}"))?;
        assert!(error.to_string().contains("retention_days"), "{refused:?}: {error}");
    }
    Ok(())
}


#[test]
fn an_invalid_retention_at_a_reload_keeps_the_old_one_and_a_valid_one_is_live() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("dhcp.yaml");
    fs::write(&file, retention_text(dir.path(), "90"))?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_service_settings_from(&file, load_settings(&file)?, reload_audit(&log, &running()))?;
    fs::write(&file, retention_text(dir.path(), "0"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).retention_days, OLD_DAYS);
    fs::write(&file, retention_text(dir.path(), "30"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).retention_days, NEW_DAYS);
    assert!(fs::read_to_string(dir.path().join("audit.log"))?.contains("retention_days"));
    Ok(())
}


/// The retention the next history statement binds: the last but one of its `|` separated parameters.
async fn next_bound_retention(fake: &mut Fake) -> Result<String, Box<dyn std::error::Error>> {
    let mut found = None;
    let mut attempts = 0;
    while found.is_none() && attempts < MAX_STATEMENTS {
        let statement = tokio::time::timeout(HANG_GUARD, fake.statements.recv()).await?.ok_or("the fake closed")?;
        found = statement
            .strip_prefix("PARAMS ")
            .filter(|params| params.contains("\"identity\""))
            .and_then(|params| params.rsplit('|').nth(1))
            .map(str::to_owned);
        attempts += 1;
    }
    Ok(found.ok_or("no history statement")?)
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_binds_the_default_retention_then_a_reloaded_one_at_the_next_round() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(answering()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let service = spawn_service(&settings_file)?;
    tokio::task::block_in_place(|| wait_for_line(&service, SERVING_MARKER))?;
    assert_eq!(next_bound_retention(&mut fake).await?, DEFAULT_RETENTION_DAYS.to_string());
    fs::write(&settings_file, retention_text(dir.path(), "30"))?;
    signal_child(&service, "-HUP")?;
    tokio::task::block_in_place(|| wait_for_audit(&dir.path().join("audit.log"), "retention_days"))?;
    fs::write(dir.path().join("leases.csv"), lines(&[HEADER, KNOWN_ROW, UNKNOWN_ROW, THIRD_ROW]))?;
    assert_eq!(next_bound_retention(&mut fake).await?, NEW_DAYS.to_string());
    signal_child(&service, "-TERM")?;
    tokio::task::block_in_place(|| finish(service))
}
