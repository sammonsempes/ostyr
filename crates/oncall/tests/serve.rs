#![cfg(unix)]


#[path = "common/capture.rs"]
mod capture;
#[path = "common/localhost.rs"]
mod localhost;
#[path = "common/private.rs"]
mod private;
#[path = "common/sink.rs"]
mod sink;
#[path = "common/types.rs"]
mod types;
#[path = "serve/words.rs"]
mod words;


use alerts::id::alert_id;
use capture::{Capture, ANCHOR};
use core_audit::error::AuditError;
use core_audit::log::open_file_log;
use core_config::heartbeat::{round_start, unreached_only, HeartbeatState, RoundRecord, StoreName, Verdict, VerdictState};
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use core_pg::settings::{load_settings as load_pg_settings, PgSettings};
use localhost::test_pki;
use oncall::alert_source::{Round, TenantCounts};
use oncall::error::{SourceError, StoreError};
use oncall::serve::{alerts_executor, watched_execute, Audits, Heartbeat, ServiceSettings};
use oncall::serve::{
    audit_purge, boxed_reload_audit, finish_code, interrupt_wait, is_deadline, load_service, note_deadline, open_service_settings, open_session,
    pause, poll_round, purge_entry, purge_rows, refresh, remove_heartbeat, report, round_summary, service_state, start, start_only_changed,
    start_with, store_deadline, touch_heartbeat, validate_service, wait_for_signals, watched_rows, Finish, PurgeDeadlines, FAILURE_EXIT_CODE,
    ROUND_CAP_EXIT_CODE,
};
use oncall::types::{InterruptWait, PurgedCounts};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT8_OID, TEXT_OID};
use pg_fake::types::Handler;
use private::write_private;
use rcgen::SanType;
use sink::spawn_sink;
use std::cell::{Cell, RefCell};
use std::fs;
use std::future::{pending, ready};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;
use types::TestResult;


const TIMESTAMPTZ_OID: i32 = 1184;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-oncall");


const CLOSED_PORT: u16 = 1;


const PG_PASSWORD: &str = "p";


const ONE_ROUND: usize = 1;


fn no_heartbeat() -> Heartbeat {
    Heartbeat {
        path: None,
        state: Cell::new(HeartbeatState::default()),
        verdict: Cell::new(VerdictState::default()),
        dispatched: Cell::new(0),
        memory: RefCell::default(),
    }
}


/// Pairs of digits of an alert id.
const ID_PAIRS: usize = 32;


const MAX_YIELDS: usize = 10_000;


const MAX_STATEMENTS: usize = 1_000;


const GENEROUS: Duration = Duration::from_secs(30);


const HUNG_ROLLBACK: Duration = Duration::from_millis(50);


const THREE: usize = 3;


const BETA_ROWS: usize = 3;


const GAMMA_ROWS: usize = 4;


const SLOWER: u64 = 2;


const THIRD_INTERVAL: u64 = 3;


const MANY_TENANTS: usize = 1_000;


const TWO_OPENED: usize = 2;


const SERVING_MARKER: &str = "serving";


const ROUND_MARKER: &str = "round: ";


const SEVERITIES: &str = "    informational: info\n    low: info\n    medium: ticket\n    high: page\n    critical: page-now\n";


fn source_text(interval: u64) -> String {
    format!("source:\n  tenants: [acme]\n  max_per_poll: 5\n  interval_seconds: {interval}\n  severity_map:\n{SEVERITIES}")
}


fn settings_text(dir: &Path, label: &str, interval: u64) -> String {
    format!(
        "pg_settings: {}\nlabel: {label}\naudit_file: {}\n{}",
        dir.join("pg.yaml").display(),
        dir.join("audit.log").display(),
        source_text(interval)
    )
}


fn write_site(dir: &Path, port: u16, ca_pem: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    write_private(&dir.join("pg.pass"), PG_PASSWORD.as_bytes())?;
    fs::write(dir.join("ca.pem"), ca_pem)?;
    fs::write(
        dir.join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            dir.join("pg.pass").display(),
            dir.join("ca.pem").display()
        ),
    )?;
    let settings_file = dir.join("oncall.yaml");
    fs::write(&settings_file, settings_text(dir, "poller-a", 1))?;
    Ok(settings_file)
}


async fn fake_with(handler: Handler) -> Result<(Fake, String), Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    Ok((fake, pki.ca_pem))
}


fn accepting() -> Handler {
    Arc::new(|_| Reply::Done)
}


fn source_row() -> Vec<String> {
    let event_ids = vec!["e1".to_owned()];
    vec![
        alert_id("acme", "rule", &event_ids),
        "rule".to_owned(),
        "<!channel> disk".to_owned(),
        "high".to_owned(),
        "2026-11-10T10:00:00Z".to_owned(),
        "1".to_owned(),
        "host-1".to_owned(),
        String::new(),
        "[\"e1\"]".to_owned(),
        "{}".to_owned(),
        "false".to_owned(),
        "2".to_owned(),
    ]
}


fn serving(lease: bool) -> Handler {
    Arc::new(move |sql| {
        if sql.contains("WITH RECURSIVE held") {
            Reply::Rows(vec![vec!["beta".to_owned(), "3".to_owned()]])
        } else if sql.starts_with("WITH already") {
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_OID, TIMESTAMPTZ_OID, TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID],
                columns: vec![INT8_OID, INT8_OID],
                rows: vec![vec![int8_cell(1), int8_cell(0)]],
            }
        } else if sql.starts_with("INSERT INTO oncall_poller_lease") {
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_OID, INT8_OID],
                columns: vec![TEXT_OID],
                rows: if lease { vec![vec![Some(b"x".to_vec())]] } else { Vec::new() },
            }
        } else if sql.starts_with("SELECT a.id") {
            Reply::Rows(vec![source_row()])
        } else {
            Reply::Done
        }
    })
}


fn run_to_end(arguments: &[&Path]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(PROGRAM).args(arguments).stdin(Stdio::null()).output()?)
}


fn refused_with(output: &Output, marker: &str) -> TestResult {
    let text = String::from_utf8(output.stderr.clone())?;
    assert_eq!(output.status.code(), Some(i32::from(FAILURE_EXIT_CODE)), "{text}");
    assert!(text.contains(marker), "{text}");
    Ok(())
}


fn wait_for(reader: &mut BufReader<ChildStderr>, marker: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(reader
        .by_ref()
        .lines()
        .find_map(|line| line.map(|text| text.contains(marker).then_some(text)).transpose())
        .ok_or("the child ended before the marker")??)
}


fn signal(child: &Child, name: &str) -> TestResult {
    let status = Command::new("kill").arg(name).arg(child.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


fn spawn_service(settings_file: &Path) -> Result<Child, Box<dyn std::error::Error>> {
    Ok(Command::new(PROGRAM)
        .arg(settings_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?)
}


fn finish(mut child: Child, mut reader: BufReader<ChildStderr>) -> Result<String, Box<dyn std::error::Error>> {
    let mut rest = String::new();
    reader.read_to_string(&mut rest)?;
    let exit = child.wait()?;
    assert_eq!(exit.code(), Some(0), "{rest}");
    Ok(rest)
}


fn never() -> InterruptWait {
    Box::pin(pending())
}


fn counts() -> PurgedCounts {
    [("beta".to_owned(), BETA_ROWS), ("gamma".to_owned(), GAMMA_ROWS)].into_iter().collect()
}


async fn connected(handler: Handler) -> Result<(Fake, PgSettings, tokio_postgres::Client, tempfile::TempDir), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(handler).await?;
    write_site(dir.path(), fake.port, &ca_pem)?;
    let pg = load_pg_settings(&dir.path().join("pg.yaml"))?;
    let client = connect(&pg).await?;
    Ok((fake, pg, client, dir))
}


#[test]
fn a_missing_or_extra_argument_prints_the_usage_and_fails() -> TestResult {
    refused_with(&run_to_end(&[])?, "usage: ostyr-oncall <settings.yaml>")?;
    refused_with(&run_to_end(&[Path::new("a"), Path::new("b")])?, "usage: ostyr-oncall")
}


#[test]
fn an_unreadable_settings_file_is_a_named_error() -> TestResult {
    let dir = tempdir()?;
    refused_with(&run_to_end(&[&dir.path().join("absent.yaml")])?, "absent.yaml")
}


#[test]
fn an_invalid_settings_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let settings_file = dir.path().join("oncall.yaml");
    fs::write(&settings_file, "label: [\n")?;
    refused_with(&run_to_end(&[&settings_file])?, "oncall.yaml")
}


#[test]
fn a_settings_file_without_an_audit_path_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let settings_file = dir.path().join("oncall.yaml");
    fs::write(
        &settings_file,
        format!("pg_settings: {}\nlabel: a\n{}", dir.path().join("pg.yaml").display(), source_text(1)),
    )?;
    refused_with(&run_to_end(&[&settings_file])?, "audit_file")
}


#[test]
fn an_unwritable_audit_path_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let missing = dir.path().join("absent").join("audit.log");
    let text = fs::read_to_string(&settings_file)?.replace(&dir.path().join("audit.log").display().to_string(), &missing.display().to_string());
    fs::write(&settings_file, text)?;
    let output = run_to_end(&[&settings_file])?;
    assert_eq!(output.status.code(), Some(i32::from(FAILURE_EXIT_CODE)));
    assert!(!output.stderr.is_empty());
    assert!(!missing.exists());
    Ok(())
}


#[test]
fn a_missing_pg_settings_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    fs::remove_file(dir.path().join("pg.yaml"))?;
    refused_with(&run_to_end(&[&settings_file])?, "pg.yaml")
}


#[test]
fn a_database_that_refuses_the_connection_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let output = run_to_end(&[&settings_file])?;
    assert_eq!(output.status.code(), Some(i32::from(FAILURE_EXIT_CODE)));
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
    assert_eq!(output.status.code(), Some(i32::from(FAILURE_EXIT_CODE)));
    assert!(!output.stderr.is_empty());
    Ok(())
}


async fn serve_one_round_then(name: &str) -> Result<(String, String), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(serving(true)).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut child = spawn_service(&settings_file)?;
    let mut reader = BufReader::new(child.stderr.take().ok_or("no stderr")?);
    tokio::task::block_in_place(|| wait_for(&mut reader, SERVING_MARKER))?;
    let round = tokio::task::block_in_place(|| wait_for(&mut reader, ROUND_MARKER))?;
    let audit = fs::read_to_string(dir.path().join("audit.log"))?;
    signal(&child, name)?;
    let rest = tokio::task::block_in_place(|| finish(child, reader))?;
    Ok((audit, format!("{round}\n{rest}")))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_audits_the_purge_into_its_file_and_exits_zero_on_sigint() -> TestResult {
    let (audit, rest) = serve_one_round_then("-INT").await?;
    assert!(audit.contains("oncall.outbox.purge"), "{audit} / {rest}");
    assert!(audit.contains("beta=3"), "{audit}");
    assert!(audit.lines().all(|line| line.contains("\"tenant\":\"all\"")), "{audit}");
    assert!(!audit.contains("acme"), "{audit}");
    assert_eq!(audit.lines().count(), ONE_ROUND);
    assert!(rest.contains("leased=true"), "{rest}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_exits_zero_on_sigterm() -> TestResult {
    let (audit, rest) = serve_one_round_then("-TERM").await?;
    assert!(audit.contains("oncall.outbox.purge"), "{audit} / {rest}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_poller_that_does_not_hold_the_lease_purges_nothing_and_says_so() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(serving(false)).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut child = spawn_service(&settings_file)?;
    let mut reader = BufReader::new(child.stderr.take().ok_or("no stderr")?);
    let warned = tokio::task::block_in_place(|| wait_for(&mut reader, "another on-call poller holds the lease"))?;
    let round = tokio::task::block_in_place(|| wait_for(&mut reader, ROUND_MARKER))?;
    signal(&child, "-INT")?;
    let rest = format!("{warned}\n{round}\n{}", tokio::task::block_in_place(|| finish(child, reader))?);
    let statements: Vec<String> = std::iter::from_fn(|| fake.statements.try_recv().ok()).take(MAX_STATEMENTS).collect();
    assert!(rest.contains("another on-call poller holds the lease"), "{rest}");
    assert!(rest.contains("leased=false"), "{rest}");
    assert!(!statements.iter().any(|sql| sql.contains("WITH RECURSIVE held")));
    assert_eq!(fs::read_to_string(dir.path().join("audit.log"))?.lines().count(), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn start_returns_the_round_cap_after_its_rounds_when_nothing_interrupts() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(serving(true)).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    assert_eq!(start(&settings_file, ONE_ROUND, never()).await?, Finish::RoundCap);
    let audit = fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(audit.contains("oncall.outbox.purge"), "{audit}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn start_returns_interrupted_when_the_interrupt_arrives() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    assert_eq!(start(&settings_file, usize::MAX, Box::pin(ready(Ok(())))).await?, Finish::Interrupted);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_interrupt_wait_is_an_error() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let failing: InterruptWait = Box::pin(ready(Err(io::Error::other("no signal"))));
    let error = start(&settings_file, usize::MAX, failing).await.err().ok_or("expected an error")?;
    assert!(error.to_string().contains("no signal"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_holder_label_that_is_not_a_token_is_refused_at_load() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    fs::write(&settings_file, settings_text(dir.path(), "bad label", 1))?;
    let error = start(&settings_file, ONE_ROUND, never()).await.err().ok_or("expected an error")?;
    assert!(error.to_string().contains("label"), "{error}");
    Ok(())
}


#[test]
fn the_settings_are_validated_after_parsing() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let settings = load_service(&settings_file)?;
    validate_service(&settings, chrono::Utc::now())?;
    let mut relative_audit = settings.clone();
    relative_audit.audit_file = PathBuf::from("audit.log");
    assert!(validate_service(&relative_audit, chrono::Utc::now()).is_err());
    let mut relative_pg = settings.clone();
    relative_pg.pg_settings = PathBuf::from("pg.yaml");
    assert!(validate_service(&relative_pg, chrono::Utc::now()).is_err());
    let mut bad_label = settings.clone();
    bad_label.label = "a b".to_owned();
    assert!(validate_service(&bad_label, chrono::Utc::now()).is_err());
    let mut no_tenant = settings;
    no_tenant.source.tenants.clear();
    assert!(validate_service(&no_tenant, chrono::Utc::now()).is_err());
    Ok(())
}


fn read_then_swap_the_audit_path(file: &Path) -> Result<ServiceSettings, core_config::error::ConfigError> {
    let first = load_service(file)?;
    let swapped = fs::read_to_string(file)
        .map_err(|failure| oncall::serve::setting_error("swap", &failure.to_string()))?
        .replace("audit.log", "elsewhere.log");
    fs::write(file, swapped).map_err(|failure| oncall::serve::setting_error("swap", &failure.to_string()))?;
    Ok(first)
}


#[tokio::test(flavor = "multi_thread")]
async fn the_audit_path_comes_from_the_first_start_read_and_a_swap_refuses_the_start() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let refusal = start_with(read_then_swap_the_audit_path, &settings_file, ONE_ROUND, never())
        .await
        .err()
        .ok_or("the swap was accepted")?;
    assert!(refusal.to_string().contains("start-only"), "{refusal}");
    assert!(dir.path().join("audit.log").exists());
    assert!(!dir.path().join("elsewhere.log").exists());
    Ok(())
}


#[test]
fn only_the_source_is_live() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let baseline = load_service(&settings_file)?;
    let mut faster = baseline.clone();
    faster.source.interval_seconds = SLOWER;
    assert!(!start_only_changed(&baseline, &faster));
    let mut relabelled = baseline.clone();
    relabelled.label = "poller-b".to_owned();
    assert!(start_only_changed(&baseline, &relabelled));
    let mut moved = baseline.clone();
    moved.audit_file = PathBuf::from("/elsewhere/audit.log");
    assert!(start_only_changed(&baseline, &moved));
    let state = service_state(&baseline);
    assert_eq!(state.get("label").map(String::as_str), Some("poller-a"));
    assert!(state.contains_key("severity_map"));
    Ok(())
}


#[test]
fn a_reload_applies_a_source_change_and_keeps_the_old_settings_on_a_bad_file() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_service_settings(&settings_file, load_service(&settings_file)?, boxed_reload_audit(&log))?;
    assert_eq!(current_config(&engine).source.interval_seconds, 1);
    fs::write(&settings_file, settings_text(dir.path(), "poller-a", SLOWER))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).source.interval_seconds, SLOWER);
    fs::write(&settings_file, settings_text(dir.path(), "poller-b", THIRD_INTERVAL))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    fs::write(&settings_file, "source: [\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(current_config(&engine).source.interval_seconds, SLOWER);
    assert_eq!(current_config(&engine).label, "poller-a");
    let audit = fs::read_to_string(dir.path().join("audit.log"))?;
    assert_eq!(audit.lines().count(), THREE);
    assert!(audit.lines().all(|line| line.contains("\"tenant\":\"all\"")), "{audit}");
    Ok(())
}


#[test]
fn a_file_swapped_between_the_start_reads_is_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let first = load_service(&settings_file)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    fs::write(
        &settings_file,
        settings_text(dir.path(), "poller-b", 1).replace("audit.log", "elsewhere.log"),
    )?;
    let refusal = open_service_settings(&settings_file, first, boxed_reload_audit(&log))
        .err()
        .ok_or("the swap was accepted")?;
    assert!(refusal.to_string().contains("start-only"), "{refusal}");
    Ok(())
}


#[test]
fn only_a_deadline_marks_the_session_as_stuck() -> TestResult {
    assert!(is_deadline(&PgError::ClientDeadline { seconds: 1 }));
    assert!(is_deadline(&PgError::StatementTimeout { seconds: 1 }));
    assert!(!is_deadline(&PgError::DeadlineOverflow));
    assert!(store_deadline(&StoreError::Pg(PgError::ClientDeadline { seconds: 1 })));
    assert!(!store_deadline(&StoreError::Pg(PgError::DeadlineOverflow)));
    assert!(!store_deadline(&StoreError::NotFound));
    let stuck = AtomicBool::new(false);
    note_deadline(&stuck, false);
    assert!(!stuck.load(Ordering::Relaxed));
    note_deadline(&stuck, true);
    assert!(stuck.load(Ordering::Relaxed));
    Ok(())
}


#[tokio::test]
async fn a_row_future_is_passed_through_and_a_deadline_is_noted() -> TestResult {
    let stuck = AtomicBool::new(false);
    let rows = watched_rows(Box::pin(ready(Ok(vec![vec!["x".to_owned()]]))), &stuck, &Mutex::new(round_start())).await?;
    assert_eq!(rows.len(), 1);
    assert!(!stuck.load(Ordering::Relaxed));
    assert!(watched_rows(
        Box::pin(ready(Err(PgError::ClientDeadline { seconds: 1 }))),
        &stuck,
        &Mutex::new(round_start())
    )
    .await
    .is_err());
    assert!(stuck.load(Ordering::Relaxed));
    Ok(())
}


#[test]
fn the_purge_entry_names_the_tenants_the_rows_and_a_bounded_detail() -> TestResult {
    let entry = purge_entry(&counts());
    assert_eq!(entry.action, "oncall.outbox.purge");
    assert_eq!(entry.tenant, core_audit::tenant::AUDIT_TENANT);
    assert_eq!(entry.parameters.get("rows").map(String::as_str), Some("7"));
    assert_eq!(entry.parameters.get("tenants").map(String::as_str), Some("2"));
    assert_eq!(entry.parameters.get("detail").map(String::as_str), Some("beta=3,gamma=4"));
    let many: PurgedCounts = (0..MANY_TENANTS).map(|index| (format!("tenant-{index}"), 1)).collect();
    let detail = purge_entry(&many).parameters.get("detail").cloned().ok_or("no detail")?;
    assert!(detail.contains("truncated"), "{detail}");
    Ok(())
}


#[test]
fn a_failing_purge_audit_is_attempted_once_and_does_not_panic() -> TestResult {
    let calls = Cell::new(0);
    audit_purge(
        &|_entry| {
            calls.set(calls.get() + 1);
            Err(AuditError::Usage)
        },
        &counts(),
    );
    assert_eq!(calls.get(), 1);
    Ok(())
}


#[test]
fn the_exit_code_follows_the_finish() -> TestResult {
    let mut out = Vec::new();
    assert_eq!(finish_code(Ok(Finish::Interrupted), &mut out)?, 0);
    assert_eq!(finish_code(Ok(Finish::RoundCap), &mut out)?, ROUND_CAP_EXIT_CODE);
    assert!(out.is_empty());
    assert_eq!(finish_code(Err("broken".into()), &mut out)?, FAILURE_EXIT_CODE);
    assert_eq!(String::from_utf8(out)?, "broken\n");
    assert_ne!(ROUND_CAP_EXIT_CODE, 0);
    assert_ne!(ROUND_CAP_EXIT_CODE, FAILURE_EXIT_CODE);
    Ok(())
}


#[test]
fn the_round_summary_names_every_outcome() -> TestResult {
    let failed = Round {
        leased: Err(SourceError::NoTenants),
        purged: Err(SourceError::PurgeDeadline),
        outcomes: vec![("acme".to_owned(), Err(SourceError::NoTenants))],
    };
    let text = round_summary(&failed);
    assert!(text.contains("no source tenant is configured"), "{text}");
    assert!(text.contains("the purge ran past its deadline"), "{text}");
    let fine = Round {
        leased: Ok(true),
        purged: Ok(counts()),
        outcomes: vec![(
            "acme".to_owned(),
            Ok(TenantCounts {
                opened: TWO_OPENED,
                unreadable: TWO_OPENED,
                ..TenantCounts::default()
            }),
        )],
    };
    let line = round_summary(&fine);
    assert!(line.contains("leased=true") && line.contains("acme=opened:2"), "{line}");
    assert!(line.contains("unreadable:2"), "{line}");
    report(&fine);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_pause_waits_for_the_duration() -> TestResult {
    pause(Duration::from_secs(SLOWER)).await;
    Ok(())
}


#[tokio::test]
async fn both_signals_resolve_the_interrupt_wait() -> TestResult {
    let first = interrupt_wait();
    signal_self("-INT")?;
    first.await?;
    let second = interrupt_wait();
    signal_self("-TERM")?;
    second.await?;
    Ok(())
}


#[tokio::test]
async fn a_failed_signal_registration_is_the_error_of_the_wait() -> TestResult {
    let error = wait_for_signals(Err(io::Error::other("no handler")))
        .await
        .err()
        .ok_or("expected an error")?;
    assert!(error.to_string().contains("no handler"));
    Ok(())
}


fn signal_self(name: &str) -> TestResult {
    let status = Command::new("kill").arg(name).arg(std::process::id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


fn scope() -> Result<core_pg::scope::TenantScope, Box<dyn std::error::Error>> {
    Ok(tenant_scope("acme")?)
}


fn purge_params() -> Vec<String> {
    vec!["[\"acme\"]".to_owned(), "500".to_owned(), "poller-a".to_owned(), "2000".to_owned()]
}


fn purging(reply: Reply, rollback: Reply) -> Handler {
    Arc::new(move |sql| {
        if sql.contains("WITH RECURSIVE held") {
            reply.clone()
        } else if sql == "ROLLBACK" {
            rollback.clone()
        } else {
            Reply::Done
        }
    })
}


fn deadlines(purge: Duration, rollback: Duration) -> PurgeDeadlines {
    PurgeDeadlines { purge, rollback }
}


#[tokio::test(flavor = "multi_thread")]
async fn a_purge_runs_in_one_transaction_and_commits() -> TestResult {
    let rows = vec![vec!["beta".to_owned(), "3".to_owned()]];
    let (mut fake, _pg, client, _dir) = connected(purging(Reply::Rows(rows.clone()), Reply::Done)).await?;
    let answer = purge_rows(&client, deadlines(GENEROUS, GENEROUS), scope()?, purge_params()).await?;
    assert_eq!(answer, rows);
    let statements: Vec<String> = std::iter::from_fn(|| fake.statements.try_recv().ok()).take(MAX_STATEMENTS).collect();
    let begin = statements
        .iter()
        .position(|sql| sql.starts_with("BEGIN; SET LOCAL statement_timeout"))
        .ok_or("no BEGIN")?;
    let purge = statements.iter().position(|sql| sql.contains("WITH RECURSIVE held")).ok_or("no purge")?;
    let commit = statements.iter().position(|sql| sql == "COMMIT").ok_or("no COMMIT")?;
    assert!(begin < purge && purge < commit);
    assert!(statements
        .get(begin)
        .ok_or("no begin text")?
        .contains("idle_in_transaction_session_timeout"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_purge_rolls_back() -> TestResult {
    let (mut fake, _pg, client, _dir) = connected(purging(Reply::Error("57014"), Reply::Done)).await?;
    assert!(purge_rows(&client, deadlines(GENEROUS, GENEROUS), scope()?, purge_params())
        .await
        .is_err());
    let statements: Vec<String> = std::iter::from_fn(|| fake.statements.try_recv().ok()).take(MAX_STATEMENTS).collect();
    assert!(statements.iter().any(|sql| sql == "ROLLBACK"));
    assert!(!statements.iter().any(|sql| sql == "COMMIT"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_row_that_is_not_text_is_an_error() -> TestResult {
    let (_fake, _pg, client, _dir) = connected(purging(Reply::IntRows(vec![1]), Reply::Done)).await?;
    assert!(purge_rows(&client, deadlines(GENEROUS, GENEROUS), scope()?, purge_params())
        .await
        .is_err());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_purge_past_its_deadline_is_rolled_back_and_reported() -> TestResult {
    let (mut fake, _pg, client, _dir) = connected(purging(Reply::Done, Reply::Done)).await?;
    let error = purge_rows(&client, deadlines(Duration::ZERO, GENEROUS), scope()?, purge_params())
        .await
        .err()
        .ok_or("expected a timeout")?;
    assert!(error.to_string().contains("deadline") || error.to_string().contains("timeout"), "{error}");
    let statements: Vec<String> = std::iter::from_fn(|| fake.statements.try_recv().ok()).take(MAX_STATEMENTS).collect();
    assert!(statements.iter().any(|sql| sql == "ROLLBACK"), "{statements:?}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_rollback_that_fails_after_the_deadline_is_only_logged() -> TestResult {
    let (_fake, _pg, client, _dir) = connected(purging(Reply::Done, Reply::Error("XX000"))).await?;
    assert!(purge_rows(&client, deadlines(Duration::ZERO, GENEROUS), scope()?, purge_params())
        .await
        .is_err());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_rollback_that_hangs_after_the_deadline_is_abandoned() -> TestResult {
    let (_fake, _pg, client, _dir) = connected(purging(Reply::Done, Reply::Hang)).await?;
    assert!(purge_rows(&client, deadlines(Duration::ZERO, HUNG_ROLLBACK), scope()?, purge_params())
        .await
        .is_err());
    Ok(())
}


async fn wait_closed(client: &tokio_postgres::Client) -> TestResult {
    let mut yields = 0;
    while !client.is_closed() && yields < MAX_YIELDS {
        tokio::task::yield_now().await;
        yields += 1;
    }
    assert!(client.is_closed());
    Ok(())
}


fn dropping() -> Handler {
    Arc::new(|sql| if sql.contains("drop_me") { Reply::Drop } else { Reply::Done })
}


async fn session_of(pg: &PgSettings) -> Result<oncall::serve::Session, Box<dyn std::error::Error>> {
    Ok(open_session(pg).await?)
}


fn hung_purge() -> Handler {
    let inner = serving(true);
    Arc::new(move |sql| if sql.contains("WITH RECURSIVE held") { Reply::Hang } else { inner(sql) })
}


#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_hit_a_deadline_is_replaced_after_the_round() -> TestResult {
    let (_fake, pg, client, dir) = connected(hung_purge()).await?;
    drop(client);
    let settings_file = dir.path().join("oncall.yaml");
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_service_settings(&settings_file, load_service(&settings_file)?, boxed_reload_audit(&log))?;
    let mut session = session_of(&pg).await?;
    let before = session.driver.id();
    poll_round(
        &mut session,
        &pg,
        &engine,
        "holder-a",
        deadlines(Duration::ZERO, HUNG_ROLLBACK),
        &Audits {
            purge: &|_counts| (),
            notify: &|_entry| Ok(()),
        },
        &no_heartbeat(),
    )
    .await;
    assert_ne!(session.driver.id(), before, "the stuck session was kept");
    let answered = tokio::time::timeout(GENEROUS, session.client.simple_query("SELECT 1")).await;
    assert!(answered.is_ok_and(|result| result.is_ok()));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_round_without_a_deadline_keeps_its_session() -> TestResult {
    let (_fake, pg, client, dir) = connected(serving(true)).await?;
    drop(client);
    let settings_file = dir.path().join("oncall.yaml");
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_service_settings(&settings_file, load_service(&settings_file)?, boxed_reload_audit(&log))?;
    let mut session = session_of(&pg).await?;
    let before = session.driver.id();
    poll_round(
        &mut session,
        &pg,
        &engine,
        "holder-a",
        deadlines(GENEROUS, GENEROUS),
        &Audits {
            purge: &|_counts| (),
            notify: &|_entry| Ok(()),
        },
        &no_heartbeat(),
    )
    .await;
    assert_eq!(session.driver.id(), before);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_closed_session_is_replaced_once_and_a_failed_replacement_is_retried_later() -> TestResult {
    let (_fake, pg, client, dir) = connected(dropping()).await?;
    drop(client);
    let mut session = session_of(&pg).await?;
    assert!(session.client.simple_query("SELECT drop_me").await.is_err());
    wait_closed(&session.client).await?;
    refresh(&mut session, &pg).await;
    assert!(!session.client.is_closed());
    refresh(&mut session, &pg).await;
    assert!(session.client.simple_query("SELECT 1").await.is_ok());
    assert!(session.client.simple_query("SELECT drop_me").await.is_err());
    wait_closed(&session.client).await?;
    fs::write(
        dir.path().join("pg-down.yaml"),
        fs::read_to_string(dir.path().join("pg.yaml"))?.replace(&format!("port: {}", pg.port), &format!("port: {CLOSED_PORT}")),
    )?;
    let down = load_pg_settings(&dir.path().join("pg-down.yaml"))?;
    refresh(&mut session, &down).await;
    assert!(session.client.is_closed());
    Ok(())
}


const OWNER_ONLY: u32 = 0o600;


const A_DAY: Duration = Duration::from_secs(86_400);


fn age(path: &Path) -> TestResult {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(OWNER_ONLY)
        .open(path)?
        .set_modified(SystemTime::UNIX_EPOCH + A_DAY)?;
    Ok(())
}


fn fresh(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|time| time > SystemTime::UNIX_EPOCH + A_DAY + A_DAY)
}


fn with_heartbeat(dir: &Path, beat: &Path) -> TestResult {
    let text = fs::read_to_string(dir.join("oncall.yaml"))?;
    fs::write(dir.join("oncall.yaml"), format!("heartbeat_file: {}\n{text}", beat.display()))?;
    Ok(())
}


fn beating(path: &Path) -> Heartbeat {
    Heartbeat {
        path: Some(path.to_path_buf()),
        state: Cell::new(HeartbeatState::default()),
        verdict: Cell::new(VerdictState::default()),
        dispatched: Cell::new(0),
        memory: RefCell::default(),
    }
}


#[tokio::test(flavor = "multi_thread")]
async fn serving_touches_the_heartbeat_and_removes_a_stale_one_first() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    with_heartbeat(dir.path(), &beat)?;
    age(&beat)?;
    let finish = start(&settings_file, ONE_ROUND, never()).await?;
    assert_eq!(finish, Finish::RoundCap);
    assert!(fresh(&beat), "the heartbeat was not touched");
    assert_eq!(fs::metadata(&beat)?.len(), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_first_touch_comes_once_serving_before_the_first_round() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let seen = Arc::new(AtomicBool::new(false));
    let (handler_beat, handler_seen) = (beat.clone(), Arc::clone(&seen));
    let (fake, ca_pem) = fake_with(Arc::new(move |sql| {
        if sql.starts_with("INSERT INTO oncall_poller_lease") {
            handler_seen.store(fs::symlink_metadata(&handler_beat).is_ok(), Ordering::SeqCst);
        }
        Reply::Done
    }))
    .await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    with_heartbeat(dir.path(), &beat)?;
    start(&settings_file, ONE_ROUND, never()).await?;
    assert!(seen.load(Ordering::SeqCst), "no heartbeat existed when the first round began");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failed_migration_removes_the_stale_heartbeat_and_never_touches() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let (fake, ca_pem) = fake_with(Arc::new(|_sql| Reply::Error("XX000"))).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    with_heartbeat(dir.path(), &beat)?;
    age(&beat)?;
    assert!(start(&settings_file, ONE_ROUND, never()).await.is_err());
    assert!(
        fs::symlink_metadata(&beat).is_err(),
        "a stale heartbeat survived or a touch came before serving"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stale_heartbeat_that_cannot_be_removed_stops_the_start() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    fs::create_dir(&beat)?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    with_heartbeat(dir.path(), &beat)?;
    let failure = start(&settings_file, ONE_ROUND, never()).await.err().ok_or("expected an error")?;
    assert!(failure.to_string().contains("heartbeat"), "{failure}");
    Ok(())
}


const SHARED_TEXT: &str = "heartbeat file is the same file as another file of the service";


#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_hard_linked_to_the_postgres_settings_stops_the_start() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let original = dir.path().join("pg.yaml");
    let before = fs::read_to_string(&original)?;
    fs::hard_link(&original, &beat)?;
    with_heartbeat(dir.path(), &beat)?;
    let failure = start(&settings_file, ONE_ROUND, never()).await.err().ok_or("expected an error")?;
    assert!(failure.to_string().contains(SHARED_TEXT), "{failure}");
    assert_eq!(fs::read_to_string(&original)?, before);
    assert!(fs::symlink_metadata(&beat).is_ok(), "the linked heartbeat path was removed");
    Ok(())
}


#[test]
fn a_heartbeat_hard_linked_to_the_audit_file_is_refused_and_kept() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let mut settings = load_service(&settings_file)?;
    let beat = dir.path().join("beat");
    fs::write(&settings.audit_file, "kept\n")?;
    fs::hard_link(&settings.audit_file, &beat)?;
    settings.heartbeat_file = Some(beat.clone());
    let failure = remove_heartbeat(&settings).err().ok_or("expected an error")?;
    assert!(failure.to_string().contains(SHARED_TEXT), "{failure}");
    assert_eq!(fs::read_to_string(&settings.audit_file)?, "kept\n");
    assert!(fs::symlink_metadata(&beat).is_ok(), "the linked heartbeat path was removed");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_that_cannot_be_touched_never_stops_the_service() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("missing/beat");
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    with_heartbeat(dir.path(), &beat)?;
    assert_eq!(start(&settings_file, TWO_ROUNDS, never()).await?, Finish::RoundCap);
    Ok(())
}


const TWO_ROUNDS: usize = 2;


const TWO_FAILURES: u64 = 2;


#[test]
fn the_touch_state_is_carried_and_counted_and_an_absent_path_is_a_no_op() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let heartbeat = beating(&dir.path().join("missing/beat"));
    touch_heartbeat(&heartbeat);
    touch_heartbeat(&heartbeat);
    assert_eq!(
        heartbeat.state.get(),
        HeartbeatState {
            failing: true,
            failures: TWO_FAILURES
        }
    );
    let recovering = Heartbeat {
        path: Some(beat.clone()),
        state: Cell::new(heartbeat.state.get()),
        verdict: Cell::new(VerdictState::default()),
        dispatched: Cell::new(0),
        memory: RefCell::default(),
    };
    touch_heartbeat(&recovering);
    assert_eq!(
        recovering.state.get(),
        HeartbeatState {
            failing: false,
            failures: TWO_FAILURES
        }
    );
    assert!(beat.exists());
    let unused = no_heartbeat();
    touch_heartbeat(&unused);
    assert_eq!(unused.state.get(), HeartbeatState::default());
    Ok(())
}


#[test]
fn the_heartbeat_path_is_validated_and_start_only() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let plain = fs::read_to_string(&settings_file)?;
    let refused = [
        ("beat".to_owned(), "absolute"),
        (settings_file.display().to_string(), "differ"),
        (dir.path().join("pg.yaml").display().to_string(), "differ"),
        (dir.path().join("audit.log").display().to_string(), "differ"),
        (format!("/{}", "a".repeat(HEARTBEAT_TOO_LONG)), "too long"),
        (format!("{}/../audit.log", dir.path().display()), ".."),
    ];
    refused.iter().try_for_each(|(path, marker)| -> TestResult {
        fs::write(&settings_file, format!("heartbeat_file: {path}\n{plain}"))?;
        let failure = load_service(&settings_file).err().ok_or("expected a refusal")?.to_string();
        assert!(failure.contains("heartbeat_file") && failure.contains(marker), "{failure}");
        Ok(())
    })?;
    fs::write(&settings_file, &plain)?;
    let baseline = load_service(&settings_file)?;
    assert_eq!(baseline.heartbeat_file, None);
    fs::write(&settings_file, format!("heartbeat_file: /run/beat\n{plain}"))?;
    let changed = load_service(&settings_file)?;
    assert!(start_only_changed(&baseline, &changed));
    assert!(service_state(&changed).contains_key("heartbeat_file"));
    Ok(())
}


const HEARTBEAT_TOO_LONG: usize = 5_000;


#[test]
fn a_reload_changing_the_heartbeat_file_is_refused_and_audited() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_service_settings(&settings_file, load_service(&settings_file)?, boxed_reload_audit(&log))?;
    with_heartbeat(dir.path(), &dir.path().join("beat"))?;
    let outcome = reload(&engine);
    assert!(
        matches!(&outcome, ReloadOutcome::Refused { reason } if reason.contains("heartbeat_file")),
        "{outcome:?}"
    );
    assert!(current_config(&engine).heartbeat_file.is_none());
    assert!(fs::read_to_string(dir.path().join("audit.log"))?.contains("denied"));
    Ok(())
}


async fn one_polled_round(handler: Handler, heartbeat: &Heartbeat) -> TestResult {
    let (_fake, pg, client, dir) = connected(handler).await?;
    drop(client);
    let settings_file = dir.path().join("oncall.yaml");
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_service_settings(&settings_file, load_service(&settings_file)?, boxed_reload_audit(&log))?;
    let mut session = session_of(&pg).await?;
    poll_round(
        &mut session,
        &pg,
        &engine,
        "holder-a",
        deadlines(GENEROUS, GENEROUS),
        &Audits {
            purge: &|_counts| (),
            notify: &|_entry| Ok(()),
        },
        heartbeat,
    )
    .await;
    Ok(())
}


fn refusing_when(down: &Arc<AtomicBool>, up: Handler) -> Handler {
    let flag = Arc::clone(down);
    Arc::new(move |sql| if flag.load(Ordering::SeqCst) { Reply::Error("57P01") } else { up(sql) })
}


#[tokio::test(flavor = "multi_thread")]
async fn a_round_where_every_statement_is_refused_pauses_the_heartbeat_until_one_is_answered() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let heartbeat = beating(&beat);
    let down = Arc::new(AtomicBool::new(true));
    one_polled_round(refusing_when(&down, serving(true)), &heartbeat).await?;
    assert!(!fresh(&beat), "a round that reached nothing touched the heartbeat");
    assert_eq!(heartbeat.verdict.get().verdict, unreached_only(StoreName::Pg));
    assert_eq!(heartbeat.verdict.get().changes, 1);
    down.store(false, Ordering::SeqCst);
    one_polled_round(refusing_when(&down, serving(true)), &heartbeat).await?;
    assert!(fresh(&beat), "a reached round did not resume the heartbeat");
    assert_eq!(
        heartbeat.verdict.get(),
        VerdictState {
            verdict: Verdict::Reached,
            changes: TWO_CHANGES
        }
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_lease_statement_alone_is_unreached_because_the_lease_executor_is_recorded() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let heartbeat = beating(&beat);
    let inner = serving(true);
    let handler: Handler = Arc::new(move |sql| {
        if sql.starts_with("INSERT INTO oncall_poller_lease") {
            Reply::Error("42501")
        } else {
            inner(sql)
        }
    });
    one_polled_round(handler, &heartbeat).await?;
    assert!(!fresh(&beat));
    assert_eq!(heartbeat.verdict.get().verdict, unreached_only(StoreName::Pg));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_passive_poller_whose_lease_answers_false_is_reached() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let heartbeat = beating(&beat);
    one_polled_round(serving(false), &heartbeat).await?;
    assert!(fresh(&beat));
    assert_eq!(heartbeat.verdict.get(), VerdictState::default());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_hostile_alert_row_never_pauses_the_heartbeat() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    age(&beat)?;
    let heartbeat = beating(&beat);
    let inner = serving(true);
    let handler: Handler = Arc::new(move |sql| {
        if sql.starts_with("SELECT a.id") {
            Reply::Rows(vec![vec!["\u{1b}[31mnot an alert".to_owned()]])
        } else {
            inner(sql)
        }
    });
    one_polled_round(handler, &heartbeat).await?;
    assert!(fresh(&beat));
    assert_eq!(heartbeat.verdict.get(), VerdictState::default());
    Ok(())
}


fn noted(record: &Mutex<RoundRecord>) -> (bool, bool) {
    let held = record.lock().unwrap_or_else(PoisonError::into_inner);
    held.stores
        .iter()
        .find(|slot| slot.store == StoreName::Pg)
        .map_or((false, false), |slot| (slot.called, slot.ok))
}


#[tokio::test(flavor = "multi_thread")]
async fn both_executors_note_every_statement_result_and_a_purge_counts_too() -> TestResult {
    let (_fake, _pg, client, _dir) = connected(serving(true)).await?;
    let stuck = AtomicBool::new(false);
    let first = Mutex::new(round_start());
    let alerts = alerts_executor(&client, GENEROUS, deadlines(GENEROUS, GENEROUS), &stuck, &first);
    let answered = alerts(scope()?, "SELECT 1", Vec::new()).await.is_ok();
    assert_eq!(noted(&first), (true, answered));
    let second = Mutex::new(round_start());
    let statement = oncall::alert::Statement {
        sql: "SELECT 1",
        params: Vec::new(),
    };
    let executed = watched_execute(&client, GENEROUS, scope()?, statement, &stuck, &second).await.is_ok();
    assert_eq!(noted(&second), (true, executed));
    let third = Mutex::new(round_start());
    let purging_exec = alerts_executor(&client, GENEROUS, deadlines(GENEROUS, GENEROUS), &stuck, &third);
    let purged = purging_exec(scope()?, oncall::alert_source::PURGE_SQL, purge_params()).await.is_ok();
    assert_eq!(noted(&third), (true, purged));
    Ok(())
}


const TWO_CHANGES: u64 = 2;


const NOTIFY_PAGE: &str = "page";


const NOTIFY_STATUS: u16 = 204;


const NOTIFY_TIMEOUT_MILLIS: u64 = 1_000;


/// Binary `timestamptz` counts microseconds from 2000-01-01: this is 00:01 of that day.
const OPENED_MICROS: i64 = 60_000_000;


/// 2026-12-24 10:09 UTC.
const CREATED_MICROS: i64 = 1_798_106_940_000_000;


const SIX_WAITING: i64 = 6;


const FIVE_AN_HOUR: usize = 5;


const DUE_PART: &str = " SELECT a.id, d.severity";


const OWED_PART: &str = ", waiting AS MATERIALIZED";


const START_PART: &str = " SELECT (SELECT s.at";


const DUE_PARAMETERS: [i32; 12] = [
    TEXT_OID,
    INT8_OID,
    TEXT_OID,
    INT8_OID,
    TEXT_OID,
    TEXT_OID,
    INT8_OID,
    INT8_OID,
    INT8_OID,
    TIMESTAMPTZ_OID,
    TIMESTAMPTZ_OID,
    INT8_OID,
];


const OWED_PARAMETERS: [i32; 11] = [
    TEXT_OID,
    INT8_OID,
    TEXT_OID,
    INT8_OID,
    TEXT_OID,
    TEXT_OID,
    INT8_OID,
    TIMESTAMPTZ_OID,
    TIMESTAMPTZ_OID,
    TIMESTAMPTZ_OID,
    INT8_OID,
];


fn text_cell(text: &str) -> Option<Vec<u8>> {
    Some(text.as_bytes().to_vec())
}


fn notifying(lease: bool, seen: &Arc<Mutex<Vec<String>>>) -> Handler {
    let base = serving(lease);
    let record = Arc::clone(seen);
    Arc::new(move |sql| {
        if sql.contains(DUE_PART) {
            record.lock().unwrap_or_else(PoisonError::into_inner).push("due".to_owned());
            Reply::Typed {
                parameters: DUE_PARAMETERS.to_vec(),
                columns: vec![
                    INT8_OID,
                    TEXT_OID,
                    TEXT_OID,
                    TEXT_OID,
                    TEXT_OID,
                    INT8_OID,
                    TIMESTAMPTZ_OID,
                    TEXT_OID,
                    INT8_OID,
                    INT8_OID,
                    TEXT_OID,
                    TEXT_OID,
                    TEXT_OID,
                    TEXT_OID,
                    INT8_OID,
                ],
                rows: vec![vec![
                    int8_cell(1),
                    text_cell(NOTIFY_PAGE),
                    text_cell("<!channel> disk"),
                    text_cell("host-1"),
                    text_cell(""),
                    int8_cell(0),
                    int8_cell(OPENED_MICROS),
                    text_cell("2026-12-24T10:02:00Z"),
                    int8_cell(CREATED_MICROS),
                    int8_cell(0),
                    text_cell(&"ab".repeat(ID_PAIRS)),
                    text_cell("known.rule"),
                    text_cell("critical"),
                    text_cell("h:host-1"),
                    int8_cell(0),
                ]],
            }
        } else if sql.ends_with("SELECT count(*) FROM crowded") {
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_OID, TEXT_OID, INT8_OID, TIMESTAMPTZ_OID, TIMESTAMPTZ_OID, INT8_OID],
                columns: vec![INT8_OID],
                rows: vec![vec![int8_cell(1)]],
            }
        } else if sql.contains(OWED_PART) {
            record.lock().unwrap_or_else(PoisonError::into_inner).push("owed".to_owned());
            Reply::Typed {
                parameters: OWED_PARAMETERS.to_vec(),
                columns: vec![INT8_OID, TIMESTAMPTZ_OID, TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID],
                rows: vec![vec![
                    int8_cell(SIX_WAITING),
                    int8_cell(OPENED_MICROS),
                    text_cell("known.rule"),
                    text_cell("critical"),
                    text_cell("pc1"),
                    text_cell(""),
                    text_cell("a:pc1"),
                    text_cell("[1,2,3,4,5,6]"),
                ]],
            }
        } else if sql.starts_with("WITH marked AS (INSERT") {
            record.lock().unwrap_or_else(PoisonError::into_inner).push("fold".to_owned());
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_OID, TEXT_OID, TIMESTAMPTZ_OID],
                columns: vec![INT8_OID],
                rows: vec![vec![int8_cell(SIX_WAITING)]],
            }
        } else if sql.starts_with("SELECT count(*) FROM (SELECT a.id") {
            record.lock().unwrap_or_else(PoisonError::into_inner).push("closed".to_owned());
            Reply::Typed {
                parameters: vec![TEXT_OID, INT8_OID, TEXT_OID, INT8_OID, TEXT_OID, INT8_OID],
                columns: vec![INT8_OID],
                rows: vec![vec![int8_cell(0)]],
            }
        } else if sql.contains(START_PART) {
            Reply::Typed {
                parameters: vec![
                    TEXT_OID,
                    INT8_OID,
                    TEXT_OID,
                    INT8_OID,
                    TEXT_OID,
                    TIMESTAMPTZ_OID,
                    TIMESTAMPTZ_OID,
                    INT8_OID,
                ],
                columns: vec![TIMESTAMPTZ_OID, TIMESTAMPTZ_OID],
                rows: vec![vec![int8_cell(0), int8_cell(OPENED_MICROS)]],
            }
        } else if sql.starts_with("SELECT count(*), min(late.opened_at)") {
            record.lock().unwrap_or_else(PoisonError::into_inner).push("late".to_owned());
            Reply::Typed {
                parameters: vec![TEXT_OID, INT8_OID, TEXT_OID, INT8_OID, TEXT_OID, TIMESTAMPTZ_OID],
                columns: vec![INT8_OID, TIMESTAMPTZ_OID],
                rows: vec![vec![int8_cell(SIX_WAITING), int8_cell(OPENED_MICROS)]],
            }
        } else if sql.starts_with("INSERT INTO oncall_notifications") {
            record.lock().unwrap_or_else(PoisonError::into_inner).push("notify".to_owned());
            Reply::Typed {
                parameters: vec![TEXT_OID, INT8_OID, TEXT_OID, TEXT_OID, TEXT_OID, TIMESTAMPTZ_OID],
                columns: vec![INT8_OID],
                rows: vec![vec![int8_cell(1)]],
            }
        } else {
            base(sql)
        }
    })
}


fn notify_text(dir: &Path, enabled: bool, ca_file: &Path, attempts: usize) -> String {
    format!(
        "{}notify:\n  enabled: {enabled}\n  channels_dir: {}\n  channels: [hook.yaml]\n  send_names: [{NOTIFY_PAGE}]\n  max_per_round: 1\n  max_attempts: {attempts}\n  \
         transport:\n    timeout_millis: {NOTIFY_TIMEOUT_MILLIS}\n    ca_file: {}\n    secret_dirs: {{}}\n",
        settings_text(dir, "poller-a", 1),
        dir.join("channels").display(),
        ca_file.display()
    )
}


fn write_notify_site(dir: &Path, port: u16, ca_pem: &str, hook_port: u16, enabled: bool) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let settings_file = write_site(dir, port, ca_pem)?;
    fs::create_dir(dir.join("channels"))?;
    fs::write(
        dir.join("channels").join("hook.yaml"),
        format!("name: pager\ntenant: acme\nkind: slack\ntarget: https://localhost:{hook_port}/hook\n"),
    )?;
    fs::write(dir.join("hook-ca.pem"), "")?;
    fs::write(&settings_file, notify_text(dir, enabled, &dir.join("hook-ca.pem"), THREE))?;
    Ok(settings_file)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_round_of_the_service_sends_the_due_alert_and_records_it() -> TestResult {
    let dir = tempdir()?;
    let hook = test_pki()?;
    let receiver = spawn_sink(hook.server_config.clone(), vec![(NOTIFY_STATUS, String::new())])?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (fake, ca_pem) = fake_with(notifying(true, &seen)).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, receiver.port, true)?;
    fs::write(dir.path().join("hook-ca.pem"), &hook.ca_pem)?;
    assert_eq!(start(&settings_file, ONE_ROUND, never()).await?, Finish::RoundCap);
    let requests = receiver.seen.join().map_err(|_panic| "the receiver panicked")??;
    let body = &requests.first().ok_or("the receiver saw nothing")?.body;
    assert!(
        body.contains(
            "Alert: &lt;!channel&gt; disk\\nTime: 2026-12-24 10:02 UTC (seen at 10:09 UTC)\\nLevel: critical\\nMachine: host-1\\nOstyr has no"
        ),
        "{body}"
    );
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        vec!["due".to_owned(), "notify".to_owned()]
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_sends_the_message_that_counts_and_marks_its_alerts() -> TestResult {
    let dir = tempdir()?;
    let hook = test_pki()?;
    let receiver = spawn_sink(hook.server_config.clone(), vec![(NOTIFY_STATUS, String::new())])?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let base = notifying(true, &seen);
    let quiet: Handler = Arc::new(move |sql| match base(sql) {
        Reply::Typed { parameters, columns, .. } if sql.contains(DUE_PART) => Reply::Typed {
            parameters,
            columns,
            rows: Vec::new(),
        },
        reply => reply,
    });
    let (fake, ca_pem) = fake_with(quiet).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, receiver.port, true)?;
    fs::write(dir.path().join("hook-ca.pem"), &hook.ca_pem)?;
    assert_eq!(start(&settings_file, ONE_ROUND, never()).await?, Finish::RoundCap);
    let requests = receiver.seen.join().map_err(|_panic| "the receiver panicked")??;
    let body = &requests.first().ok_or("the receiver saw nothing")?.body;
    assert!(
        body.contains(
            "6 others: known.rule\\nLevel: critical\\nMachine: pc1\\n6 other alerts of the same kind from this machine since 2000-01-01 00:01 UTC."
        ),
        "{body}"
    );
    assert_eq!(*seen.lock().unwrap_or_else(PoisonError::into_inner), ["due", "owed", "fold"]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_serves_a_different_channel_first_in_each_round() -> TestResult {
    let dir = tempdir()?;
    let hook = test_pki()?;
    let first = spawn_sink(hook.server_config.clone(), vec![(NOTIFY_STATUS, String::new())])?;
    let second = spawn_sink(hook.server_config.clone(), vec![(NOTIFY_STATUS, String::new())])?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (fake, ca_pem) = fake_with(notifying(true, &seen)).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, first.port, true)?;
    fs::write(dir.path().join("hook-ca.pem"), &hook.ca_pem)?;
    fs::write(
        dir.path().join("channels").join("second.yaml"),
        format!(
            "name: pager-two\ntenant: acme\nkind: slack\ntarget: https://localhost:{}/hook\n",
            second.port
        ),
    )?;
    let text = fs::read_to_string(&settings_file)?.replace("channels: [hook.yaml]", "channels: [hook.yaml, second.yaml]");
    fs::write(&settings_file, text)?;
    assert_eq!(start(&settings_file, TWO_ROUNDS, never()).await?, Finish::RoundCap);
    assert_eq!(first.seen.join().map_err(|_panic| "the first receiver panicked")??.len(), ONE_ROUND);
    assert_eq!(second.seen.join().map_err(|_panic| "the second receiver panicked")??.len(), ONE_ROUND);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_line_about_late_alerts_leaves_at_the_round_after_a_restart_that_ended_a_cut() -> TestResult {
    let dir = tempdir()?;
    let hook = test_pki()?;
    let receiver = spawn_sink(hook.server_config.clone(), vec![(NOTIFY_STATUS, String::new()); TWO_ROUNDS])?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (fake, ca_pem) = fake_with(notifying(true, &seen)).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, receiver.port, true)?;
    fs::write(dir.path().join("hook-ca.pem"), &hook.ca_pem)?;
    assert_eq!(start(&settings_file, TWO_ROUNDS, never()).await?, Finish::RoundCap);
    let bodies: Vec<String> = receiver
        .seen
        .join()
        .map_err(|_panic| "the receiver panicked")??
        .into_iter()
        .map(|request| request.body)
        .collect();
    assert!(bodies.first().is_some_and(|body| body.contains("disk")), "{bodies:?}");
    let line = bodies.get(1).ok_or("no second message")?;
    assert!(
        line.contains("Messages were held from 2000-01-01 00:01 UTC to ") && line.contains(": 7 alerts are late"),
        "{line}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_notify_section_reads_no_channel_and_runs_no_due_statement() -> TestResult {
    let dir = tempdir()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (fake, ca_pem) = fake_with(notifying(true, &seen)).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, CLOSED_PORT, false)?;
    assert_eq!(start(&settings_file, ONE_ROUND, never()).await?, Finish::RoundCap);
    assert!(seen.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_poller_without_the_lease_sends_nothing() -> TestResult {
    let dir = tempdir()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (fake, ca_pem) = fake_with(notifying(false, &seen)).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, CLOSED_PORT, true)?;
    assert_eq!(start(&settings_file, ONE_ROUND, never()).await?, Finish::RoundCap);
    assert!(seen.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
    Ok(())
}


#[test]
fn the_notify_section_is_validated_with_the_service_and_is_live() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_notify_site(dir.path(), CLOSED_PORT, "", CLOSED_PORT, true)?;
    let baseline = load_service(&settings_file)?;
    assert_eq!(baseline.notify.as_ref().map(|notify| notify.max_same_per_hour), Some(FIVE_AN_HOUR));
    let mut changed = baseline.clone();
    if let Some(notify) = changed.notify.as_mut() {
        notify.max_same_per_hour = 1;
    }
    assert!(!start_only_changed(&baseline, &changed) && service_state(&baseline) != service_state(&changed));
    changed.notify = None;
    assert!(!start_only_changed(&baseline, &changed));
    assert!(service_state(&baseline).get("notify").is_some_and(|text| text.contains("hook.yaml")));
    let text = fs::read_to_string(&settings_file)?.replace("channels: [hook.yaml]", "channels: [../hook.yaml]");
    fs::write(&settings_file, text)?;
    refused_with_load(&settings_file, "notify")?;
    Ok(())
}


fn refused_with_load(file: &Path, marker: &str) -> TestResult {
    let refusal = load_service(file).err().ok_or("the file was accepted")?;
    assert!(refusal.to_string().contains(marker), "{refusal}");
    Ok(())
}


const GAVE_UP_STATUS: u16 = 404;


#[tokio::test(flavor = "multi_thread")]
async fn an_alert_the_receiver_keeps_refusing_is_given_up_into_the_service_audit() -> TestResult {
    let dir = tempdir()?;
    let hook = test_pki()?;
    let receiver = spawn_sink(hook.server_config.clone(), vec![(GAVE_UP_STATUS, String::new())])?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (fake, ca_pem) = fake_with(notifying(true, &seen)).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, receiver.port, true)?;
    fs::write(dir.path().join("hook-ca.pem"), &hook.ca_pem)?;
    fs::write(&settings_file, notify_text(dir.path(), true, &dir.path().join("hook-ca.pem"), 1))?;
    assert_eq!(start(&settings_file, ONE_ROUND, never()).await?, Finish::RoundCap);
    receiver.seen.join().map_err(|_panic| "the receiver panicked")??;
    let audit = fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(audit.contains("oncall.notify.gave_up") && audit.contains("hook.yaml"), "{audit}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_service_keeps_the_memory_of_a_channel_from_one_round_to_the_next() -> TestResult {
    let dir = tempdir()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (fake, ca_pem) = fake_with(notifying(true, &seen)).await?;
    let settings_file = write_notify_site(dir.path(), fake.port, &ca_pem, CLOSED_PORT, true)?;
    fs::write(dir.path().join("hook-ca.pem"), test_pki()?.ca_pem)?;
    LazyLock::force(&ANCHOR);
    let capture = Capture(Arc::default());
    let sink = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish());
    let finish = start(&settings_file, THREE, never()).with_subscriber(dispatch).await?;
    assert_eq!(finish, Finish::RoundCap);
    let text = String::from_utf8(capture.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert_eq!(text.matches("unreachable:1").count(), THREE, "{text}");
    assert_eq!(text.matches("channel file hook.yaml takes no message").count(), 1, "{text}");
    Ok(())
}
