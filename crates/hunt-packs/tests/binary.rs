#![cfg(unix)]


#[path = "common/cases.rs"]
mod case_replies;
mod common;
#[path = "common/gate.rs"]
mod gate;
#[path = "common/stub.rs"]
mod stub;
#[path = "binary/types.rs"]
mod types;


use common::types::TestResult;
use core_audit::log::open_file_log;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::load::load_file as load_settings_file;
use core_config::signal::EarlySignals;
use core_pg::migrate::{migration_deadline, MIGRATION_CLIENT_MARGIN};
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::transaction::{BEGIN_SQL, COMMIT_SQL};
use hunt_packs::model::HuntPack;
use hunt_packs::packs::load_file;
use hunt_packs::reload_signal::{early_reload, stop_reload, stop_reload_thread, ReloadStartError, RELOAD_SPAWN};
use hunt_packs::run::RunError;
use hunt_packs::serve::{
    boxed_reload_audit, forward_interrupt, read_clock, reload_context, rollback_bound, run_either, run_one, setup_failed, start, start_audited,
    start_bound, start_from, stat_hunt_of, statement_bound, stop_bound, MIGRATE_READS,
};
use hunt_packs::settings::HuntSettings;
use hunt_packs::stat_model::{stat_pack, StatHunt, Statistic};
use hunt_packs::store::{FINDING_INSERTED, FINDING_SQL, GET_SQL, MIGRATIONS, MIGRATION_DEADLINE, SET_SQL};
use hunt_packs::types::{InterruptWait, ReloadGuard, ReloadHooks};
use metric_alerts::fetch::FetchError;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT8_OID, TEXT_OID};
use pg_fake::types::Handler;
use rcgen::SanType;
use signal_hook::consts::{SIGHUP, SIGUSR1};
use signal_hook::iterator::Signals;
use std::collections::BTreeMap;
use std::fs;
use std::future::ready;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::panic::resume_unwind;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, OnceLock};
use std::thread::spawn;
use std::time::{Duration, Instant};
use stub::{accept_guarded, read_request, reply, serve, serve_check};
use tempfile::tempdir;
use time::OffsetDateTime;
use tokio::sync::watch;
use types::Stub;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-hunt");


const OWNER_ONLY: u32 = 0o600;


const CLOSED_PORT: u16 = 1;


const PG_PASSWORD: &str = "p";


const SERVING_MARKER: &str = "serving";


const AUDIT_POLLS: u32 = 3_000;


const AUDIT_POLL: Duration = Duration::from_millis(10);


const MAX_STATEMENTS: usize = 1_000;


const NEGATIVE_END: i64 = -1;


const SOME_END: i64 = 1_700_000_000;


const TICK_SECONDS: u64 = 10;


const STAT_ROWS: u32 = 10;


const CLICKHOUSE_TIMEOUT_MS: u64 = 60_000;


const SHORT_TIMEOUT_MS: u64 = 30_000;


const SAMPLE_PACK: &str = "examples/packs/clickhouse-rare-parent-child.yaml";


fn pack() -> Result<HuntPack, Box<dyn std::error::Error>> {
    let file = load_file(&Path::new(env!("CARGO_MANIFEST_DIR")).join(SAMPLE_PACK))?;
    Ok(file.packs.into_iter().next().ok_or("no pack")?)
}


fn private_file(path: &Path, bytes: &[u8]) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(OWNER_ONLY))?;
    Ok(())
}


fn write_clickhouse(dir: &Path, port: u16) -> Result<PathBuf, Box<dyn std::error::Error>> {
    write_clickhouse_with(dir, port, CLICKHOUSE_TIMEOUT_MS)
}


fn write_clickhouse_with(dir: &Path, port: u16, timeout_ms: u64) -> Result<PathBuf, Box<dyn std::error::Error>> {
    private_file(&dir.join("ch.pass"), b"HUNTPW")?;
    let file = dir.join("ch.yaml");
    fs::write(
        &file,
        format!(
            "url: http://127.0.0.1:{port}\nuser: ostyr\npassword_file: {}\ntimeout_ms: {timeout_ms}\n",
            dir.join("ch.pass").display()
        ),
    )?;
    Ok(file)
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
    fs::create_dir_all(dir.join("packs"))?;
    fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join(SAMPLE_PACK), dir.join("packs/sample.yaml"))?;
    let settings_file = dir.join("hunt.yaml");
    fs::write(
        &settings_file,
        format!(
            "pg_settings: {}\nclickhouse_settings: {}\npacks_dir: {}\naudit_file: {}\ntenants: [acme, -x]\ntick_seconds: 10\n",
            dir.join("pg.yaml").display(),
            dir.join("absent-ch.yaml").display(),
            dir.join("packs").display(),
            dir.join("audit.log").display(),
        ),
    )?;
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


fn accepting() -> Handler {
    Arc::new(|sql| {
        if sql.contains(case_replies::ALERTS_MARK) {
            case_replies::alerts_applied()
        } else if sql.contains(case_replies::CASES_MARK) {
            case_replies::cases_applied(usize::MAX)
        } else {
            Reply::Done
        }
    })
}


const WATCHDOG: Duration = Duration::from_secs(60);


/// The service child: a watchdog kills it after `WATCHDOG` so a hung child ends its reads (the tests then fail by name), and dropping kills and reaps it.
struct Service {
    child: Child,
    reader: BufReader<ChildStderr>,
    fired: Arc<AtomicBool>,
    done: Option<Sender<()>>,
}


impl Drop for Service {
    fn drop(&mut self) {
        self.done.take();
        let running = self.child.try_wait().is_ok_and(|status| status.is_none());
        if running {
            if let Err(error) = self.child.kill() {
                tracing::warn!(%error, "the service child could not be killed");
            }
        }
        if let Err(error) = self.child.wait() {
            tracing::warn!(%error, "the service child could not be reaped");
        }
    }
}


fn wait_for_serving(reader: &mut BufReader<ChildStderr>) -> TestResult {
    reader
        .by_ref()
        .lines()
        .find_map(|line| line.map(|text| text.contains(SERVING_MARKER).then_some(())).transpose())
        .ok_or("the child ended before it served")??;
    Ok(())
}


fn signal(service: &Service, name: &str) -> TestResult {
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
    let reader = BufReader::new(child.stderr.take().ok_or("no stderr")?);
    let fired = Arc::new(AtomicBool::new(false));
    let (done, finished) = channel::<()>();
    let (fired_in_watchdog, pid) = (Arc::clone(&fired), child.id());
    spawn(move || {
        if finished
            .recv_timeout(WATCHDOG)
            .is_err_and(|error| matches!(error, std::sync::mpsc::RecvTimeoutError::Timeout))
        {
            fired_in_watchdog.store(true, Ordering::SeqCst);
            if let Err(error) = Command::new("kill").arg("-KILL").arg(pid.to_string()).status() {
                tracing::warn!(%error, "the watchdog could not kill the service child");
            }
        }
    });
    Ok(Service {
        child,
        reader,
        fired,
        done: Some(done),
    })
}


/// Reads the child to its end and checks its exit: a hung child makes the watchdog fire and the test fails by name.
fn finish(mut service: Service, marker: &str) -> TestResult {
    let mut rest = String::new();
    let read = service.reader.read_to_string(&mut rest);
    let exit = service.child.wait()?;
    assert!(
        !service.fired.load(Ordering::SeqCst),
        "hang guard: the service did not stop within {WATCHDOG:?}: {rest}"
    );
    read?;
    assert!(exit.success(), "{rest}");
    assert!(rest.contains(marker), "{rest}");
    Ok(())
}


#[test]
fn a_missing_or_extra_argument_prints_the_usage_and_fails() -> TestResult {
    refused_with(&run_to_end(&[])?, "usage: ostyr-hunt <hunt.yaml>")?;
    refused_with(&run_to_end(&[Path::new("a"), Path::new("b")])?, "usage: ostyr-hunt")
}


#[test]
fn an_unreadable_settings_file_is_a_named_error() -> TestResult {
    let dir = tempdir()?;
    let missing = dir.path().join("absent.yaml");
    refused_with(&run_to_end(&[&missing])?, "absent.yaml")
}


#[test]
fn an_invalid_settings_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let settings_file = dir.path().join("hunt.yaml");
    fs::write(&settings_file, "tenants: [\n")?;
    refused_with(&run_to_end(&[&settings_file])?, "hunt.yaml")
}


#[test]
fn a_settings_file_without_an_audit_path_is_refused() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let text = fs::read_to_string(&settings_file)?;
    let without: Vec<&str> = text.lines().filter(|line| !line.starts_with("audit_file")).collect();
    fs::write(&settings_file, without.join("\n"))?;
    refused_with(&run_to_end(&[&settings_file])?, "audit_file")
}


#[test]
fn a_relative_audit_path_is_refused_and_creates_nothing() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let text = fs::read_to_string(&settings_file)?;
    fs::write(
        &settings_file,
        text.replace(&dir.path().join("audit.log").display().to_string(), "audit.log"),
    )?;
    refused_with(&run_to_end(&[&settings_file])?, "absolute")?;
    assert!(!dir.path().join("audit.log").exists());
    Ok(())
}


#[test]
fn an_out_of_bounds_tick_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let text = fs::read_to_string(&settings_file)?;
    fs::write(&settings_file, text.replace("tick_seconds: 10", "tick_seconds: 1"))?;
    refused_with(&run_to_end(&[&settings_file])?, "tick_seconds")
}


#[test]
fn an_unwritable_audit_path_is_refused_at_start() -> TestResult {
    let dir = tempdir()?;
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    let text = fs::read_to_string(&settings_file)?;
    let hole = dir.path().join("no-such-dir/audit.log").display().to_string();
    fs::write(&settings_file, text.replace(&dir.path().join("audit.log").display().to_string(), &hole))?;
    let output = run_to_end(&[&settings_file])?;
    assert!(!output.status.success());
    assert!(!output.stderr.is_empty());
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
    assert!(!output.stderr.is_empty());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn an_alerts_namespace_that_is_not_migrated_refuses_the_start_and_is_never_migrated_here() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(Arc::new(|_| Reply::Done)).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let output = tokio::task::block_in_place(|| run_to_end(&[&settings_file]))?;
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("run the alerts service first"), "{text}");
    let statements: Vec<String> = (0..MAX_STATEMENTS).map_while(|_| fake.statements.try_recv().ok()).collect();
    assert!(statements.iter().any(|statement| statement.contains("hunt_alert_budget")));
    assert!(!statements
        .iter()
        .any(|statement| statement.contains("CREATE TABLE alerts") || statement.contains("INSERT INTO alerts")));
    Ok(())
}


async fn wait_for_round(fake: &mut Fake) -> TestResult {
    let mut seen = false;
    let mut attempts = 0;
    while !seen && attempts < MAX_STATEMENTS {
        seen = fake.statements.recv().await.ok_or("the fake closed")?.contains(GET_SQL);
        attempts += 1;
    }
    assert!(seen);
    Ok(())
}


fn after_the_first_round(mut fake: Fake) -> InterruptWait {
    let (round_tx, round_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    tokio::spawn(async move {
        let outcome = wait_for_round(&mut fake).await.map_err(|error| error.to_string());
        let sent = round_tx.send(outcome).is_ok();
        (sent, fake)
    });
    Box::pin(async move { round_rx.await.map_err(io::Error::other)?.map_err(io::Error::other) })
}


async fn serve_one_round_then(name: &str) -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut service = spawn_service(&settings_file)?;
    tokio::task::block_in_place(|| wait_for_serving(&mut service.reader))?;
    wait_for_round(&mut fake).await?;
    signal(&service, name)?;
    tokio::task::block_in_place(|| finish(service, "rounds"))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_a_round_and_exits_cleanly_on_sigint() -> TestResult {
    serve_one_round_then("-INT").await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_a_round_and_exits_cleanly_on_sigterm() -> TestResult {
    serve_one_round_then("-TERM").await
}


#[tokio::test(flavor = "multi_thread")]
async fn start_returns_its_report_after_its_rounds_and_counts_the_refused_tenant() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let report = start(&settings_file, u64::MAX, after_the_first_round(fake), early_reload()?).await?;
    assert_eq!((report.rounds, report.ticks, report.refused_tenants), (1, 1, 1));
    assert_eq!(fs::read_to_string(dir.path().join("audit.log"))?.lines().count(), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn start_from_uses_the_caller_read_for_the_audit_path_and_the_baseline() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut first = load_settings_file::<HuntSettings>(&settings_file)?;
    first.audit_file = dir.path().join("first-audit.log");
    start_from(&settings_file, first, u64::MAX, after_the_first_round(fake), early_reload()?).await?;
    assert!(!dir.path().join("audit.log").exists());
    let audit = fs::read_to_string(dir.path().join("first-audit.log"))?;
    assert_eq!(audit.lines().count(), 1, "{audit}");
    assert!(audit.contains("\"tenant\":\"all\""), "{audit}");
    assert!(audit.contains("denied"), "{audit}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn start_returns_when_the_interrupt_arrives() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let report = start(&settings_file, u64::MAX, Box::pin(ready(Ok(()))), early_reload()?).await?;
    assert_eq!(report.rounds, 0);
    assert!(fake.passwords.try_recv().is_err());
    Ok(())
}


#[tokio::test]
async fn a_failing_interrupt_wait_still_stops_and_a_dropped_receiver_is_logged() -> TestResult {
    let (stop_tx, stop_rx) = watch::channel(false);
    forward_interrupt(Box::pin(ready(Err(io::Error::other("no signal")))), stop_tx).await;
    assert!(*stop_rx.borrow());
    let (dropped_tx, dropped_rx) = watch::channel(false);
    drop(dropped_rx);
    forward_interrupt(Box::pin(ready(Ok(()))), dropped_tx).await;
    Ok(())
}


#[test]
fn the_clock_reads_a_wall_time_and_a_monotonic_time() -> TestResult {
    let reading = read_clock(Instant::now());
    assert!(reading.wall > SOME_END);
    assert!(reading.mono >= 0);
    Ok(())
}


#[test]
fn a_setup_failure_is_a_window_error() -> TestResult {
    assert!(matches!(setup_failed(FetchError::User), hunt_packs::run::RunError::Window));
    Ok(())
}


#[test]
fn run_one_refuses_each_broken_setup_and_a_negative_end() -> TestResult {
    let dir = tempdir()?;
    let window = |result: Result<_, hunt_packs::run::RunError>| matches!(result, Err(hunt_packs::run::RunError::Window));
    assert!(window(run_one(&dir.path().join("absent.yaml"), &pack()?, "acme", SOME_END)));
    let settings = write_clickhouse(dir.path(), CLOSED_PORT)?;
    assert!(window(run_one(&settings, &pack()?, "acme", NEGATIVE_END)));
    fs::write(
        dir.path().join("bad-ca.yaml"),
        fs::read_to_string(&settings)? + "ca_file: /nonexistent/ca.pem\n",
    )?;
    assert!(window(run_one(&dir.path().join("bad-ca.yaml"), &pack()?, "acme", SOME_END)));
    fs::remove_file(dir.path().join("ch.pass"))?;
    assert!(window(run_one(&settings, &pack()?, "acme", SOME_END)));
    Ok(())
}


#[test]
fn run_one_runs_the_pack_against_the_store_and_reports_the_count() -> TestResult {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let settings = write_clickhouse(dir.path(), listener.local_addr()?.port())?;
    let server = reply(listener, "200 OK", "", b"0\n".to_vec());
    let outcome = run_one(&settings, &pack()?, "acme", SOME_END)?;
    server.join().map_err(|_| "the stub panicked")??;
    assert_eq!((outcome.matches, outcome.finding), (0, false));
    Ok(())
}


fn reload_entry() -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::UNIX_EPOCH,
        actor: Actor {
            kind: ActorKind::System,
            id: "ostyr-hunt".to_owned(),
        },
        tenant: core_audit::tenant::AUDIT_TENANT.to_owned(),
        module: "hunt-packs".to_owned(),
        action: "config.reload".to_owned(),
        target: "hunt.yaml".to_owned(),
        outcome: Outcome::Denied,
        request_id: "hunt-reload".to_owned(),
        justification: None,
        parameters: BTreeMap::new(),
    }
}


#[test]
fn the_reload_audit_appends_to_the_file_log() -> TestResult {
    let dir = tempdir()?;
    let audit = boxed_reload_audit(open_file_log(&dir.path().join("audit.log"))?);
    audit(reload_entry())?;
    let text = fs::read_to_string(dir.path().join("audit.log"))?;
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("\"denied\""), "{text}");
    Ok(())
}


#[test]
fn the_reload_context_names_the_non_customer_tenant_and_the_file() -> TestResult {
    let context = reload_context(Path::new("/etc/hunt.yaml"));
    assert_eq!(context.tenant, core_audit::tenant::AUDIT_TENANT);
    assert_eq!(context.target, "/etc/hunt.yaml");
    assert_eq!((context.actor_id.as_str(), context.module.as_str()), ("ostyr-hunt", "hunt-packs"));
    Ok(())
}


#[test]
fn a_reload_audit_record_carries_the_tenant_all() -> TestResult {
    let dir = tempdir()?;
    let log = open_file_log(&dir.path().join("audit.log"))?;
    let engine_audit = boxed_reload_audit(log);
    let context = reload_context(Path::new("hunt.yaml"));
    let entry = NewEntry {
        tenant: context.tenant,
        ..reload_entry()
    };
    engine_audit(entry)?;
    let text = fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(text.contains("\"tenant\":\"all\""), "{text}");
    Ok(())
}


fn stat_settings(clickhouse: PathBuf, hunt: StatHunt) -> HuntSettings {
    HuntSettings {
        pg_settings: "/p".into(),
        clickhouse_settings: clickhouse,
        packs_dir: "/d".into(),
        audit_file: "/a/audit.log".into(),
        tenants: vec!["acme".to_owned()],
        tick_seconds: TICK_SECONDS,
        grace_seconds: 0,
        max_runs_per_tick: 1,
        stat_hunts: vec![hunt],
        intel_trigger: None,
        heartbeat_file: None,
    }
}


fn rare_hunt() -> Result<StatHunt, Box<dyn std::error::Error>> {
    let base = pack()?;
    Ok(StatHunt {
        id: "rare".to_owned(),
        statistic: Statistic::Rarity { max_entities: 1 },
        entity_kind: hunt_packs::model::EntityKind::Host,
        query: base.query,
        schedule_seconds: base.schedule_seconds,
        window_seconds: base.window_seconds,
        cost: base.cost,
        max_rows: STAT_ROWS,
        max_matches: 0,
    })
}


#[test]
fn a_statistical_hunt_runs_through_the_statistical_path_and_a_pack_through_the_count() -> TestResult {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let clickhouse = write_clickhouse(dir.path(), listener.local_addr()?.port())?;
    let hunt = rare_hunt()?;
    let settings = stat_settings(clickhouse, hunt.clone());
    assert_eq!(stat_hunt_of(&settings.stat_hunts, &stat_pack(&hunt)), Some(&hunt));
    assert_eq!(stat_hunt_of(&settings.stat_hunts, &pack()?), None);
    let server = reply(listener, "200 OK", "", b"h1\tbash\nh2\tbash\nh1\trare\n".to_vec());
    let outcome = run_either(&settings, &stat_pack(&hunt), "acme", SOME_END)?;
    let seen = server.join().map_err(|_| "the stub panicked")??;
    assert_eq!((outcome.matches, outcome.finding, outcome.bound), (1, true, None));
    assert!(seen.contains("SELECT * FROM ("), "{seen}");
    let second = TcpListener::bind("127.0.0.1:0")?;
    let counting = stat_settings(write_clickhouse(dir.path(), second.local_addr()?.port())?, hunt);
    let count_server = reply(second, "200 OK", "", b"0\n".to_vec());
    let counted = run_either(&counting, &pack()?, "acme", SOME_END)?;
    let sent = count_server.join().map_err(|_| "the stub panicked")??;
    assert_eq!((counted.matches, counted.bound), (0, None));
    assert!(sent.contains("SELECT count() FROM ("), "{sent}");
    Ok(())
}


#[test]
fn run_either_refuses_a_pack_and_a_statistical_hunt_that_outlive_the_deadline() -> TestResult {
    let dir = tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let clickhouse = write_clickhouse_with(dir.path(), listener.local_addr()?.port(), SHORT_TIMEOUT_MS)?;
    let mut hunt = rare_hunt()?;
    hunt.cost.max_seconds = SHORT_TIMEOUT_MS / hunt_packs::events::MILLIS_PER_SECOND;
    let settings = stat_settings(clickhouse, hunt.clone());
    let mut slow = pack()?;
    slow.cost.max_seconds = SHORT_TIMEOUT_MS / hunt_packs::events::MILLIS_PER_SECOND;
    for candidate in [stat_pack(&hunt), slow] {
        let refused = run_either(&settings, &candidate, "acme", SOME_END);
        assert!(matches!(refused, Err(RunError::PackOutlivesDeadline { .. })), "{refused:?}");
    }
    assert_eq!(listener.accept().err().map(|found| found.kind()), Some(io::ErrorKind::WouldBlock));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_failing_interrupt_during_the_start_is_the_start_error() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let failed = start(
        &settings_file,
        u64::MAX,
        Box::pin(ready(Err(io::Error::other("no signal")))),
        early_reload()?,
    )
    .await;
    assert!(failed.is_err());
    Ok(())
}


fn hand_built_guard(in_flight: bool) -> Result<ReloadGuard, Box<dyn std::error::Error>> {
    Ok(ReloadGuard {
        handle: Signals::new([SIGHUP])?.handle(),
        thread: None,
        in_flight: Arc::new(AtomicBool::new(in_flight)),
        drop_join_polls: 1,
    })
}


fn stop_cleanly(_guard: ReloadGuard) -> bool {
    true
}


fn stop_unclean(_guard: ReloadGuard) -> bool {
    false
}


fn stop_panicking(_guard: ReloadGuard) -> bool {
    resume_unwind(Box::new("stop task failed"))
}


#[tokio::test]
async fn the_reload_thread_stop_is_logged_and_reports_its_outcome() -> TestResult {
    assert!(stop_reload(hand_built_guard(false)?, stop_cleanly).await);
    assert!(!stop_reload(hand_built_guard(false)?, stop_unclean).await);
    assert!(!stop_reload(hand_built_guard(false)?, stop_panicking).await);
    assert!(stop_reload_thread(hand_built_guard(false)?));
    Ok(())
}


async fn wait_for_statement(fake: &mut Fake, needle: &str) -> TestResult {
    let mut seen = false;
    let mut attempts = 0;
    while !seen && attempts < MAX_STATEMENTS {
        let statement = tokio::time::timeout(WATCHDOG, fake.statements.recv())
            .await
            .map_err(|_| "hang guard: the service sent no statement")?;
        seen = statement.ok_or("the fake closed")?.contains(needle);
        attempts += 1;
    }
    assert!(seen);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stop_and_a_reload_signal_during_a_hung_migration_end_the_start_cleanly() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(Arc::new(|sql| {
        if sql.contains("CREATE TABLE IF NOT EXISTS public.schema_migrations") {
            Reply::Hang
        } else {
            Reply::Done
        }
    }))
    .await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let service = spawn_service(&settings_file)?;
    wait_for_statement(&mut fake, "schema_migrations").await?;
    signal(&service, "-HUP")?;
    signal(&service, "-TERM")?;
    tokio::task::block_in_place(|| finish(service, "stop signal during the start"))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_signal_reloads_through_the_audit_and_does_not_stop_the_service() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let mut service = spawn_service(&settings_file)?;
    tokio::task::block_in_place(|| wait_for_serving(&mut service.reader))?;
    wait_for_round(&mut fake).await?;
    let text = fs::read_to_string(&settings_file)?;
    fs::write(&settings_file, text.replace("tick_seconds: 10", "tick_seconds: 1"))?;
    signal(&service, "-HUP")?;
    let audit = dir.path().join("audit.log");
    let audited = (0..AUDIT_POLLS).any(|_| {
        std::thread::sleep(AUDIT_POLL);
        fs::read_to_string(&audit).is_ok_and(|log| log.contains("denied"))
    });
    signal(&service, "-TERM")?;
    tokio::task::block_in_place(|| finish(service, "rounds"))?;
    assert!(audited);
    Ok(())
}


const BOUND_TIMEOUT_SECONDS: u64 = 5;


const BOUND_STATEMENT_SECONDS: u64 = 10;


#[test]
fn the_stop_and_start_bounds_come_from_the_constants() -> TestResult {
    let timeout = Duration::from_secs(BOUND_TIMEOUT_SECONDS);
    let statement = Duration::from_secs(BOUND_STATEMENT_SECONDS);
    let store_statement = statement * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN;
    assert_eq!(statement_bound(), store_statement);
    let rollback = statement + CLIENT_DEADLINE_MARGIN;
    assert_eq!(rollback_bound(), rollback);
    assert_eq!(stop_bound(timeout, timeout), timeout + store_statement + rollback);
    let slow_run = Duration::from_secs(BOUND_TIMEOUT_SECONDS * BOUND_RUN_FACTOR);
    assert_eq!(stop_bound(slow_run, timeout), slow_run);
    let migration = migration_deadline(MIGRATION_DEADLINE);
    let read = MIGRATION_DEADLINE * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN;
    let one_migration = migration + MIGRATION_CLIENT_MARGIN;
    let migrations = MIGRATIONS.len() as u32;
    let expected =
        timeout + read * MIGRATE_READS + (migration + CLIENT_DEADLINE_MARGIN) + one_migration * migrations + (read + one_migration) * migrations;
    assert_eq!(start_bound(timeout), expected);
    assert!(start_bound(timeout) > timeout + MIGRATION_DEADLINE);
    Ok(())
}


const BOUND_RUN_FACTOR: u64 = 20;


static RELEASE_AT_STOP: OnceLock<Sender<()>> = OnceLock::new();


fn release_then_stop(guard: ReloadGuard) -> bool {
    if let Some(release) = RELEASE_AT_STOP.get() {
        if let Err(error) = release.send(()) {
            tracing::warn!(%error, "the gate could not be released");
        }
    }
    stop_reload_thread(guard)
}


#[tokio::test(flavor = "multi_thread")]
async fn a_reload_in_flight_across_the_stop_lands_its_audit_before_start_returns() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let first = load_settings_file::<HuntSettings>(&settings_file)?;
    let gate = gate::gated_audit();
    RELEASE_AT_STOP.set(gate.release.clone()).map_err(|_| "the release was already set")?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let interrupt: InterruptWait = Box::pin(async move { stop_rx.await.map_err(io::Error::other) });
    let early = EarlySignals {
        reload: Signals::new([SIGUSR1])?,
    };
    let service = start_audited(
        &settings_file,
        first,
        u64::MAX,
        interrupt,
        early,
        ReloadHooks {
            spawn: RELOAD_SPAWN,
            stop: release_then_stop,
        },
        gate.audit,
    );
    let text = fs::read_to_string(&settings_file)?;
    fs::write(&settings_file, text.replace("tick_seconds: 10", "tick_seconds: 5"))?;
    let driver = async {
        signal_hook::low_level::raise(SIGUSR1)?;
        tokio::task::block_in_place(|| gate.entered.recv_timeout(gate::HANG_GUARD)).map_err(|_| "hang guard: the reload never reached its audit")?;
        stop_tx.send(()).map_err(|_| "the service dropped its interrupt")?;
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    let (served, driven) = tokio::time::timeout(WATCHDOG, async { tokio::join!(service, driver) })
        .await
        .map_err(|_| "hang guard: start did not return after the stop")?;
    driven?;
    served?;
    assert!(
        gate.audited.load(Ordering::SeqCst),
        "start returned before the reload in flight landed its audit"
    );
    Ok(())
}


const OS_TEXT_MARKER: &str = "os-text-marker-9d2";


pub fn refuse_spawn(body: Box<dyn FnOnce() + Send + 'static>) -> io::Result<std::thread::JoinHandle<()>> {
    drop(body);
    Err(io::Error::new(io::ErrorKind::WouldBlock, OS_TEXT_MARKER))
}


#[tokio::test(flavor = "multi_thread")]
async fn a_refused_reload_thread_is_a_named_start_error_with_no_os_text() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let first = load_settings_file::<HuntSettings>(&settings_file)?;
    let interrupt: InterruptWait = Box::pin(std::future::pending::<io::Result<()>>());
    let early = EarlySignals {
        reload: Signals::new([SIGUSR1])?,
    };
    let started = start_audited(
        &settings_file,
        first,
        u64::MAX,
        interrupt,
        early,
        ReloadHooks {
            spawn: refuse_spawn,
            stop: stop_reload_thread,
        },
        gate::gated_audit().audit,
    );
    let outcome = tokio::time::timeout(WATCHDOG, started)
        .await
        .map_err(|_| "hang guard: a refused spawn must end the start")?;
    let failure = outcome.err().ok_or("a refused reload thread must end the start")?;
    let named = failure
        .downcast_ref::<ReloadStartError>()
        .ok_or("the error is not the named reload start error")?;
    let source = std::error::Error::source(named).ok_or("the source is lost")?;
    let kept = source.downcast_ref::<io::Error>().ok_or("the source is not an io error")?;
    assert_eq!(kept.kind(), io::ErrorKind::WouldBlock);
    let shown = format!("{failure} {failure:?} {source} {source:?}");
    assert!(!shown.contains(OS_TEXT_MARKER), "OS text reached the error: {shown}");
    Ok(())
}


#[test]
fn reload_on_stream_is_gone_from_the_reload_sources() -> TestResult {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let texts = [src.join("reload_signal.rs"), src.join("serve.rs")]
        .iter()
        .map(fs::read_to_string)
        .collect::<Result<Vec<String>, io::Error>>()?;
    assert!(texts.iter().all(|text| !text.contains("reload_on_stream")));
    Ok(())
}


fn after_statement(mut fake: Fake, needle: &'static str) -> InterruptWait {
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    tokio::spawn(async move {
        let outcome = wait_for_statement(&mut fake, needle).await.map_err(|error| error.to_string());
        let sent = seen_tx.send(outcome).is_ok();
        (sent, fake)
    });
    Box::pin(async move { seen_rx.await.map_err(io::Error::other)?.map_err(io::Error::other) })
}


#[tokio::test(flavor = "multi_thread")]
async fn a_due_run_goes_through_the_service_to_the_reader_before_the_stop() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let clickhouse = write_clickhouse(dir.path(), listener.local_addr()?.port())?;
    let text = fs::read_to_string(&settings_file)?;
    let absent = dir.path().join("absent-ch.yaml").display().to_string();
    fs::write(&settings_file, text.replace(&absent, &clickhouse.display().to_string()))?;
    let server = reply(listener, "200 OK", "", b"0\n".to_vec());
    start(&settings_file, u64::MAX, after_statement(fake, SET_SQL), early_reload()?).await?;
    let seen = server.join().map_err(|_| "the stub panicked")??;
    assert!(seen.contains("SELECT count() FROM ("), "{seen}");
    Ok(())
}


const STORED_END: i64 = 1_700_000_000;


fn publishing() -> Handler {
    Arc::new(|sql| {
        if sql.contains(case_replies::ALERTS_MARK) {
            case_replies::alerts_applied()
        } else if sql.contains(case_replies::CASES_MARK) {
            case_replies::cases_applied(usize::MAX)
        } else if let Some(reply) = case_replies::case_reply(sql) {
            reply
        } else if sql == FINDING_SQL {
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_OID, INT8_OID, INT8_OID, INT8_OID, INT8_OID],
                columns: vec![INT8_OID],
                rows: vec![vec![int8_cell(FINDING_INSERTED)]],
            }
        } else if sql == alerts::store::INSERT_SQL {
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_OID],
                columns: vec![TEXT_OID],
                rows: vec![vec![Some(b"1".to_vec())]],
            }
        } else if sql == SET_SQL {
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_OID, INT8_OID],
                columns: vec![INT8_OID],
                rows: vec![vec![int8_cell(STORED_END)]],
            }
        } else {
            Reply::Done
        }
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn a_finding_goes_through_the_service_publish_transaction_and_its_alert_is_inserted() -> TestResult {
    let dir = tempdir()?;
    let (mut fake, ca_pem) = fake_with(publishing()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let clickhouse = write_clickhouse(dir.path(), listener.local_addr()?.port())?;
    let text = fs::read_to_string(&settings_file)?;
    let absent = dir.path().join("absent-ch.yaml").display().to_string();
    fs::write(&settings_file, text.replace(&absent, &clickhouse.display().to_string()))?;
    let server = reply(listener, "200 OK", "", b"7\n".to_vec());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let waiter: InterruptWait = Box::pin(async move { stop_rx.await.map_err(io::Error::other) });
    let reload = early_reload()?;
    let watching = async {
        let mut collected: Vec<String> = Vec::new();
        let mut attempts = 0;
        while !collected.iter().any(|statement| statement == COMMIT_SQL) && attempts < MAX_STATEMENTS {
            collected.extend(fake.statements.recv().await);
            attempts += 1;
        }
        stop_tx.send(()).is_ok().then_some(collected)
    };
    let (served, watched) = tokio::time::timeout(WATCHDOG, async {
        tokio::join!(start(&settings_file, u64::MAX, waiter, reload), watching)
    })
    .await
    .map_err(|_| "hang guard: the service did not stop after the publish")?;
    let seen = watched.ok_or("the stop was not sent")?;
    let report = served.map_err(|error| error.to_string())?;
    server.join().map_err(|_| "the stub panicked")??;
    assert_eq!(report.runs, 1);
    let at = |needle: &str| seen.iter().position(|statement| statement.contains(needle));
    assert!(at(BEGIN_SQL) < at("INSERT INTO hunt_pack_findings"));
    assert!(at("INSERT INTO hunt_pack_findings") < at("INSERT INTO alerts"));
    assert!(at("INSERT INTO alerts") < at("INSERT INTO cases"));
    assert!(at("INSERT INTO cases") < at("INSERT INTO hunt_pack_runs"));
    assert!(at("INSERT INTO hunt_pack_runs") < at(COMMIT_SQL));
    Ok(())
}


fn with_heartbeat(settings_file: &Path, beat: &Path) -> TestResult {
    let text = fs::read_to_string(settings_file)?;
    fs::write(settings_file, format!("{text}heartbeat_file: {}\n", beat.display()))?;
    Ok(())
}


fn stale_beat(beat: &Path) -> TestResult {
    private_file(beat, b"")
}


#[test]
fn a_failed_connect_removes_the_stale_heartbeat_and_never_touches() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    with_heartbeat(&settings_file, &beat)?;
    stale_beat(&beat)?;
    let output = run_to_end(&[&settings_file])?;
    assert!(!output.status.success());
    assert!(
        fs::symlink_metadata(&beat).is_err(),
        "a stale heartbeat survived the start or a touch came before serving"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_first_touch_comes_once_serving_after_the_stale_file_went() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let seen_stale = Arc::new(AtomicBool::new(false));
    let seen_at_round = Arc::new(AtomicBool::new(false));
    let (watched, stale_flag, round_flag) = (beat.clone(), Arc::clone(&seen_stale), Arc::clone(&seen_at_round));
    let inner = accepting();
    let rounds_began = AtomicBool::new(false);
    let (fake, ca_pem) = fake_with(Arc::new(move |sql| {
        let present = fs::symlink_metadata(&watched).is_ok();
        if sql.contains(GET_SQL) {
            round_flag.store(present, Ordering::SeqCst);
        } else if !rounds_began.load(Ordering::SeqCst) {
            stale_flag.fetch_or(present, Ordering::SeqCst);
            rounds_began.store(sql.contains(case_replies::CASES_MARK), Ordering::SeqCst);
        }
        inner(sql)
    }))
    .await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    with_heartbeat(&settings_file, &beat)?;
    stale_beat(&beat)?;
    let report = start(&settings_file, u64::MAX, after_the_first_round(fake), early_reload()?).await?;
    assert_eq!(report.rounds, 1);
    assert!(!seen_stale.load(Ordering::SeqCst), "the heartbeat existed before serving");
    assert!(seen_at_round.load(Ordering::SeqCst), "no touch before the first round");
    assert_eq!(fs::metadata(&beat)?.len(), 0);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_stop_during_the_start_never_touches_the_heartbeat() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    with_heartbeat(&settings_file, &beat)?;
    let report = start(&settings_file, u64::MAX, Box::pin(ready(Ok(()))), early_reload()?).await?;
    assert_eq!(report.rounds, 0);
    assert!(fs::symlink_metadata(&beat).is_err());
    drop(fake);
    Ok(())
}


#[test]
fn a_stale_heartbeat_that_cannot_be_removed_and_a_path_aimed_at_the_audit_stop_the_start() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let settings_file = write_site(dir.path(), CLOSED_PORT, "")?;
    with_heartbeat(&settings_file, &beat)?;
    fs::create_dir(&beat)?;
    refused_with(&run_to_end(&[&settings_file])?, "heartbeat")?;
    assert!(beat.is_dir());
    let aimed = tempdir()?;
    let other = write_site(aimed.path(), CLOSED_PORT, "")?;
    with_heartbeat(&other, &aimed.path().join("audit.log"))?;
    refused_with(&run_to_end(&[&other])?, "heartbeat_file")?;
    assert_eq!(fs::metadata(aimed.path().join("audit.log"))?.len(), 0);
    Ok(())
}


fn refused_get() -> Reply {
    Reply::Error("42501")
}


fn no_stored_end() -> Reply {
    Reply::Typed {
        parameters: vec![TEXT_OID, TEXT_OID],
        columns: vec![INT8_OID],
        rows: Vec::new(),
    }
}


async fn heartbeat_after_one_round(answer_get: fn() -> Reply) -> Result<bool, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let watched = beat.clone();
    let inner = accepting();
    let (mut fake, ca_pem) = fake_with(Arc::new(move |sql| {
        if sql.contains(GET_SQL) {
            if let Err(error) = fs::remove_file(&watched) {
                tracing::warn!(%error, "the heartbeat file could not be removed");
            }
            answer_get()
        } else {
            inner(sql)
        }
    }))
    .await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    with_heartbeat(&settings_file, &beat)?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let waiter: InterruptWait = Box::pin(async move { stop_rx.await.map_err(io::Error::other) });
    let reload = early_reload()?;
    let watching = async {
        let seen = wait_for_round(&mut fake).await;
        stop_tx.send(()).is_ok().then_some(seen)
    };
    let (served, stopped_at) = tokio::time::timeout(WATCHDOG, async {
        tokio::join!(start(&settings_file, u64::MAX, waiter, reload), watching)
    })
    .await
    .map_err(|_| "hang guard: the service did not stop after the round")?;
    stopped_at.ok_or("the stop was not sent")??;
    let report = served.map_err(|error| error.to_string())?;
    assert_eq!(report.rounds, 1);
    Ok(fs::symlink_metadata(&beat).is_ok())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_round_whose_every_statement_was_refused_leaves_the_heartbeat_untouched() -> TestResult {
    assert!(!heartbeat_after_one_round(refused_get).await?, "an unreached round touched the heartbeat");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_round_whose_statements_were_answered_touches_the_heartbeat_at_its_end() -> TestResult {
    assert!(
        heartbeat_after_one_round(no_stored_end).await?,
        "a reached round did not touch the heartbeat"
    );
    Ok(())
}


const CUT_BODY_LENGTH: usize = 64;


fn exception_after_clean_check(listener: &TcpListener, code: &str) -> io::Result<()> {
    serve_check(listener)?;
    let stream = accept_guarded(listener)?;
    let extra = format!("X-ClickHouse-Exception-Code: {code}\r\n");
    serve(stream, "500 Internal Server Error", &extra, b"Code: refused")?;
    Ok(())
}


fn unknown_table(listener: &TcpListener) -> io::Result<()> {
    exception_after_clean_check(listener, "60")
}


fn unknown_function(listener: &TcpListener) -> io::Result<()> {
    exception_after_clean_check(listener, "46")
}


fn unparsable_text(listener: &TcpListener) -> io::Result<()> {
    exception_after_clean_check(listener, "6")
}


fn memory_limit(listener: &TcpListener) -> io::Result<()> {
    exception_after_clean_check(listener, "241")
}


fn clean_count(listener: &TcpListener) -> io::Result<()> {
    serve_check(listener)?;
    let stream = accept_guarded(listener)?;
    serve(stream, "200 OK", "", b"0\n")?;
    Ok(())
}


fn dropped_before_the_check_answer(listener: &TcpListener) -> io::Result<()> {
    drop(accept_guarded(listener)?);
    Ok(())
}


fn dropped_after_a_clean_check(listener: &TcpListener) -> io::Result<()> {
    serve_check(listener)?;
    drop(accept_guarded(listener)?);
    Ok(())
}


fn body_cut_after_a_clean_check(listener: &TcpListener) -> io::Result<()> {
    serve_check(listener)?;
    let mut stream = accept_guarded(listener)?;
    read_request(&mut stream)?;
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {CUT_BODY_LENGTH}\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(b"1")?;
    Ok(())
}


fn check_answered_with_an_error(listener: &TcpListener) -> io::Result<()> {
    let stream = accept_guarded(listener)?;
    serve(stream, "503 Service Unavailable", "", b"")?;
    Ok(())
}


async fn beat_after_one_run(stub: Stub) -> Result<bool, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let beat = dir.path().join("beat");
    let watched = beat.clone();
    let inner = accepting();
    let (fake, ca_pem) = fake_with(Arc::new(move |sql| {
        if sql.contains(GET_SQL) {
            if let Err(error) = fs::remove_file(&watched) {
                tracing::warn!(%error, "the heartbeat file could not be removed");
            }
            no_stored_end()
        } else {
            inner(sql)
        }
    }))
    .await?;
    let settings_file = write_site(dir.path(), fake.port, &ca_pem)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let clickhouse = write_clickhouse(dir.path(), listener.local_addr()?.port())?;
    let text = fs::read_to_string(&settings_file)?;
    let absent = dir.path().join("absent-ch.yaml").display().to_string();
    fs::write(&settings_file, text.replace(&absent, &clickhouse.display().to_string()))?;
    with_heartbeat(&settings_file, &beat)?;
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let server = spawn(move || -> io::Result<()> {
        stub(&listener)?;
        done_tx.send(()).map_err(|()| io::Error::other("the service ended before the stub did"))
    });
    let waiter: InterruptWait = Box::pin(async move { done_rx.await.map_err(io::Error::other) });
    let report = start(&settings_file, u64::MAX, waiter, early_reload()?)
        .await
        .map_err(|error| error.to_string())?;
    server.join().map_err(|_| "the stub panicked")??;
    assert_eq!(report.rounds, 1);
    drop(fake);
    Ok(fs::symlink_metadata(&beat).is_ok())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_clickhouse_that_never_answers_leaves_the_heartbeat_untouched() -> TestResult {
    assert!(
        !beat_after_one_run(dropped_before_the_check_answer).await?,
        "a dead ClickHouse touched the heartbeat"
    );
    assert!(
        !beat_after_one_run(check_answered_with_an_error).await?,
        "a refused settings check touched the heartbeat"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_pack_connection_cut_after_a_clean_check_leaves_the_heartbeat_untouched() -> TestResult {
    assert!(
        !beat_after_one_run(dropped_after_a_clean_check).await?,
        "a cut connection touched the heartbeat"
    );
    assert!(
        !beat_after_one_run(body_cut_after_a_clean_check).await?,
        "a cut body touched the heartbeat"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_pack_the_server_answered_never_makes_the_service_unhealthy_whatever_the_error() -> TestResult {
    assert!(beat_after_one_run(clean_count).await?, "a clean count did not touch");
    assert!(beat_after_one_run(unknown_table).await?, "code 60 made the service unhealthy");
    assert!(beat_after_one_run(unknown_function).await?, "code 46 made the service unhealthy");
    assert!(beat_after_one_run(unparsable_text).await?, "a parse error made the service unhealthy");
    assert!(beat_after_one_run(memory_limit).await?, "a capacity error made the service unhealthy");
    Ok(())
}
