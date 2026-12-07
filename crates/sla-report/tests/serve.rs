#![cfg(unix)]


mod common;
#[path = "support/site.rs"]
mod site;


use common::types::TestResult;
use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings as load_pg_settings;
use pg_fake::fake::Reply;
use pg_fake::types::Handler;
use site::{start_clickhouse, write_site, write_site_with, Site, Stub, STORE_MARKER};
use sla_report::model::{NewReport, StoreOutcome};
use sla_report::schedule::load_report_file;
use sla_report::serve::{
    connected_pass, early_reload, exit_code, one_pass, pass_fault_class, pause, run, run_round, serve, serving, start, store_state, PassFault,
    PassReport, ServeError, ONE_SECOND,
};
use sla_report::session::StoreLink;
use sla_report::settings::{load_settings, Live};
use sla_report::types::StateMap;
use std::cell::Cell;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tracing::Dispatch;


const START: i64 = 1_792_368_000;


const END: i64 = 1_792_972_800;


const NOW: u64 = 1_792_976_400;


const HOUR: i64 = 3600;


const TWO_ROUNDS: u64 = 2;


const THREE_ROUNDS: u64 = 3;


const REQUESTS_PER_FIGURE: usize = 2;


const FORMAT_FILES: usize = 2;


const ONE_ROUND: u64 = 1;


const ROUND: u64 = 60;


const CAP_CODE: u8 = 3;


const WEEK_FILE: &str = "weekly-web_20261019T000000Z";


const REPORTS: &str = "reports:\n  - id: weekly-web\n    tenant: acme\n    title: Weekly\n    services: [web]\n    cadence: weekly\n    utc_offset_minutes: 0\n    objective_ppm: 999000\n    grace_seconds: 0\n    formats: [csv, json]\n";


const MIXED: &str = "reports:\n  - id: weekly-web\n    tenant: acme\n    title: Weekly\n    services: [web]\n    cadence: weekly\n    utc_offset_minutes: 0\n    objective_ppm: 999000\n    grace_seconds: 0\n    formats: [csv]\n  - id: weekly-other\n    tenant: other\n    title: Weekly\n    services: [web]\n    cadence: weekly\n    utc_offset_minutes: 0\n    objective_ppm: 999000\n    grace_seconds: 0\n    formats: [csv]\n";


fn rows(request: &str) -> String {
    if request.contains("param_label_value=web") {
        format!("{START}\t1\n{}\t0\n", START + HOUR)
    } else {
        String::new()
    }
}


fn nan_rows(request: &str) -> String {
    if request.contains("param_label_value=web") {
        format!("{START}\t1\n{}\tnan\n", START + HOUR)
    } else {
        String::new()
    }
}


fn bad_rows(_request: &str) -> String {
    "not a row\n".to_owned()
}


fn no_wait(_duration: Duration, _stop: &AtomicBool) {}


struct Fixture {
    _directory: tempfile::TempDir,
    stub: Stub,
    site: Site,
}


fn fixture(reports: &str, reply: fn(&str) -> String) -> Result<Fixture, Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let stub = start_clickhouse(reply)?;
    let site = write_site(directory.path(), stub.port, reports)?;
    Ok(Fixture {
        _directory: directory,
        stub,
        site,
    })
}


fn fixture_with(reports: &str, reply: fn(&str) -> String, handler: Handler) -> Result<Fixture, Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let stub = start_clickhouse(reply)?;
    let site = write_site_with(directory.path(), stub.port, reports, handler)?;
    Ok(Fixture {
        _directory: directory,
        stub,
        site,
    })
}


fn live_of(site: &Site) -> Result<Live, Box<dyn std::error::Error>> {
    Ok(Live {
        settings: Arc::new(load_settings(&site.settings_file)?),
        reports: Arc::new(load_report_file(&site.reports_file)?),
        stop: Arc::new(AtomicBool::new(false)),
    })
}


fn link_of(site: &Site) -> Result<StoreLink, Box<dyn std::error::Error>> {
    Ok(StoreLink {
        runtime: tokio::runtime::Builder::new_current_thread().enable_all().build()?,
        settings: load_pg_settings(&site.pg_file)?,
    })
}


fn requests_of(stub: &Stub) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(stub.requests.lock().map_err(|_| "poisoned")?.clone())
}


fn file_names(site: &Site) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut names: Vec<String> = fs::read_dir(&site.out_dir)?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    names.sort();
    Ok(names)
}


#[test]
fn a_round_writes_the_report_and_the_state() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let (end, stopped) = serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait)?;
    assert_eq!((end.rounds, end.clock_skips, stopped), (ONE_ROUND, 0, false));
    assert_eq!(file_names(&fixture.site)?, [format!("{WEEK_FILE}.csv"), format!("{WEEK_FILE}.json")]);
    let json = fs::read_to_string(fixture.site.out_dir.join(format!("{WEEK_FILE}.json")))?;
    assert!(json.contains("50.0000"));
    assert_eq!(fs::read_to_string(&fixture.site.state_file)?.trim(), format!("{{\"weekly-web\":{END}}}"));
    let seen = requests_of(&fixture.stub)?;
    let queries: Vec<&String> = seen.iter().filter(|request| request.contains("param_tenant")).collect();
    assert_eq!(seen.len(), REQUESTS_PER_FIGURE);
    assert_eq!(queries.len(), 1);
    assert!(queries.iter().all(|request| request.contains("param_tenant=acme")));
    assert!(queries.iter().all(|request| request.contains("param_metric=ostyr.synthetic.check.up")));
    Ok(())
}


#[test]
fn one_non_finite_bucket_still_writes_the_report() -> TestResult {
    let fixture = fixture(REPORTS, nan_rows)?;
    let (end, _) = serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait)?;
    assert_eq!(end.rounds, ONE_ROUND);
    assert_eq!(file_names(&fixture.site)?, [format!("{WEEK_FILE}.csv"), format!("{WEEK_FILE}.json")]);
    let json = fs::read_to_string(fixture.site.out_dir.join(format!("{WEEK_FILE}.json")))?;
    assert!(
        json.contains("50.0000") && json.contains("1 bucket(s) without a finite value counted as down"),
        "{json}"
    );
    assert_eq!(fs::read_to_string(&fixture.site.state_file)?.trim(), format!("{{\"weekly-web\":{END}}}"));
    Ok(())
}


#[test]
fn a_second_round_reads_the_state_and_sends_nothing() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let reading = Cell::new(NOW);
    let now = || {
        reading.set(reading.get() + 1);
        reading.get()
    };
    let (end, _) = serving(&fixture.site.settings_file, TWO_ROUNDS, early_reload()?, &now, &no_wait)?;
    assert_eq!(end.rounds, TWO_ROUNDS);
    assert_eq!(requests_of(&fixture.stub)?.len(), REQUESTS_PER_FIGURE);
    Ok(())
}


#[test]
fn a_restart_resumes_from_the_state_file() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait)?;
    serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait)?;
    assert_eq!(requests_of(&fixture.stub)?.len(), REQUESTS_PER_FIGURE);
    Ok(())
}


#[test]
fn a_clock_that_does_not_advance_runs_nothing() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let (end, _) = serving(&fixture.site.settings_file, TWO_ROUNDS, early_reload()?, &|| NOW, &no_wait)?;
    assert_eq!((end.rounds, end.clock_skips), (TWO_ROUNDS, 1));
    Ok(())
}


#[test]
fn a_zero_clock_runs_nothing() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let (end, _) = serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| 0, &no_wait)?;
    assert_eq!((end.rounds, end.clock_skips), (ONE_ROUND, 1));
    assert!(requests_of(&fixture.stub)?.is_empty());
    Ok(())
}


#[test]
fn the_round_cap_is_an_error_for_the_caller() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let result = start(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait);
    assert!(matches!(result, Err(ServeError::RoundCap)));
    Ok(())
}


#[test]
fn a_start_that_cannot_read_its_settings_is_failed() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    fs::remove_file(&fixture.site.settings_file)?;
    let result = start(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait);
    assert!(matches!(result, Err(ServeError::Failed(_))));
    Ok(())
}


#[test]
fn a_tenant_outside_the_grammar_stops_the_start() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let text = fs::read_to_string(&fixture.site.settings_file)?.replace("tenant: acme", "tenant: -x");
    fs::write(&fixture.site.settings_file, text)?;
    assert!(serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait).is_err());
    Ok(())
}


#[test]
fn a_missing_report_file_stops_the_start() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    fs::remove_file(&fixture.site.reports_file)?;
    assert!(serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait).is_err());
    Ok(())
}


#[test]
fn a_corrupt_state_file_stops_the_start() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    fs::write(&fixture.site.state_file, "- nope\n")?;
    assert!(serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait).is_err());
    Ok(())
}


#[test]
fn an_unusable_audit_file_stops_the_start() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    fs::create_dir(&fixture.site.audit_file)?;
    assert!(serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait).is_err());
    Ok(())
}


#[test]
fn a_definition_of_another_tenant_is_refused_and_never_queried() -> TestResult {
    let fixture = fixture(MIXED, rows)?;
    let live = live_of(&fixture.site)?;
    let scope = tenant_scope("acme")?;
    let mut state = StateMap::new();
    let report = one_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, NOW);
    assert_eq!((report.written, report.failed, report.refused), (1, 0, 1));
    assert!(requests_of(&fixture.stub)?.iter().all(|request| !request.contains("param_tenant=other")));
    assert_eq!(file_names(&fixture.site)?, [format!("{WEEK_FILE}.csv")]);
    Ok(())
}


#[test]
fn a_malformed_reply_fails_the_definition_and_keeps_the_state() -> TestResult {
    let fixture = fixture(REPORTS, bad_rows)?;
    let live = live_of(&fixture.site)?;
    let scope = tenant_scope("acme")?;
    let mut state = StateMap::new();
    let report = one_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, NOW);
    assert_eq!((report.written, report.failed, report.unhealthy), (0, 1, 0));
    assert!(state.is_empty());
    assert!(!fixture.site.state_file.exists());
    assert!(file_names(&fixture.site)?.is_empty());
    Ok(())
}


#[test]
fn a_metric_store_that_refuses_connections_is_unhealthy_and_a_clean_round_is_not() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let live = live_of(&fixture.site)?;
    let scope = tenant_scope("acme")?;
    let mut state = StateMap::new();
    let link = link_of(&fixture.site)?;
    let clean = one_pass(&scope, &live, &link, &mut state, NOW);
    assert_eq!((clean.failed, clean.unhealthy, clean.state_failed, clean.unavailable), (0, 0, 0, 0));
    let (_held, held_port) = closed_port()?;
    let text = fs::read_to_string(&fixture.site.fetch_file)?;
    let port = text
        .lines()
        .find_map(|line| line.strip_prefix("url: http://127.0.0.1:"))
        .ok_or("no url")?
        .to_owned();
    fs::write(&fixture.site.fetch_file, text.replace(&port, &held_port.to_string()))?;
    let down = one_pass(&scope, &live, &link, &mut StateMap::new(), NOW);
    assert_eq!((down.failed, down.unhealthy), (1, 1));
    Ok(())
}


#[test]
fn a_stop_flag_sends_no_query() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let live = live_of(&fixture.site)?;
    live.stop.store(true, Ordering::SeqCst);
    let scope = tenant_scope("acme")?;
    let mut state = StateMap::new();
    let report = one_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, NOW);
    assert_eq!((report.failed, report.unhealthy), (1, 0));
    assert!(requests_of(&fixture.stub)?.is_empty());
    Ok(())
}


#[test]
fn a_state_that_cannot_be_written_is_counted_and_the_files_stay() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let mut live = live_of(&fixture.site)?;
    let mut moved = (*live.settings).clone();
    moved.state_file = fixture.site.out_dir.join("absent").join("state.yaml");
    live.settings = Arc::new(moved);
    let scope = tenant_scope("acme")?;
    let mut state = StateMap::new();
    let report = one_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, NOW);
    assert_eq!((report.written, report.state_failed), (FORMAT_FILES, 1));
    assert!(state.is_empty());
    fs::create_dir(fixture.site.out_dir.join("absent"))?;
    let again = one_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, NOW);
    assert_eq!(again.state_failed, 0);
    assert_eq!(state.get("weekly-web"), Some(&END));
    assert!(fixture.site.out_dir.join("absent").join("state.yaml").exists());
    Ok(())
}


#[test]
fn an_unreadable_store_settings_file_runs_nothing() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let live = live_of(&fixture.site)?;
    fs::remove_file(&fixture.site.fetch_file)?;
    let scope = tenant_scope("acme")?;
    let mut state = StateMap::new();
    let report = one_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, NOW);
    assert_eq!(
        report,
        PassReport {
            unavailable: 1,
            ..PassReport::default()
        }
    );
    let fault = connected_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, NOW)
        .err()
        .ok_or("no fault")?;
    assert_eq!(pass_fault_class(&fault), "metric_store_settings");
    Ok(())
}


#[test]
fn a_clock_beyond_i64_runs_nothing() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let live = live_of(&fixture.site)?;
    let scope = tenant_scope("acme")?;
    let mut state = StateMap::new();
    let fault = connected_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, u64::MAX)
        .err()
        .ok_or("no fault")?;
    assert!(matches!(fault, PassFault::Clock(_)));
    assert_eq!(pass_fault_class(&fault), "clock");
    assert_eq!(one_pass(&scope, &live, &link_of(&fixture.site)?, &mut state, u64::MAX).unavailable, 1);
    Ok(())
}


#[test]
fn run_round_uses_the_given_state() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let live = live_of(&fixture.site)?;
    let scope = tenant_scope("acme")?;
    let state = StateMap::from([("weekly-web".to_owned(), END)]);
    let fetch = |_query: &metric_alerts::query::MetricQuery| -> metric_alerts::types::FetchResult { Ok(Default::default()) };
    let (summary, refused) = run_round(
        &fetch,
        &scope,
        &live,
        &state,
        (NOW.cast_signed(), &|_report: &NewReport| {
            Ok(StoreOutcome::AlreadyStored { conflict: false })
        }),
    );
    assert_eq!((summary.written, summary.failed, refused), (0, 0, 0));
    let mut unchanged = state.clone();
    store_state(&live.settings.state_file, &mut unchanged, StateMap::new())?;
    assert!(!live.settings.state_file.exists());
    Ok(())
}


#[test]
fn the_serve_loop_starts_no_round_once_stopped() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let live = live_of(&fixture.site)?;
    let stop = AtomicBool::new(true);
    let end = serve(TWO_ROUNDS, &stop, &|| live.clone(), &|| NOW, &mut |_, _| PassReport::default(), &no_wait);
    assert_eq!((end.rounds, end.clock_skips), (0, 0));
    Ok(())
}


#[test]
fn the_serve_loop_ends_after_the_round_that_sets_the_stop_flag() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let live = live_of(&fixture.site)?;
    let stop = AtomicBool::new(false);
    let reading = Cell::new(NOW);
    let now = || {
        reading.set(reading.get() + 1);
        reading.get()
    };
    let mut pass = |_: &Live, _: u64| {
        stop.store(true, Ordering::SeqCst);
        PassReport::default()
    };
    let end = serve(ROUND, &stop, &|| live.clone(), &now, &mut pass, &no_wait);
    assert_eq!(end.rounds, ONE_ROUND);
    Ok(())
}


#[test]
fn exit_codes_follow_the_error() -> TestResult {
    assert_eq!(format!("{:?}", exit_code(&Ok(()))), format!("{:?}", ExitCode::SUCCESS));
    assert_eq!(
        format!("{:?}", exit_code(&Err(ServeError::RoundCap))),
        format!("{:?}", ExitCode::from(CAP_CODE))
    );
    assert_eq!(format!("{:?}", exit_code(&Err(ServeError::Usage))), format!("{:?}", ExitCode::FAILURE));
    Ok(())
}


#[test]
fn a_wrong_argument_count_is_a_usage_error() -> TestResult {
    assert!(matches!(run(&[]), Err(ServeError::Usage)));
    assert!(matches!(run(&["a".to_owned(), "b".to_owned()]), Err(ServeError::Usage)));
    Ok(())
}


#[test]
fn the_pause_ends_at_once_on_a_stop_flag_and_sleeps_otherwise() -> TestResult {
    pause(Duration::from_secs(ROUND), &AtomicBool::new(true));
    pause(ONE_SECOND, &AtomicBool::new(false));
    Ok(())
}


#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[test]
fn a_hand_edited_state_is_logged_at_start() -> TestResult {
    LazyLock::force(&ANCHOR);
    let fixture = fixture(REPORTS, rows)?;
    fs::write(&fixture.site.state_file, format!("{{\"weekly-web\":{END}}}"))?;
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let shared = Arc::clone(&buffer);
            move || Capture(Arc::clone(&shared))
        })
        .with_ansi(false)
        .finish();
    let served = tracing::dispatcher::with_default(&Dispatch::new(subscriber), || {
        serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait)
    });
    served?;
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(
        text.contains("state at start") && text.contains(&format!("last_done_end={END}")),
        "{text}"
    );
    Ok(())
}


#[test]
fn the_health_is_logged_once_per_change_and_never_per_round() -> TestResult {
    LazyLock::force(&ANCHOR);
    let fixture = fixture(REPORTS, rows)?;
    let reading = Cell::new(NOW);
    let now = || {
        reading.set(reading.get() + 1);
        reading.get()
    };
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let shared = Arc::clone(&buffer);
            move || Capture(Arc::clone(&shared))
        })
        .with_ansi(false)
        .finish();
    let served = tracing::dispatcher::with_default(&Dispatch::new(subscriber), || {
        serving(&fixture.site.settings_file, THREE_ROUNDS, early_reload()?, &now, &no_wait)
    });
    served?;
    let text = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("round health changed").count(), 1, "{text}");
    assert!(text.contains("label=\"healthy\""), "{text}");
    Ok(())
}


fn closed_port() -> std::io::Result<(socket2::Socket, u16)> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.bind(&std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)).into())?;
    let port = socket
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("not an inet address"))?
        .port();
    Ok((socket, port))
}


fn refused_link(site: &Site) -> Result<(StoreLink, socket2::Socket), Box<dyn std::error::Error>> {
    let (held, held_port) = closed_port()?;
    let text = fs::read_to_string(&site.pg_file)?;
    let port = text.lines().find_map(|line| line.strip_prefix("port: ")).ok_or("no port")?.to_owned();
    let moved = site.pg_file.with_file_name("refused.yaml");
    fs::write(&moved, text.replace(&format!("port: {port}"), &format!("port: {}", held_port)))?;
    let link = StoreLink {
        runtime: tokio::runtime::Builder::new_current_thread().enable_all().build()?,
        settings: load_pg_settings(&moved)?,
    };
    Ok((link, held))
}


#[test]
fn a_round_stores_the_report_for_the_service_tenant() -> TestResult {
    let mut fixture = fixture(REPORTS, rows)?;
    serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait)?;
    let statements: Vec<String> = std::iter::from_fn(|| fixture.site._pg._fake.statements.try_recv().ok()).collect();
    let bound: Vec<&String> = statements
        .iter()
        .filter(|entry| entry.starts_with("PARAMS acme|weekly-web_20261019T000000Z|weekly-web|"))
        .collect();
    assert_eq!(bound.len(), 1, "{statements:?}");
    assert!(
        statements.iter().any(|entry| entry.contains("CREATE TABLE sla_report")),
        "the migration did not run"
    );
    Ok(())
}


#[test]
fn a_store_failure_keeps_the_state_and_the_next_round_stores_the_period() -> TestResult {
    let healthy = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&healthy);
    let handler: Handler = Arc::new(move |sql| match (sql.contains(STORE_MARKER), flag.load(Ordering::SeqCst)) {
        (true, false) => Reply::Error("57P03"),
        (true, true) => Reply::Rows(vec![vec!["stored".to_owned(), "0".to_owned()]]),
        _ => Reply::Done,
    });
    let fixture = fixture_with(REPORTS, rows, handler)?;
    let live = live_of(&fixture.site)?;
    let scope = tenant_scope("acme")?;
    let link = link_of(&fixture.site)?;
    let mut state = StateMap::new();
    let report = one_pass(&scope, &live, &link, &mut state, NOW);
    assert_eq!((report.written, report.failed, report.stored, report.unhealthy), (FORMAT_FILES, 1, 0, 1));
    assert!(state.is_empty());
    assert!(!fixture.site.state_file.exists());
    healthy.store(true, Ordering::SeqCst);
    let again = one_pass(&scope, &live, &link, &mut state, NOW);
    assert_eq!(
        (again.written, again.already_written, again.failed, again.stored, again.unhealthy),
        (0, FORMAT_FILES, 0, 1, 0)
    );
    assert_eq!(state.get("weekly-web"), Some(&END));
    Ok(())
}


#[test]
fn an_unreachable_database_runs_nothing_and_is_a_named_fault() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    let live = live_of(&fixture.site)?;
    let scope = tenant_scope("acme")?;
    let (link, _held) = refused_link(&fixture.site)?;
    let mut state = StateMap::new();
    let report = one_pass(&scope, &live, &link, &mut state, NOW);
    assert_eq!(
        report,
        PassReport {
            unavailable: 1,
            ..PassReport::default()
        }
    );
    let fault = connected_pass(&scope, &live, &link, &mut state, NOW).err().ok_or("no fault")?;
    assert_eq!(pass_fault_class(&fault), "store_unreachable");
    assert!(requests_of(&fixture.stub)?.is_empty());
    assert!(file_names(&fixture.site)?.is_empty());
    Ok(())
}


#[test]
fn a_migration_the_database_refuses_stops_the_start() -> TestResult {
    let fixture = fixture_with(REPORTS, rows, Arc::new(|_sql| Reply::Error("42501")))?;
    assert!(serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait).is_err());
    assert!(file_names(&fixture.site)?.is_empty());
    Ok(())
}


#[test]
fn a_missing_database_settings_file_stops_the_start() -> TestResult {
    let fixture = fixture(REPORTS, rows)?;
    fs::remove_file(&fixture.site.pg_file)?;
    assert!(serving(&fixture.site.settings_file, ONE_ROUND, early_reload()?, &|| NOW, &no_wait).is_err());
    Ok(())
}
