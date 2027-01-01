#![cfg(unix)]


#[path = "common/logging.rs"]
mod logging;
#[path = "common/rig.rs"]
mod rig_support;
#[path = "common/s3.rs"]
mod s3;
#[path = "common/site.rs"]
mod site_support;
#[path = "common/types.rs"]
mod types;


use cloud_cost::load::{LoadError, LoadOutcome};
use cloud_cost::read::{DailyCost, DailyQuery, Dimension};
use cloud_cost::round::RoundReport;
use cloud_cost::serve::{
    finish_code, millis_since_epoch, next_retry, one_round, start_with, stop_on_signals, Finish, RunControl, Tools, FAILURE_EXIT_CODE,
    ROUND_CAP_EXIT_CODE,
};
use cloud_cost::service::{live_state, load_service, read_live, ServiceSettings};
use core_config::error::ConfigError;
use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings;
use logging::captured;
use pg_fake::fake::Reply;
use pg_fake::types::Handler;
use rig_support::{at, put, TENANT};
use rust_decimal::Decimal;
use s3::http;
use siem_ingest::error::InsertClass;
use site_support::{count, pg_text, site, site_with, statements, Site};
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTimeError};
use time::{Date, Month};
use tokio::runtime::Builder;
use types::TestResult;


const NOW_MS: u64 = 1_768_867_200_000;


const YEAR: i32 = 2026;


const LOADED_DAY: u8 = 5;


const SPENT: i64 = 60;


const TWO_ROUNDS: usize = 2;


const THREE_ROUNDS: usize = 3;


const MIN_SLICES: usize = 599;


struct Counters {
    loads: Cell<usize>,
    slices: Cell<usize>,
    stop_at_first_slice: bool,
    queries: RefCell<Vec<Dimension>>,
}


fn run_tools(
    counters: &Counters,
    stop: &AtomicBool,
    work: impl FnOnce(&Tools<'_>, &RunControl) -> Result<Finish, Box<dyn Error>>,
    rounds: usize,
) -> Result<Finish, Box<dyn Error>> {
    let load = |_config: &_, _export: &_, _version: u64, _elapsed: &dyn Fn() -> Duration| {
        counters.loads.set(counters.loads.get() + 1);
        Ok(LoadOutcome::default())
    };
    let read = |_config: &_, _tenant: &str, query: &DailyQuery| {
        counters.queries.borrow_mut().push(query.dimension);
        if matches!(query.dimension, Dimension::Total) {
            Ok(vec![DailyCost {
                day: Date::from_calendar_date(YEAR, Month::January, LOADED_DAY).map_err(|_bad| cloud_cost::read::ReadError::MalformedReply)?,
                account: "acct".to_owned(),
                source: "s".to_owned(),
                dimension: "total".to_owned(),
                key1: String::new(),
                key2: String::new(),
                cost: Decimal::from(SPENT),
                currency: "USD".to_owned(),
            }])
        } else {
            Ok(Vec::new())
        }
    };
    let now = || NOW_MS;
    let sleep = |_slice: Duration| {
        counters.slices.set(counters.slices.get() + 1);
        if counters.stop_at_first_slice {
            stop.store(true, Ordering::SeqCst);
        }
    };
    let tools = Tools {
        http: &http,
        load: &load,
        read: &read,
        now_ms: &now,
        sleep: &sleep,
    };
    work(&tools, &RunControl { rounds, stop })
}


fn new_counters(stop_at_first_slice: bool) -> Counters {
    Counters {
        loads: Cell::new(0),
        slices: Cell::new(0),
        stop_at_first_slice,
        queries: RefCell::new(Vec::new()),
    }
}


fn serve_site(site: &Site, counters: &Counters, stop: &AtomicBool, rounds: usize) -> Result<Finish, Box<dyn Error>> {
    let file = at(&site.rig, "service.yaml");
    run_tools(counters, stop, |tools, control| start_with(load_service, &file, control, tools), rounds)
}


#[test]
fn rounds_load_evaluate_and_store_through_the_real_store() -> TestResult {
    logging::anchor();
    let mut site = site("")?;
    let probe = new_counters(false);
    let stop = AtomicBool::new(false);
    let (finish, text) = captured(|| serve_site(&site, &probe, &stop, TWO_ROUNDS));
    assert_eq!(finish?, Finish::RoundCap);
    assert_eq!(probe.loads.get(), TWO_ROUNDS);
    assert!(probe.slices.get() > MIN_SLICES);
    let sent = statements(&mut site);
    assert!(count(&sent, "cloud_cost_ddl") >= 1);
    assert_eq!(count(&sent, "SELECT * FROM cloud_cost_sync_seen"), TWO_ROUNDS);
    assert_eq!(count(&sent, "jsonb_to_recordset($2"), TWO_ROUNDS);
    assert!(text.contains("serving") && text.contains("round_cap_reached") && text.contains("round done: listed 1"));
    assert!(fs::metadata(at(&site.rig, "audit.log")).is_ok());
    Ok(())
}


#[test]
fn a_stop_before_the_first_round_or_during_the_pause_ends_the_service() -> TestResult {
    logging::anchor();
    let site = site("")?;
    let idle = new_counters(false);
    let before = AtomicBool::new(true);
    assert_eq!(serve_site(&site, &idle, &before, TWO_ROUNDS)?, Finish::Interrupted);
    assert_eq!(idle.loads.get(), 0);
    let pausing = new_counters(true);
    let during = AtomicBool::new(false);
    assert_eq!(serve_site(&site, &pausing, &during, TWO_ROUNDS)?, Finish::Interrupted);
    assert_eq!((pausing.loads.get(), pausing.slices.get()), (1, 1));
    Ok(())
}


fn assert_refused(result: Result<Finish, Box<dyn Error>>, name: &str) -> TestResult {
    match result {
        Err(_failure) => Ok(()),
        Ok(done) => Err(format!("{name} started: {done:?}").into()),
    }
}


fn failing_read(_file: &Path) -> Result<ServiceSettings, ConfigError> {
    Err(ConfigError::WatchedFile {
        file: "service".to_owned(),
        reason: "refused".to_owned(),
    })
}


fn invalid_tenant(file: &Path) -> Result<ServiceSettings, ConfigError> {
    load_service(file).map(|settings| ServiceSettings {
        tenant: "-bad".to_owned(),
        ..settings
    })
}


#[test]
fn every_start_failure_is_an_error_and_runs_no_round() -> TestResult {
    logging::anchor();
    let site = site("")?;
    let probe = new_counters(false);
    let stop = AtomicBool::new(false);
    let file = at(&site.rig, "service.yaml");
    [failing_read, invalid_tenant].iter().try_for_each(|read| {
        assert_refused(
            run_tools(&probe, &stop, |tools, control| start_with(*read, &file, control, tools), TWO_ROUNDS),
            "read",
        )
    })?;
    let settings = load_service(&file)?;
    let edits: Vec<(String, &str)> = vec![
        (
            fs::read_to_string(&file)?.replace(&settings.audit_file.display().to_string(), "/nonexistent/dir/audit.log"),
            "audit",
        ),
        (
            fs::read_to_string(&file)?.replace(
                &settings.pg_settings.display().to_string(),
                &at(&site.rig, "absent.yaml").display().to_string(),
            ),
            "pg",
        ),
    ];
    edits.iter().try_for_each(|(text, name)| {
        put(&site.rig, "variant.yaml", text)?;
        let variant = at(&site.rig, "variant.yaml");
        assert_refused(
            run_tools(
                &probe,
                &stop,
                |tools, control| start_with(load_service, &variant, control, tools),
                TWO_ROUNDS,
            ),
            name,
        )
    })?;
    put(&site.rig, "budgets.yaml", "budgets: [")?;
    assert!(serve_site(&site, &probe, &stop, TWO_ROUNDS).is_err());
    assert_eq!(probe.loads.get(), 0);
    Ok(())
}


#[test]
fn a_refused_ledger_or_migration_stops_the_start() -> TestResult {
    logging::anchor();
    ["cloud_cost_ddl", "FROM public.schema_migrations"].iter().try_for_each(|refusing| {
        let site = site(refusing)?;
        let probe = new_counters(false);
        let stop = AtomicBool::new(false);
        assert_refused(serve_site(&site, &probe, &stop, TWO_ROUNDS), refusing).and_then(|()| {
            if probe.loads.get() == 0 {
                Ok(())
            } else {
                Err("a round ran".into())
            }
        })
    })
}


#[test]
fn a_store_that_cannot_be_reached_runs_nothing_and_is_named() -> TestResult {
    logging::anchor();
    let site = site("")?;
    let held = TcpListener::bind("127.0.0.1:0")?;
    let closed_port = held.local_addr()?.port();
    put(&site.rig, "pg_closed.yaml", &pg_text(&site.rig, closed_port))?;
    let pg = load_settings(&at(&site.rig, "pg_closed.yaml"))?;
    let live = read_live(&load_service(&at(&site.rig, "service.yaml"))?)?;
    let scope = tenant_scope(TENANT)?;
    let probe = new_counters(false);
    let stop = AtomicBool::new(false);
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let (report_run, text): (Result<RoundReport, Box<dyn Error>>, String) = captured(|| {
        let mut taken = None;
        run_tools(
            &probe,
            &stop,
            |tools, _control| {
                taken = Some(one_round(tools, &runtime, &pg, &live, &scope, &stop, &[]));
                Ok(Finish::Interrupted)
            },
            1,
        )?;
        taken.ok_or_else(|| "no round".into())
    });
    let report = report_run?;
    assert!(report.store_unreachable && report.fetch.listed == 0);
    assert!(text.contains("store_unreachable") && text.contains("class=\"connect_timeout\"") && !text.contains("failure="));
    assert_eq!(probe.loads.get(), 0);
    assert!(!live_state(&live).is_empty());
    Ok(())
}


#[test]
fn a_round_that_evaluated_nothing_keeps_the_retry_list() -> TestResult {
    let month = Date::from_calendar_date(YEAR, Month::October, 1)?;
    let later = Date::from_calendar_date(YEAR, Month::November, 1)?;
    let evaluated = |retry: Vec<Date>| RoundReport {
        evaluation: cloud_cost::round::Evaluation { retry, ..Default::default() },
        ..RoundReport::default()
    };
    let unreachable = RoundReport {
        store_unreachable: true,
        ..RoundReport::default()
    };
    let refused = RoundReport {
        clock_refused: true,
        ..RoundReport::default()
    };
    assert_eq!(next_retry(unreachable, &[month]), vec![month]);
    assert_eq!(next_retry(refused, &[month]), vec![month]);
    assert_eq!(next_retry(evaluated(vec![later]), &[month]), vec![later]);
    assert!(next_retry(evaluated(Vec::new()), &[month]).is_empty());
    Ok(())
}


const WINDOW_START_DAY: u8 = 25;


const FIRST_ROUND_CALLS: usize = 1;


const SECOND_ROUND_CALLS: usize = 2;


const LATER_NOW_MS: u64 = 1_773_000_000_000;


#[test]
fn a_failed_month_is_read_again_after_a_round_that_evaluated_nothing() -> TestResult {
    logging::anchor();
    let site = site("")?;
    let rounds_started = Cell::<usize>::default();
    let reads: RefCell<Vec<(usize, Date)>> = RefCell::new(Vec::new());
    let load = |_config: &_, _export: &_, _version: u64, _elapsed: &dyn Fn() -> Duration| Err(LoadError::Schema(InsertClass::Unavailable));
    let read = |_config: &_, _tenant: &str, query: &DailyQuery| {
        reads.borrow_mut().push((rounds_started.get(), query.from));
        if rounds_started.get() == FIRST_ROUND_CALLS {
            Err(cloud_cost::read::ReadError::MalformedReply)
        } else {
            Ok(Vec::new())
        }
    };
    let now = || {
        rounds_started.set(rounds_started.get() + 1);
        match rounds_started.get() {
            FIRST_ROUND_CALLS => NOW_MS,
            SECOND_ROUND_CALLS => 0,
            _later => LATER_NOW_MS,
        }
    };
    let tools = Tools {
        http: &http,
        load: &load,
        read: &read,
        now_ms: &now,
        sleep: &|_slice: Duration| (),
    };
    let stop = AtomicBool::new(false);
    let file = at(&site.rig, "service.yaml");
    let finish = start_with(
        load_service,
        &file,
        &RunControl {
            rounds: THREE_ROUNDS,
            stop: &stop,
        },
        &tools,
    )?;
    assert_eq!(finish, Finish::RoundCap);
    let december_25 = Date::from_calendar_date(YEAR - 1, Month::December, WINDOW_START_DAY)?;
    let third_round_reads_january = reads.borrow().iter().any(|(round, from)| *round == THREE_ROUNDS && *from == december_25);
    assert!(third_round_reads_january);
    assert!(reads.borrow().iter().all(|(round, _from)| *round != SECOND_ROUND_CALLS));
    Ok(())
}


#[test]
fn the_exit_code_and_the_clock_follow_the_outcome() -> TestResult {
    logging::anchor();
    let mut out = Vec::new();
    assert_eq!(finish_code(Ok(Finish::Interrupted), &mut out)?, 0);
    assert_eq!(finish_code(Ok(Finish::RoundCap), &mut out)?, ROUND_CAP_EXIT_CODE);
    assert!(out.is_empty());
    assert_eq!(finish_code(Err("boom".into()), &mut out)?, FAILURE_EXIT_CODE);
    assert_eq!(String::from_utf8(out)?, "boom\n");
    assert_eq!(millis_since_epoch(Ok(Duration::from_millis(NOW_MS))), NOW_MS);
    assert_eq!(millis_since_epoch(Ok(Duration::MAX)), u64::MAX);
    let before: SystemTimeError = std::time::UNIX_EPOCH.duration_since(std::time::SystemTime::now()).err().ok_or("clock")?;
    let (zero, text) = captured(|| millis_since_epoch(Err(before)));
    assert_eq!(zero, 0);
    assert!(text.contains("before the epoch"));
    let flag = stop_on_signals()?;
    assert!(!flag.load(Ordering::SeqCst));
    signal_hook::low_level::raise(signal_hook::consts::SIGTERM)?;
    assert!(flag.load(Ordering::SeqCst));
    Ok(())
}


fn int_rows_handler(shape: &'static str) -> Handler {
    Arc::new(move |sql| if sql.contains(shape) { Reply::IntRows(vec![1]) } else { Reply::Done })
}


#[test]
fn a_ledger_statement_that_fails_or_answers_a_wrong_shape_fails_its_source_and_is_logged() -> TestResult {
    logging::anchor();
    let statement = "SELECT * FROM cloud_cost_sync_seen";
    let refusing = site(statement)?;
    let wrong_shape = site_with(int_rows_handler(statement))?;
    [refusing, wrong_shape].iter().try_for_each(|site| {
        let probe = new_counters(false);
        let stop = AtomicBool::new(false);
        let (finish, text) = captured(|| serve_site(site, &probe, &stop, 1));
        assert_eq!(finish?, Finish::RoundCap);
        assert!(text.contains("a ledger statement failed"));
        assert!(text.contains("failed_sources [\"main\"]"));
        assert_eq!(probe.loads.get(), 0);
        Ok(())
    })
}
