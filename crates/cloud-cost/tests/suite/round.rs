use crate::logging::captured;
use crate::s3::http;
use crate::types::TestResult;
use alerts::error::StoreError;
use cloud_cost::alerting::StoredAlerts;
use cloud_cost::budget::load_budgets;
use cloud_cost::fetch_error::{FetchError, LedgerFailure};
use cloud_cost::fetch_model::{FetchReport, FetchSettings, FetchSource, HttpRequest, HttpResponse, DEFAULT_FETCH_TIMEOUT_MS, DEFAULT_MAX_OBJECTS};
use cloud_cost::ledger::{INSERT_OBJECT, SELECT_OBJECT, SYNC_SEEN};
use cloud_cost::load::{BatchFailure, LoadError, LoadOutcome};
use cloud_cost::model::{Limits, MonthKey};
use cloud_cost::month::{plan_months, MAX_MONTHS_PER_ROUND};
use cloud_cost::read::{DailyCost, DailyQuery, Dimension, ReadError};
use cloud_cost::round::{
    date_of_ms, evaluation_line, incomplete_line, keep_for_retry, log_round, month_first_day, month_label, range_days, round_line, run_round,
    Evaluation, RoundReport, World,
};
use cloud_cost::service::{LiveConfig, ServiceSettings};
use cloud_cost::settings::CostLoadConfig;
use cloud_cost::source::Export;
use cloud_cost::types::HttpFn;
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use rust_decimal::Decimal;
use siem_ingest::error::InsertClass;
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tempfile::{tempdir, TempDir};
use time::{Date, Month};


const TENANT: &str = "acme";


const NOW_MS: u64 = 1_768_867_200_000;


const SECRET_MODE: u32 = 0o600;


const BUDGET: &str =
    "budgets:\n  - name: cloud\n    scope: all\n    monthly: 100\n    currency: USD\n    thresholds: [50]\n    daily_change: {factor: 2, min_amount: 0}\n";


const KEY_FIELD: usize = 2;


const INTERVAL: u64 = 60;


const LOAD_TIMEOUT_MS: u64 = 1000;


const SPENT: i64 = 60;


const LOADED_DAY: u8 = 5;


const YEAR: i32 = 2026;


const PREVIOUS_YEAR: i32 = 2025;


const TODAY: u8 = 20;


const WINDOW_DAY: u8 = 25;


const APRIL_DAY: u8 = 21;


const LAST_RANGE_DAY: u8 = 9;


const LAST_NOVEMBER_DAY: u8 = 30;


const LAST_DECEMBER_DAY: u8 = 31;


const SECOND_DAY: u8 = 2;


const EPOCH_YEAR: i32 = 1970;


const LAST_STORED_YEAR: i32 = 2149;


const LAST_STORED_DAY: u8 = 6;


const APRIL_NOW_MS: u64 = 1_776_729_600_000;


const TWO: usize = 2;


const RETRIED_MONTHS: u8 = 26;


const MONTHS_IN_YEAR: u8 = 12;


const RETRY_BASE_YEAR: i32 = 2020;


const FOUR: usize = 4;


const FIVE: usize = 5;


const SIX: usize = 6;


const HUGE_MS: u64 = u64::MAX;


const FEW: usize = 3;


fn calendar_day(year: i32, month: Month, number: u8) -> Result<Date, Box<dyn Error>> {
    Ok(Date::from_calendar_date(year, month, number)?)
}


fn live_config(dir: &TempDir, sources: Vec<FetchSource>, budgets: &str) -> Result<LiveConfig, Box<dyn Error>> {
    fs::create_dir_all(dir.path().join("acme"))?;
    let key = dir.path().join("acme/s3.key");
    fs::write(&key, "access\nsecret\n")?;
    fs::set_permissions(&key, fs::Permissions::from_mode(SECRET_MODE))?;
    Ok(LiveConfig {
        settings: ServiceSettings {
            tenant: TENANT.to_owned(),
            pg_settings: PathBuf::from("/pg.yaml"),
            audit_file: PathBuf::from("/audit.log"),
            sources_file: PathBuf::from("/sources.yaml"),
            budgets_file: PathBuf::from("/budgets.yaml"),
            clickhouse_settings: PathBuf::from("/clickhouse.yaml"),
            interval_seconds: INTERVAL,
            heartbeat_file: None,
        },
        fetch: FetchSettings {
            secrets_dir: dir.path().to_path_buf(),
            sources,
        },
        foreign: Vec::new(),
        budgets: load_budgets(budgets, "budgets.yaml")?,
        load: CostLoadConfig {
            url: "http://127.0.0.1:9".to_owned(),
            user: "ostyr".to_owned(),
            password_file: PathBuf::from("/nonexistent"),
            ca_file: None,
            database: "ostyr".to_owned(),
            table: "cloud_cost_daily".to_owned(),
            timeout_ms: LOAD_TIMEOUT_MS,
            ttl_days: 1,
            tenant: TENANT.to_owned(),
        },
    })
}


fn bucket_source() -> FetchSource {
    FetchSource {
        id: "main".to_owned(),
        tenant: TENANT.to_owned(),
        endpoint: "http://127.0.0.1:9".to_owned(),
        region: "garage".to_owned(),
        bucket: "billing".to_owned(),
        prefix: "exports/".to_owned(),
        credentials: "acme/s3.key".to_owned(),
        ca_file: None,
        max_objects_per_run: DEFAULT_MAX_OBJECTS,
        timeout_ms: DEFAULT_FETCH_TIMEOUT_MS,
    }
}


#[derive(Default)]
struct Ledger {
    recorded: RefCell<Vec<String>>,
    fail_insert: Cell<bool>,
}


fn fake_ledger(state: &Ledger, sql: &str, params: &[String]) -> Result<Vec<Vec<String>>, LedgerFailure> {
    if sql == SYNC_SEEN {
        let listing: Vec<serde_json::Value> = serde_json::from_str(params.get(KEY_FIELD).ok_or(LedgerFailure)?).map_err(|_bad| LedgerFailure)?;
        Ok(listing
            .iter()
            .filter_map(|item| item.get("k").and_then(|key| key.as_str()))
            .map(|key| vec![key.to_owned(), "1".to_owned()])
            .collect())
    } else if sql == SELECT_OBJECT {
        let key = params.get(KEY_FIELD).ok_or(LedgerFailure)?;
        Ok(if state.recorded.borrow().contains(key) {
            vec![vec!["digest".to_owned()]]
        } else {
            Vec::new()
        })
    } else if sql == INSERT_OBJECT {
        if state.fail_insert.get() {
            Err(LedgerFailure)
        } else {
            state.recorded.borrow_mut().push(params.get(KEY_FIELD).ok_or(LedgerFailure)?.clone());
            Ok(Vec::new())
        }
    } else {
        Ok(Vec::new())
    }
}


fn stored_alerts(count: usize, failure: Option<StoreError>) -> StoredAlerts {
    StoredAlerts {
        inserted: count,
        batches: usize::from(failure.is_none()),
        failure,
    }
}


fn daily_cost(account: &str, amount: i64, number: u8) -> Result<DailyCost, Box<dyn Error>> {
    Ok(DailyCost {
        day: calendar_day(YEAR, Month::January, number)?,
        account: account.to_owned(),
        source: "s".to_owned(),
        dimension: "total".to_owned(),
        key1: String::new(),
        key2: String::new(),
        cost: Decimal::from(amount),
        currency: "USD".to_owned(),
    })
}


struct Doubles {
    ledger: Ledger,
    queries: RefCell<Vec<(Date, Date)>>,
    alerts: RefCell<Vec<usize>>,
    loads: Cell<usize>,
    failure: RefCell<Option<fn() -> StoreError>>,
    read_error: Cell<bool>,
    load_error: Cell<bool>,
    stop: Cell<bool>,
    spent: Cell<i64>,
}


fn new_doubles() -> Doubles {
    Doubles {
        ledger: Ledger::default(),
        queries: RefCell::new(Vec::new()),
        alerts: RefCell::new(Vec::new()),
        loads: Cell::new(0),
        failure: RefCell::new(None),
        read_error: Cell::new(false),
        load_error: Cell::new(false),
        stop: Cell::new(false),
        spent: Cell::new(SPENT),
    }
}


fn round_with(live: &LiveConfig, doubles: &Doubles, now_ms: u64, retry: &[Date]) -> Result<RoundReport, Box<dyn Error>> {
    round_over(live, doubles, now_ms, retry, &http)
}


fn round_over(live: &LiveConfig, doubles: &Doubles, now_ms: u64, retry: &[Date], export_http: &HttpFn<'_>) -> Result<RoundReport, Box<dyn Error>> {
    let scope = tenant_scope(TENANT)?;
    let exec = |sql: &str, params: &[String]| fake_ledger(&doubles.ledger, sql, params);
    let load = |_config: &CostLoadConfig, _export: &Export, _version: u64, elapsed: &dyn Fn() -> std::time::Duration| {
        doubles.loads.set(doubles.loads.get() + 1);
        assert!(elapsed() < std::time::Duration::MAX);
        if doubles.load_error.get() {
            Err(LoadError::Schema(InsertClass::Unavailable))
        } else {
            Ok(LoadOutcome::default())
        }
    };
    let read = |_config: &CostLoadConfig, tenant: &str, query: &DailyQuery| {
        doubles.queries.borrow_mut().push((query.from, query.to));
        if doubles.read_error.get() {
            Err(ReadError::LoadInProgress)
        } else if matches!(query.dimension, Dimension::Total) && tenant == TENANT {
            Ok(vec![
                daily_cost("acct", doubles.spent.get(), LOADED_DAY).map_err(|_bad| ReadError::MalformedReply)?
            ])
        } else {
            Ok(Vec::new())
        }
    };
    let store = |alerts: &[alerts::model::Alert]| {
        doubles.alerts.borrow_mut().push(alerts.len());
        let failure = doubles.failure.borrow().map(|make| make());
        stored_alerts(alerts.len(), failure)
    };
    let stop = || doubles.stop.get();
    let world = World {
        http: export_http,
        exec: &exec,
        load: &load,
        read: &read,
        store: &store,
        stop: &stop,
    };
    Ok(run_round(&world, live, &scope, now_ms, retry))
}


fn unknown_store() -> StoreError {
    StoreError::Pg(PgError::ClientDeadline { seconds: 1 })
}


fn refused_store() -> StoreError {
    StoreError::Pg(PgError::StatementTimeout { seconds: 1 })
}


#[test]
fn the_clock_gives_a_day_or_refuses_the_round() -> TestResult {
    crate::logging::anchor();
    assert_eq!(date_of_ms(NOW_MS), Some(calendar_day(YEAR, Month::January, TODAY)?));
    assert_eq!(date_of_ms(0), None);
    assert_eq!(date_of_ms(HUGE_MS), None);
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    let (report_run, text) = captured(|| round_with(&configured, &doubles, 0, &[]));
    let report = report_run?;
    assert!(report.clock_refused && report.fetch.listed == 0);
    assert!(text.contains("clock_unusable"));
    assert_eq!(doubles.loads.get(), 0);
    Ok(())
}


#[test]
fn a_loaded_export_evaluates_its_month_and_stores_one_alert() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    let ((report_run, again_run), text) = captured(|| {
        (
            round_with(&configured, &doubles, NOW_MS, &[]),
            round_with(&configured, &doubles, NOW_MS, &[]),
        )
    });
    let (report, again) = (report_run?, again_run?);
    assert_eq!((report.fetch.loaded, doubles.loads.get()), (1, 1));
    assert_eq!((again.fetch.loaded, again.fetch.already_loaded), (0, 1));
    assert_eq!((report.evaluation.months, report.evaluation.built, report.evaluation.inserted), (1, 1, 1));
    assert!(report.evaluation.retry.is_empty());
    assert!(text.contains("source main: 1 loaded"));
    let january = (
        calendar_day(PREVIOUS_YEAR, Month::December, WINDOW_DAY)?,
        calendar_day(YEAR, Month::January, TODAY)?,
    );
    assert_eq!(doubles.queries.borrow().first().copied(), Some(january));
    assert_eq!(doubles.queries.borrow().len(), FEW * TWO);
    Ok(())
}


#[test]
fn a_month_of_a_loaded_day_is_evaluated_with_the_current_one() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    let later = APRIL_NOW_MS;
    let report = round_with(&configured, &doubles, later, &[])?;
    assert_eq!(report.evaluation.months, TWO);
    let current = calendar_day(YEAR, Month::April, APRIL_DAY)?;
    assert!(doubles.queries.borrow().iter().any(|(_from, to)| *to == current));
    Ok(())
}


#[test]
fn a_failed_read_is_named_never_no_alert_and_the_month_is_retried() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    doubles.read_error.set(true);
    let (report_run, text) = captured(|| round_with(&configured, &doubles, NOW_MS, &[]));
    let report = report_run?;
    assert_eq!((report.evaluation.unevaluated, report.evaluation.built), (1, 0));
    assert!(text.contains("budgets_unevaluated: month 2026-01, load_in_progress"));
    assert_eq!(report.evaluation.retry, vec![calendar_day(YEAR, Month::January, 1)?]);
    doubles.read_error.set(false);
    let retried = round_with(&configured, &doubles, NOW_MS, &report.evaluation.retry)?;
    assert_eq!((retried.evaluation.months, retried.evaluation.inserted), (1, 1));
    assert!(retried.evaluation.retry.is_empty());
    Ok(())
}


#[test]
fn the_months_beyond_the_cap_are_named_in_a_line() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    let retried: Vec<Date> = (0..RETRIED_MONTHS)
        .map(|index| {
            let month = Month::try_from(index % MONTHS_IN_YEAR + 1)?;
            Ok(Date::from_calendar_date(RETRY_BASE_YEAR + i32::from(index / MONTHS_IN_YEAR), month, 1)?)
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let (report_run, text) = captured(|| round_with(&configured, &doubles, NOW_MS, &retried));
    let report = report_run?;
    assert_eq!(report.evaluation.months_skipped, FEW);
    assert!(text.contains("budgets_months_skipped: 2020-03, 2020-02, 2020-01"));
    let (quiet_run, quiet) = captured(|| round_with(&configured, &new_doubles(), NOW_MS, &[]));
    quiet_run?;
    assert!(!quiet.contains("budgets_months_skipped"));
    Ok(())
}


#[test]
fn a_failed_or_unknown_store_has_its_own_wording_and_is_retried() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    *doubles.failure.borrow_mut() = Some(refused_store);
    let (failed_run, failed_text) = captured(|| round_with(&configured, &doubles, NOW_MS, &[]));
    let failed = failed_run?;
    assert_eq!((failed.evaluation.store_failed, failed.evaluation.store_unknown), (1, 0));
    assert!(failed_text.contains("alerts_failed: month 2026-01, 0 of 1 batches stored"));
    assert!(!failed_text.contains("alerts_unknown"));
    assert_eq!(failed.evaluation.retry.len(), 1);
    *doubles.failure.borrow_mut() = Some(unknown_store);
    let (lost_run, lost_text) = captured(|| round_with(&configured, &doubles, NOW_MS, &[]));
    let lost = lost_run?;
    assert_eq!((lost.evaluation.store_failed, lost.evaluation.store_unknown), (0, 1));
    assert!(lost_text.contains("alerts_unknown: month 2026-01") && !lost_text.contains("alerts_failed"));
    assert_eq!(lost.evaluation.retry.len(), 1);
    Ok(())
}


#[test]
fn a_month_with_nothing_to_alert_stores_nothing() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    doubles.spent.set(1);
    let report = round_with(&configured, &doubles, NOW_MS, &[])?;
    assert_eq!((report.evaluation.built, report.evaluation.inserted), (0, 0));
    assert!(doubles.alerts.borrow().is_empty());
    Ok(())
}


#[test]
fn a_currency_mismatch_leaves_the_month_unevaluated() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], &BUDGET.replace("USD", "EUR"))?;
    let doubles = new_doubles();
    let (report_run, text) = captured(|| round_with(&configured, &doubles, NOW_MS, &[]));
    let report = report_run?;
    assert_eq!((report.evaluation.unevaluated, report.evaluation.retry.len()), (1, 1));
    assert!(text.contains("budgets_unevaluated: month 2026-01, budget `cloud` is in another currency"));
    Ok(())
}


#[test]
fn no_budget_means_no_read() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], "budgets: []\n")?;
    let doubles = new_doubles();
    let report = round_with(&configured, &doubles, NOW_MS, &[])?;
    assert!(report.evaluation.no_budgets);
    assert!(doubles.queries.borrow().is_empty());
    assert_eq!(report.fetch.loaded, 1);
    Ok(())
}


#[test]
fn a_failed_load_is_not_a_loaded_day_and_a_stop_reaches_no_object() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    doubles.load_error.set(true);
    let (report_run, text) = captured(|| round_with(&configured, &doubles, NOW_MS, &[]));
    let report = report_run?;
    assert_eq!((report.fetch.loaded, report.fetch.transient_refused), (0, 1));
    assert!(text.contains("load_failed") || text.contains("load_unknown"));
    assert_eq!(report.evaluation.months, 1);
    let halted = Doubles {
        stop: Cell::new(true),
        ..self::new_doubles()
    };
    let stopped = round_with(&configured, &halted, NOW_MS, &[])?;
    assert_eq!(
        (stopped.fetch.stopped, halted.loads.get(), halted.ledger.recorded.borrow().len()),
        (1, 0, 0)
    );
    Ok(())
}


#[test]
fn a_ledger_write_that_fails_after_the_load_is_worded_unknown() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    doubles.ledger.fail_insert.set(true);
    let (report_run, text) = captured(|| round_with(&configured, &doubles, NOW_MS, &[]));
    let report = report_run?;
    assert_eq!(report.fetch.loaded, 0);
    assert!(text.contains("ledger_unknown") && !text.contains("object load_failed"));
    Ok(())
}


#[test]
fn a_load_that_stored_only_some_batches_is_not_a_loaded_day() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let scope = tenant_scope(TENANT)?;
    let state = Ledger::default();
    let exec = |sql: &str, params: &[String]| fake_ledger(&state, sql, params);
    let queries = Cell::new(0);
    let load = |_config: &CostLoadConfig, _export: &Export, _version: u64, _elapsed: &dyn Fn() -> std::time::Duration| {
        Ok(LoadOutcome {
            rows_per_batch: Vec::new(),
            batches_planned: 1,
            failure: Some(BatchFailure {
                index: 0,
                rows: 1,
                class: InsertClass::Rejected,
            }),
        })
    };
    let read = |_config: &CostLoadConfig, _tenant: &str, _query: &DailyQuery| {
        queries.set(queries.get() + 1);
        Ok(Vec::new())
    };
    let store = |_alerts: &[alerts::model::Alert]| stored_alerts(0, None);
    let stop = || false;
    let world = World {
        http: &http,
        exec: &exec,
        load: &load,
        read: &read,
        store: &store,
        stop: &stop,
    };
    let report = run_round(&world, &configured, &scope, NOW_MS, &[]);
    assert_eq!(report.fetch.loaded, 0);
    assert_eq!(report.evaluation.months, 1);
    Ok(())
}


#[test]
fn the_months_of_a_range_are_newest_first_and_bounded() -> TestResult {
    crate::logging::anchor();
    let same = range_days((
        calendar_day(YEAR, Month::January, LOADED_DAY)?,
        calendar_day(YEAR, Month::January, LAST_RANGE_DAY)?,
    ));
    assert_eq!(same, vec![calendar_day(YEAR, Month::January, LAST_RANGE_DAY)?]);
    let three = range_days((
        calendar_day(PREVIOUS_YEAR, Month::November, LAST_NOVEMBER_DAY)?,
        calendar_day(YEAR, Month::January, SECOND_DAY)?,
    ));
    assert_eq!(
        three,
        vec![
            calendar_day(YEAR, Month::January, SECOND_DAY)?,
            calendar_day(PREVIOUS_YEAR, Month::December, LAST_DECEMBER_DAY)?,
            calendar_day(PREVIOUS_YEAR, Month::November, LAST_NOVEMBER_DAY)?
        ]
    );
    let long = range_days((
        calendar_day(EPOCH_YEAR, Month::January, 1)?,
        calendar_day(LAST_STORED_YEAR, Month::June, LAST_STORED_DAY)?,
    ));
    assert_eq!(long.len(), MAX_MONTHS_PER_ROUND + 1);
    assert_eq!(plan_months(calendar_day(YEAR, Month::January, TODAY)?, &long).skipped, TWO);
    Ok(())
}


#[test]
fn a_month_outside_the_calendar_cannot_be_retried() -> TestResult {
    crate::logging::anchor();
    let (none, text) = captured(|| {
        month_first_day(&MonthKey {
            year: i32::MAX,
            month: Month::May,
        })
    });
    assert!(none.is_none() && text.contains("out of the calendar"));
    assert_eq!(
        month_first_day(&MonthKey {
            year: YEAR,
            month: Month::May
        }),
        Some(calendar_day(YEAR, Month::May, 1)?)
    );
    let kept = keep_for_retry(
        Evaluation::default(),
        &MonthKey {
            year: i32::MAX,
            month: Month::May,
        },
    );
    assert!(kept.retry.is_empty());
    assert_eq!(
        month_label(&MonthKey {
            year: YEAR,
            month: Month::May
        }),
        "2026-05"
    );
    Ok(())
}


#[test]
fn every_fetch_count_is_on_the_round_line_and_every_gap_is_named() -> TestResult {
    crate::logging::anchor();
    let clean = FetchReport::default();
    let line = round_line(&clean);
    [
        "listed 0",
        "skipped_key 0",
        "already_loaded 0",
        "already_refused 0",
        "loaded 0",
        "deferred 0",
        "incomplete_listings 0",
        "in_backoff 0",
        "permanent_refused 0",
        "transient_refused 0",
        "seen_full 0",
        "deletes_deferred 0",
        "failed_sources []",
        "stopped 0",
    ]
    .iter()
    .for_each(|part| assert!(line.contains(part), "{part} missing in {line}"));
    assert_eq!(incomplete_line(&clean), None);
    let gaps = FetchReport {
        skipped_key: 1,
        deferred: TWO,
        incomplete_listings: FEW,
        seen_full: FOUR,
        deletes_deferred: FIVE,
        stopped: SIX,
        failed_sources: vec![("main".to_owned(), FetchError::Ledger)],
        ..FetchReport::default()
    };
    assert!(round_line(&gaps).contains("failed_sources [\"main\"]"));
    let named = incomplete_line(&gaps).ok_or("no gap named")?;
    [
        "skipped_key 1",
        "deferred 2",
        "incomplete_listings 3",
        "seen_full 4",
        "deletes_deferred 5",
        "failed_sources 1",
        "stopped 6",
    ]
    .iter()
    .try_for_each(|part| named.contains(part).then_some(()).ok_or(format!("{part} missing in {named}")))?;
    let singles = [
        FetchReport {
            skipped_key: 1,
            ..FetchReport::default()
        },
        FetchReport {
            deferred: 1,
            ..FetchReport::default()
        },
        FetchReport {
            incomplete_listings: 1,
            ..FetchReport::default()
        },
        FetchReport {
            seen_full: 1,
            ..FetchReport::default()
        },
        FetchReport {
            deletes_deferred: 1,
            ..FetchReport::default()
        },
        FetchReport {
            failed_sources: vec![("x".to_owned(), FetchError::Ledger)],
            ..FetchReport::default()
        },
        FetchReport {
            stopped: 1,
            ..FetchReport::default()
        },
    ];
    singles
        .iter()
        .try_for_each(|one| incomplete_line(one).map(drop).ok_or("a single gap was not named"))?;
    let evaluated = evaluation_line(&Evaluation::default());
    assert!(evaluated.contains("months 0") && evaluated.contains("no_budgets false"));
    let (_logged_run, text) = captured(|| {
        log_round(&RoundReport {
            fetch: gaps,
            ..RoundReport::default()
        });
        log_round(&RoundReport::default());
    });
    assert!(text.contains("round done") && text.contains("round incomplete") && text.contains("budgets evaluated"));
    assert_eq!(text.matches("round incomplete").count(), 1);
    Ok(())
}


const OVER_CAP_TAGS: usize = 5;


const REFUSED_IN_REPORT: usize = 2;


fn tag_object_body(extra_valid: usize) -> String {
    let cap = Limits::default().max_tags_per_row;
    let valid: Vec<String> = (0..cap + extra_valid).map(|number| format!("\"t{number:03}\":\"v\"")).collect();
    let refused = "\"bad\":\"v\\u200b\",\"k\\u0007\":\"v\"";
    let tags = format!("{{{},{refused}}}", valid.join(",")).replace('"', "\"\"");
    format!("{}\n60,USD,acct,2026-01-05T10:00:00Z,compute,\"{tags}\"\n", crate::s3::HEADER)
}


#[test]
fn the_round_report_names_refused_and_over_cap_tags_per_export() -> TestResult {
    crate::logging::anchor();
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    let body = tag_object_body(OVER_CAP_TAGS);
    let serve = |request: &HttpRequest| {
        if request.url.contains("jan.csv") {
            Ok(HttpResponse {
                status: crate::s3::STATUS_OK,
                body: body.clone().into_bytes(),
            })
        } else {
            http(request)
        }
    };
    let (report_run, text) = captured(|| round_over(&configured, &doubles, NOW_MS, &[], &serve));
    let report = report_run?;
    assert_eq!(report.fetch.loaded, 1);
    assert!(text.contains(&format!(
        "export_tags: tags_refused {REFUSED_IN_REPORT} tags_over_cap {OVER_CAP_TAGS} tags_oversized 0"
    )));
    assert!(!text.contains("t000"));
    Ok(())
}


const SKIP_ROW_ACCOUNT_BYTES: usize = 1100;


fn oversized_body() -> String {
    let long_tags = format!("{{\"k\":\"{}\"}}", "v".repeat(Limits::default().max_field_bytes)).replace('"', "\"\"");
    let long_account = "a".repeat(SKIP_ROW_ACCOUNT_BYTES);
    format!(
        "{}\n500,USD,acct,2026-01-05T10:00:00Z,compute,\"{long_tags}\"\n5,USD,{long_account},2026-01-05T10:00:00Z,compute,\n",
        crate::s3::HEADER
    )
}


fn round_text(body: String) -> Result<String, Box<dyn Error>> {
    let dir = tempdir()?;
    let configured = live_config(&dir, vec![bucket_source()], BUDGET)?;
    let doubles = new_doubles();
    let serve = |request: &HttpRequest| {
        if request.url.contains("jan.csv") {
            Ok(HttpResponse {
                status: crate::s3::STATUS_OK,
                body: body.clone().into_bytes(),
            })
        } else {
            http(request)
        }
    };
    let (report_run, text) = captured(|| round_over(&configured, &doubles, NOW_MS, &[], &serve));
    assert_eq!(report_run?.fetch.loaded, 1);
    Ok(text)
}


#[test]
fn an_oversized_tags_field_and_a_skipped_row_are_named_at_warn() -> TestResult {
    crate::logging::anchor();
    let text = round_text(oversized_body())?;
    let tags_line = text.lines().find(|line| line.contains("export_tags:")).ok_or("no export_tags line")?;
    assert!(tags_line.contains("WARN") && tags_line.contains("tags_oversized 1"));
    let skips_line = text.lines().find(|line| line.contains("export_skips:")).ok_or("no export_skips line")?;
    assert!(skips_line.contains("WARN") && skips_line.contains("skipped Oversized 1"));
    assert_eq!(text.matches("export_skips:").count(), 1);
    Ok(())
}


fn one_tag_body(tags: &str) -> String {
    format!(
        "{}\n60,USD,acct,2026-01-05T10:00:00Z,compute,\"{}\"\n",
        crate::s3::HEADER,
        tags.replace('"', "\"\"")
    )
}


fn tags_line_of(body: String) -> Result<String, Box<dyn Error>> {
    let text = round_text(body)?;
    let line = text.lines().find(|line| line.contains("export_tags:")).ok_or("no export_tags line")?;
    Ok(line.to_string())
}


#[test]
fn refused_tags_alone_log_the_tag_line_at_warn() -> TestResult {
    crate::logging::anchor();
    let line = tags_line_of(one_tag_body("{\"bad\":\"v\\u200b\"}"))?;
    assert!(line.contains("WARN") && line.contains("tags_refused 1 tags_over_cap 0 tags_oversized 0"));
    Ok(())
}


#[test]
fn tags_past_the_cap_alone_log_the_tag_line_at_warn() -> TestResult {
    crate::logging::anchor();
    let cap = Limits::default().max_tags_per_row;
    let valid: Vec<String> = (0..cap + 1).map(|number| format!("\"t{number:03}\":\"v\"")).collect();
    let line = tags_line_of(one_tag_body(&format!("{{{}}}", valid.join(","))))?;
    assert!(line.contains("WARN") && line.contains("tags_refused 0 tags_over_cap 1 tags_oversized 0"));
    Ok(())
}


#[test]
fn a_clean_export_logs_its_tag_line_at_info_and_no_skip_line() -> TestResult {
    crate::logging::anchor();
    let text = round_text(format!("{}\n60,USD,acct,2026-01-05T10:00:00Z,compute,\n", crate::s3::HEADER))?;
    let tags_line = text.lines().find(|line| line.contains("export_tags:")).ok_or("no export_tags line")?;
    assert!(tags_line.contains("INFO") && tags_line.contains("tags_oversized 0"));
    assert!(!text.contains("export_skips:"));
    Ok(())
}
