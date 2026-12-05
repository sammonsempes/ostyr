mod common;


use common::types::TestResult;
use core_pg::error::PgError;
use core_pg::migrate::check_embedded;
use core_pg::scope::tenant_scope;
use siem_schema::metrics::MetricsTable;
use sla_report::availability::METHOD;
use sla_report::error::StoreError;
use sla_report::figures::source_note;
use sla_report::model::{NewReport, Period, ServiceInput, StoreOutcome};
use sla_report::report::{build_report, default_report_limits, DEFAULT_MAX_NAME_BYTES, DEFAULT_MAX_SERVICES};
use sla_report::run::new_report;
use sla_report::store::{
    decode_store_row, default_max_reports, store_category, store_failure, store_report, DEFAULT_MAX_REPORTS, MAX_BODY_BYTES, MAX_REPORTS_LIMIT,
    MIGRATIONS, MIGRATION_NAMESPACE, STORE_SQL,
};
use sla_report::types::ExecFn;
use std::cell::RefCell;


const START: i64 = 1_792_368_000;


const END: i64 = 1_792_972_800;


const BIG_COUNT: &str = "18446744073709551615";


const BIG_SECONDS: i64 = 9_000_000_000_000;


const OVER: usize = MAX_BODY_BYTES + 1;


const ID_BYTES: usize = 64;


const STAMP_BYTES: usize = 16;


const HALF: usize = 2;


const CAP: u64 = 7;


const EVICTED: usize = 2;


const DEFAULT_CAP: u64 = 1_000;


const LIMIT_CAP: u64 = 10_000;


const CONTROL_CHARACTER: char = '\u{1}';


fn row(cells: &[&str]) -> Vec<Vec<String>> {
    vec![cells.iter().map(|cell| (*cell).to_owned()).collect()]
}


fn new(body: &str) -> NewReport {
    NewReport {
        tenant: "acme".to_owned(),
        report_id: "weekly_20261019T000000Z".to_owned(),
        definition_id: "weekly".to_owned(),
        start: START,
        end: END,
        body: body.to_owned(),
    }
}


fn recording<'a>(
    seen: &'a RefCell<Vec<(&'static str, Vec<String>)>>,
    reply: Vec<Vec<String>>,
) -> impl Fn(&'static str, Vec<String>) -> Result<Vec<Vec<String>>, StoreError> + 'a {
    move |sql, params| {
        seen.borrow_mut().push((sql, params));
        Ok(reply.clone())
    }
}


#[test]
fn a_report_is_stored_with_its_parameters_in_order() -> TestResult {
    let seen = RefCell::<Vec<(&'static str, Vec<String>)>>::default();
    let exec = recording(&seen, row(&["stored", &EVICTED.to_string()]));
    let outcome = store_report(&exec, &tenant_scope("acme")?, &new("{}"), CAP)?;
    assert_eq!(outcome, StoreOutcome::Stored { evicted: EVICTED });
    let calls = seen.borrow();
    assert_eq!(calls.len(), 1);
    let (sql, params) = calls.first().ok_or("no call")?;
    assert_eq!(*sql, STORE_SQL);
    assert_eq!(
        params,
        &[
            "weekly_20261019T000000Z",
            "weekly",
            &START.to_string(),
            &END.to_string(),
            "{}",
            &CAP.to_string()
        ]
    );
    Ok(())
}


#[test]
fn the_three_outcomes_decode() -> TestResult {
    assert_eq!(
        decode_store_row(&row(&["already_stored", "0"]))?,
        StoreOutcome::AlreadyStored { conflict: false }
    );
    assert_eq!(
        decode_store_row(&row(&["conflict", "0"]))?,
        StoreOutcome::AlreadyStored { conflict: true }
    );
    assert_eq!(decode_store_row(&row(&["stored", "0"]))?, StoreOutcome::Stored { evicted: 0 });
    Ok(())
}


#[test]
fn any_other_row_is_refused() -> TestResult {
    let two = [row(&["stored", "0"]), row(&["stored", "0"])].concat();
    let bad = [
        Vec::new(),
        two,
        row(&["stored"]),
        row(&["stored", "many"]),
        row(&["stored", "-1"]),
        row(&["refused", "0"]),
        row(&["stored", "0", "x"]),
    ];
    bad.iter()
        .for_each(|rows| assert_eq!(decode_store_row(rows), Err(StoreError::BadRow), "{rows:?}"));
    Ok(())
}


#[test]
fn another_tenants_report_is_refused_before_any_statement() -> TestResult {
    let seen = RefCell::<Vec<(&'static str, Vec<String>)>>::default();
    let exec = recording(&seen, row(&["stored", "0"]));
    let other = NewReport {
        tenant: "other".to_owned(),
        ..new("{}")
    };
    assert_eq!(store_report(&exec, &tenant_scope("acme")?, &other, 1), Err(StoreError::TenantMismatch));
    assert!(seen.borrow().is_empty());
    Ok(())
}


#[test]
fn a_body_over_the_cap_is_refused_before_any_statement_and_one_at_the_cap_is_stored() -> TestResult {
    let seen = RefCell::<Vec<(&'static str, Vec<String>)>>::default();
    let exec = recording(&seen, row(&["stored", "0"]));
    let scope = tenant_scope("acme")?;
    let over = "x".repeat(OVER);
    let refused = store_report(&exec, &scope, &new(&over), 1);
    assert_eq!(
        refused,
        Err(StoreError::TooLarge {
            bytes: OVER,
            max: MAX_BODY_BYTES
        })
    );
    assert_eq!(store_category(&StoreError::TooLarge { bytes: 1, max: 1 }), "store_too_large");
    assert!(seen.borrow().is_empty());
    let at_cap = "x".repeat(MAX_BODY_BYTES);
    assert_eq!(store_report(&exec, &scope, &new(&at_cap), 1)?, StoreOutcome::Stored { evicted: 0 });
    Ok(())
}


#[test]
fn a_cap_above_the_limit_is_lowered_and_the_default_is_the_documented_one() -> TestResult {
    let seen = RefCell::<Vec<(&'static str, Vec<String>)>>::default();
    let exec = recording(&seen, row(&["stored", "0"]));
    store_report(&exec, &tenant_scope("acme")?, &new("{}"), u64::MAX)?;
    let calls = seen.borrow();
    let (_, params) = calls.first().ok_or("no call")?;
    assert_eq!(params.last(), Some(&MAX_REPORTS_LIMIT.to_string()));
    assert_eq!((default_max_reports(), DEFAULT_MAX_REPORTS), (DEFAULT_MAX_REPORTS, DEFAULT_CAP));
    assert_eq!(MAX_REPORTS_LIMIT, LIMIT_CAP);
    Ok(())
}


#[test]
fn an_executor_failure_is_returned_as_it_is() -> TestResult {
    let exec: &ExecFn<'_> = &|_sql, _params| Err(StoreError::Deadline);
    assert_eq!(store_report(exec, &tenant_scope("acme")?, &new("{}"), 1), Err(StoreError::Deadline));
    Ok(())
}


#[test]
fn database_failures_keep_only_a_checked_code_or_a_fixed_variant() -> TestResult {
    let server = PgError::Server {
        code: "23505".to_owned(),
        class: "integrity constraint violation",
    };
    assert_eq!(store_failure(&server), StoreError::Database { code: "23505".to_owned() });
    assert_eq!(store_failure(&PgError::ConnectTimeout { seconds: 1 }), StoreError::Deadline);
    assert_eq!(store_failure(&PgError::StatementTimeout { seconds: 1 }), StoreError::Deadline);
    assert_eq!(store_failure(&PgError::ClientDeadline { seconds: 1 }), StoreError::Deadline);
    assert_eq!(store_failure(&PgError::InvalidTenant), StoreError::Unavailable);
    assert_eq!(store_category(&StoreError::Unavailable), "store");
    assert_eq!(store_category(&StoreError::Stopped), "store");
    Ok(())
}


#[test]
fn the_migration_is_valid_and_pins_the_lock_key_and_the_search_path() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATION_NAMESPACE, "sla_report");
    let migration = MIGRATIONS.first().ok_or("no migration")?;
    assert_eq!(migration.version, "sla_report_0001");
    assert!(migration
        .sql
        .contains("pg_advisory_xact_lock(hashtextextended('sla_report/' || p_tenant, 0))"));
    assert!(migration.sql.contains("SET search_path = pg_catalog, public, pg_temp"));
    assert!(migration.sql.contains("UNIQUE (tenant, report_id)"));
    assert!(migration.sql.contains(&format!("octet_length(body) <= {MAX_BODY_BYTES}")));
    Ok(())
}


fn largest_method() -> Result<String, &'static str> {
    let tables = [MetricsTable::Raw, MetricsTable::Minute, MetricsTable::Hour, MetricsTable::Day];
    let longest = tables.iter().map(|table| source_note(*table)).max_by_key(String::len).ok_or("no table")?;
    Ok(format!(
        "{METHOD} {longest} {BIG_COUNT} bucket(s) without a finite value counted as down."
    ))
}


#[test]
fn the_largest_report_the_writer_can_produce_is_below_the_body_cap() -> TestResult {
    let method = largest_method()?;
    let name = CONTROL_CHARACTER.to_string().repeat(DEFAULT_MAX_NAME_BYTES);
    let figure = sla_report::model::SlaFigure {
        up_seconds: BIG_SECONDS,
        down_seconds: BIG_SECONDS,
        unknown_seconds: BIG_SECONDS,
        excluded_seconds: BIG_SECONDS,
        availability_ppm: Some(1),
        budget: sla_report::model::ErrorBudget {
            allowed_seconds: BIG_SECONDS,
            consumed_seconds: BIG_SECONDS,
            remaining_seconds: BIG_SECONDS,
            exhausted: true,
        },
        ignored: usize::MAX,
        method,
    };
    let period = Period {
        tenant: "acme".to_owned(),
        start: START,
        end: END,
    };
    let services: Vec<ServiceInput> = (0..DEFAULT_MAX_SERVICES)
        .map(|index| ServiceInput {
            tenant: "acme".to_owned(),
            name: format!("{index:03}{name}").chars().take(DEFAULT_MAX_NAME_BYTES).collect(),
            objective_ppm: 1,
            figure: figure.clone(),
        })
        .collect();
    let report = build_report("acme", &period, &services, &default_report_limits())?;
    let definition = sla_report::model::ReportDefinition {
        id: "x".repeat(ID_BYTES),
        tenant: "acme".to_owned(),
        title: "t".to_owned(),
        services: Vec::new(),
        cadence: sla_report::model::Cadence::Weekly,
        utc_offset_minutes: 0,
        objective_ppm: 1,
        grace_seconds: 0,
        formats: Vec::new(),
    };
    let row = new_report(&definition, &period, &report)?;
    assert!(row.body.len() < MAX_BODY_BYTES, "{} bytes", row.body.len());
    assert!(
        row.body.len() > MAX_BODY_BYTES / HALF,
        "the fixture is not the worst case: {} bytes",
        row.body.len()
    );
    assert_eq!(row.report_id.len(), ID_BYTES + 1 + STAMP_BYTES);
    Ok(())
}


#[test]
fn the_function_locks_before_it_reads_inserts_and_evicts() -> TestResult {
    let sql = MIGRATIONS.first().ok_or("no migration")?.sql;
    let at = |needle: &str| sql.find(needle).ok_or(format!("missing {needle}"));
    let lock = at("pg_advisory_xact_lock")?;
    let exists = at("INTO existing_end")?;
    let insert = at("INSERT INTO sla_report (tenant, report_id")?;
    let evict = at("OFFSET p_cap")?;
    assert!(lock < exists && exists < insert && insert < evict, "{lock} {exists} {insert} {evict}");
    assert!(!sql.contains("hashtext(") && !sql.contains("hashtext ("), "a 32-bit lock key");
    Ok(())
}
