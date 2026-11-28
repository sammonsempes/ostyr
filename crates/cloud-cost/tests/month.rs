#[path = "common/types.rs"]
mod types;


use cloud_cost::budget::load_budgets;
use cloud_cost::evaluate::evaluate_budgets;
use cloud_cost::load::LoadError;
use cloud_cost::model::{AlertKind, MonthKey};
use cloud_cost::month::{
    class_name, common_currency, month_of, month_span, month_table, plan_months, read_class, rebuild_table, unevaluated_line, MonthClass,
    MAX_MONTHS_PER_ROUND,
};
use cloud_cost::read::{DailyCost, DailyQuery, Dimension, ReadError};
use cloud_cost::settings::CostSettingsError;
use core_pg::scope::{tenant_scope, TenantScope};
use rust_decimal::Decimal;
use siem_ingest::error::InsertClass;
use siem_schema::error::SchemaError;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::error::Error;
use std::io::ErrorKind;
use time::{Date, Month};
use types::TestResult;


const TENANT: &str = "acme";


const YEAR: i32 = 2026;


const MONTHS_IN_YEAR: usize = 12;


const SOME_MONTHS: usize = 30;


const LEAP_YEAR: i32 = 2024;


const LATER_YEAR: i32 = 2030;


const LEAP_LAST_DAY: u8 = 29;


const LATE_DAY: u8 = 25;


const FEBRUARY_FROM: u8 = 22;


const JANUARY_END: u8 = 31;


const SECOND_DAY: u8 = 2;


const CLASS_COUNT: usize = 16;


const TWO: i64 = 2;


const THREE: i64 = 3;


const FOUR: i64 = 4;


const FIVE: i64 = 5;


const SIX: i64 = 6;


const SEVEN: i64 = 7;


const TEN: i64 = 10;


const FIFTEEN: i64 = 15;


const SIXTY: i64 = 60;


const HALF: u32 = 50;


const ROW_COUNT: u64 = 7;


fn day(year: i32, month: Month, day_of_month: u8) -> Result<Date, Box<dyn Error>> {
    Ok(Date::from_calendar_date(year, month, day_of_month)?)
}


fn scope() -> Result<TenantScope, Box<dyn Error>> {
    Ok(tenant_scope(TENANT)?)
}


fn row(day_of: Date, account: &str, dimension: &str, key1: &str, key2: &str, cost: i64, currency: &str) -> DailyCost {
    DailyCost {
        day: day_of,
        account: account.to_owned(),
        source: "s".to_owned(),
        dimension: dimension.to_owned(),
        key1: key1.to_owned(),
        key2: key2.to_owned(),
        cost: Decimal::from(cost),
        currency: currency.to_owned(),
    }
}


#[test]
fn the_current_month_always_comes_first_and_the_loaded_months_follow_newest_first() -> TestResult {
    let today = day(YEAR, Month::March, LATE_DAY)?;
    let loaded = [
        day(YEAR, Month::January, 1)?,
        day(YEAR, Month::March, 1)?,
        day(YEAR, Month::February, 1)?,
        day(YEAR, Month::January, LATE_DAY)?,
    ];
    let plan = plan_months(today, &loaded);
    let months: Vec<(i32, Month)> = plan.months.iter().map(|month| (month.year, month.month)).collect();
    assert_eq!(months, vec![(YEAR, Month::March), (YEAR, Month::February), (YEAR, Month::January)]);
    assert_eq!(plan.skipped, 0);
    assert_eq!(plan_months(today, &[]).months.len(), 1);
    Ok(())
}


#[test]
fn more_months_than_the_cap_keep_the_newest_and_count_the_rest() -> TestResult {
    let today = day(LATER_YEAR, Month::March, 1)?;
    let loaded: Vec<Date> = (0..SOME_MONTHS)
        .map(|index| {
            let month = Month::try_from((index % MONTHS_IN_YEAR) as u8 + 1)?;
            day(LEAP_YEAR + (index / MONTHS_IN_YEAR) as i32, month, 1)
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    let plan = plan_months(today, &loaded);
    assert_eq!(plan.months.len(), MAX_MONTHS_PER_ROUND);
    assert_eq!(plan.skipped, SOME_MONTHS - (MAX_MONTHS_PER_ROUND - 1));
    assert_eq!(
        plan.months.first().map(|month| (month.year, month.month)),
        Some((LATER_YEAR, Month::March))
    );
    let distinct: BTreeSet<(i32, Month)> = plan.months.iter().map(|month| (month.year, month.month)).collect();
    assert_eq!(distinct.len(), MAX_MONTHS_PER_ROUND);
    Ok(())
}


#[test]
fn a_span_starts_seven_days_before_the_month_and_ends_at_today_or_the_last_day() -> TestResult {
    let january = MonthKey {
        year: YEAR,
        month: Month::January,
    };
    let today = day(YEAR, Month::January, LATE_DAY)?;
    assert_eq!(month_span(&january, today)?, (day(YEAR - 1, Month::December, LATE_DAY)?, today));
    let past = month_span(&january, day(YEAR, Month::June, 1)?)?;
    assert_eq!(past.1, day(YEAR, Month::January, JANUARY_END)?);
    let leap = MonthKey {
        year: LEAP_YEAR,
        month: Month::February,
    };
    assert_eq!(
        month_span(&leap, day(YEAR, Month::June, 1)?)?.1,
        day(LEAP_YEAR, Month::February, LEAP_LAST_DAY)?
    );
    let future = month_span(&january, day(YEAR - 1, Month::June, 1)?)?;
    assert_eq!(future.1, day(YEAR, Month::January, JANUARY_END)?);
    assert_eq!(month_of(today), january);
    Ok(())
}


#[test]
fn a_month_the_calendar_cannot_hold_is_a_range_class() -> TestResult {
    let today = day(YEAR, Month::June, 1)?;
    let too_far = MonthKey {
        year: i32::MAX,
        month: Month::January,
    };
    assert_eq!(month_span(&too_far, today), Err(MonthClass::Range));
    let earliest = MonthKey {
        year: Date::MIN.year(),
        month: Month::January,
    };
    assert_eq!(month_span(&earliest, today), Err(MonthClass::Range));
    Ok(())
}


#[test]
fn the_table_sums_sources_and_keeps_each_dimension_apart() -> TestResult {
    let first = day(YEAR, Month::March, 1)?;
    let second = day(YEAR, Month::March, SECOND_DAY)?;
    let totals = [
        row(first, "a", "total", "", "", TEN, "USD"),
        row(first, "b", "total", "", "", FIVE, "USD"),
        row(second, "a", "total", "", "", SEVEN, "USD"),
    ];
    let services = [
        row(first, "a", "account_service", "compute", "", SIX, "USD"),
        row(first, "a", "account_service", "compute", "", FOUR, "USD"),
    ];
    let tags = [
        row(first, "a", "tag", "team", "blue", THREE, "USD"),
        row(first, "b", "tag", "team", "blue", TWO, "USD"),
    ];
    let table = rebuild_table(&scope()?, &totals, &services, &tags)?;
    assert_eq!(table.currency.as_deref(), Some("USD"));
    assert_eq!(table.day_totals.get(&first), Some(&Decimal::from(FIFTEEN)));
    assert_eq!(table.day_totals.get(&second), Some(&Decimal::from(SEVEN)));
    assert_eq!(
        table.by_account_service.get(&(first, "a".to_owned(), "compute".to_owned())),
        Some(&Decimal::from(TEN))
    );
    assert_eq!(
        table.by_tag.get(&(first, "team".to_owned(), "blue".to_owned())),
        Some(&Decimal::from(FIVE))
    );
    assert_eq!(
        (table.accepted, table.account_rows.len(), table.other.count, table.tag_other.count),
        (ROW_COUNT, 0, 0, 0)
    );
    let empty = rebuild_table(&scope()?, &[], &[], &[])?;
    assert_eq!((empty.currency, empty.day_totals.len()), (None, 0));
    Ok(())
}


#[test]
fn two_currencies_or_an_overflowing_sum_is_a_named_class_never_a_table() -> TestResult {
    let first = day(YEAR, Month::March, 1)?;
    let euro = [row(first, "a", "total", "", "", 1, "EUR")];
    let dollar = [row(first, "a", "tag", "k", "v", 1, "USD")];
    assert_eq!(rebuild_table(&scope()?, &euro, &[], &dollar), Err(MonthClass::MixedCurrency));
    let big = DailyCost {
        cost: Decimal::MAX,
        ..row(first, "a", "total", "", "", 0, "USD")
    };
    let services = DailyCost {
        dimension: "account_service".to_owned(),
        ..big.clone()
    };
    let tags = DailyCost {
        dimension: "tag".to_owned(),
        ..big.clone()
    };
    let twice = [big.clone(), big];
    assert_eq!(rebuild_table(&scope()?, &twice, &[], &[]), Err(MonthClass::Overflow));
    assert_eq!(
        rebuild_table(&scope()?, &[], &[services.clone(), services], &[]),
        Err(MonthClass::Overflow)
    );
    assert_eq!(rebuild_table(&scope()?, &[], &[], &[tags.clone(), tags]), Err(MonthClass::Overflow));
    assert_eq!(common_currency(&[]), Ok(None));
    Ok(())
}


#[test]
fn every_read_failure_has_its_own_class_and_its_own_name() -> TestResult {
    let errors = vec![
        (ReadError::Settings(CostSettingsError::Timeout), MonthClass::Settings),
        (ReadError::TenantMismatch, MonthClass::Settings),
        (ReadError::Setup(LoadError::TenantMismatch), MonthClass::Setup),
        (ReadError::Statement(SchemaError::MissingColdVolume), MonthClass::Setup),
        (ReadError::DayOutOfRange, MonthClass::Range),
        (ReadError::SpanOrder, MonthClass::Range),
        (ReadError::SpanTooLong, MonthClass::Range),
        (ReadError::BadAccount, MonthClass::Range),
        (ReadError::Refused(InsertClass::Timeout), MonthClass::Timeout),
        (ReadError::Refused(InsertClass::Unavailable), MonthClass::Unavailable),
        (ReadError::Refused(InsertClass::Rejected), MonthClass::Refused),
        (ReadError::ReaderProfileChanged(1), MonthClass::ReaderProfileChanged),
        (ReadError::Body(ErrorKind::UnexpectedEof), MonthClass::Body),
        (ReadError::LoadInProgress, MonthClass::LoadInProgress),
        (ReadError::TooManyRows(1), MonthClass::TooManyRows),
        (ReadError::TooManyBytes(1), MonthClass::TooManyBytes),
        (ReadError::ExceptionInBody, MonthClass::MalformedReply),
        (ReadError::MalformedReply, MonthClass::MalformedReply),
        (ReadError::ForeignTenant, MonthClass::ForeignTenant),
        (ReadError::OutOfScope, MonthClass::OutOfScope),
    ];
    errors.iter().for_each(|(error, class)| assert_eq!(read_class(error), *class));
    let every = [
        MonthClass::Settings,
        MonthClass::Setup,
        MonthClass::Range,
        MonthClass::LoadInProgress,
        MonthClass::TooManyRows,
        MonthClass::TooManyBytes,
        MonthClass::ReaderProfileChanged,
        MonthClass::Timeout,
        MonthClass::Unavailable,
        MonthClass::Refused,
        MonthClass::Body,
        MonthClass::MalformedReply,
        MonthClass::ForeignTenant,
        MonthClass::OutOfScope,
        MonthClass::MixedCurrency,
        MonthClass::Overflow,
    ];
    let names: BTreeSet<&str> = every.iter().map(|class| class_name(*class)).collect();
    assert_eq!(names.len(), CLASS_COUNT);
    assert!(every.iter().all(|class| class.to_string() == class_name(*class)));
    assert!(names
        .iter()
        .all(|name| name.chars().all(|character| character.is_ascii_lowercase() || character == '_')));
    Ok(())
}


#[test]
fn an_unevaluated_month_is_named_with_its_class() -> TestResult {
    let month = MonthKey {
        year: YEAR,
        month: Month::March,
    };
    assert_eq!(
        unevaluated_line(&month, MonthClass::LoadInProgress),
        "budgets_unevaluated: month 2026-03, load_in_progress"
    );
    Ok(())
}


const BUDGET: &str = "budgets:\n  - name: cloud\n    scope: all\n    monthly: '100'\n    currency: USD\n    thresholds: [50, 100]\n    daily_change:\n      factor: '3'\n      min_amount: '1'\n";


#[test]
fn a_month_is_read_in_three_bounded_reads_and_its_table_is_evaluated() -> TestResult {
    let today = day(YEAR, Month::March, LATE_DAY)?;
    let march = month_of(today);
    let calls: RefCell<Vec<DailyQuery>> = RefCell::new(Vec::new());
    let first_day = day(YEAR, Month::March, 1)?;
    let read = |query: &DailyQuery| -> Result<Vec<DailyCost>, ReadError> {
        calls.borrow_mut().push(query.clone());
        Ok(match query.dimension {
            Dimension::Total => vec![row(first_day, "a", "total", "", "", SIXTY, "USD")],
            Dimension::AccountService | Dimension::Tag => Vec::new(),
        })
    };
    let table = month_table(&read, &scope()?, &march, today)?;
    let from = day(YEAR, Month::February, FEBRUARY_FROM)?;
    let expected: Vec<DailyQuery> = [Dimension::Total, Dimension::AccountService, Dimension::Tag]
        .into_iter()
        .map(|dimension| DailyQuery {
            from,
            to: today,
            dimension,
            account: None,
        })
        .collect();
    assert_eq!(calls.borrow().clone(), expected);
    let alerts = evaluate_budgets(&table, &load_budgets(BUDGET, "budgets.yaml")?, &march)?;
    assert_eq!(alerts.len(), 1);
    assert!(matches!(
        alerts.first().map(|alert| &alert.kind),
        Some(AlertKind::Threshold { percent: HALF, .. })
    ));
    Ok(())
}


#[test]
fn a_failed_read_stops_the_month_with_its_class_and_sends_no_further_read() -> TestResult {
    let today = day(YEAR, Month::March, 1)?;
    let march = month_of(today);
    let sent = RefCell::new(Vec::new());
    let failing_second = |query: &DailyQuery| -> Result<Vec<DailyCost>, ReadError> {
        sent.borrow_mut().push(query.dimension);
        match query.dimension {
            Dimension::AccountService => Err(ReadError::LoadInProgress),
            Dimension::Total | Dimension::Tag => Ok(Vec::new()),
        }
    };
    assert_eq!(
        month_table(&failing_second, &scope()?, &march, today).err(),
        Some(MonthClass::LoadInProgress)
    );
    assert_eq!(sent.borrow().clone(), vec![Dimension::Total, Dimension::AccountService]);
    let too_many = |_query: &DailyQuery| -> Result<Vec<DailyCost>, ReadError> { Err(ReadError::TooManyRows(1)) };
    assert_eq!(month_table(&too_many, &scope()?, &march, today).err(), Some(MonthClass::TooManyRows));
    let tag_fails = |query: &DailyQuery| -> Result<Vec<DailyCost>, ReadError> {
        match query.dimension {
            Dimension::Tag => Err(ReadError::Refused(InsertClass::Timeout)),
            Dimension::Total | Dimension::AccountService => Ok(Vec::new()),
        }
    };
    assert_eq!(month_table(&tag_fails, &scope()?, &march, today).err(), Some(MonthClass::Timeout));
    let silent = |_query: &DailyQuery| -> Result<Vec<DailyCost>, ReadError> { Ok(Vec::new()) };
    let out_of_range = MonthKey {
        year: i32::MAX,
        month: Month::January,
    };
    assert_eq!(month_table(&silent, &scope()?, &out_of_range, today).err(), Some(MonthClass::Range));
    Ok(())
}
