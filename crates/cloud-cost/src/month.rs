use crate::error::CostError;
use crate::evaluate::PREVIOUS_DAYS;
use crate::focus::add_cost;
use crate::model::{CostTable, MonthKey, OtherBucket};
use crate::read::{DailyCost, DailyQuery, Dimension, ReadError};
use crate::types::{CostMap, DayMap, ReadFn};
use core_pg::scope::TenantScope;
use rust_decimal::Decimal;
use siem_ingest::error::InsertClass;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};
use time::{Date, Duration, Month};


/// Months evaluated in one round: the current one and the newest months of the days loaded; older ones are counted, never read.
pub const MAX_MONTHS_PER_ROUND: usize = 24;


pub const FIRST_DAY: u8 = 1;


/// Why one month could not be evaluated; each read failure has its own class and none is ever "no alert".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonthClass {
    Settings,
    Setup,
    Range,
    LoadInProgress,
    TooManyRows,
    TooManyBytes,
    ReaderProfileChanged,
    Timeout,
    Unavailable,
    Refused,
    Body,
    MalformedReply,
    ForeignTenant,
    OutOfScope,
    MixedCurrency,
    Overflow,
}


impl Display for MonthClass {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str(class_name(*self))
    }
}


impl Error for MonthClass {}


/// The months to evaluate, newest first (the current month always), and how many older ones the cap left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonthPlan {
    pub months: Vec<MonthKey>,
    pub skipped: usize,
    pub skipped_months: Vec<MonthKey>,
}


pub fn read_class(error: &ReadError) -> MonthClass {
    match error {
        ReadError::Settings(_) | ReadError::TenantMismatch => MonthClass::Settings,
        ReadError::Setup(_) | ReadError::Statement(_) => MonthClass::Setup,
        ReadError::DayOutOfRange | ReadError::SpanOrder | ReadError::SpanTooLong | ReadError::BadAccount => MonthClass::Range,
        ReadError::Refused(InsertClass::Timeout) => MonthClass::Timeout,
        ReadError::Refused(InsertClass::Unavailable) => MonthClass::Unavailable,
        ReadError::Refused(_class) => MonthClass::Refused,
        ReadError::ReaderProfileChanged(_count) => MonthClass::ReaderProfileChanged,
        ReadError::Body(_kind) => MonthClass::Body,
        ReadError::LoadInProgress => MonthClass::LoadInProgress,
        ReadError::TooManyRows(_rows) => MonthClass::TooManyRows,
        ReadError::TooManyBytes(_bytes) => MonthClass::TooManyBytes,
        ReadError::ExceptionInBody | ReadError::MalformedReply => MonthClass::MalformedReply,
        ReadError::ForeignTenant => MonthClass::ForeignTenant,
        ReadError::OutOfScope => MonthClass::OutOfScope,
    }
}


pub fn class_name(class: MonthClass) -> &'static str {
    match class {
        MonthClass::Settings => "settings",
        MonthClass::Setup => "setup",
        MonthClass::Range => "range",
        MonthClass::LoadInProgress => "load_in_progress",
        MonthClass::TooManyRows => "too_many_rows",
        MonthClass::TooManyBytes => "too_many_bytes",
        MonthClass::ReaderProfileChanged => "reader_profile_changed",
        MonthClass::Timeout => "timeout",
        MonthClass::Unavailable => "unavailable",
        MonthClass::Refused => "refused",
        MonthClass::Body => "body",
        MonthClass::MalformedReply => "malformed_reply",
        MonthClass::ForeignTenant => "foreign_tenant",
        MonthClass::OutOfScope => "out_of_scope",
        MonthClass::MixedCurrency => "mixed_currency",
        MonthClass::Overflow => "overflow",
    }
}


/// The log line of a month that could not be evaluated: it names the month and the class, so a failed read is never read as "no alert".
pub fn unevaluated_line(month: &MonthKey, class: MonthClass) -> String {
    let (year, number, name) = (month.year, u8::from(month.month), class_name(class));
    format!("budgets_unevaluated: month {year}-{number:02}, {name}")
}


pub fn month_of(day: Date) -> MonthKey {
    MonthKey {
        year: day.year(),
        month: day.month(),
    }
}


/// The current month first, then the newest months of the loaded days, at most `MAX_MONTHS_PER_ROUND` in all.
pub fn plan_months(today: Date, loaded_days: &[Date]) -> MonthPlan {
    let current = (today.year(), today.month());
    let others: BTreeSet<(i32, Month)> = loaded_days
        .iter()
        .map(|day| (day.year(), day.month()))
        .filter(|key| *key != current)
        .collect();
    let room = MAX_MONTHS_PER_ROUND - 1;
    let months: Vec<MonthKey> = std::iter::once(current)
        .chain(others.iter().rev().take(room).copied())
        .map(|(year, month)| MonthKey { year, month })
        .collect();
    let skipped_months: Vec<MonthKey> = others
        .iter()
        .rev()
        .skip(room)
        .map(|(year, month)| MonthKey { year: *year, month: *month })
        .collect();
    MonthPlan {
        skipped: others.len().saturating_sub(room),
        skipped_months,
        months,
    }
}


/// From seven days before the first of the month (the median window) to the end of the month, or to today for the current month.
pub fn month_span(month: &MonthKey, today: Date) -> Result<(Date, Date), MonthClass> {
    let first = Date::from_calendar_date(month.year, month.month, FIRST_DAY).map_err(|_error| MonthClass::Range)?;
    let from = first.checked_sub(Duration::days(PREVIOUS_DAYS)).ok_or(MonthClass::Range)?;
    let last = first
        .checked_add(Duration::days(i64::from(month.month.length(month.year)) - 1))
        .ok_or(MonthClass::Range)?;
    let to = if month_of(today) == *month { today } else { last };
    Ok((from, to))
}


/// Every row's currency must be the same; none gives `None`.
pub fn common_currency(rows: &[&DailyCost]) -> Result<Option<String>, MonthClass> {
    let first = rows.first().map(|row| row.currency.clone());
    if rows.iter().all(|row| Some(&row.currency) == first.as_ref()) {
        Ok(first)
    } else {
        Err(MonthClass::MixedCurrency)
    }
}


pub fn sum_into<Key: Ord>(map: &mut BTreeMap<Key, Decimal>, key: Key, amount: Decimal) -> Result<(), MonthClass> {
    add_cost(map.entry(key).or_insert(Decimal::ZERO), amount).map_err(|_error: CostError| MonthClass::Overflow)
}


/// The evaluation tables rebuilt from the stored rows: totals by day, account and service by day, tag by day; sources are summed.
pub fn rebuild_table(scope: &TenantScope, totals: &[DailyCost], services: &[DailyCost], tags: &[DailyCost]) -> Result<CostTable, MonthClass> {
    let everything: Vec<&DailyCost> = totals.iter().chain(services).chain(tags).collect();
    let currency = common_currency(&everything)?;
    let day_totals = totals.iter().try_fold(DayMap::new(), |mut found, row| {
        sum_into(&mut found, row.day, row.cost)?;
        Ok(found)
    })?;
    let by_account_service = services.iter().try_fold(CostMap::new(), |mut found, row| {
        sum_into(&mut found, (row.day, row.account.clone(), row.key1.clone()), row.cost)?;
        Ok(found)
    })?;
    let by_tag = tags.iter().try_fold(CostMap::new(), |mut found, row| {
        sum_into(&mut found, (row.day, row.key1.clone(), row.key2.clone()), row.cost)?;
        Ok(found)
    })?;
    Ok(CostTable {
        tenant: scope.clone(),
        currency,
        accepted: everything.len() as u64,
        day_totals,
        by_account_service,
        by_tag,
        account_rows: BTreeMap::new(),
        seen_accounts: BTreeSet::new(),
        seen_days: None,
        days_out_of_range: 0,
        tags_refused: 0,
        tags_over_cap: 0,
        tags_oversized: 0,
        other: empty_bucket(),
        tag_other: empty_bucket(),
        skipped: BTreeMap::new(),
    })
}


pub fn empty_bucket() -> OtherBucket {
    OtherBucket {
        cost: Decimal::ZERO,
        count: 0,
    }
}


/// One month's table read from ClickHouse: three bounded reads, each failure a named class (`budgets_unevaluated`), never an empty table.
pub fn month_table(read: &ReadFn, scope: &TenantScope, month: &MonthKey, today: Date) -> Result<CostTable, MonthClass> {
    let (from, to) = month_span(month, today)?;
    let read_dimension = |dimension: Dimension| {
        read(&DailyQuery {
            from,
            to,
            dimension,
            account: None,
        })
        .map_err(|error| read_class(&error))
    };
    let totals = read_dimension(Dimension::Total)?;
    let services = read_dimension(Dimension::AccountService)?;
    let tags = read_dimension(Dimension::Tag)?;
    rebuild_table(scope, &totals, &services, &tags)
}
