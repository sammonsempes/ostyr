//! One `ostyr-cost` round: fetch and load the new exports, then evaluate the budgets of the affected months from ClickHouse and store the alerts.

use crate::alerting::{alert_batches, budget_alerts};
use crate::evaluate::evaluate_budgets;
use crate::fetch::fetch_new;
use crate::fetch_model::{FetchEnv, FetchReport};
use crate::model::{CostTable, Limits, MonthKey};
use crate::month::{month_table, plan_months, unevaluated_line, FIRST_DAY, MAX_MONTHS_PER_ROUND};
use crate::outcome::{alerts_wording, store_error_outcome, Outcome};
use crate::read::{printable, DailyQuery};
use crate::service::LiveConfig;
use crate::source::Export;
use crate::store::covered_days;
use crate::types::{DayRange, ExecFn, HttpFn, LoadTableFn, ReadConfigFn, StopFn, StoreFn};
use core_pg::scope::TenantScope;
use std::cell::RefCell;
use std::time::Instant;
use time::{Date, Duration, OffsetDateTime};
use tracing::{info, warn};


pub const MICROS_PER_MILLI: u64 = 1000;


pub const MILLIS_PER_SECOND: u64 = 1000;


/// The injected world of a round: the S3 step, the ledger, the ClickHouse load and read, the alert store and the stop flag.
pub struct World<'a> {
    pub http: &'a HttpFn<'a>,
    pub exec: &'a ExecFn<'a>,
    pub load: &'a LoadTableFn<'a>,
    pub read: &'a ReadConfigFn<'a>,
    pub store: &'a StoreFn<'a>,
    pub stop: &'a StopFn<'a>,
}


/// What the evaluation did: months planned and left out, months not evaluated, alerts built, refused by the store's check and newly stored, months whose store failed or is unknown, and the months to try again.
#[derive(Debug, Default)]
pub struct Evaluation {
    pub months: usize,
    pub months_skipped: usize,
    pub unevaluated: usize,
    pub built: usize,
    pub refused: usize,
    pub inserted: usize,
    pub store_failed: usize,
    pub store_unknown: usize,
    pub no_budgets: bool,
    pub retry: Vec<Date>,
}


#[derive(Debug, Default)]
pub struct RoundReport {
    pub fetch: FetchReport,
    pub evaluation: Evaluation,
    pub clock_refused: bool,
    pub store_unreachable: bool,
}


/// The UTC day of a clock reading in milliseconds; 0 (an unreadable clock) and a reading beyond the calendar have none.
pub fn date_of_ms(now_ms: u64) -> Option<Date> {
    let seconds = i64::try_from(now_ms / MILLIS_PER_SECOND).ok().filter(|_count| now_ms > 0)?;
    OffsetDateTime::from_unix_timestamp(seconds).ok().map(OffsetDateTime::date)
}


/// The months of a loaded day range, newest first, as one day each, at most one more than a round evaluates.
pub fn range_days(range: DayRange) -> Vec<Date> {
    let (first, last) = range;
    std::iter::successors(Some(last), |day| day.checked_sub(Duration::days(i64::from(day.day()))))
        .take_while(|day| (day.year(), u8::from(day.month())) >= (first.year(), u8::from(first.month())))
        .take(MAX_MONTHS_PER_ROUND + 1)
        .collect()
}


pub fn month_first_day(month: &MonthKey) -> Option<Date> {
    match Date::from_calendar_date(month.year, month.month, FIRST_DAY) {
        Ok(day) => Some(day),
        Err(error) => {
            warn!(%error, "a month is out of the calendar and cannot be retried");
            None
        }
    }
}


/// The month stays in the retry list, so a failed evaluation is tried again next round and not only when a later load touches the month.
pub fn keep_for_retry(mut total: Evaluation, month: &MonthKey) -> Evaluation {
    total.retry.extend(month_first_day(month));
    total
}


pub fn month_label(month: &MonthKey) -> String {
    format!("{}-{:02}", month.year, u8::from(month.month))
}


/// The alerts of one evaluated month: checked, stored in batches, a failed or unknown store named by its wording and the month tried again.
pub fn store_month(
    mut total: Evaluation,
    world: &World<'_>,
    scope: &TenantScope,
    found: &[crate::model::CostAlert],
    month: &MonthKey,
    now_micros: u64,
) -> Evaluation {
    let built = budget_alerts(scope, found, month, now_micros);
    let (alerts, refused, text) = (built.alerts.len(), built.refused, month_label(month));
    total.built += alerts;
    total.refused += refused;
    if alerts == 0 {
        total
    } else {
        let stored = (world.store)(&built.alerts);
        total.inserted += stored.inserted;
        match stored.failure.as_ref().map(store_error_outcome) {
            None => total,
            Some(outcome) => {
                let (wording, done, planned) = (alerts_wording(outcome), stored.batches, alert_batches(&built.alerts).len());
                warn!("{wording}: month {text}, {done} of {planned} batches stored");
                match outcome {
                    Outcome::Failed => total.store_failed += 1,
                    Outcome::Unknown => total.store_unknown += 1,
                }
                keep_for_retry(total, month)
            }
        }
    }
}


/// One month: its table from ClickHouse (a failed read is `budgets_unevaluated` with its class, never "no alert"), then the budgets.
pub fn evaluate_month(
    mut total: Evaluation,
    world: &World<'_>,
    live: &LiveConfig,
    scope: &TenantScope,
    month: &MonthKey,
    today: Date,
    now_micros: u64,
) -> Evaluation {
    let read = |query: &DailyQuery| (world.read)(&live.load, &live.settings.tenant, query);
    match month_table(&read, scope, month, today) {
        Err(class) => {
            let line = unevaluated_line(month, class);
            warn!("{line}");
            total.unevaluated += 1;
            keep_for_retry(total, month)
        }
        Ok(table) => match evaluate_budgets(&table, &live.budgets, month) {
            Err(error) => {
                let line = printable(&format!("budgets_unevaluated: month {}, {error}", month_label(month)));
                warn!("{line}");
                total.unevaluated += 1;
                keep_for_retry(total, month)
            }
            Ok(found) => store_month(total, world, scope, &found, month, now_micros),
        },
    }
}


/// The months left out of an evaluation, named (oldest last), so a failed past month beyond the cap is never silent.
pub fn skipped_months_line(months: &[MonthKey]) -> String {
    let labels: Vec<String> = months.iter().map(month_label).collect();
    format!("budgets_months_skipped: {}", labels.join(", "))
}


/// The current month, the retried months and the months of the days loaded this round; no budget means no read.
pub fn evaluate_round(world: &World<'_>, live: &LiveConfig, scope: &TenantScope, today: Date, now_micros: u64, days: &[Date]) -> Evaluation {
    if live.budgets.budgets.is_empty() {
        Evaluation {
            no_budgets: true,
            ..Evaluation::default()
        }
    } else {
        let plan = plan_months(today, days);
        if !plan.skipped_months.is_empty() {
            let line = skipped_months_line(&plan.skipped_months);
            warn!("{line}");
        }
        let start = Evaluation {
            months: plan.months.len(),
            months_skipped: plan.skipped,
            ..Evaluation::default()
        };
        plan.months
            .iter()
            .fold(start, |total, month| evaluate_month(total, world, live, scope, month, today, now_micros))
    }
}


/// Fetch and load under one snapshot, then the evaluation; the stop flag is read by the fetch only, the evaluation always finishes.
pub fn run_dated_round(world: &World<'_>, live: &LiveConfig, scope: &TenantScope, now_ms: u64, today: Date, retry: &[Date]) -> RoundReport {
    let covered: RefCell<Vec<DayRange>> = RefCell::new(Vec::new());
    let load = |_tenant: &str, export: &Export| {
        let started = Instant::now();
        let outcome = (world.load)(&live.load, export, now_ms, &|| started.elapsed());
        log_export(&export.table);
        if outcome.as_ref().is_ok_and(|done| done.failure.is_none()) {
            covered.borrow_mut().extend(covered_days(&export.table));
        }
        outcome
    };
    let limits = Limits::default();
    let env = FetchEnv {
        http: world.http,
        exec: world.exec,
        load: &load,
        limits: &limits,
        stop: world.stop,
    };
    let fetch = fetch_new(&live.fetch, &env, now_ms);
    let days: Vec<Date> = covered
        .into_inner()
        .into_iter()
        .flat_map(range_days)
        .chain(retry.iter().copied())
        .collect();
    let evaluation = evaluate_round(world, live, scope, today, now_ms.saturating_mul(MICROS_PER_MILLI), &days);
    RoundReport {
        fetch,
        evaluation,
        clock_refused: false,
        store_unreachable: false,
    }
}


/// A clock that cannot be read refuses the round (a backoff or a day computed from it would be wrong).
pub fn run_round(world: &World<'_>, live: &LiveConfig, scope: &TenantScope, now_ms: u64, retry: &[Date]) -> RoundReport {
    match date_of_ms(now_ms) {
        Some(today) => run_dated_round(world, live, scope, now_ms, today, retry),
        None => {
            warn!("clock_unusable: the clock cannot be read, no round runs");
            RoundReport {
                clock_refused: true,
                ..RoundReport::default()
            }
        }
    }
}


/// The tag counts of one export on one line: tags refused alone, valid tags past the per-row cap and Tags fields over the field cap (counts only).
pub fn export_tags_line(table: &CostTable) -> String {
    format!(
        "export_tags: tags_refused {} tags_over_cap {} tags_oversized {}",
        table.tags_refused, table.tags_over_cap, table.tags_oversized
    )
}


/// The rows skipped by one export, one `skipped <reason> <n>` per reason (counts only); `None` when no row was skipped.
pub fn export_skips_line(table: &CostTable) -> Option<String> {
    let named: Vec<String> = table
        .skipped
        .iter()
        .map(|(reason, count)| format!("skipped {reason:?} {count}"))
        .collect();
    Some(named)
        .filter(|list| !list.is_empty())
        .map(|list| format!("export_skips: {}", list.join(", ")))
}


/// True when the export dropped or cut any tag.
pub fn tags_flagged(table: &CostTable) -> bool {
    table.tags_refused + table.tags_over_cap + table.tags_oversized > 0
}


/// The export's tag line (WARN when a count is non-zero, INFO otherwise) and its row skip line (WARN).
pub fn log_export(table: &CostTable) {
    let tags = export_tags_line(table);
    if tags_flagged(table) {
        warn!("{tags}");
    } else {
        info!("{tags}");
    }
    if let Some(skips) = export_skips_line(table) {
        warn!("{skips}");
    }
}


/// Every count of the fetch on one line.
pub fn round_line(fetch: &FetchReport) -> String {
    let failed: Vec<&str> = fetch.failed_sources.iter().map(|(id, _error)| id.as_str()).collect();
    format!(
        "round done: listed {} skipped_key {} already_loaded {} already_refused {} loaded {} deferred {} incomplete_listings {} in_backoff {} \
         permanent_refused {} transient_refused {} seen_full {} deletes_deferred {} failed_sources {:?} stopped {}",
        fetch.listed,
        fetch.skipped_key,
        fetch.already_loaded,
        fetch.already_refused,
        fetch.loaded,
        fetch.deferred,
        fetch.incomplete_listings,
        fetch.in_backoff,
        fetch.permanent_refused,
        fetch.transient_refused,
        fetch.seen_full,
        fetch.deletes_deferred,
        failed,
        fetch.stopped,
    )
}


/// Names every non-zero gap of the fetch; `None` when the round saw none.
pub fn incomplete_line(fetch: &FetchReport) -> Option<String> {
    let counts = [
        ("skipped_key", fetch.skipped_key),
        ("deferred", fetch.deferred),
        ("incomplete_listings", fetch.incomplete_listings),
        ("seen_full", fetch.seen_full),
        ("deletes_deferred", fetch.deletes_deferred),
        ("failed_sources", fetch.failed_sources.len()),
        ("stopped", fetch.stopped),
    ];
    let named: Vec<String> = counts
        .iter()
        .filter(|(_name, count)| *count > 0)
        .map(|(name, count)| format!("{name} {count}"))
        .collect();
    Some(named)
        .filter(|list| !list.is_empty())
        .map(|list| format!("round incomplete: {}", list.join(", ")))
}


/// The evaluation on one line.
pub fn evaluation_line(evaluation: &Evaluation) -> String {
    format!(
        "budgets evaluated: months {} months_skipped {} unevaluated {} alerts {} alerts_refused {} alerts_new {} alerts_failed {} alerts_unknown {} no_budgets {}",
        evaluation.months,
        evaluation.months_skipped,
        evaluation.unevaluated,
        evaluation.built,
        evaluation.refused,
        evaluation.inserted,
        evaluation.store_failed,
        evaluation.store_unknown,
        evaluation.no_budgets,
    )
}


pub fn log_round(report: &RoundReport) {
    let (done, evaluated) = (round_line(&report.fetch), evaluation_line(&report.evaluation));
    info!("{done}");
    info!("{evaluated}");
    if let Some(gaps) = incomplete_line(&report.fetch) {
        warn!("{gaps}");
    }
}
